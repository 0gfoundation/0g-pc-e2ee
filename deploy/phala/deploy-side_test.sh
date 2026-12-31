#!/usr/bin/env bash
#
# deploy-side_test.sh — offline tests for deploy-side.sh.
#
# deploy-side.sh talks to Phala Cloud (the `phala` CLI), to the delegation zone's
# nameserver (`dig`), and to the new side over HTTPS (`curl`, `openssl`). This file
# puts fakes for all four first on PATH, modelled from a small state directory:
#
#   dns/<TYPE>/<name>  the answer the nameserver gives for that record
#   cvms.json          the account's CVMs, as `phala cvms list --json` items
#   deleted            written by `phala cvms delete`: one deleted app_id per line
#   delete_fails       if present, `phala cvms delete` fails
#   list_fails         if present, N: after a delete, that many `phala cvms list`
#                      calls fail (an API hiccup); `always` keeps failing
#   dns/<T>/<n>.flip   "N value": after N lookups of that record, it reads `value`
#                      (someone switching traffic while the run waits)
#   prepare.args       written by the fake `node provision.cjs prepare`: one argument
#                      per line. Like the platform, it refuses a name a CVM in
#                      cvms.json holds (409, ERR-01-004)
#   prepare.names      the --name of each prepare, one per line
#   deploy.args        written by `commit`, which creates the CVM: prepare's arguments
#   deploy.env         written by it too: the env file it was handed
#   deploy_fails       if present, `prepare` fails with it as the API's reason
#   commit_fails       likewise for `commit`
#   hash_lies          if present, prepare reports a compose_hash its file does not have
#   no_pre_launch      if present, prepare reports an app-compose without a pre-launch script
#   content_refused    if present, prepare refuses the app-compose's content, keeping it
#                      as <app-compose>.refused
#   app_compose_salt.N if present, the Nth prepare's app-compose differs (its content)
#   verdict            the state `pcverify record` answers: approved (if absent),
#                      absent, pending, revoked, compromised, retired, unknown,
#                      not_covered; broken (it fails to ask); stateless (no state)
#   events             prepare / pcverify / delete / commit, one per line, in order
#   cluster            the cluster a created CVM lands in (in1.phala.network if absent)
#   published          if present, the serving CNAME the ingress writes instead of
#                      `_.<cluster>` (a malformed one, say)
#   cname_blank        if present, lookup numbers (one per line, counted per name
#                      from 1) at which the nameserver gives no answer for a CNAME
#                      that exists: a timed-out query, or one mid-rewrite
#   cname_lag          if present, N: the ingress writes the TXT at once but its
#                      serving CNAME only after N more lookups of it, so until then
#                      the record still holds whatever the old CVM left there
#   readyz             the status /readyz answers (200 if absent)
#   release            the tag /v1/gateway/identity reports as matched_release
#   cert_bad           if present, the side serves no valid certificate
#   untrusted          if present, its certificate does not verify (self-signed, say):
#                      `s_client -verify_return_error` fails on it
#   ct.json            Cert Spotter's first page of issuances for DOMAIN ([] if
#                      absent); the page after id N is ct.after.N ([] if absent)
#   ct_fails           if present, every Cert Spotter lookup fails
#   history.json       0g-pc-records' CT history index for DOMAIN; if absent, 404.
#                      fresh() writes one with no records
#   ct.urls            written by the fake: each CT URL asked, one per line
#
# `node provision.cjs` stands in for the new CVM's ingress too: it publishes the side's
# app-address TXT and serving CNAME at once, as a booted ingress would.
#
# Run: ./deploy/phala/deploy-side_test.sh   (needs bash, jq)
set -euo pipefail

HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
DEPLOY="${HERE}/deploy-side.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

DOMAIN=router-api.0g.ai
DZ=integratenetwork.work
BASE=in1.phala.network
OLD_A=1111111111111111111111111111111111111111
OLD_B=2222222222222222222222222222222222222222
NEW_APP=abcdefabcdefabcdefabcdefabcdefabcdefabcd

# ---------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------
mkdir -p "$WORK/bin"

cat >"$WORK/bin/dig" <<'FAKE_DIG'
#!/usr/bin/env bash
# dig +short NS <zone>  |  dig +short @<ns> <TYPE> <name>
set -euo pipefail
args=()
for a in "$@"; do case "$a" in +short|@*) ;; *) args+=("$a") ;; esac; done
if [ "${args[0]}" = NS ]; then echo "ns1.fake-dns.test."; exit 0; fi
f="$FAKE_DIR/dns/${args[0]}/${args[1]}"
if [ -f "$f.flip" ]; then   # the record changes after N lookups
  read -r n v <"$f.flip"; c="$f.flipcount"; k=$(( $(cat "$c" 2>/dev/null || echo 0) + 1 )); echo "$k" >"$c"
  [ "$k" -gt "$n" ] && printf '%s\n' "$v" >"$f"
fi
if [ -f "$f.next" ]; then   # a write the ingress has not made yet (cname_lag)
  n="$(cat "$f.lag")"
  if [ "$n" -le 0 ]; then mv "$f.next" "$f"; rm -f "$f.lag"; else echo $((n - 1)) >"$f.lag"; fi
fi
[ -f "$f" ] || exit 0
if [ "${args[0]}" = CNAME ] && [ -f "$FAKE_DIR/cname_blank" ]; then
  c="$f.count"; n=$(( $(cat "$c" 2>/dev/null || echo 0) + 1 )); echo "$n" >"$c"
  grep -qx "$n" "$FAKE_DIR/cname_blank" && exit 0
fi
case "${args[0]}" in
  TXT)   printf '"%s"\n' "$(cat "$f")" ;;
  CNAME) printf '%s.\n' "$(cat "$f")" ;;
esac
FAKE_DIG

cat >"$WORK/bin/phala" <<'FAKE_PHALA'
#!/usr/bin/env bash
set -euo pipefail
S="$FAKE_DIR"
case "$1 ${2:-}" in
  "cvms list")
    if [ -f "$S/deleted" ] && [ -f "$S/list_fails" ]; then
      n="$(cat "$S/list_fails")"
      if [ "$n" = always ]; then echo "fake phala: list failed" >&2; exit 1; fi
      if [ "$n" -gt 0 ]; then echo $((n - 1)) >"$S/list_fails"; echo "fake phala: list failed" >&2; exit 1; fi
    fi
    search=""
    while [ $# -gt 0 ]; do [ "$1" = --search ] && search="$2"; shift; done
    jq --arg q "$search" '{success: true, items: [.[] | select((.cvmName | contains($q)) or (.appId | contains($q)))]}' "$S/cvms.json"
    ;;
  "cvms delete")
    [ -f "$S/delete_fails" ] && { echo "fake phala: delete refused" >&2; exit 1; }
    id="$3"
    [[ " $* " == *" --force "* ]] || { echo "fake phala: delete without --force would prompt" >&2; exit 2; }
    jq --arg a "$id" 'map(select(.appId != $a))' "$S/cvms.json" >"$S/cvms.tmp" && mv "$S/cvms.tmp" "$S/cvms.json"
    echo "$id" >>"$S/deleted"
    echo delete >>"$S/events"
    ;;
  *) echo "fake phala: unexpected: $*" >&2; exit 2 ;;
esac
FAKE_PHALA

cat >"$WORK/bin/node" <<'FAKE_NODE'
#!/usr/bin/env bash
# Stands in for `node provision.cjs prepare|commit …`; commit creates the CVM.
set -euo pipefail
S="$FAKE_DIR"
case "${1:-}" in */provision.cjs) shift ;; *) echo "fake node: unexpected: $*" >&2; exit 2 ;; esac
cmd="$1"; shift
echo "$cmd" >>"$S/events"
if [ "$cmd" = prepare ]; then
  if [ -f "$S/deploy_fails" ]; then
    printf 'provision: provision refused:\n%s\n' "$(cat "$S/deploy_fails")" >&2
    exit 1
  fi
  printf '%s\n' "$@" >"$S/prepare.args"
  env="" state="" out="" name=""
  while [ $# -gt 0 ]; do
    case "$1" in --env-file) env="$2" ;; --state) state="$2" ;; --app-compose) out="$2" ;; --name) name="$2" ;; esac; shift
  done
  echo "$name" >>"$S/prepare.names"
  # As Phala Cloud does: no provision under a name an existing CVM holds.
  if jq -e --arg n "$name" 'any(.[]; .cvmName == $n)' "$S/cvms.json" >/dev/null; then
    printf 'provision: provision refused:\n{"status": 409, "detail": {"error_code": "ERR-01-004", "message": "A CVM with name %s already exists in this workspace"}}\n' "$name" >&2
    exit 1
  fi
  # The app-compose: the env keys, and whatever app_compose_salt holds (a platform
  # whose pre-launch script changed between two provisions).
  n=$(( $(cat "$S/prepare.count" 2>/dev/null || echo 0) + 1 )); echo "$n" >"$S/prepare.count"
  salt=""; [ -f "$S/app_compose_salt.$n" ] && salt="$(cat "$S/app_compose_salt.$n")"
  jq -cn --arg k "$(cut -d= -f1 "$env" | tr '\n' ,)" --arg s "$salt" '{allowed_envs: $k, salt: $s}' | tr -d '\n' >"$out"
  if [ -f "$S/content_refused" ]; then
    mv "$out" "$out.refused"
    echo "provision: the app-compose provision returned is not what was asked for: $(cat "$S/content_refused")" >&2
    exit 1
  fi
  hash="$(sha256sum "$out" | cut -d' ' -f1)"
  [ -f "$S/hash_lies" ] && hash="$(printf '%064d' 0)"
  jq -n --arg n "$name" --arg h "$hash" '{app_id: "prov", compose_hash: $h, name: $n}' >"$state"
  if [ -f "$S/no_pre_launch" ]; then
    jq -n --arg h "$hash" '{app_id: "prov", compose_hash: $h, pre_launch_script: null, init_scripts: []}'
  else
    jq -n --arg h "$hash" '{app_id: "prov", compose_hash: $h, pre_launch_script: {sha256: ("c4" * 32), version: "v0.0.21"},
      init_scripts: [{sha256: ("31" * 32), version: "user_config verification v1"}]}'
  fi
  exit 0
fi
[ "$cmd" = commit ] || { echo "fake node: unexpected provision.cjs $cmd" >&2; exit 2; }
if [ -f "$S/commit_fails" ]; then
  printf 'provision: commit refused (app_id prov):\n%s\n' "$(cat "$S/commit_fails")" >&2
  exit 1
fi
env="" state=""
while [ $# -gt 0 ]; do
  case "$1" in --env-file) env="$2" ;; --state) state="$2" ;; esac; shift
done
cp "$S/prepare.args" "$S/deploy.args"
cp "$env" "$S/deploy.env"
name="$(jq -r .name "$state")"
app="${FAKE_NEW_APP}"
jq --arg n "$name" --arg a "app_${app}" '. + [{appId: $a, cvmName: $n, status: "running"}]' \
  "$S/cvms.json" >"$S/cvms.tmp" && mv "$S/cvms.tmp" "$S/cvms.json"
# The ingress, booting: it writes into the delegation zone it was given.
dz="$(sed -n "s/^DELEGATION_ZONE='\(.*\)'$/\1/p" "$env")"
dom="$(sed -n "s/^DOMAIN='\(.*\)'$/\1/p" "$env")"
mkdir -p "$S/dns/TXT" "$S/dns/CNAME"
echo "${app}:443" >"$S/dns/TXT/_dstack-app-address.${dom}.${dz}"
cname="$(cat "$S/published" 2>/dev/null || echo "_.$(cat "$S/cluster" 2>/dev/null || echo in1.phala.network)")"
if [ -f "$S/cname_lag" ]; then
  echo "$cname" >"$S/dns/CNAME/${dom}.${dz}.next"; cp "$S/cname_lag" "$S/dns/CNAME/${dom}.${dz}.lag"
else
  echo "$cname" >"$S/dns/CNAME/${dom}.${dz}"
fi
printf '{\n  "success": true,\n  "vm_uuid": "u-1",\n  "name": "%s",\n  "app_id": "%s"\n}\n' "$name" "$app"
FAKE_NODE

cat >"$WORK/bin/pcverify" <<'FAKE_PCVERIFY'
#!/usr/bin/env bash
# pcverify record -environment <env> -json <file>: answers from $FAKE_DIR/verdict
# (approved if absent); "broken" fails the way a usage error does.
set -euo pipefail
S="$FAKE_DIR"
echo pcverify >>"$S/events"
[ "$1 $2" = "record -environment" ] && [ "$4" = -json ] || { echo "fake pcverify: unexpected: $*" >&2; exit 2; }
printf '%s\n' "$@" >"$S/pcverify.args"
v="$(cat "$S/verdict" 2>/dev/null || echo approved)"
case "$v" in
  approved) rc=0 o=approved ;;
  absent|pending|revoked|compromised|retired|stateless) rc=1 o=rejected ;;
  unknown|not_covered) rc=3 o=$v ;;
  *) echo "pcverify record: no default RPC endpoint"; exit 2 ;;
esac
jq -n --arg e "$3" --arg d "$(sha256sum "$5" | cut -d' ' -f1)" --arg o "$o" --arg s "$v" \
  '{environment: $e, kind: "gateway", digest: $d, record_id: "00", outcome: $o,
    found: ($s != "absent"), state: $s, detail: ("fake " + $s)} | if $s == "stateless" then del(.state) else . end'
exit "$rc"
FAKE_PCVERIFY

cat >"$WORK/bin/curl" <<'FAKE_CURL'
#!/usr/bin/env bash
set -euo pipefail
S="$FAKE_DIR"
url="" wfmt=""
while [ $# -gt 0 ]; do
  case "$1" in -w) wfmt="$2"; shift ;; -o|--max-time) shift ;; -*) ;; *) url="$1" ;; esac
  shift
done
host="${url#https://}"; path="/${host#*/}"; host="${host%%/*}"
if [ "$host" = raw.githubusercontent.com ]; then
  echo "$url" >>"$S/ct.urls"
  [ -f "$S/history.json" ] || { echo "curl: (22) The requested URL returned error: 404" >&2; exit 22; }
  cat "$S/history.json"; exit 0
fi
if [ "$host" = api.certspotter.com ]; then
  echo "$url" >>"$S/ct.urls"
  [ -f "$S/ct_fails" ] && { echo "curl: (22) The requested URL returned error: 429" >&2; exit 22; }
  case "$url" in *'&after='*) f="$S/ct.after.${url##*&after=}" ;; *) f="$S/ct.json" ;; esac
  if [ -f "$f" ]; then cat "$f"; else echo '[]'; fi
  exit 0
fi
app="${host%%-443s.*}"; base="${host#*-443s.}"
cluster="$(cat "$S/cluster" 2>/dev/null || echo in1.phala.network)"
[ "$base" = "$cluster" ] || { [ -n "$wfmt" ] && printf 000; exit 0; }
case "$path" in
  '/readyz?ignore_teetls=1') printf '%s' "$(cat "$S/chain_readyz" 2>/dev/null || echo 200)" ;;
  /readyz) printf '%s' "$(cat "$S/readyz" 2>/dev/null || echo 200)" ;;
  /v1/gateway/identity)
    jq -n --arg a "$app" --arg r "$(cat "$S/release" 2>/dev/null || true)" \
      '{app_id: $a, compose_hash: "c0ffee", matched_release: (if $r == "" then null else {tag: $r} end)}' ;;
  *) printf 404 ;;
esac
FAKE_CURL

cat >"$WORK/bin/openssl" <<'FAKE_OPENSSL'
#!/usr/bin/env bash
set -euo pipefail
case "$1" in
  s_client)
    cat >/dev/null
    for a in "$@"; do [ "$a" = -verify_return_error ] && [ -f "$FAKE_DIR/untrusted" ] && exit 1; done
    echo "-----BEGIN CERTIFICATE-----" ;;
  x509)
    [ -n "$(cat)" ] || exit 1   # no certificate on stdin, as real openssl would fail
    [ -f "$FAKE_DIR/cert_bad" ] && exit 1
    prev=""
    for a in "$@"; do
      [ "$prev" = -checkhost ] && echo "Hostname $a does match certificate"
      prev="$a"
    done ;;
esac
FAKE_OPENSSL
chmod +x "$WORK/bin/"*

# ---------------------------------------------------------------------------
# Harness
# ---------------------------------------------------------------------------
PASS=0 FAIL=0
S=""
COMPOSE="$WORK/docker-compose.release.yml"
cat >"$COMPOSE" <<'EOF'
services:
  gateway:
    image: ghcr.io/0gfoundation/0g-pc-e2ee-gateway@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    environment:
      - "ZG_GATEWAY_TEETLS=${ZG_GATEWAY_TEETLS:-false}"
      - "ZG_GATEWAY_TEETOOL=${ZG_GATEWAY_TEETOOL:-false}"
  cvm-identity:
    image: ghcr.io/0gfoundation/0g-pc-e2ee-gateway@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
EOF

record() { # TYPE name content
  mkdir -p "$S/dns/$1"; printf '%s\n' "$3" >"$S/dns/$1/$2"
}

# A deployment with a live on a and b's CVM already deleted: b's record still names
# its old app_id, and issuance has been aimed at b.
fresh() {
  S="$(mktemp -d "$WORK/state.XXXX")"
  record CNAME "_dstack-app-address.${DOMAIN}.${DZ}" "_dstack-app-address.${DOMAIN}.a.${DZ}"
  record CNAME "_acme-challenge.${DOMAIN}.${DZ}" "_acme-challenge.${DOMAIN}.b.${DZ}"
  record TXT "_dstack-app-address.${DOMAIN}.a.${DZ}" "${OLD_A}:443"
  record TXT "_dstack-app-address.${DOMAIN}.b.${DZ}" "${OLD_B}:443"
  echo "[{\"appId\": \"app_${OLD_A}\", \"cvmName\": \"gw-mainnet-a\", \"status\": \"running\"}]" >"$S/cvms.json"
  echo release-2026.10.28.1 >"$S/release"
  echo '{"version": 1, "records": []}' >"$S/history.json"
  EXTRA_ENV=()
}

# Extra assignments for the next run (CVM_ENV_* keys, overrides); fresh clears them.
# They come after the WAIT_*/POLL_INTERVAL defaults, so a test can override those.
EXTRA_ENV=()

OUT="" ERR="" RC=0
run() { # args…
  RC=0
  OUT="$(env -i PATH="$WORK/bin:$PATH" HOME="$WORK" SECRETS_ENV=/nonexistent FAKE_DIR="$S" FAKE_NEW_APP="$NEW_APP" \
    DOMAIN="$DOMAIN" DELEGATION_ZONE="$DZ" PLATFORM_BASE="_.${BASE}" \
    CVM_NAME_PREFIX=gw-mainnet PHALA_INSTANCE_TYPE=tdx.4xlarge PHALA_NODE_ID=test7 REGISTRY_ENV=mainnet \
    CLOUDFLARE_API_TOKEN=cf-secret ZG_PROM_ENV=mainnet ZG_PROM_REMOTE_WRITE_URL=https://prom.test/w \
    ZG_PROM_REMOTE_WRITE_USERNAME=gw ZG_PROM_REMOTE_WRITE_PASSWORD='p#ss word' \
    POLL_INTERVAL=0 WAIT_PUBLISH=1 WAIT_READY=1 WAIT_IDENTITY=1 WAIT_DELETE=1 "${EXTRA_ENV[@]}" \
    bash "$DEPLOY" "$@" 2>"$WORK/err")" || RC=$?
  ERR="$(cat "$WORK/err")"
}

ok()  { PASS=$((PASS + 1)); printf 'ok   %s\n' "$1"; }
bad() { FAIL=$((FAIL + 1)); printf 'FAIL %s\n' "$1"; printf '  rc=%s\n  stdout: %s\n  stderr:\n%s\n' "$RC" "$OUT" "$ERR" | sed 's/^/    /'; }
check()       { local what="$1"; shift; if "$@"; then ok "$what"; else bad "$what"; fi; }
check_not()   { local what="$1"; shift; if "$@"; then bad "$what"; else ok "$what"; fi; }
err_has()     { grep -qF -- "$1" <<<"$ERR"; }
expect_rc()   { check "$1" [ "$RC" = "$2" ]; }
expect_err()  { if [ "$RC" != 0 ] && err_has "$2"; then ok "$1"; else bad "$1"; fi; }
not_created() { check "$1: nothing created" [ ! -f "$S/deploy.args" ]; }

# ---------------------------------------------------------------------------
# Preflight
# ---------------------------------------------------------------------------
fresh; run b --compose "$COMPOSE" --release release-2026.10.28.1 --dry-run
expect_rc "dry run on the standby passes" 0
not_created "dry run"
check "dry run provisions with the pinned node" grep -qx test7 "$S/prepare.args"
check "…under the side's name, when no CVM holds it" [ "$(paste -sd, "$S/prepare.names")" = "gw-mainnet-b" ]
check "…asks the registry about what the platform built" grep -qx mainnet "$S/pcverify.args"
check "…and reports its compose hash" err_has "app-compose : compose_hash "
check "…and the pre-launch script in it" err_has "pre-launch  : v0.0.21 (sha256 c4c4"
check "…and the init script" err_has "init script : user_config verification v1 (sha256 3131"
fresh; touch "$S/no_pre_launch"; run b --compose "$COMPOSE" --release release-2026.10.28.1 --dry-run
expect_rc "dry run, app-compose without a pre-launch script" 0
check "…says there is none" err_has "pre-launch  : none"
check "…nor an init script" err_has "init script : none"
fresh; echo "pre_launch_script is one this deploy does not know" >"$S/content_refused"
run b --compose "$COMPOSE" --release release-2026.10.28.1 --dry-run --app-compose-out "$WORK/ac.json"
expect_err "an app-compose prepare refuses stops even a dry run" "provision.cjs prepare failed (exit 1)"
check "…with prepare's reason" err_has "does not know"
check "…keeps the refused file beside --app-compose-out" [ -s "$WORK/ac.refused.json" ]
check "…and says where" err_has "refused is in $WORK/ac.refused.json"
check "…but not under --app-compose-out itself" [ ! -e "$WORK/ac.json" ]
check "…and asks the registry nothing" [ ! -f "$S/pcverify.args" ]
not_created "refused app-compose"
rm -f "$WORK/ac.refused.json"
check_not "dry run prints no secret value" grep -q 'cf-secret\|p#ss' <<<"$ERR$OUT"

# `inactive`: the main side traffic is not on, read from DNS.
fresh; run inactive --compose "$COMPOSE" --dry-run
expect_rc "inactive resolves to the side traffic is not on" 0
check "…which is b while a is live" err_has "inactive side: b (traffic -> a)"
check "…and the run is for b" err_has "side b (gw-mainnet-b)"
fresh; record CNAME "_dstack-app-address.${DOMAIN}.${DZ}" "_dstack-app-address.${DOMAIN}.b.${DZ}"
record CNAME "_acme-challenge.${DOMAIN}.${DZ}" "_acme-challenge.${DOMAIN}.a.${DZ}"
echo "[{\"appId\": \"app_${OLD_B}\", \"cvmName\": \"gw-mainnet-b\", \"status\": \"running\"}]" >"$S/cvms.json"
run inactive --compose "$COMPOSE" --yes
expect_rc "…and a while b is live, through a real create" 0
check "…naming the CVM after a" grep -qx gw-mainnet-a "$S/deploy.args"
fresh; record CNAME "_dstack-app-address.${DOMAIN}.${DZ}" "_dstack-app-address.${DOMAIN}.c.${DZ}"
run inactive --compose "$COMPOSE" --yes
expect_err "inactive is refused while the cold standby is live" "the cold standby c is live"
not_created "inactive with c live"
fresh; rm "$S/dns/CNAME/_dstack-app-address.${DOMAIN}.${DZ}"
run inactive --compose "$COMPOSE" --yes
expect_err "inactive is refused when nothing is live" "points at no side"
fresh; record CNAME "_dstack-app-address.${DOMAIN}.${DZ}" "elsewhere.example"
run inactive --compose "$COMPOSE" --yes
expect_err "inactive is refused on an unrecognized traffic switch" "unrecognized target"
fresh; run d --compose "$COMPOSE" --yes
expect_err "an unknown side is refused" "want: a|b|c|inactive"

# --resolve-side: which side, with nothing but DOMAIN and DNS — no secrets, no compose.
fresh; RC=0
OUT="$(env -i PATH="$WORK/bin:$PATH" HOME="$WORK" SECRETS_ENV=/nonexistent FAKE_DIR="$S" \
  DOMAIN="$DOMAIN" DELEGATION_ZONE="$DZ" bash "$DEPLOY" inactive --resolve-side 2>"$WORK/err")" || RC=$?
ERR="$(cat "$WORK/err")"
expect_rc "--resolve-side needs no secrets and no compose" 0
check "…and prints side=b on stdout" [ "$OUT" = side=b ]
not_created "--resolve-side"
fresh; RC=0
OUT="$(env -i PATH="$WORK/bin:$PATH" HOME="$WORK" SECRETS_ENV=/nonexistent FAKE_DIR="$S" \
  DOMAIN="$DOMAIN" DELEGATION_ZONE="$DZ" bash "$DEPLOY" c --resolve-side 2>"$WORK/err")" || RC=$?
check "--resolve-side passes a named side through" [ "$RC:$OUT" = 0:side=c ]

fresh; run a --compose "$COMPOSE" --yes
expect_err "refuses the live side" "side a is live"
not_created "live side"

fresh; record CNAME "_dstack-app-address.${DOMAIN}.${DZ}" "elsewhere.example"
run b --compose "$COMPOSE" --yes
expect_err "refuses an unrecognized traffic switch" "unrecognized target"

fresh; echo '[{"appId": "app_9999999999999999999999999999999999999999", "cvmName": "gw-mainnet-b", "status": "stopped"}]' >"$S/cvms.json"
run b --compose "$COMPOSE" --yes
expect_err "refuses when a CVM with the side's name exists" "gw-mainnet-b app_id=9999"
check "…and says --replace would delete it" err_has "pass --replace"
not_created "existing name"

# --replace: the side's previous CVM, and only it, is deleted just before the create.
OLDB_CVM="{\"appId\": \"app_${OLD_B}\", \"cvmName\": \"gw-mainnet-b\", \"status\": \"running\"}"
OLDA_CVM="{\"appId\": \"app_${OLD_A}\", \"cvmName\": \"gw-mainnet-a\", \"status\": \"running\"}"
fresh; echo "[${OLDA_CVM}, ${OLDB_CVM}]" >"$S/cvms.json"
run b --compose "$COMPOSE" --release release-2026.10.28.1 --replace --yes
expect_rc "--replace deletes the side's previous CVM and creates the new one" 0
check "…deleting exactly that app_id" [ "$(cat "$S/deleted" 2>/dev/null)" = "app_${OLD_B}" ]
check "…and creating afterwards" [ -f "$S/deploy.args" ]
check "…saying which CVM it was and that the side's record named it" err_has "delete gw-mainnet-b (app_id ${OLD_B}, status running), side b's previous CVM, which its record names"
check_not "…and leaves the live side's CVM alone" grep -q "${OLD_A}" "$S/deleted"
# The platform refuses a provision under a name a CVM holds, and the previous CVM holds
# the side's name until the delete, after the registry gate: the gate provisions under
# <name>-next, and the side's name is provisioned again once the delete has gone through.
check "…provisioning first as gw-mainnet-b-next, then as gw-mainnet-b" [ "$(paste -sd, "$S/prepare.names")" = "gw-mainnet-b-next,gw-mainnet-b" ]
check "…creating the CVM as gw-mainnet-b" jq -e "any(.[]; .appId == \"app_${NEW_APP}\" and .cvmName == \"gw-mainnet-b\")" "$S/cvms.json"
check "…and says so" err_has "provision   : as gw-mainnet-b-next while gw-mainnet-b exists"

fresh; echo "[${OLDA_CVM}, ${OLDB_CVM}]" >"$S/cvms.json"
run b --compose "$COMPOSE" --replace --dry-run
expect_rc "--replace --dry-run passes" 0
check "…and only says what it would delete" err_has "dry run: would delete app_${OLD_B}"
check "…provisioning only as gw-mainnet-b-next" [ "$(paste -sd, "$S/prepare.names")" = "gw-mainnet-b-next" ]
check "…and says the side's name is provisioned after the delete" err_has "would provision again as gw-mainnet-b after the delete"

fresh; echo "[${OLDA_CVM}, ${OLDB_CVM}, {\"appId\": \"app_3333333333333333333333333333333333333333\", \"cvmName\": \"gw-mainnet-b-next\", \"status\": \"stopped\"}]" >"$S/cvms.json"
run b --compose "$COMPOSE" --replace --yes
expect_err "--replace refuses when a CVM holds the name it provisions under first" "a CVM holds that name"
check "…naming it" err_has "gw-mainnet-b-next app_id=3333"
check "…deleting nothing" [ ! -f "$S/deleted" ]
not_created "--replace with <name>-next taken"
check "…deleting nothing" [ ! -f "$S/deleted" ]
not_created "--replace dry run"

fresh; echo "[${OLDA_CVM}, ${OLDB_CVM}]" >"$S/cvms.json"
run inactive --compose "$COMPOSE" --replace --yes
expect_rc "inactive and --replace together" 0
check "…delete the inactive side's CVM" [ "$(cat "$S/deleted" 2>/dev/null)" = "app_${OLD_B}" ]

# A CVM that never published (its deploy failed before its ingress came up) is
# still the side's own: named for it, and no side publishes its app_id.
NEVER=3333333333333333333333333333333333333333
fresh; echo "[${OLDA_CVM}, {\"appId\": \"app_${NEVER}\", \"cvmName\": \"gw-mainnet-b\", \"status\": \"stopped\"}]" >"$S/cvms.json"
run b --compose "$COMPOSE" --replace --yes
expect_rc "--replace deletes a CVM of the side that never published" 0
check "…that one" [ "$(cat "$S/deleted" 2>/dev/null)" = "app_${NEVER}" ]
check "…and says so" err_has "its record names ${OLD_B}, so it never published"

fresh; echo "[${OLDA_CVM}, {\"appId\": \"app_${OLD_A}\", \"cvmName\": \"gw-mainnet-b\", \"status\": \"running\"}]" >"$S/cvms.json"
run b --compose "$COMPOSE" --replace --yes
expect_err "--replace never deletes a CVM whose app_id another side publishes" "is what side a publishes"
check "…deleting nothing" [ ! -f "$S/deleted" ]
not_created "--replace onto another side's app"

fresh; echo "[{\"appId\": \"app_${OLD_B}\", \"cvmName\": \"renamed-by-hand\", \"status\": \"running\"}]" >"$S/cvms.json"
run b --compose "$COMPOSE" --replace --yes
expect_err "--replace refuses a CVM matched only by app_id (renamed)" "renamed by hand"
check "…deleting nothing" [ ! -f "$S/deleted" ]

fresh; echo "[${OLDB_CVM}, {\"appId\": \"app_${NEVER}\", \"cvmName\": \"gw-mainnet-b\", \"status\": \"stopped\"}]" >"$S/cvms.json"
run b --compose "$COMPOSE" --replace --yes
expect_err "--replace refuses when more than one CVM matches" "matches 2 CVMs"
check "…deleting nothing" [ ! -f "$S/deleted" ]

fresh; echo "[${OLDA_CVM}, ${OLDB_CVM}]" >"$S/cvms.json"
record CNAME "_acme-challenge.${DOMAIN}.${DZ}" "_acme-challenge.${DOMAIN}.a.${DZ}"
run b --compose "$COMPOSE" --replace --yes
expect_err "--replace deletes nothing when a later check refuses" "run switch.sh acme b first"
check "…the old CVM is still there" [ ! -f "$S/deleted" ]

# An empty answer is never "not live": dns() reads NXDOMAIN, SERVFAIL and NODATA
# alike as "", and a side named explicitly is otherwise only refused when the
# switch positively names it.
fresh; echo "[${OLDA_CVM}, ${OLDB_CVM}]" >"$S/cvms.json"
rm "$S/dns/CNAME/_dstack-app-address.${DOMAIN}.${DZ}"
record CNAME "_acme-challenge.${DOMAIN}.${DZ}" "_acme-challenge.${DOMAIN}.a.${DZ}"
run a --compose "$COMPOSE" --replace --yes
expect_err "--replace refuses when the traffic switch reads as unset" "--replace will not delete anything on an unknown state"
check "…deleting nothing" [ ! -f "$S/deleted" ]
not_created "--replace on an unset switch"

fresh; echo "[${OLDA_CVM}, ${OLDB_CVM}]" >"$S/cvms.json"
rm "$S/dns/TXT/_dstack-app-address.${DOMAIN}.a.${DZ}"
run b --compose "$COMPOSE" --replace --yes
expect_err "--replace refuses when the live side's app_id does not read back" "the live side a publishes no app_id"
check "…deleting nothing" [ ! -f "$S/deleted" ]

# Traffic moves onto the side between the checks and the delete (a local run
# waiting at its prompt): the delete re-reads the switch first. Lookup 1 is the
# preflight's, 2 plan_replacement's; from 3 on the switch names b.
fresh; echo "[${OLDA_CVM}, ${OLDB_CVM}]" >"$S/cvms.json"
echo "2 _dstack-app-address.${DOMAIN}.b.${DZ}" >"$S/dns/CNAME/_dstack-app-address.${DOMAIN}.${DZ}.flip"
run b --compose "$COMPOSE" --replace --yes
expect_err "--replace re-checks just before deleting, and refuses a side that went live" "side b is live (traffic -> b)"
check "…after planning had passed (so it was the re-check that refused)" err_has "replace     : delete gw-mainnet-b"
check "…deleting nothing" [ ! -f "$S/deleted" ]
not_created "--replace onto a side that went live"

fresh; echo "[${OLDA_CVM}, ${OLDB_CVM}]" >"$S/cvms.json"; echo 2 >"$S/list_fails"
# The third list answers, so this never waits; but WAIT_DELETE=1 timed out whenever
# the clock crossed a second during the two failures.
EXTRA_ENV=(WAIT_DELETE=30)
run b --compose "$COMPOSE" --replace --yes
expect_rc "a CVM list that fails while waiting for the delete is retried" 0
check "…and the wait says why it is waiting" err_has "could not read the CVM list"

fresh; echo "[${OLDA_CVM}, ${OLDB_CVM}]" >"$S/cvms.json"; echo always >"$S/list_fails"
run b --compose "$COMPOSE" --replace --yes
expect_err "a CVM list that keeps failing is not read as deleted" "could not read the CVM list; nothing was created"
not_created "--replace with the list down"

fresh; echo "[${OLDA_CVM}, ${OLDB_CVM}]" >"$S/cvms.json"; touch "$S/delete_fails"
run b --compose "$COMPOSE" --replace --yes
expect_err "a failed delete stops the run" "phala cvms delete app_${OLD_B} failed; nothing was created"
not_created "failed delete"


fresh; echo "[{\"appId\": \"app_${OLD_B}\", \"cvmName\": \"renamed-by-hand\", \"status\": \"running\"}]" >"$S/cvms.json"
run b --compose "$COMPOSE" --yes
expect_err "refuses when the side's published app_id still has a CVM" "renamed-by-hand app_id=${OLD_B}"
not_created "existing app_id"

fresh; record CNAME "_acme-challenge.${DOMAIN}.${DZ}" "_acme-challenge.${DOMAIN}.a.${DZ}"
run b --compose "$COMPOSE" --yes
expect_err "refuses when issuance does not point at the side" "run switch.sh acme b first"
not_created "issuance elsewhere"
run b --compose "$COMPOSE" --dry-run
expect_rc "…but a dry run only warns" 0

fresh; sed 's/@sha256:a*/:latest/' "$COMPOSE" >"$WORK/floating.yml"
run b --compose "$WORK/floating.yml" --yes
expect_err "refuses a compose with a floating gateway tag" "not pinned by digest"

fresh; run c --compose "$COMPOSE" --yes
expect_err "side c needs its own node; no cluster is configured or needed" "side c has no node: set PHALA_NODE_ID_COLD"

fresh; EXTRA_ENV=(CVM_ENV_ZG_GATEWAY_NETWORK=testnet CVM_ENV_DNS_SETUP_MODE=wait)
run b --compose "$COMPOSE" --yes
expect_err "CVM_ENV_* cannot override a fixed key" "DNS_SETUP_MODE is set by this script"
not_created "override"

fresh; EXTRA_ENV=(CVM_ENV_GOMEMLIMIT=1GiB CVM_SECRET_ENV=$'GOMEMLIMIT=2GiB')
run b --compose "$COMPOSE" --yes
expect_err "CVM_SECRET_ENV cannot repeat a CVM_ENV_ key" "CVM_SECRET_ENV: GOMEMLIMIT is already set"
not_created "secret repeat"
fresh; EXTRA_ENV=(CVM_SECRET_ENV=$'ZG_GATEWAY_NETWORK=testnet\nnot-a-pair-s3cret')
run b --compose "$COMPOSE" --dry-run
expect_err "a CVM_SECRET_ENV line that is not KEY=VALUE is refused" "CVM_SECRET_ENV: a line is not KEY=VALUE"
check_not "…without printing it" err_has "s3cret"
fresh; EXTRA_ENV=(CVM_SECRET_ENV=$'DOMAIN=evil.example')
run b --compose "$COMPOSE" --yes
expect_err "CVM_SECRET_ENV cannot override a fixed key" "CVM_SECRET_ENV: DOMAIN is already set"
check_not "…and the error does not print the line" err_has "evil.example"

fresh; EXTRA_ENV=(CVM_REQUIRED_KEYS=ZG_GATEWAY_ROUTER_URL)
run b --compose "$COMPOSE" --dry-run
expect_err "a required key nothing sets is refused, even in a dry run" "ZG_GATEWAY_ROUTER_URL is required"
fresh; EXTRA_ENV=(CVM_REQUIRED_KEYS=ZG_GATEWAY_ROUTER_URL CVM_SECRET_ENV=ZG_GATEWAY_ROUTER_URL=https://hidden.test)
run b --compose "$COMPOSE" --dry-run
expect_rc "…and accepted once CVM_SECRET_ENV sets it" 0
fresh; EXTRA_ENV=(CVM_REQUIRED_KEYS=ZG_GATEWAY_ALLOWED_ORIGINS CVM_ENV_ZG_GATEWAY_ALLOWED_ORIGINS=)
run b --compose "$COMPOSE" --dry-run
expect_err "a required key mapped from an unset secret (empty) is refused" "ZG_GATEWAY_ALLOWED_ORIGINS is required"
# The client-IP signing key: optional while it is not listed (an unset secret adds
# nothing), and stops the deploy once it is required — README "Client address".
fresh; EXTRA_ENV=(CVM_ENV_ZG_GATEWAY_CLIENT_IP_KEY=)
run b --compose "$COMPOSE" --dry-run
expect_rc "an unset ZG_GATEWAY_CLIENT_IP_KEY secret is fine while optional" 0
fresh; EXTRA_ENV=(CVM_REQUIRED_KEYS=ZG_GATEWAY_CLIENT_IP_KEY CVM_ENV_ZG_GATEWAY_CLIENT_IP_KEY=)
run b --compose "$COMPOSE" --dry-run
expect_err "…and refused once required" "ZG_GATEWAY_CLIENT_IP_KEY is required"

# Discovery depends on the staging switch, never a secret or a local policy.
tee_env=(TEETLS_STAGING=1 "TEETLS_SEAL_MODELS=test-a,test-b" CVM_ENV_ZG_GATEWAY_SEAL_MODELS=existing)
fresh; EXTRA_ENV=("${tee_env[@]}")
run b --compose "$COMPOSE" --dry-run
expect_err "TeeTLS refuses mainnet" "restricted to staging"
fresh; EXTRA_ENV=(CVM_SECRET_ENV="ZG_GATEWAY_TEETLS=true")
run b --compose "$COMPOSE" --dry-run
expect_err "secrets alone do not enable TeeTLS" "already set"
sed '/ZG_GATEWAY_TEETLS/d' "$COMPOSE" > "$WORK/old.yml"
cat >> "$WORK/old.yml" <<'EOF'
    environment:
      - "ZG_GATEWAY_TEETLS=${ZG_GATEWAY_TEETLS:-false}"
EOF
fresh; EXTRA_ENV=("${tee_env[@]}" REGISTRY_ENV=staging)
run b --compose "$WORK/old.yml" --dry-run
expect_err "TeeTLS requires the switch on gateway itself" "does not forward ZG_GATEWAY_TEETLS"
fresh; EXTRA_ENV=(REGISTRY_ENV=staging)
run b --compose "$WORK/old.yml" --dry-run
expect_rc "old release still works without TeeTLS" 0
fresh; EXTRA_ENV=("${tee_env[@]}" REGISTRY_ENV=staging)
run b --compose "$COMPOSE" --yes
expect_rc "TeeTLS staging opt-in" 0
check "TeeTLS preserves existing models" grep -qx "ZG_GATEWAY_SEAL_MODELS='existing,test-a,test-b'" "$S/deploy.env"
check "TeeTLS discovery enabled" grep -qx "ZG_GATEWAY_TEETLS='true'" "$S/deploy.env"
check_not "no policy required" grep -q TEETLS_POLICY "$S/deploy.env"
check "TeeTLS turns no tool line on" grep -qx "ZG_GATEWAY_TEETOOL='false'" "$S/deploy.env"
# The tool lines' switch: its own, and like it never a secret.
fresh; EXTRA_ENV=(TEETOOL=1)
run b --compose "$COMPOSE" --yes
expect_rc "TeeTool opt-in" 0
check "TeeTool on, and TeeTLS still off" \
  [ "$(grep -E '^ZG_GATEWAY_TEE(TLS|TOOL)=' "$S/deploy.env" | tr '\n' ' ')" = "ZG_GATEWAY_TEETLS='false' ZG_GATEWAY_TEETOOL='true' " ]
fresh; EXTRA_ENV=(TEETOOL=yes)
run b --compose "$COMPOSE" --dry-run
expect_err "TeeTool is 0 or 1" "TEETOOL must be 0 or 1"
fresh; EXTRA_ENV=(CVM_SECRET_ENV="ZG_GATEWAY_TEETOOL=true")
run b --compose "$COMPOSE" --dry-run
expect_err "secrets alone do not enable TeeTool" "already set"
sed '/ZG_GATEWAY_TEETOOL/d' "$COMPOSE" > "$WORK/old.yml"
fresh; EXTRA_ENV=(TEETOOL=1)
run b --compose "$WORK/old.yml" --dry-run
expect_err "TeeTool requires a release that knows it" "does not forward ZG_GATEWAY_TEETOOL"
fresh; EXTRA_ENV=(TEETOOL=0)
run b --compose "$WORK/old.yml" --yes
expect_rc "old release still works without TeeTool" 0
check_not "…with the keys its record was made for" grep -q TEETOOL "$S/deploy.env"

# Render the checked-in staging policy through the same fake deployment.
# run supplies the fixture's DNS and CVM names and defaults to mainnet.
fresh
EXTRA_ENV=(REGISTRY_ENV=staging CVM_ENV_ZG_GATEWAY_ALLOWED_ORIGINS=https://a.test
  CVM_ENV_ZG_GATEWAY_CLIENT_IP_KEY=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f)
run b --env-file "$HERE/env/staging.env" --compose "$COMPOSE" --yes
expect_rc "staging profile renders with TeeTLS" 0
check "staging enables TeeTLS" grep -Fxq "ZG_GATEWAY_TEETLS='true'" "$S/deploy.env"
check "staging enforces provider trust" grep -Fxq "ZG_GATEWAY_PROVIDER_ENFORCE='true'" "$S/deploy.env"
sealed="$(sed -n "s/^ZG_GATEWAY_SEAL_MODELS='\(.*\)'$/\1/p" "$S/deploy.env" | tr ',' '\n')"
for id in glm-5.3 deepseek-v4-flash-0731 qwen-max qwen3.6-27b qwen3.6-35b-a3b qwen-flash-character; do
  check "staging seals $id" grep -Fxq "$id" <<<"$sealed"
done

fresh; EXTRA_ENV=(PHALA_INSTANCE_TYPE=CHANGEME CVM_ENV_ZG_GATEWAY_ROUTER_URL=CHANGEME)
run b --compose "$COMPOSE" --dry-run
expect_err "refuses placeholders, naming each" "still CHANGEME in the config: PHALA_INSTANCE_TYPE CVM_ENV_ZG_GATEWAY_ROUTER_URL"

fresh; run b --compose "$COMPOSE"
expect_err "refuses to create non-interactively without --yes" "without --yes"

# ---------------------------------------------------------------------------
# The registry gate
# ---------------------------------------------------------------------------
fresh; run b --compose "$COMPOSE" --dry-run --app-compose-out "$WORK/app-compose.json"
expect_rc "--dry-run --app-compose-out passes" 0
check "…writing the app-compose the platform built" [ -s "$WORK/app-compose.json" ]
check "…the file whose hash it reports" err_has "compose_hash $(sha256sum "$WORK/app-compose.json" | cut -d' ' -f1)"
not_created "--app-compose-out dry run"

fresh; echo absent >"$S/verdict"
run b --compose "$COMPOSE" --yes
expect_err "no record refuses the create" "no GATEWAY record"
check "…saying how to publish one" err_has "Publish the record first"
not_created "absent record"
for v in pending revoked compromised retired unknown; do
  fresh; echo "$v" >"$S/verdict"
  run b --compose "$COMPOSE" --yes
  expect_err "a ${v} record refuses the create" "compose_hash"
  check_not "…without asking for a record to be proposed" err_has "Publish the record first"
  not_created "${v} record"
done
fresh; echo pending >"$S/verdict"; run b --compose "$COMPOSE" --yes
check "pending says to wait" err_has "not in force yet"
fresh; echo revoked >"$S/verdict"; run b --compose "$COMPOSE" --yes
check "revoked says it is never approved again" err_has "never approves it again"
fresh; echo unknown >"$S/verdict"; run b --compose "$COMPOSE" --yes
check "unknown says to retry" err_has "could not answer"
fresh; echo stateless >"$S/verdict"; run b --compose "$COMPOSE" --yes
expect_err "a pcverify without state is refused" "reported no state"
fresh; echo absent >"$S/verdict"
run b --compose "$COMPOSE" --dry-run --app-compose-out "$WORK/app-compose.json" --verdict-out "$WORK/verdict.json"
expect_rc "a dry run without a record still passes" 0
check "…warning that a real run would be refused" err_has "a real run is refused here"
check "…and --verdict-out holds the answer it acted on" [ "$(jq -r .state "$WORK/verdict.json")" = absent ]
fresh; echo approved >"$S/verdict"
run b --compose "$COMPOSE" --yes --verdict-out "$WORK/verdict2.json"
check "--verdict-out on a real run" [ "$RC:$(jq -r .state "$WORK/verdict2.json")" = 0:approved ]

fresh; echo not_covered >"$S/verdict"
run b --compose "$COMPOSE" --yes
expect_rc "an environment without a registry warns and creates" 0
check "…saying so" err_has "fake not_covered; this CVM's certificate is not checked against a record"

fresh; echo broken >"$S/verdict"
run b --compose "$COMPOSE" --yes
expect_err "pcverify failing to ask refuses the create" "pcverify record failed (exit 2)"
check "…with its words" err_has "no default RPC endpoint"
not_created "pcverify failure"

fresh; touch "$S/hash_lies"
run b --compose "$COMPOSE" --yes
expect_err "an app-compose that does not hash to the reported compose_hash is refused" "does not hash to its compose_hash"
not_created "lying compose_hash"

fresh; EXTRA_ENV=(REGISTRY_ENV=)
run b --compose "$COMPOSE" --dry-run
expect_err "REGISTRY_ENV is required" "set REGISTRY_ENV"
fresh; EXTRA_ENV=(REGISTRY_ENV=testnet)
run b --compose "$COMPOSE" --dry-run
expect_err "…and must name a registry environment" "not staging or mainnet"

# With --replace the gate comes before the delete, and the provision is made again
# after it: its compose_hash must be the one approved.
fresh; echo "[${OLDA_CVM}, ${OLDB_CVM}]" >"$S/cvms.json"; echo absent >"$S/verdict"
run b --compose "$COMPOSE" --replace --yes
expect_err "--replace without a record is refused" "no GATEWAY record"
check "…before deleting anything" [ ! -f "$S/deleted" ]
fresh; echo "[${OLDA_CVM}, ${OLDB_CVM}]" >"$S/cvms.json"
run b --compose "$COMPOSE" --replace --yes
expect_rc "--replace with a record passes" 0
check "…in the order prepare, check, delete, prepare, commit" \
  [ "$(tr '\n' ' ' <"$S/events")" = "prepare pcverify delete prepare commit " ]
fresh; echo "[${OLDA_CVM}, ${OLDB_CVM}]" >"$S/cvms.json"; echo changed >"$S/app_compose_salt.2"
run b --compose "$COMPOSE" --replace --yes
expect_err "--replace refuses a second provision with another compose_hash" "provisioning again after the delete gave compose_hash"
check "…naming it" err_has "that the registry approved; nothing was created"
not_created "changed compose_hash after the delete"
fresh; run b --compose "$COMPOSE" --yes
check "without --replace: prepare, check, commit" [ "$(tr '\n' ' ' <"$S/events")" = "prepare pcverify commit " ]

fresh; echo '{"status": 500, "detail": "commit exploded"}' >"$S/commit_fails"
run b --compose "$COMPOSE" --yes
expect_err "a refused commit shows the API's reason" "commit exploded"
check "…and the exit status" err_has "provision.cjs commit failed (exit 1)"

# ---------------------------------------------------------------------------
# Create and wait
# ---------------------------------------------------------------------------
fresh; EXTRA_ENV=(CVM_ENV_ZG_GATEWAY_NETWORK=testnet CVM_ENV_GOMEMLIMIT=1GiB
  CVM_SECRET_ENV=$'# kept out of git\nZG_GATEWAY_ROUTER_URL=https://hidden.test')
run b --compose "$COMPOSE" --release release-2026.10.28.1 --yes
expect_rc "creates side b and waits for it" 0
check "prints app_id and url on stdout" \
  [ "$OUT" = $'app_id='"$NEW_APP"$'\nurl=https://'"$NEW_APP"'-443s.'"$BASE" ]
check "the env file has exactly the fixed keys, the CVM_ENV_ ones by name, then CVM_SECRET_ENV's" \
  [ "$(cut -d= -f1 "$S/deploy.env" | tr '\n' ' ')" = "DOMAIN DELEGATION_ZONE DNS_SETUP_MODE ZG_GATEWAY_TEETLS ZG_GATEWAY_TEETOOL CLOUDFLARE_API_TOKEN ZG_PROM_ENV ZG_PROM_REMOTE_WRITE_URL ZG_PROM_REMOTE_WRITE_USERNAME ZG_PROM_REMOTE_WRITE_PASSWORD GOMEMLIMIT ZG_GATEWAY_NETWORK ZG_GATEWAY_ROUTER_URL " ]
check "DELEGATION_ZONE is the side's sub-zone" grep -qx "DELEGATION_ZONE='b.${DZ}'" "$S/deploy.env"
check "a CVM_SECRET_ENV value reaches the env file" grep -qx "ZG_GATEWAY_ROUTER_URL='https://hidden.test'" "$S/deploy.env"
check_not "…and is never printed" grep -q hidden.test <<<"$ERR$OUT"
check "TeeTLS discovery defaults off" grep -qx "ZG_GATEWAY_TEETLS='false'" "$S/deploy.env"
check "TeeTool defaults off" grep -qx "ZG_GATEWAY_TEETOOL='false'" "$S/deploy.env"
check "DNS_SETUP_MODE is print" grep -qx "DNS_SETUP_MODE='print'" "$S/deploy.env"
check "a value with # and a space survives, quoted" grep -qx "ZG_PROM_REMOTE_WRITE_PASSWORD='p#ss word'" "$S/deploy.env"
check_not "ACME_STAGING is not passed" grep -q ACME_STAGING "$S/deploy.env"
check "pins the node by its name" grep -qx test7 "$S/deploy.args"
check "names the CVM <prefix>-<side>" grep -qx gw-mainnet-b "$S/deploy.args"
check "with the configured shape" grep -qx tdx.4xlarge "$S/deploy.args"

fresh; echo '{"status": 422, "detail": "Instance type tdx.small is not available on node 26"}' >"$S/deploy_fails"
run b --compose "$COMPOSE" --yes
expect_err "a refused provision shows the API's reason" "not available on node 26"
check "…and the exit status" err_has "provision.cjs prepare failed (exit 1)"
not_created "refused provision"

fresh; EXTRA_ENV=(PHALA_NODE_ID=26)
run b --compose "$COMPOSE" --dry-run
expect_err "refuses a numeric node id, which the API rejects" "a node id"
fresh; EXTRA_ENV=(PHALA_NODE_ID=node_aOwADKBd)
run b --compose "$COMPOSE" --dry-run
expect_err "refuses a node HashID, which the API now rejects" "a node id"
fresh; EXTRA_ENV=(PHALA_NODE_ID=)
run b --compose "$COMPOSE" --dry-run
expect_err "refuses an unpinned node" "side b has no node"

# The node is pinned; the cluster is the platform's to pick, and the side's is
# whatever it publishes (Phala moved prod5's new CVMs to another cluster in 2026-11).
fresh; echo in2.phala.network >"$S/cluster"
run b --compose "$COMPOSE" --yes
expect_rc "a side that lands in another cluster than PLATFORM_BASE is followed there" 0
check "…its url names the cluster it published" [ "$OUT" = $'app_id='"$NEW_APP"$'\nurl=https://'"$NEW_APP"'-443s.in2.phala.network' ]
check "…with a warning naming both" err_has "side b runs in in2.phala.network, not PLATFORM_BASE=${BASE}"

fresh; echo in2.phala.network >"$S/cluster"
EXTRA_ENV=(PLATFORM_BASE=)
run b --compose "$COMPOSE" --release release-2026.10.28.1 --yes
expect_rc "needs no PLATFORM_BASE at all" 0
check_not "…and then has nothing to warn about the expected cluster" err_has "not PLATFORM_BASE"

fresh; record CNAME "${DOMAIN}.a.${DZ}" "_.${BASE}"; echo in2.phala.network >"$S/cluster"
run b --compose "$COMPOSE" --yes
expect_rc "a side in another cluster than the live one deploys" 0
check "…and says the cutover will move the serving alias" err_has "the live side a runs in ${BASE} and side b in in2.phala.network"
# phala-deploy.yml greps for this phrase to flag the switch as cross-cluster.
check "…in the words the deploy workflow looks for" err_has "serving alias across clusters"
fresh; record CNAME "${DOMAIN}.a.${DZ}" "_.${BASE}"
run b --compose "$COMPOSE" --yes
check_not "a side in the live side's cluster gets no such warning" err_has "the live side a runs in"

# Lookup 1 is check_published's; 2 and 3 are check_ready's first two polls.
#
# WAIT_READY=30, not the run's 1: this one needs three polls of check_ready. The
# deadline is in whole seconds ($SECONDS), so with 1 it expires at the next tick,
# which on a busy CI runner can fall before the third poll (it did, 2026-11-19).
# Success returns at once, so the headroom costs nothing on a pass.
fresh; echo in2.phala.network >"$S/cluster"; printf '2\n3\n' >"$S/cname_blank"
EXTRA_ENV=(WAIT_READY=30)
run b --compose "$COMPOSE" --yes
expect_rc "a CNAME lookup that returns nothing while waiting for /readyz is retried, not fatal" 0
check "…and the url names the cluster the side was found ready on" \
  [ "$OUT" = $'app_id='"$NEW_APP"$'\nurl=https://'"$NEW_APP"'-443s.in2.phala.network' ]
# Every lookup after the one check_ready succeeded on comes back empty: the
# result must be the cluster it probed, not a re-read.
fresh; echo in2.phala.network >"$S/cluster"; printf '%s\n' $(seq 3 50) >"$S/cname_blank"
run b --compose "$COMPOSE" --yes
expect_rc "the cluster is the one check_ready probed, not a lookup after it" 0
check "…so a failed lookup afterwards cannot leave a broken url" \
  [ "$OUT" = $'app_id='"$NEW_APP"$'\nurl=https://'"$NEW_APP"'-443s.in2.phala.network' ]

fresh; echo "_._.in2.phala.network" >"$S/published"
run b --compose "$COMPOSE" --yes
expect_err "a doubled _._. prefix stops the run" "which is not _.<cluster>"
check_not "…at once, without waiting out the timeout" err_has "gave up after"

# The deleted CVM's serving CNAME, still naming the old cluster, while the new
# ingress has written its TXT but not yet its CNAME.
# Needs several polls of check_ready, so it gets the same headroom as above (failed
# on CI 2026-11-17 with "gave up after 1s").
fresh; record CNAME "${DOMAIN}.b.${DZ}" "_.${BASE}"; echo in2.phala.network >"$S/cluster"; echo 2 >"$S/cname_lag"
EXTRA_ENV=(WAIT_READY=30)
run b --compose "$COMPOSE" --yes
expect_rc "a CNAME that lags the TXT is re-read until it names the new cluster" 0
check "…and the side is found there" [ "$OUT" = $'app_id='"$NEW_APP"$'\nurl=https://'"$NEW_APP"'-443s.in2.phala.network' ]

fresh; echo 503 >"$S/readyz"
run b --compose "$COMPOSE" --yes
expect_err "fails when /readyz never answers 200" "/readyz answered 503"

fresh; echo 503 >"$S/readyz"
run b --compose "$COMPOSE" --yes --ignore-teetls-readiness
expect_rc "emergency deployment can proceed with only chain readiness" 0
check "emergency probe is explicit" err_has "ignoring TeeTLS readiness only"
check_not "probe override never enters the CVM" grep -qF "ignore_teetls" "$S/deploy.env"

fresh; echo 503 >"$S/chain_readyz"
run b --compose "$COMPOSE" --yes --ignore-teetls-readiness
expect_err "emergency deployment still requires on-chain readiness" "/readyz?ignore_teetls=1 answered 503"

fresh; touch "$S/untrusted"
run b --compose "$COMPOSE" --yes --ignore-teetls-readiness
expect_err "emergency deployment still checks the certificate" "no valid certificate"

fresh; touch "$S/untrusted"
run b --compose "$COMPOSE" --yes
expect_err "fails when the side's certificate does not chain to a trusted CA" "no valid certificate"

fresh; echo "_.attacker.example" >"$S/published"
run b --compose "$COMPOSE" --yes
expect_err "a published cluster outside PLATFORM_BASE_SUFFIX stops the run" "under phala.network"

fresh; touch "$S/cert_bad"
run b --compose "$COMPOSE" --yes
expect_err "fails when the side has no certificate for DOMAIN" "no valid certificate"

fresh; echo release-2026.10.27.1 >"$S/release"
run b --compose "$COMPOSE" --release release-2026.10.28.1 --yes
expect_err "fails when the side matches a different release" "not release-2026.10.28.1"

fresh; : >"$S/release"
run b --compose "$COMPOSE" --release release-2026.10.28.1 --yes
expect_err "fails when matched_release never settles" "matched_release not reported"

# ---------------------------------------------------------------------------
# Let's Encrypt budget: an estimate from CT, so it warns and never refuses
# ---------------------------------------------------------------------------
# Let's Encrypt certificates for DOMAIN alone, issued the given numbers of hours
# ago (oldest first) and valid for LIFE hours (90 days if unset), as Cert Spotter
# lists them: ids from first-id up, notBefore backdated an hour.
ct_certs() { # first-id hours-ago…
  local id="$1"; shift
  jq -n --arg d "$DOMAIN" --arg le "Let's Encrypt" --argjson id "$id" --argjson life "${LIFE:-2160}" '
    [$ARGS.positional | to_entries[] | (($id + .key) | tostring) as $n
      | ((now - (.value | tonumber) * 3600 - 3600) | floor) as $nb | {
      id: $n, tbs_sha256: ("tbs" + $n), cert_sha256: ("crt" + $n), dns_names: [$d],
      not_before: ($nb | todate), not_after: (($nb + $life * 3600 - 1) | todate),
      issuer: {friendly_name: $le, name: ("C=US, O=" + $le + ", CN=R11")}}]' --args "$@"
}
# Of those (one JSON array on stdin), what Cert Spotter lists: the unexpired ones.
unexpired() { jq -c '[.[] | select((.not_after | fromdateiso8601) > now)]'; }
# The same certificates as 0g-pc-records files them: each one and its
# precertificate, which share a tbs_sha256, with the issuer as one string.
as_history() {
  jq -c --arg d "$DOMAIN" '{version: 1, domain: $d, records: [.[]
    | {tbs_sha256, dns_names, not_before, not_after, issuer: ("CN=R11,O=" + .issuer.friendly_name + ",C=US")}
    | (. + {cert_sha256: ("crt" + .tbs_sha256), precert: false}), (. + {cert_sha256: ("pre" + .tbs_sha256), precert: true})]}'
}
# The certificates in a file as both sources have them: Cert Spotter the unexpired
# ones, the CT history all of them.
in_ct() { # file
  unexpired <"$1" >"$S/ct.json"; as_history <"$1" >"$S/history.json"
}
# The minute N hours from now, as the warnings print it, give or take a few seconds
# of drift between this script's clock read and the run's.
minute_in() { # hours seconds-of-slack
  jq -nr --argjson h "$1" --argjson d "$2" '(now + $h * 3600 + $d) | strftime("%Y-%m-%d %H:%M UTC")'
}
err_has_minute() { # hours: the run printed that minute, read just before or after it
  err_has "$T_BEFORE" || err_has "$(minute_in "$1" 2)"
}

fresh; run b --compose "$COMPOSE" --dry-run
check "budget: nothing in CT reads as a full bucket" err_has "about 5 of 5 certificates left (0 issued"
check_not "…which is nothing to warn about" err_has "warn: Let's Encrypt"
check "…having read 0g-pc-records' CT history for DOMAIN" \
  grep -qxF "https://raw.githubusercontent.com/0gfoundation/0g-pc-records/evidence/ct-history/${DOMAIN}/index.json" "$S/ct.urls"
check "…and asked Cert Spotter about DOMAIN alone" \
  grep -qF "?domain=${DOMAIN}&include_subdomains=false&match_wildcards=false" "$S/ct.urls"

# Before a release the side still has its previous CVM: a dry run without --replace
# is refused for it, and still reports the budget first.
fresh; echo "[${OLDA_CVM}, ${OLDB_CVM}]" >"$S/cvms.json"; run b --compose "$COMPOSE" --dry-run
expect_err "budget: a dry run refused for the side's previous CVM" "side b still has a CVM"
check "…still says what is left" err_has "about 5 of 5 certificates left (0 issued"

# The replay starts empty at the oldest certificate: one six weeks back fills it.
fresh; ct_certs 100 1000 100 50 10 >"$WORK/certs.json"; in_ct "$WORK/certs.json"
run b --compose "$COMPOSE" --dry-run
check "budget: three over four days, after a quiet spell, leave about 4" err_has "about 4 of 5 certificates left (3 issued"
check_not "…which is nothing to warn about" err_has "warn: Let's Encrypt"

# Four in four hours: 1 + 4/34 left, and the next after this deploy comes back in
# 34 h x (1 - 4/34) = 30 h.
fresh; ct_certs 100 1000 4 3 2 1 >"$WORK/certs.json"; in_ct "$WORK/certs.json"; T_BEFORE="$(minute_in 30 -2)"
run b --compose "$COMPOSE" --dry-run
expect_rc "budget: four in four hours leave the last one, and the dry run passes" 0
check "…with a warning that this deploy takes it" err_has "warn: Let's Encrypt budget for ${DOMAIN}: about 1 certificate left (4 issued"
check "…and when the next one is back" err_has_minute 30

# Five in five hours: 5/34 left, and one comes back in 34 h x (1 - 5/34) = 29 h.
fresh; ct_certs 100 1000 5 4 3 2 1 >"$WORK/certs.json"; in_ct "$WORK/certs.json"; T_BEFORE="$(minute_in 29 -2)"
run b --compose "$COMPOSE" --yes
expect_rc "budget: none left warns, and still deploys" 0
check "…the CVM is created" [ -f "$S/deploy.args" ]
check "…after a warning that its certificate would be refused" err_has "warn: Let's Encrypt budget for ${DOMAIN}: none left (5 issued"
check "…until when" err_has_minute 29

# Only Let's Encrypt's certificates for exactly DOMAIN count: not another CA's, nor
# one that also names another host. The name is compared without case, and the
# issuer is known by its name when it has no friendly one.
fresh
ct_certs 100 1000 6 5 4 3 2 | jq --arg d "$DOMAIN" '
  .[1].issuer = {friendly_name: "Google Trust Services", name: "C=US, O=Google Trust Services, CN=WR3"}
  | .[2].dns_names += ["www.0g.ai"]
  | .[3].dns_names = [$d | ascii_upcase]
  | .[4].issuer |= del(.friendly_name)' >"$S/ct.json"
run b --compose "$COMPOSE" --dry-run
check "budget: counts only Let's Encrypt certificates for DOMAIN alone" err_has "about 2 of 5 certificates left (3 issued"

# The newest certificates are on Cert Spotter's second page; a list cut short would
# miss them. (The history is left empty, so these come from Cert Spotter alone.)
fresh; ct_certs 100 1000 5 4 >"$S/ct.json"; ct_certs 103 3 2 1 >"$S/ct.after.102"
run b --compose "$COMPOSE" --dry-run
check "budget: reads every page" err_has "none left (5 issued"
check "…asking for each after the last id of the one before" grep -qF "&after=105" "$S/ct.urls"

# 6-day certificates every 40 hours, after a quiet spell: the bucket stays at 4 or
# more. Cert Spotter lists only the last four, so on its own the replay starts
# empty at the first of them and can only say (3 x 40 + 20) / 34 - 3 = 1.12. The
# CT history has them all; in it each certificate is filed with its
# precertificate, and both lists hold the last four: each is counted once.
fresh
LIFE=160 ct_certs 100 1000 380 340 300 260 220 180 140 100 60 20 >"$WORK/certs.json"
in_ct "$WORK/certs.json"
check "(the fixture: Cert Spotter lists four of them)" [ "$(jq length "$S/ct.json")" = 4 ]
run b --compose "$COMPOSE" --dry-run
check "budget: with the CT history, short-lived certificates read as they are" err_has "about 4 of 5 certificates left (4 issued"
check_not "…which is nothing to warn about" err_has "warn: Let's Encrypt"
rm "$S/history.json"; run b --compose "$COMPOSE" --dry-run
expect_rc "budget: without the CT history the run goes on" 0
check "…from Cert Spotter alone, reading too low rather than too high" err_has "about 1 certificate left (4 issued"
check "…and says the history was missing" err_has "warn: Let's Encrypt budget for ${DOMAIN}: 0g-pc-records' CT history could not be read"

# Every 30 hours instead, a little faster than the bucket refills: from 4 it drains
# by 4/34 a certificate, to 4 - 29 x 4/34 + 30/34 = 1.47 now. Cert Spotter's last
# five alone, started from a full bucket, would say 4.4.
fresh
LIFE=160 ct_certs 100 2000 $(seq 900 -30 30) >"$WORK/certs.json"
in_ct "$WORK/certs.json"
run b --compose "$COMPOSE" --dry-run
check "budget: renewals faster than the refill drain it, which only the CT history shows" \
  err_has "warn: Let's Encrypt budget for ${DOMAIN}: about 1 certificate left (5 issued"

# A history that has stopped updating lacks what expired meanwhile, so the figure
# can read high. Cert Spotter shows it: it lists a certificate, issued well past
# the history's normal lag, that the history does not have.
fresh; ct_certs 100 1000 30 10 >"$S/ct.json"; jq '.[:2]' "$S/ct.json" | as_history >"$S/history.json"
run b --compose "$COMPOSE" --dry-run
check "budget: a CT history that lacks a certificate issued 10 h ago reads as stopped" \
  err_has "warn: Let's Encrypt budget for ${DOMAIN}: 0g-pc-records' CT history lacks a certificate Cert Spotter lists"
check "…while the certificate still counts, from Cert Spotter" err_has "(2 issued"
# Not for the minutes the history normally trails, nor for a certificate that
# does not count (another CA's).
fresh
ct_certs 100 1000 30 1 | jq '. + [.[1] | .id = "200" | .tbs_sha256 = "tbs200" | .issuer = {friendly_name: "Google Trust Services", name: "C=US, O=Google Trust Services, CN=WR3"}]' >"$S/ct.json"
jq '.[:2]' "$S/ct.json" | as_history >"$S/history.json"
run b --compose "$COMPOSE" --dry-run
check_not "budget: a CT history an hour behind, or missing another CA's certificate, is not stopped" err_has "has stopped updating"

fresh; ct_certs 100 1000 4 3 2 1 | as_history >"$S/history.json"; touch "$S/ct_fails"
run b --compose "$COMPOSE" --dry-run
check "budget: without Cert Spotter, the CT history alone is read" err_has "about 1 certificate left (4 issued"
check "…and it says Cert Spotter was missing" err_has "Cert Spotter could not be read"

fresh; echo '{"message": "Not Found"}' >"$S/history.json"; run b --compose "$COMPOSE" --dry-run
check "budget: a CT history without records is not read as an empty one" err_has "CT history could not be read"

fresh; rm "$S/history.json"; touch "$S/ct_fails"; run b --compose "$COMPOSE" --dry-run
expect_rc "budget: neither source read does not stop the run" 0
check "…but says the budget was not checked" err_has "warn: Let's Encrypt budget for ${DOMAIN} not checked"

fresh; rm "$S/history.json"; echo '{"message": "rate limit exceeded"}' >"$S/ct.json"; run b --compose "$COMPOSE" --dry-run
check "budget: a Cert Spotter answer that is not a list is not read as an empty one" err_has "budget for ${DOMAIN} not checked"

fresh; ct_certs 100 5 4 3 2 1 >"$S/ct.json"; EXTRA_ENV=(CVM_ENV_ACME_STAGING=true)
run b --compose "$COMPOSE" --dry-run
check "budget: not checked for a side on the staging CA" err_has "not checked, the side uses the staging CA"
check_not "…so production's spent budget is no warning" err_has "warn: Let's Encrypt"

# ---------------------------------------------------------------------------
# The checked-in config (env/*.env)
# ---------------------------------------------------------------------------
# Public files: a secret's key in one is a secret about to be committed. And every
# key must be one the scripts read, so a typo does not silently fall back to a
# default.
SECRET_KEYS=" CF_API_TOKEN CLOUDFLARE_API_TOKEN ZG_PROM_REMOTE_WRITE_URL ZG_PROM_REMOTE_WRITE_USERNAME ZG_PROM_REMOTE_WRITE_PASSWORD PHALA_CLOUD_API_KEY SMOKE_API_KEY CVM_SECRET_ENV CVM_ENV_ZG_GATEWAY_ALLOWED_ORIGINS CVM_ENV_ZG_GATEWAY_CLIENT_IP_KEY CVM_ENV_ZG_LOG_PUSH_URL CVM_ENV_ZG_LOG_PUSH_TOKEN "
KNOWN_KEYS=" TEETOOL TEETLS_STAGING TEETLS_SEAL_MODELS CVM_REQUIRED_KEYS REGISTRY_ENV DOMAIN CF_ZONE DELEGATION_ZONE PLATFORM_BASE PLATFORM_BASE_COLD CVM_NAME_PREFIX PHALA_INSTANCE_TYPE PHALA_NODE_ID PHALA_NODE_ID_COLD PHALA_OS_IMAGE ZG_PROM_ENV SMOKE_SEALED_MODEL SMOKE_PLAIN_MODEL "
for f in "$HERE"/env/*.env; do
  name="env/$(basename "$f")"
  keys="$(sed -n 's/^[[:space:]]*\(export[[:space:]]\+\)\?\([A-Za-z_][A-Za-z0-9_]*\)=.*/\2/p' "$f")"
  leaked="" unknown=""
  for k in $keys; do
    [[ "$SECRET_KEYS" == *" $k "* ]] && leaked+=" $k"
    [[ "$KNOWN_KEYS" == *" $k "* || "$k" == CVM_ENV_?* ]] || unknown+=" $k"
  done
  check "${name} holds no secret${leaked:+ (has:$leaked)}" [ -z "$leaked" ]
  check "${name} sets only keys the scripts read${unknown:+ (unknown:$unknown)}" [ -z "$unknown" ]
  # Loaded the way the scripts load it, with nothing else in the environment.
  RC=0
  ERR="$(env -i PATH="$WORK/bin:$PATH" HOME="$WORK" SECRETS_ENV=/nonexistent bash "$DEPLOY" b --env-file "$f" \
    --compose "$COMPOSE" --dry-run 2>&1 >/dev/null)" || RC=$?
  if grep -qE "^[^#]*=CHANGEME$" "$f"; then
    expect_err "${name} loads, and its placeholders are refused" "still CHANGEME"
  else
    expect_err "${name} loads, and only the secrets are missing" "set CLOUDFLARE_API_TOKEN"
  fi
done

# A filled-in config file plus a local secrets.env is a complete configuration.
fresh
sed 's/=CHANGEME$/=filled.example/; s/^PLATFORM_BASE=.*/PLATFORM_BASE=in1.phala.network/' \
  "$HERE/env/mainnet.env" >"$WORK/filled.env"
printf '%s\n' CLOUDFLARE_API_TOKEN=cf-secret ZG_PROM_REMOTE_WRITE_URL=https://prom.test/w \
  ZG_PROM_REMOTE_WRITE_USERNAME=gw ZG_PROM_REMOTE_WRITE_PASSWORD=pw \
  "CVM_ENV_ZG_GATEWAY_ALLOWED_ORIGINS='https://a.test,https://*.b.test'" \
  CVM_ENV_ZG_GATEWAY_CLIENT_IP_KEY=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f >"$WORK/secrets.env"
RC=0
ERR="$(env -i PATH="$WORK/bin:$PATH" HOME="$WORK" FAKE_DIR="$S" SECRETS_ENV="$WORK/secrets.env" \
  bash "$DEPLOY" b --env-file "$WORK/filled.env" --compose "$COMPOSE" --dry-run 2>&1 >/dev/null)" || RC=$?
expect_rc "a filled env file and secrets.env are enough for a dry run" 0
check "…and secrets.env was loaded" err_has "loading env from $WORK/secrets.env"

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" = 0 ]

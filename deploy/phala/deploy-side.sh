#!/usr/bin/env bash
#
# deploy-side.sh — create one blue/green side of the cloud-TEE gateway as a NEW
# Phala Cloud app from a release compose, and wait until it can serve. It moves no
# traffic: cutting over is still `switch.sh switch <side>`.
#
# WHY A NEW APP, AND WHY THIS SCRIPT REFUSES SO MUCH -------------------------
# A side is a separately CREATED app: that is what gives it its own app_id, and
# the traffic switch flips between app_ids (blue-green.md, "Why blue/green here is a
# DNS pointer flip"). An in-place upgrade keeps the app_id, so the switch record
# still names it and the platform spreads traffic across old and new instances — a
# silent half-cutover. The CVM is created by provision.cjs, which has no update
# path at all — it calls the Phala Cloud API's create endpoints, as `phala deploy`
# does, because that CLI (1.1.22) cannot pin the node: the API wants the node's
# name in `node` and the CLI sends a numeric node_id. The CLI is still used to
# LIST CVMs.
#
# Before creating anything it refuses when:
#   - the side is live (the traffic switch points at it);
#   - a CVM named <CVM_NAME_PREFIX>-<side> exists, or one with the app_id the side
#     currently publishes — the previous CVM of this side has not been deleted.
#     `switch.sh status` cannot tell this apart: a deleted CVM and a crashed one
#     both read as "unreachable", and only the second makes a new one unsafe.
#     With --replace that CVM is deleted instead — just before the create, after
#     every other check — but only if it is exactly one CVM, named
#     <CVM_NAME_PREFIX>-<side>, whose app_id no other side publishes; anything
#     else is still refused;
#   - the issuance switch does not point at the side. The new side's ingress issues
#     its certificate on first boot, and a dns-01 challenge aimed at the other side
#     fails and burns the 5-failed-validations-per-hour budget, which is per
#     hostname and so shared with the live side (blue-green.md, fast path step 1).
#     Point it with `switch.sh acme <side>` first; the GitHub workflow does.
#   - the compose's gateway images are not pinned by digest (not a release asset);
#   - the registry (REGISTRY_ENV) does not approve, for a certificate issued now,
#     the app-compose this CVM would boot with. provision.cjs `prepare` asks the
#     platform to build it (POST /cvms/provision, which creates nothing) and
#     `pcverify record` reads the GATEWAY record for its SHA-256, the compose
#     hash. The CVM's ingress issues its certificate on first boot and V6 holds
#     that certificate to the record in force at issuance (GATEWAY-EVIDENCE.md
#     §6.2, §8), so a CVM created before its record takes effect serves a
#     certificate that fails verification until it is replaced. An environment
#     whose registry is not deployed (not_covered) is warned about and created.
#     Refused, each with its own reason: no record (publish one: --dry-run
#     writes the app-compose a record is made from, --app-compose-out;
#     blue-green.md, "Publish the gateway record first"), a record not in force
#     yet (wait), a revoked, compromised or retired one (never approved again:
#     deploy another compose), and a chain that could not be read (retry).
#     Checked before --replace deletes anything.
# It also warns, without refusing, when Let's Encrypt looks unlikely to issue the
# new side's certificate: DOMAIN's budget, estimated from Certificate
# Transparency, is empty or this deploy would take the last of it ("Let's
# Encrypt budget" below).
#
# After creating it waits, all against the side directly and never the served name:
#   1. the side's ingress publishes _dstack-app-address.<DOMAIN>.<side>.<DZ> with
#      the NEW app_id (the old CVM's record stays until then);
#   2. the serving CNAME it publishes, <DOMAIN>.<side>.<DZ>, is `_.<base>`: the
#      cluster the platform booted it in (DSTACK_GATEWAY_DOMAIN), which is what
#      the side's cluster IS from here on — the probes below and switch.sh both
#      read it (blue-green.md, "Where each side's cluster comes from"). A value
#      that is not one hostname behind one `_.` stops the run. A cluster other
#      than PLATFORM_BASE[_COLD], or than the live side's, is reported, not
#      refused: the node is what is pinned, and the platform decides which
#      cluster a node's new CVMs join (2026-11: prod5's moved from
#      dstack-pha-prod5 to dstack-pha1-prod5 while the running ones stayed);
#   3. https://<app_id>-443s.<base> serves a certificate valid for DOMAIN and
#      answers /readyz 200 — the same gate `switch` applies before a cutover, so a
#      side that passes here will not be refused there for readiness;
#   4. /v1/gateway/identity reports the new app_id and, given --release, that
#      release as matched_release.
# A side that fails a check is left running for inspection; delete it before
# retrying.
#
# THE CVM'S ENVIRONMENT ------------------------------------------------------
# Phala builds allowed_envs — part of the measured app-compose — from the keys
# passed here, so the key set is fixed by this script, never by hand:
#   DOMAIN, DELEGATION_ZONE=<side>.<DZ>, DNS_SETUP_MODE=print, ZG_GATEWAY_TEETLS,
#   ZG_GATEWAY_TEETOOL (if the release forwards it), CLOUDFLARE_API_TOKEN,
#   ZG_PROM_ENV, ZG_PROM_REMOTE_WRITE_URL, ZG_PROM_REMOTE_WRITE_USERNAME,
#   ZG_PROM_REMOTE_WRITE_PASSWORD
# plus one key per CVM_ENV_<KEY> variable, passed as <KEY> (per-deployment gateway
# overrides: CVM_ENV_ZG_GATEWAY_ROUTER_URL=… reaches the CVM as
# ZG_GATEWAY_ROUTER_URL=…), in name order; and then one per line of
# CVM_SECRET_ENV (KEY=VALUE lines), for a value that should stay out of the
# repository — in the workflow it is a deploy-<target> secret — in the order of
# its lines. allowed_envs is a list, so the order is measured too: reordering
# CVM_SECRET_ENV's lines alone gives another app-compose, which needs its own
# GATEWAY record. They are not sorted here on purpose: sorting would change the
# app-compose of every deployment whose record exists. DNS_SETUP_MODE
# is not configurable: every blue/green side must run `print`, and under the
# default `wait` the ingress blocks on a one-hop CNAME check that never passes.
# The values are encrypted to the CVM by the CLI, written to a 0600 temp file
# only, and never printed.
#
# WHERE CONFIG COMES FROM ----------------------------------------------------
# Everything that is not a secret is checked in, one file per deployment:
# env/staging.env, env/mainnet.env. None of it is confidential — the hostnames and
# clusters are in public DNS, the CVM's shape and image are in its public quote —
# and in git every change is reviewed and diffable between deployments. The
# secrets (CLOUDFLARE_API_TOKEN, the three ZG_PROM_REMOTE_WRITE_*, PHALA_CLOUD_API_KEY)
# come from the environment only: in the workflow, from the deploy-<target>
# Environment; locally, from `secrets.env` next to this script (git-ignored, see
# secrets.env.example; SECRETS_ENV names another path), loaded after the config
# file, or exported. A value still reading CHANGEME is refused.
#
# Usage:
#   ./deploy-side.sh b --env-file env/mainnet.env --compose docker-compose.release.yml \
#       --release release-2026.10.28.1        # secrets in ./secrets.env, or exported
#   ./deploy-side.sh b --env-file … --compose … --dry-run   # preflight only
#   ./deploy-side.sh inactive --env-file … --compose … --yes  # whichever main side
#                                                            # traffic is not on
#   ./deploy-side.sh inactive --env-file … --resolve-side    # just print side=<a|b>
#
# The side: a, b or c, or `inactive` — the main side the traffic switch does not
# name, read from DNS when the script runs (b while a is live, and so on). Refused
# while c is live or nothing is: name the side then.
#
# Flags:
#   --compose PATH   the release's docker-compose.release.yml (required)
#   --release TAG    the release it came from; checked against matched_release
#   --ignore-teetls-readiness
#                    emergency only: still require on-chain readiness and all
#                    other gates. Repeat this flag separately when switching.
#   --dry-run        run the preflight and print what would be created
#   --yes            do not prompt for confirmation
#   --env-file PATH  load config from PATH instead of ./deploy.env next to this script
#   --resolve-side   print side=<a|b|c> (resolving `inactive`) and exit; needs no
#                    secrets and no --compose
#   --replace        delete the side's previous CVM first, instead of refusing —
#                    only that one, after every other check has passed (see below)
#   --app-compose-out PATH
#                    write the app-compose the platform built for this CVM to
#                    PATH: the file a GATEWAY record is made from. With --dry-run
#                    it is the point of the run; nothing is created either way.
#   --verdict-out PATH
#                    write the registry's answer the run acted on (pcverify record
#                    -json, with its `state`) to PATH, so a caller acts on the same
#                    answer instead of asking the chain again.
#
# Config (env or env file; the real environment wins over the file):
#   DOMAIN               served hostname (required — no default, so a staging run
#                        cannot fall through to mainnet's)
#   DELEGATION_ZONE      base delegation zone        (default: integratenetwork.work)
#   PLATFORM_BASE        cluster a and b are expected in (optional: only compared
#   PLATFORM_BASE_COLD   cluster c is expected in     against what the side publishes)
#   PLATFORM_BASE_SUFFIX domains the side's published cluster may be under,
#                        space-separated (default: phala.network)
#   CVM_NAME_PREFIX      CVM name is <prefix>-<side> (required)
#   PHALA_INSTANCE_TYPE  e.g. tdx.4xlarge            (required: the shape is fixed at
#                        create time and GOMEMLIMIT depends on it — README, "CVM shape")
#   PHALA_NODE_ID        node for sides a and b      (required: the node's name, such
#   PHALA_NODE_ID_COLD   node for side c              as prod5 — NAME in `phala nodes ls`)
#   PHALA_OS_IMAGE       OS image                    (optional: auto-selected)
#   PHALA_CLOUD_API_KEY  read by the CLI and by provision.cjs
#   PHALA                CLI command                 (default: phala)
#   NODE_BIN             node command, for provision.cjs (default: node; it needs
#                        `npm ci` run in this directory first)
#   REGISTRY_ENV         the registry environment whose GATEWAY records gate the
#                        create: staging or mainnet (required)
#   PCVERIFY             pcverify command, for `pcverify record` (default: pcverify;
#                        `go build` in client/cmd/pcverify)
#   CLOUDFLARE_API_TOKEN, ZG_PROM_*, CVM_ENV_*, CVM_SECRET_ENV   the CVM's environment, above
#   CVM_REQUIRED_KEYS    keys the CVM must get with a non-empty value, space-
#                        separated (optional): for one that comes from a secret, so
#                        a missing secret fails here instead of the compose default
#                        silently taking over
#   WAIT_PUBLISH         seconds for checks 1–2      (default: 1800; image pull + boot)
#   WAIT_READY           seconds for check 3         (default: 900; cert + cold warmer sweep)
#   WAIT_IDENTITY        seconds for check 4         (default: 600)
#   WAIT_DELETE          seconds for a --replace delete to show (default: 300)
#   POLL_INTERVAL        seconds between polls       (default: 15)
#
# On success it prints two lines on stdout, for callers to capture:
#   app_id=<40 hex>
#   url=https://<app_id>-443s.<base>
# Everything else goes to stderr.
if [ -z "${BASH_VERSION:-}" ]; then exec bash "$0" "$@"; fi

set -euo pipefail

DRY_RUN=0
ASSUME_YES=0
COMPOSE=""
RELEASE=""
ENV_FILE=""
SIDE=""
RESOLVE_SIDE=0
REPLACE=0
APP_COMPOSE_OUT=""
VERDICT_OUT=""

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
# Colour only on a terminal: the deploy workflow captures this output into the run
# summary, which is Markdown.
if [ -t 2 ] && [ -z "${NO_COLOR:-}" ]; then
  c_red=$'\033[31m'; c_grn=$'\033[32m'; c_yel=$'\033[33m'; c_rst=$'\033[0m'
else
  c_red=''; c_grn=''; c_yel=''; c_rst=''
fi
info() { printf '%s==>%s %s\n' "$c_grn" "$c_rst" "$*" >&2; }
warn() { printf '%swarn:%s %s\n' "$c_yel" "$c_rst" "$*" >&2; }
die()  { printf '%serror:%s %s\n' "$c_red" "$c_rst" "$*" >&2; exit 1; }
# For the checks wait_for polls: they run in a subshell, where `die` would only end
# the subshell and read as "not yet". This status tells wait_for to stop.
stop() { printf '%serror:%s %s\n' "$c_red" "$c_rst" "$*" >&2; exit 3; }

need() { command -v "$1" >/dev/null 2>&1 || die "missing required command: $1"; }

# Same loader as switch.sh: KEY=VALUE lines, the real environment wins.
load_env_file() { # path
  local f="$1" line key
  [ -f "$f" ] || die "env file not found: $f"
  info "loading env from $f"
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%$'\r'}"
    line="${line#"${line%%[![:space:]]*}"}"
    case "$line" in ''|'#'*) continue ;; esac
    line="${line#export }"
    key="${line%%=*}"
    [ "$key" = "$line" ] && continue
    case "$key" in ''|*[!A-Za-z0-9_]*) continue ;; esac
    printenv "$key" >/dev/null 2>&1 && continue
    eval "export $line"
  done < "$f"
}

confirm() {
  [ "$ASSUME_YES" = 1 ] && return 0
  [ -t 0 ] || die "refusing to proceed non-interactively without --yes"
  local reply
  read -r -p "$1 [y/N] " reply
  [[ "$reply" =~ ^[Yy]$ ]]
}

usage() {
  awk 'NR==1{next} /^[^#]/{exit} {sub(/^# ?/,""); print}' "$0"
  exit "${1:-0}"
}

expected_base() { case "$1" in a|b) echo "$PLATFORM_BASE" ;; c) echo "$PLATFORM_BASE_COLD" ;; esac; }
expected_var()  { case "$1" in a|b) echo PLATFORM_BASE ;; c) echo PLATFORM_BASE_COLD ;; esac; }
side_node() { case "$1" in a|b) echo "${PHALA_NODE_ID:-}" ;; c) echo "${PHALA_NODE_ID_COLD:-}" ;; esac; }
addr_target() { echo "_dstack-app-address.${DOMAIN}.$1.${DELEGATION_ZONE}"; }
acme_target() { echo "_acme-challenge.${DOMAIN}.$1.${DELEGATION_ZONE}"; }

# Strip the CLI's `app_` prefix and lowercase, so ids from the CLI, DNS and the
# identity route compare equal.
norm_app_id() { local a="${1#app_}"; printf '%s' "${a,,}"; }

# The cluster in a side's serving CNAME, `_.<base>` -> <base>; "" for anything
# else: a doubled `_._.` prefix, or a host outside PLATFORM_BASE_SUFFIX — the value
# comes from /dstack/user_config, which the host can set. Same rule as switch.sh,
# which reads the same record to find the side and writes it into the serving alias.
published_base_of() {
  local b="${1%.}" sfx
  case "$b" in _.?*) b="${b#_.}" ;; *) return 0 ;; esac
  [[ "$b" =~ ^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$ ]] || return 0
  for sfx in $PLATFORM_BASE_SUFFIX; do
    if [[ "${b,,}" == *".${sfx,,}" ]]; then echo "$b"; return 0; fi
  done
}

# ---------------------------------------------------------------------------
# DNS — asked of the delegation zone's own nameserver, not a recursive resolver:
# the records polled here change during the run, and a resolver would answer from
# a cache for up to a TTL. Read-only, so no Cloudflare token is needed.
# ---------------------------------------------------------------------------
AUTH_NS=""
resolve_ns() {
  AUTH_NS="$(dig +short NS "$DELEGATION_ZONE" | head -n1)"
  AUTH_NS="${AUTH_NS%.}"
  [ -n "$AUTH_NS" ] || die "could not find a nameserver for ${DELEGATION_ZONE}"
}
dns() { # type name -> first answer, trailing dot and TXT quotes stripped
  local v
  v="$(dig +short @"$AUTH_NS" "$1" "$2" 2>/dev/null | head -n1 || true)"
  v="${v%.}"; v="${v#\"}"; v="${v%\"}"
  printf '%s' "$v"
}

# --replace: which CVM may be deleted to make room for the new one, or die. Only
# ever the side's own previous CVM, and only when nothing else could be meant:
#   - exactly one CVM matches (by name or by the app_id the side publishes);
#   - it is named <CVM_NAME_PREFIX>-<side> — one matched by app_id alone was
#     renamed by hand, and someone should look at it first;
#   - its app_id is not published by any OTHER side, so it is not the live one,
#     nor a side traffic could be switched or rolled back to. (The side itself is
#     not live: that was refused above.)
# Its app_id need not be the one the side publishes: a CVM whose ingress never
# published (a deploy that failed before boot finished) is still that side's.
plan_replacement() { # matching-lines
  local n line cvm app st
  n="$(grep -c . <<<"$1")"
  [ "$n" = 1 ] || die "side ${SIDE} matches ${n} CVMs; --replace deletes only one. Delete by hand:
$1"
  line="$1"
  cvm="${line%% *}"
  app="$(sed -n 's/.* app_id=\([^ ]*\).*/\1/p' <<<"$line")"
  st="$(sed -n 's/.* status=\([^ ]*\).*/\1/p' <<<"$line")"
  [ "$cvm" = "$NAME" ] || die "side ${SIDE}'s published app_id ${app} belongs to a CVM named ${cvm}, not ${NAME}: renamed by hand? --replace will not delete it; check it and delete it yourself"
  [[ "$app" =~ ^[0-9a-f]{40}$ ]] || die "could not read an app_id for ${cvm} (${line})"
  replace_guard "$cvm" "$app"
  REPLACE_APP="$app"
  info "replace     : delete ${cvm} (app_id ${app}, status ${st}), side ${SIDE}'s previous CVM$([ "$app" = "$old_app" ] && echo ", which its record names" || echo "; its record names ${old_app:-nothing}, so it never published")"
}

# What makes deleting app_id $2 safe, read from the delegation zone NOW — at
# planning, and again immediately before the delete, since a local run can sit at
# its confirmation prompt while someone switches traffic. Every record is required
# to be positively there: dns() reads NXDOMAIN, SERVFAIL and an empty answer all
# as "", and "" must never pass for "not live".
#   - the traffic switch names a side, and not this one;
#   - the live side publishes an app_id, and it is not this one;
#   - no other side publishes this app_id (a switch or rollback target).
replace_guard() { # cvm app_id
  local tgt now s other
  tgt="$(dns CNAME "_dstack-app-address.${DOMAIN}.${DELEGATION_ZONE}")"
  now="$(which_side "$tgt" addr)"
  case "$now" in
    a|b|c) ;;
    *) die "the traffic switch reads as ${tgt:-unset}; --replace will not delete anything on an unknown state. Check switch.sh status, or delete ${1} by hand" ;;
  esac
  [ "$now" != "$SIDE" ] || die "side ${SIDE} is live (traffic -> ${now}); --replace will not delete ${1}"
  for s in a b c; do
    [ "$s" = "$SIDE" ] && continue
    other="$(dns TXT "$(addr_target "$s")")"
    other="$(norm_app_id "${other%%:*}")"
    if [ "$s" = "$now" ] && ! [[ "$other" =~ ^[0-9a-f]{40}$ ]]; then
      die "the live side ${now} publishes no app_id at $(addr_target "$now") (read ${other:-nothing}); --replace will not delete anything until that reads back"
    fi
    [ "$other" != "$2" ] || die "${1} (app_id ${2}) is what side ${s} publishes (traffic -> ${now}); --replace will not delete it"
  done
}

# 0 if app_id $1 is in the CVM list, 1 if it is not, 2 if the list could not be
# read. Unlike cvm_status, a failed lookup is NOT "gone": the wait after a delete
# must not create a CVM next to one that is still there.
cvm_listed() { # app_id
  local out
  out="$("$PHALA" cvms list --search "$1" --page-size 100 --json 2>/dev/null)" || return 2
  jq -e '.items | type == "array"' <<<"$out" >/dev/null 2>&1 || return 2
  if jq -e --arg a "$1" 'any(.items[]; (.appId // "" | ltrimstr("app_") | ascii_downcase) == $a)' <<<"$out" >/dev/null; then
    return 0
  fi
  return 1
}

# `inactive` -> the main side the traffic switch does NOT point at, read now from
# the delegation zone: a when b is live, b when a is. Anything else is refused, not
# guessed: with c live (a failover), which main side to rebuild is the operator's
# call, as it is for switch.sh rollback; with nothing live there is no "other".
resolve_inactive_side() {
  local tgt live
  tgt="$(dns CNAME "_dstack-app-address.${DOMAIN}.${DELEGATION_ZONE}")"
  live="$(which_side "$tgt" addr)"
  case "$live" in
    a) SIDE=b ;;
    b) SIDE=a ;;
    c) die "the cold standby c is live, so neither main side is the inactive one: name the side (a or b)" ;;
    "") die "the traffic switch points at no side, so none is inactive: name the side" ;;
    *) die "the traffic switch points at an unrecognized target (${tgt}): resolve it with switch.sh status, or name the side" ;;
  esac
  info "inactive side: ${SIDE} (traffic -> ${live})"
}

# Which side a switch-layer CNAME target names: a|b|c, "" if unset, "?" if neither.
which_side() { # target kind(addr|acme)
  local s
  [ -n "$1" ] || { echo ""; return; }
  for s in a b c; do
    [ "$1" = "$("${2}_target" "$s")" ] && { echo "$s"; return; }
  done
  echo "?"
}

# ---------------------------------------------------------------------------
# Phala
# ---------------------------------------------------------------------------
# CVMs whose name or app_id matches exactly. `--search` is a substring match, so
# it only narrows the page; the comparison is done here.
cvms_matching() { # name app_id
  local out q
  for q in "$1" ${2:+"$2"}; do
    out="$("$PHALA" cvms list --search "$q" --page-size 100 --json)" \
      || die "phala cvms list failed (is PHALA_CLOUD_API_KEY set?)"
    jq -r --arg n "$1" --arg a "${2:-}" '
      .items[]? | (.appId // "" | ltrimstr("app_") | ascii_downcase) as $id
      | select(.cvmName == $n or ($a != "" and $id == $a))
      | "\(.cvmName) app_id=\($id) status=\(.status)"' <<<"$out"
  done | sort -u
}

cvm_status() { # app_id -> status, or empty
  "$PHALA" cvms list --search "$1" --page-size 100 --json 2>/dev/null \
    | jq -r --arg a "$1" '.items[]? | select((.appId // "" | ltrimstr("app_") | ascii_downcase) == $a) | .status' \
    | head -n1 || true
}

# ---------------------------------------------------------------------------
# Let's Encrypt budget
# ---------------------------------------------------------------------------
# Let's Encrypt issues at most 5 certificates for one exact set of names, whatever
# the account: a bucket of 5 that refills one every 34 hours (the Duplicate
# Certificate limit, letsencrypt.org/docs/rate-limits). There is no way to ask
# what is left; it says so only by refusing an order. Every side serves DOMAIN, so
# a new side's certificate, a retried deploy and the renewals (made by whichever
# side the issuance switch points at) all draw on the same bucket, and a side
# created with it empty gets no certificate: this run then times out at check 3.
#
# So before creating anything, DOMAIN's Let's Encrypt certificates are replayed
# through that bucket. They come from two places, merged on tbs_sha256 (which a
# certificate shares with its precertificate):
#   - the CT history 0g-pc-records keeps on its evidence branch, updated every 15
#     minutes: every certificate since it began (2026-12-16), expired ones too;
#   - Cert Spotter, for the minutes since. It lists unexpired certificates only:
#     with 6-day certificates that is less than the 7 days the bucket takes to
#     refill, too little to replay on its own.
# The replay starts EMPTY at the oldest certificate and, before each one after it,
# lifts the bucket to 1 if it was lower: Let's Encrypt did issue that certificate,
# so the bucket held at least one. As long as no certificate after the oldest is
# missing, that never reads more than is left. A history that has stopped updating
# breaks that: what expired meanwhile is in neither list. Then Cert Spotter lists
# a certificate issued hours ago that the history lacks, and the run says the
# figure may read high. It reads less only until a quiet spell fills the bucket,
# and from then on it is exact. Without the CT history it has only the last days to work from
# and can read too little; it then says so.
# Still an estimate, so it warns and never refuses: a certificate takes minutes
# to reach the logs, and an ARI renewal (an order that names the certificate it
# replaces) is exempt from the limit but counted here.
# A certificate's time of issuance is its notBefore plus an hour: Let's Encrypt
# backdates it.
LE_BUCKET=5
LE_REFILL=122400  # seconds for one certificate to come back (34 h)
CT_ISSUANCES="https://api.certspotter.com/v1/issuances"
CT_HISTORY="https://raw.githubusercontent.com/0gfoundation/0g-pc-records/evidence/ct-history"
# How far behind Cert Spotter the history may fall before it reads as stopped: its
# monitor runs every 15 minutes, a scheduled run can start late, and CT takes a
# while to show a certificate.
HISTORY_LAG=21600  # 6 h

# The certificates that count, Let's Encrypt's for DOMAIN alone, and when each was
# issued: jq definitions, for a program given $le and $d.
# shellcheck disable=SC2016  # jq reads these $names, not the shell
JQ_COUNTS='def counts:
    select(.issuer.friendly_name == $le or ((.issuer.name // "") | contains("O=" + $le)))
    | select((.dns_names // []) | map(ascii_downcase) | unique == [$d | ascii_downcase]);
  def issued: (.not_before | fromdateiso8601) + 3600;'

# Every unexpired issuance Cert Spotter lists for DOMAIN alone, as one JSON array.
# Pages come in id order and `after` asks for the next. Fails on any error, and
# after 20 pages rather than estimate from a list missing its newest certificates.
ct_issuances() {
  local url="${CT_ISSUANCES}?domain=${DOMAIN}&include_subdomains=false&match_wildcards=false&expand=dns_names&expand=issuer"
  local all='[]' page after="" i
  for ((i = 0; i < 20; i++)); do
    page="$(curl -fsS --max-time 20 "${url}${after:+&after=${after}}" 2>/dev/null)" || return 1
    jq -e 'type == "array"' >/dev/null 2>&1 <<<"$page" || return 1
    if [ "$(jq length <<<"$page")" = 0 ]; then printf '%s\n' "$all"; return 0; fi
    all="$(printf '%s\n%s\n' "$all" "$page" | jq -cs add)"
    after="$(jq -r '.[-1].id' <<<"$page")"
    [[ "$after" =~ ^[0-9]+$ ]] || return 1
  done
  return 1
}

# DOMAIN's CT history from 0g-pc-records (its index.json), in Cert Spotter's shape,
# as one JSON array. Fails on any error.
ct_history() {
  local index
  index="$(curl -fsS --max-time 20 "${CT_HISTORY}/${DOMAIN}/index.json" 2>/dev/null)" || return 1
  jq -c '.records | if type == "array" then . else error("no records") end
    | map({tbs_sha256, cert_sha256, dns_names, not_before, issuer: {name: .issuer}})' <<<"$index" 2>/dev/null
}

# Prints "<level> <left> <issued in the last 7 days> <when one is back>": level is
# ok (2 or more left), last (this deploy takes the last one; the time is when the
# next comes back after it) or none (the time is when one comes back).
le_estimate() { # issuances (a JSON array) on stdin
  jq -r --arg le "Let's Encrypt" --arg d "$DOMAIN" --argjson cap "$LE_BUCKET" --argjson T "$LE_REFILL" "$JQ_COUNTS"'
    [ unique_by(.tbs_sha256 // .cert_sha256 // tostring)[] | counts | issued ] | sort as $t
    | def refill($tok; $from; $to): [$cap, $tok + ($to - $from) / $T] | min;
      (reduce $t[] as $x ({tok: 0, at: null};
        {tok: (([if .at == null then .tok else refill(.tok; .at; $x) end, 1] | max) - 1), at: $x})) as $s
    | now as $now
    | (if $s.at == null then $cap else refill($s.tok; $s.at; $now) end) as $left
    | (if $left >= 2 then "ok" elif $left >= 1 then "last" else "none" end) as $level
    | (if $level == "none" then 1 - $left else 2 - $left end) as $wait
    | [ $level, ($left | floor), ([$t[] | select(. > $now - 7 * 86400)] | length),
        (($now + $wait * $T) | ceil | strftime("%Y-%m-%d %H:%M UTC")) ] | map(tostring) | join(" ")'
}

# Succeeds when Cert Spotter lists a certificate that counts, issued more than
# HISTORY_LAG ago, that the CT history lacks: the history has stopped updating.
history_lags() { # the CT history and Cert Spotter's list, two JSON arrays, on stdin
  jq -se --arg le "Let's Encrypt" --arg d "$DOMAIN" --argjson lag "$HISTORY_LAG" "$JQ_COUNTS"'
    (.[0] | map(.tbs_sha256)) as $have
    | any(.[1][] | counts | select(issued < now - $lag); .tbs_sha256 | IN($have[]) | not)' >/dev/null
}

# Warns when the new side's certificate would take the last of DOMAIN's budget or
# find none; never refuses (above).
le_budget() {
  local seen history issued est level left n7 at
  # The staging CA has its own, far higher limits and logs nowhere Cert Spotter reads.
  if [ "${CVM_ENV_ACME_STAGING:-}" = true ]; then
    info "Let's Encrypt budget: not checked, the side uses the staging CA (ACME_STAGING=true)"
    return 0
  fi
  history="$(ct_history)" || history=""
  issued="$(ct_issuances)" || issued=""
  if [ -z "${history}${issued}" ] \
    || ! est="$(printf '%s\n%s\n' "${history:-[]}" "${issued:-[]}" | jq -cs add | le_estimate 2>/dev/null)" \
    || [ -z "$est" ]; then
    warn "Let's Encrypt budget for ${DOMAIN} not checked: Certificate Transparency could not be read (0g-pc-records' CT history, Cert Spotter). If none is left, the new side gets no certificate."
    return 0
  fi
  read -r level left n7 at <<<"$est"
  seen="${n7} issued for ${DOMAIN} in the last 7 days, per Certificate Transparency"
  case "$level" in
    ok)   info "Let's Encrypt budget: about ${left} of ${LE_BUCKET} certificates left (${seen}); this deploy uses one" ;;
    last) warn "Let's Encrypt budget for ${DOMAIN}: about 1 certificate left (${seen}) and this deploy takes it. Until about ${at}, the next one — retrying this deploy, deploying another side, a renewal — would be refused." ;;
    none) warn "Let's Encrypt budget for ${DOMAIN}: none left (${seen}) until about ${at}. Let's Encrypt would refuse the new side's certificate, so the side would not become ready (check 3)." ;;
  esac
  [ -n "$history" ] || warn "Let's Encrypt budget for ${DOMAIN}: 0g-pc-records' CT history could not be read, so only the certificates Cert Spotter still lists were counted; with short-lived certificates that can read too low."
  [ -n "$issued" ] || warn "Let's Encrypt budget for ${DOMAIN}: Cert Spotter could not be read, so certificates issued since the CT history last updated may be missing, and the figure may read high."
  if [ -n "$history" ] && [ -n "$issued" ] \
    && printf '%s\n%s\n' "$history" "$issued" | history_lags 2>/dev/null; then
    warn "Let's Encrypt budget for ${DOMAIN}: 0g-pc-records' CT history lacks a certificate Cert Spotter lists, issued over $((HISTORY_LAG / 3600)) hours ago: the history has stopped updating, certificates that expired since are in neither list, and the figure may read high."
  fi
}

# ---------------------------------------------------------------------------
# The CVM's environment
# ---------------------------------------------------------------------------
ENV_KEYS=()
SET_KEYS=()  # the subset with a non-empty value

# Write KEY='VALUE' lines to $1: the fixed keys in a fixed order, then the
# CVM_ENV_* ones by name, then CVM_SECRET_ENV's lines in order. Neither may
# override a fixed key — that would be a second, unreviewed place to set
# DNS_SETUP_MODE or DELEGATION_ZONE — nor set a key twice. Single quotes, because
# the CLI's dotenv parser takes an unquoted `#` as a comment; so a value may not
# contain one, nor a newline.
write_env() { # path
  local f="$1" v k line
  emit() {
    case "$2" in *"'"*|*$'\n'*) die "the value of $1 contains a single quote or a newline; the env file cannot carry it" ;; esac
    printf "%s='%s'\n" "$1" "$2" >>"$f"
    ENV_KEYS+=("$1")
    if [ -n "$2" ]; then SET_KEYS+=("$1"); fi
  }
  : >"$f"; ENV_KEYS=(); SET_KEYS=()
  emit DOMAIN "$DOMAIN"
  emit DELEGATION_ZONE "${SIDE}.${DELEGATION_ZONE}"
  emit DNS_SETUP_MODE print
  if [ "${TEETLS_STAGING:-0}" = 1 ]; then
    emit ZG_GATEWAY_TEETLS true
  else
    emit ZG_GATEWAY_TEETLS false
  fi
  # Not for a release from before the switch: a new key would change its app-compose,
  # and the gateway record it has would no longer match.
  if compose_forwards ZG_GATEWAY_TEETOOL; then
    if [ "${TEETOOL:-0}" = 1 ]; then
      emit ZG_GATEWAY_TEETOOL true
    else
      emit ZG_GATEWAY_TEETOOL false
    fi
  fi
  emit CLOUDFLARE_API_TOKEN "$CLOUDFLARE_API_TOKEN"
  emit ZG_PROM_ENV "$ZG_PROM_ENV"
  emit ZG_PROM_REMOTE_WRITE_URL "$ZG_PROM_REMOTE_WRITE_URL"
  emit ZG_PROM_REMOTE_WRITE_USERNAME "$ZG_PROM_REMOTE_WRITE_USERNAME"
  emit ZG_PROM_REMOTE_WRITE_PASSWORD "$ZG_PROM_REMOTE_WRITE_PASSWORD"
  for v in $(compgen -v CVM_ENV_ | LC_ALL=C sort); do
    k="${v#CVM_ENV_}"
    [ -n "$k" ] || die "CVM_ENV_ names no key"
    [[ " ${ENV_KEYS[*]} " == *" $k "* ]] && die "${v}: ${k} is set by this script; it cannot be overridden"
    emit "$k" "${!v}"
  done
  # Errors name the key only: the line is a secret.
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%$'\r'}"
    line="${line#"${line%%[![:space:]]*}"}"
    case "$line" in ''|'#'*) continue ;; esac
    k="${line%%=*}"
    if [ "$k" = "$line" ] || ! [[ "$k" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
      die "CVM_SECRET_ENV: a line is not KEY=VALUE"
    fi
    [[ " ${ENV_KEYS[*]} " == *" $k "* ]] && die "CVM_SECRET_ENV: ${k} is already set (fixed, a CVM_ENV_ key, or twice)"
    emit "$k" "${line#*=}"
  done <<<"${CVM_SECRET_ENV:-}"
}

# ---------------------------------------------------------------------------
# Checks after create
# ---------------------------------------------------------------------------
http_status() { # url -> HTTP status, 000 if unreachable
  curl -sSk -o /dev/null -w '%{http_code}' --max-time 10 "$1" 2>/dev/null || true
}

# The side's certificate, read through its -443s host (routed by app_id). 0 if it
# chains to a trusted CA, covers DOMAIN and is valid for another week, 1 otherwise.
# Chain and name are checked in the handshake (-verify_hostname with
# -verify_return_error), so a self-signed certificate for DOMAIN does not pass: the
# cluster this proves the side runs in is what switch.sh will write into the
# serving alias.
side_cert_ok() { # host
  local pem
  pem="$(echo | openssl s_client -servername "$1" -connect "${1}:443" \
    -verify_hostname "$DOMAIN" -verify_return_error 2>/dev/null || true)"
  openssl x509 -noout -checkend $((7 * 86400)) <<<"$pem" >/dev/null 2>&1 || return 1
  openssl x509 -noout -checkhost "$DOMAIN" <<<"$pem" 2>/dev/null | grep -q 'does match'
}

# Run $2 (a function) every POLL_INTERVAL until it succeeds or $1 seconds pass. The
# function prints a one-line progress note and returns 1 while it is not there yet,
# or calls `stop` when waiting cannot help. What it prints on success is left in
# WAIT_RESULT: it runs in a subshell, so this is the only way a value it found —
# the cluster it probed, say — reaches the caller.
WAIT_RESULT=""
wait_for() { # seconds fn what
  local deadline=$((SECONDS + $1)) note rc
  while :; do
    rc=0; note="$("$2")" || rc=$?
    case "$rc" in 0) WAIT_RESULT="$note"; return 0 ;; 1) ;; *) exit 1 ;; esac
    [ "$SECONDS" -ge "$deadline" ] && die "gave up after ${1}s waiting for ${3}: ${note}"
    info "waiting for ${3}: ${note}"
    sleep "$POLL_INTERVAL"
  done
}

check_published() {
  local addr alias st
  addr="$(dns TXT "$(addr_target "$SIDE")")"
  if [ "$(norm_app_id "${addr%%:*}")" != "$APP_ID" ]; then
    st="$(cvm_status "$APP_ID")"
    echo "$(addr_target "$SIDE") = ${addr:-<none>} (CVM status: ${st:-unknown})"
    return 1
  fi
  alias="$(dns CNAME "${DOMAIN}.${SIDE}.${DELEGATION_ZONE}")"
  if [ -z "$alias" ]; then
    echo "${DOMAIN}.${SIDE}.${DELEGATION_ZONE} not published yet"
    return 1
  fi
  # Published but malformed is not going to fix itself: stop waiting. Which
  # cluster it names is reported after the wait, not judged here; it is printed
  # for the caller (WAIT_RESULT).
  published_base_of "$alias"
  [ -n "$(published_base_of "$alias")" ] || stop "side ${SIDE} published ${DOMAIN}.${SIDE}.${DELEGATION_ZONE} -> ${alias}, which is not _.<cluster> under ${PLATFORM_BASE_SUFFIX}: the platform exported a doubled _. prefix, or no gateway domain at all, or the host set another (README, \"Serving domain\"). Nothing can route this side; delete it."
}

# Probe the side on the cluster it publishes NOW. Read afresh on every poll rather
# than once: the TXT that check_published waits for and this CNAME are two writes,
# and until the new ingress makes the second, the record can still hold the
# deleted CVM's cluster. No answer is "not yet" — a lookup that timed out, or one
# that caught the ingress mid-rewrite — and only a malformed answer stops the run:
# stopping here abandons a CVM that has already spent a certificate. On success it
# prints the cluster it probed (WAIT_RESULT), so the caller uses that value rather
# than a later lookup that could differ or fail.
check_ready() {
  local code raw base host
  raw="$(dns CNAME "${DOMAIN}.${SIDE}.${DELEGATION_ZONE}")"
  [ -n "$raw" ] || { echo "${DOMAIN}.${SIDE}.${DELEGATION_ZONE} not answered"; return 1; }
  base="$(published_base_of "$raw")"
  [ -n "$base" ] || stop "side ${SIDE}'s serving CNAME is no longer _.<cluster>: ${raw}"
  host="${APP_ID}-443s.${base}"
  side_cert_ok "$host" || { echo "no valid certificate for ${DOMAIN} at ${host} yet"; return 1; }
  code="$(http_status "https://${host}${READY_PATH}")"
  case "$code" in
    2*) echo "$base"; return 0 ;;
    404) stop "${host}${READY_PATH} answered 404: this build predates /readyz, or the -443s route reaches something else" ;;
    *) echo "${READY_PATH} answered ${code} at ${host}"; return 1 ;;
  esac
}

identity() { curl -sSk --max-time 10 "https://${HOST}/v1/gateway/identity" 2>/dev/null || true; }
check_identity() {
  local doc id
  doc="$(identity)"
  id="$(jq -r '.app_id // empty' <<<"$doc" 2>/dev/null || true)"
  [ -n "$id" ] || { echo "app_id not reported yet"; return 1; }
  [ "$(norm_app_id "$id")" = "$APP_ID" ] \
    || stop "${HOST} reports app_id ${id}, not ${APP_ID}: the -443s route reached another app"
  [ -z "$RELEASE" ] && return 0
  # Null while the lookup is pending, and for good when the release is older than
  # the last 5 the gateway compares against (README, "Gateway self-description").
  jq -e '.matched_release != null' <<<"$doc" >/dev/null 2>&1 \
    || { echo "matched_release not reported (yet)"; return 1; }
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
READY_PATH=/readyz
POSITIONAL=()
while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run)    DRY_RUN=1 ;;
    --ignore-teetls-readiness) READY_PATH='/readyz?ignore_teetls=1' ;;
    --yes|-y)     ASSUME_YES=1 ;;
    --compose)    COMPOSE="${2:?--compose needs a path}"; shift ;;
    --compose=*)  COMPOSE="${1#*=}" ;;
    --release)    RELEASE="${2:?--release needs a tag}"; shift ;;
    --release=*)  RELEASE="${1#*=}" ;;
    --env-file)   ENV_FILE="${2:?--env-file needs a path}"; shift ;;
    --env-file=*) ENV_FILE="${1#*=}" ;;
    --resolve-side) RESOLVE_SIDE=1 ;;
    --replace)    REPLACE=1 ;;
    --app-compose-out)   APP_COMPOSE_OUT="${2:?--app-compose-out needs a path}"; shift ;;
    --app-compose-out=*) APP_COMPOSE_OUT="${1#*=}" ;;
    --verdict-out)       VERDICT_OUT="${2:?--verdict-out needs a path}"; shift ;;
    --verdict-out=*)     VERDICT_OUT="${1#*=}" ;;
    -h|--help)    usage 0 ;;
    -*)           die "unknown flag: $1 (try --help)" ;;
    *)            POSITIONAL+=("$1") ;;
  esac
  shift
done
readonly READY_PATH
if [ "$READY_PATH" != /readyz ]; then
  [ "$RESOLVE_SIDE" = 0 ] || die "--ignore-teetls-readiness does not apply to --resolve-side"
  warn "emergency deployment: ignoring TeeTLS readiness only; on-chain readiness is still required"
fi
[ "${#POSITIONAL[@]}" -eq 1 ] || usage 1
case "${POSITIONAL[0]}" in
  a|b|c|inactive) SIDE="${POSITIONAL[0]}" ;;
  *) die "unknown side '${POSITIONAL[0]}' (want: a|b|c|inactive)" ;;
esac

if [ -n "$ENV_FILE" ]; then
  load_env_file "$ENV_FILE"
elif [ -f "${SCRIPT_DIR}/deploy.env" ]; then
  load_env_file "${SCRIPT_DIR}/deploy.env"
fi
SECRETS_ENV="${SECRETS_ENV:-${SCRIPT_DIR}/secrets.env}"
if [ -f "$SECRETS_ENV" ]; then load_env_file "$SECRETS_ENV"; fi

DELEGATION_ZONE="${DELEGATION_ZONE:-integratenetwork.work}"
PLATFORM_BASE="${PLATFORM_BASE:-}"; PLATFORM_BASE="${PLATFORM_BASE#_.}"
PLATFORM_BASE_COLD="${PLATFORM_BASE_COLD:-}"; PLATFORM_BASE_COLD="${PLATFORM_BASE_COLD#_.}"
PHALA="${PHALA:-phala}"
PLATFORM_BASE_SUFFIX="${PLATFORM_BASE_SUFFIX:-phala.network}"
WAIT_PUBLISH="${WAIT_PUBLISH:-1800}"
WAIT_READY="${WAIT_READY:-900}"
WAIT_IDENTITY="${WAIT_IDENTITY:-600}"
WAIT_DELETE="${WAIT_DELETE:-300}"
POLL_INTERVAL="${POLL_INTERVAL:-15}"

# A checked-in env file holds CHANGEME until someone fills it in.
placeholders=()
for v in DOMAIN DELEGATION_ZONE PLATFORM_BASE PLATFORM_BASE_COLD CVM_NAME_PREFIX \
  PHALA_INSTANCE_TYPE PHALA_NODE_ID PHALA_NODE_ID_COLD PHALA_OS_IMAGE ZG_PROM_ENV REGISTRY_ENV \
  $(compgen -v CVM_ENV_ || true); do
  [ "${!v:-}" = CHANGEME ] && placeholders+=("$v")
done
[ "${#placeholders[@]}" -eq 0 ] || die "still CHANGEME in the config: ${placeholders[*]}"
: "${DOMAIN:?set DOMAIN (the served hostname)}"
if [ "$SIDE" = inactive ]; then
  need dig
  resolve_ns
  resolve_inactive_side
fi
# Only which side, for a caller that has to know it before the deploy (the
# workflow aims issuance at it first). Needs DOMAIN and DNS, no secrets.
if [ "$RESOLVE_SIDE" = 1 ]; then printf 'side=%s\n' "$SIDE"; exit 0; fi
: "${CVM_NAME_PREFIX:?set CVM_NAME_PREFIX (the CVM is named <prefix>-<side>)}"
: "${PHALA_INSTANCE_TYPE:?set PHALA_INSTANCE_TYPE (README, \"CVM shape\")}"
: "${CLOUDFLARE_API_TOKEN:?set CLOUDFLARE_API_TOKEN (the token the CVM uses, scoped to ${DELEGATION_ZONE})}"
: "${ZG_PROM_ENV:?set ZG_PROM_ENV}"
: "${ZG_PROM_REMOTE_WRITE_URL:?set ZG_PROM_REMOTE_WRITE_URL}"
: "${ZG_PROM_REMOTE_WRITE_USERNAME:?set ZG_PROM_REMOTE_WRITE_USERNAME}"
: "${ZG_PROM_REMOTE_WRITE_PASSWORD:?set ZG_PROM_REMOTE_WRITE_PASSWORD}"
case "${REGISTRY_ENV:-}" in
  staging|mainnet) ;;
  "") die "set REGISTRY_ENV (staging or mainnet): the registry whose GATEWAY records gate the create" ;;
  *) die "REGISTRY_ENV is ${REGISTRY_ENV}, not staging or mainnet" ;;
esac
[ -n "$COMPOSE" ] || die "--compose is required"
[ -f "$COMPOSE" ] || die "compose file not found: $COMPOSE"
COMPOSE="$(cd -- "$(dirname -- "$COMPOSE")" && pwd)/$(basename -- "$COMPOSE")"

EXPECTED="$(expected_base "$SIDE")"
NODE="$(side_node "$SIDE")"
# Pinned, always: a side the platform places elsewhere is caught only after it
# boots and has spent a certificate. And by name: the API refuses a node id, the
# HashID (node_…, teepod_…) and the number alike.
[ -n "$NODE" ] || die "side ${SIDE} has no node: set $([ "$SIDE" = c ] && echo PHALA_NODE_ID_COLD || echo PHALA_NODE_ID) to the node's name, such as prod5 (NAME in \`phala nodes ls\`)"
if [[ "$NODE" =~ ^(node|teepod)_[A-Za-z0-9]+$ || "$NODE" =~ ^[0-9]+$ ]]; then
  die "the node for side ${SIDE} is ${NODE}, a node id: the API now takes the node's name, such as prod5 (NAME in \`phala nodes ls\`)"
fi
[[ "$NODE" =~ ^[A-Za-z][A-Za-z0-9-]*$ ]] \
  || die "the node for side ${SIDE} is ${NODE}, not a node name such as prod5 (NAME in \`phala nodes ls\`)"
NAME="${CVM_NAME_PREFIX}-${SIDE}"
[[ "$NAME" =~ ^[A-Za-z][A-Za-z0-9-]{4,62}$ ]] || die "CVM name '${NAME}' is not 5-63 letters, digits or hyphens starting with a letter"

NODE_BIN="${NODE_BIN:-node}"
PCVERIFY="${PCVERIFY:-pcverify}"
need "$PHALA"; need "$NODE_BIN"; need "$PCVERIFY"; need dig; need curl; need jq; need openssl

# --- preflight ---------------------------------------------------------------
# The release workflow pins both gateway image lines by digest; a compose that does
# not is the floating development one, whose measured text names a moving tag.
if grep -E '^[[:space:]]*image:[[:space:]]*[^[:space:]]*-gateway[@:]' "$COMPOSE" | grep -qv '@sha256:'; then
  die "${COMPOSE} has a gateway image that is not pinned by digest; deploy a release's docker-compose.release.yml"
fi
grep -qE '^[[:space:]]*image:[[:space:]]*[^[:space:]]*-gateway@sha256:' "$COMPOSE" \
  || die "${COMPOSE} has no digest-pinned gateway image; is it the gateway compose?"
# The selected release can predate this script. compose_forwards KEY checks the gateway
# environment in our release template, not comments or another service.
compose_forwards() {
  awk -v want="\"$1=\${$1:-false}\"" '
    /^  [^ #]/ { gateway = ($1 == "gateway:"); env = 0 }
    gateway && /^    [^ #]/ { env = ($1 == "environment:") }
    env && $1 == "-" && $2 == want { found = 1 }
    END { exit !found }
  ' "$COMPOSE"
}
# The release is shared. The opt-in, additional model names are staging-only.
case "${TEETLS_STAGING:-0}" in
  0) ;;
  1)
    [ "$REGISTRY_ENV" = staging ] || die "TeeTLS is restricted to staging"
    if [ -z "${TEETLS_SEAL_MODELS:-}" ] || [ -z "${CVM_ENV_ZG_GATEWAY_SEAL_MODELS:-}" ]; then
      die "missing staging seal lists"
    fi
    compose_forwards ZG_GATEWAY_TEETLS || die "release compose does not forward ZG_GATEWAY_TEETLS to gateway"
    CVM_ENV_ZG_GATEWAY_SEAL_MODELS="${CVM_ENV_ZG_GATEWAY_SEAL_MODELS},${TEETLS_SEAL_MODELS}"
    ;;
  *) die "TEETLS_STAGING must be 0 or 1" ;;
esac
case "${TEETOOL:-0}" in
  0) ;;
  1) compose_forwards ZG_GATEWAY_TEETOOL || die "release compose does not forward ZG_GATEWAY_TEETOOL to gateway" ;;
  *) die "TEETOOL must be 0 or 1" ;;
esac
COMPOSE_SHA="$(sha256sum "$COMPOSE" | cut -d' ' -f1)"

resolve_ns
live_tgt="$(dns CNAME "_dstack-app-address.${DOMAIN}.${DELEGATION_ZONE}")"
live="$(which_side "$live_tgt" addr)"
acme_tgt="$(dns CNAME "_acme-challenge.${DOMAIN}.${DELEGATION_ZONE}")"
acme="$(which_side "$acme_tgt" acme)"
old_addr="$(dns TXT "$(addr_target "$SIDE")")"
old_app="$(norm_app_id "${old_addr%%:*}")"

info "side ${SIDE} (${NAME}) on node ${NODE}${EXPECTED:+, expected in ${EXPECTED}}; traffic -> ${live:-none}, issuance -> ${acme:-none}"
[ "$live" = "?" ] && die "the traffic switch points at an unrecognized target (${live_tgt}); resolve it with switch.sh status first"
[ "$live" = "$SIDE" ] && die "side ${SIDE} is live: deploy the other side, or switch away first"
# Before the side's own checks, so a dry run reports it even when one of them
# refuses: a side that still has its previous CVM is the usual case before a release.
le_budget

existing="$(cvms_matching "$NAME" "$old_app")"
REPLACE_APP=""
if [ -z "$existing" ]; then
  [ -n "$old_app" ] && info "side ${SIDE}'s record still names ${old_app}, which no longer exists — fine, the new CVM rewrites it"
elif [ "$REPLACE" != 1 ]; then
  die "side ${SIDE} still has a CVM — delete it first (phala cvms delete <name>), pass --replace, or pick the other side:
${existing}"
else
  plan_replacement "$existing"
fi

if [ "$acme" != "$SIDE" ]; then
  [ "$DRY_RUN" = 1 ] || die "the issuance switch points at ${acme:-nothing}, not side ${SIDE}: run switch.sh acme ${SIDE} first, or the new side's certificate request fails (and spends the hourly failed-validation budget the live side shares)"
  warn "the issuance switch points at ${acme:-nothing}; a real run requires switch.sh acme ${SIDE} first"
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
( umask 077; : >"$TMP/cvm.env" )
write_env "$TMP/cvm.env"
# Non-empty, not just present: a workflow maps an unset secret to an empty value.
for k in ${CVM_REQUIRED_KEYS:-}; do
  [[ " ${SET_KEYS[*]} " == *" $k "* ]] \
    || die "${k} is required for this deployment (CVM_REQUIRED_KEYS) but nothing sets it to a value — is its secret configured?"
done

prepare_args=("${SCRIPT_DIR}/provision.cjs" prepare --compose "$COMPOSE"
  --env-file "$TMP/cvm.env" --instance-type "$PHALA_INSTANCE_TYPE" --node "$NODE")
[ -n "${PHALA_OS_IMAGE:-}" ] && prepare_args+=(--image "$PHALA_OS_IMAGE")

info "compose     : ${COMPOSE} (sha256 ${COMPOSE_SHA})${RELEASE:+, release ${RELEASE}}"
info "instance    : ${PHALA_INSTANCE_TYPE}, node ${NODE}, image ${PHALA_OS_IMAGE:-auto}"

# --- prepare and the registry gate --------------------------------------------
# prepare: the provision call, which creates nothing. Writes the app-compose the
# platform built ($TMP/app-compose.json, its SHA-256 the compose hash) and the
# state commit needs; provision.cjs has refused one whose content is not what it
# asked for (app-compose.cjs). Sets COMPOSE_HASH, and PRE_LAUNCH and INIT_SCRIPTS (the
# platform's scripts in it: version and SHA-256 of each, or none). Its argument is the CVM
# name the provision is for: commit creates the CVM under it.
prepare() { # name
  local out rc=0
  out="$("$NODE_BIN" "${prepare_args[@]}" --name "$1" --state "$TMP/state.json" --app-compose "$TMP/app-compose.json")" || rc=$?
  if [ "$rc" != 0 ]; then
    # An app-compose prepare refused for its content: keep it beside
    # --app-compose-out, to be read (blue-green.md, a new pre-launch script).
    if [ -n "$APP_COMPOSE_OUT" ] && [ -f "$TMP/app-compose.json.refused" ] \
      && cp -- "$TMP/app-compose.json.refused" "${APP_COMPOSE_OUT%.json}.refused.json"; then
      warn "the app-compose prepare refused is in ${APP_COMPOSE_OUT%.json}.refused.json"
    fi
    die "provision.cjs prepare failed (exit ${rc}), its reason above; nothing was created"
  fi
  COMPOSE_HASH="$(jq -r '.compose_hash // empty' <<<"$out" 2>/dev/null || true)"
  [[ "$COMPOSE_HASH" =~ ^[0-9a-f]{64}$ ]] || die "could not read a compose_hash from provision.cjs prepare's output:
${out}"
  [ "$(sha256sum "$TMP/app-compose.json" | cut -d' ' -f1)" = "$COMPOSE_HASH" ] \
    || die "the app-compose provision.cjs wrote does not hash to its compose_hash ${COMPOSE_HASH}"
  PRE_LAUNCH="$(jq -r 'if .pre_launch_script then "\(.pre_launch_script.version) (sha256 \(.pre_launch_script.sha256))" else "none" end' <<<"$out" 2>/dev/null || true)"
  [ -n "$PRE_LAUNCH" ] || die "could not read the pre-launch script from provision.cjs prepare's output:
${out}"
  INIT_SCRIPTS="$(jq -r '[.init_scripts[] | "\(.version) (sha256 \(.sha256))"] | if . == [] then "none" else join(", ") end' <<<"$out" 2>/dev/null || true)"
  [ -n "$INIT_SCRIPTS" ] || die "could not read the init scripts from provision.cjs prepare's output:
${out}"
}

# registry_verdict: the §8 answer for a certificate issued now, as pcverify record's
# JSON (VERDICT_JSON). Sets STATE, what to do about it — approved, not_covered,
# absent (no record: propose one), pending (published, not in force yet),
# revoked | compromised | retired (never approved again), unknown, rejected — and
# VERDICT_DETAIL. Dies when pcverify could not ask at all.
registry_verdict() {
  local rc=0 outcome
  VERDICT_JSON="$("$PCVERIFY" record -environment "$REGISTRY_ENV" -json "$TMP/app-compose.json")" || rc=$?
  outcome="$(jq -r '.outcome // empty' <<<"$VERDICT_JSON" 2>/dev/null || true)"
  STATE="$(jq -r '.state // empty' <<<"$VERDICT_JSON" 2>/dev/null || true)"
  VERDICT_DETAIL="$(jq -r '.detail // empty' <<<"$VERDICT_JSON" 2>/dev/null || true)"
  case "$rc:$outcome" in
    0:approved|1:rejected|3:unknown|3:not_covered) ;;
    *) die "pcverify record failed (exit ${rc}):
${VERDICT_JSON}" ;;
  esac
  [ -n "$STATE" ] || die "pcverify record reported no state: it predates this script; rebuild it"
}

# refuse MESSAGE: a real run stops here, before anything is created or deleted; a
# dry run reports it and goes on.
refuse() {
  if [ "$DRY_RUN" = 1 ]; then
    warn "$1"
    warn "  a real run is refused here"
  else
    die "$1
Nothing was created or deleted."
  fi
}

# The platform refuses to provision under a name an existing CVM holds (409,
# ERR-01-004), and with --replace the side's previous CVM holds NAME until the delete
# below, which comes only after this gate. So the gate provisions under GATE_NAME,
# a name nothing holds. The app-compose does not carry the CVM name (its `name` is
# the empty string provision.cjs sends, and the same release has had the same
# compose_hash on sides of different names), so it is the app-compose NAME gets;
# after the delete, NAME is provisioned again and its compose_hash must be this one.
GATE_NAME="$NAME"
if [ -n "$REPLACE_APP" ]; then
  GATE_NAME="${NAME}-next"
  [ "${#GATE_NAME}" -le 63 ] || die "${GATE_NAME} is over the platform's 63 characters for a CVM name: shorten CVM_NAME_PREFIX"
  taken="$(cvms_matching "$GATE_NAME" "")"
  [ -z "$taken" ] || die "--replace provisions under ${GATE_NAME} until ${NAME} is deleted, and a CVM holds that name:
${taken}
Delete it, or delete ${NAME} by hand and run without --replace"
  info "provision   : as ${GATE_NAME} while ${NAME} exists; again as ${NAME} after the delete"
fi
prepare "$GATE_NAME"
info "app-compose : compose_hash ${COMPOSE_HASH}"
info "pre-launch  : ${PRE_LAUNCH}"
info "init script : ${INIT_SCRIPTS}"
if [ -n "$APP_COMPOSE_OUT" ]; then
  cp -- "$TMP/app-compose.json" "$APP_COMPOSE_OUT" || die "could not write ${APP_COMPOSE_OUT}"
  info "app-compose written to ${APP_COMPOSE_OUT}"
fi
registry_verdict
if [ -n "$VERDICT_OUT" ]; then
  printf '%s\n' "$VERDICT_JSON" >"$VERDICT_OUT" || die "could not write ${VERDICT_OUT}"
fi
about="the ${REGISTRY_ENV} registry, compose_hash ${COMPOSE_HASH}"
case "$STATE" in
  approved)
    info "registry    : ${REGISTRY_ENV} GATEWAY record in force — ${VERDICT_DETAIL}" ;;
  not_covered)
    warn "registry    : ${REGISTRY_ENV} — ${VERDICT_DETAIL}; this CVM's certificate is not checked against a record" ;;
  absent)
    refuse "${about}: no GATEWAY record — ${VERDICT_DETAIL}.
A CVM created now would serve a certificate that fails verification. Publish the record first: a --dry-run
writes this app-compose (--app-compose-out), and its line goes into 0g-pc-trust registry/${REGISTRY_ENV}/records.json
(blue-green.md, \"Publish the gateway record first\")." ;;
  pending)
    refuse "${about}: its GATEWAY record is published but not in force yet — ${VERDICT_DETAIL}.
Nothing to propose: run again once that block is finalized." ;;
  revoked|compromised|retired)
    refuse "${about}: its GATEWAY record was ${STATE} — ${VERDICT_DETAIL}.
The registry never approves it again, and proposing the same app-compose publishes nothing: deploy a compose
(or env key list: keys and their order) whose record is in force." ;;
  unknown)
    refuse "${about}: the registry could not answer — ${VERDICT_DETAIL}. Retry." ;;
  *)
    refuse "${about}: not approved (${STATE}) — ${VERDICT_DETAIL}." ;;
esac

if [ "$DRY_RUN" = 1 ]; then
  [ -n "$REPLACE_APP" ] && info "dry run: would delete app_${REPLACE_APP}"
  if [ -n "$REPLACE_APP" ]; then
    info "dry run: would provision again as ${NAME} after the delete, and commit that; nothing was created"
  else
    info "dry run: would commit the provision (app_id $(jq -r .app_id "$TMP/state.json")); nothing was created"
  fi
  exit 0
fi
if [ -n "$REPLACE_APP" ]; then
  confirm "DELETE CVM ${NAME} (app_id ${REPLACE_APP}) and create a new one as side ${SIDE}?" || die "aborted"
else
  confirm "Create CVM ${NAME} as side ${SIDE}?" || die "aborted"
fi

# --- replace -------------------------------------------------------------------
# Last, after every check that could refuse: a run that deletes the old CVM and
# then stops would leave the side with nothing. Waits until the CVM is gone from
# the list, so the create below cannot collide with it by name.
if [ -n "$REPLACE_APP" ]; then
  replace_guard "$NAME" "$REPLACE_APP"   # again: the prompt above can take a while
  info "deleting ${NAME} (app_id ${REPLACE_APP})"
  "$PHALA" cvms delete "app_${REPLACE_APP}" --force >&2 \
    || die "phala cvms delete app_${REPLACE_APP} failed; nothing was created. Check \`phala cvms list\`."
  deadline=$((SECONDS + WAIT_DELETE))
  while :; do
    rc=0; cvm_listed "$REPLACE_APP" || rc=$?
    case "$rc" in
      1) break ;;
      0) note="still listed" ;;
      *) note="could not read the CVM list" ;;
    esac
    [ "$SECONDS" -lt "$deadline" ] || die "${NAME} (app_id ${REPLACE_APP}) ${WAIT_DELETE}s after deleting it: ${note}; nothing was created. Check \`phala cvms list\` before retrying."
    info "waiting for ${NAME} to go: ${note}"
    sleep "$POLL_INTERVAL"
  done
  info "deleted ${NAME} (app_id ${REPLACE_APP})"
fi

# --- create --------------------------------------------------------------------
# After a replace, provision again rather than commit one prepared before a delete
# that can take minutes: the platform states no lifetime for a provision. The
# app-compose does not depend on the app_id, so it must come out the same — the
# one the registry just approved.
if [ -n "$REPLACE_APP" ]; then
  gated="$COMPOSE_HASH"
  prepare "$NAME"
  [ "$COMPOSE_HASH" = "$gated" ] || die "provisioning again after the delete gave compose_hash ${COMPOSE_HASH}, not ${gated} that the registry approved; nothing was created"
fi
# provision.cjs reports the API's refusal on stderr, which reaches the log as is;
# stdout carries only the result, {"success":true,"app_id":…}.
rc=0
out="$("$NODE_BIN" "${SCRIPT_DIR}/provision.cjs" commit --state "$TMP/state.json" --env-file "$TMP/cvm.env")" || rc=$?
[ "$rc" = 0 ] || die "provision.cjs commit failed (exit ${rc}), its reason above.
Check \`phala cvms ls\` before retrying: if a CVM named ${NAME} was created, delete it first."
APP_ID="$(jq -r '.app_id // empty' <<<"$out" 2>/dev/null || true)"
APP_ID="$(norm_app_id "$APP_ID")"
[[ "$APP_ID" =~ ^[0-9a-f]{40}$ ]] || die "could not read an app_id from provision.cjs's output:
${out}"
[ "$APP_ID" != "$old_app" ] || die "the new CVM has the old app_id ${APP_ID}: that is an upgrade, not a new side"
info "created ${NAME}: app_id ${APP_ID}, compose_hash ${COMPOSE_HASH}"

# --- wait ----------------------------------------------------------------------
wait_for "$WAIT_PUBLISH" check_published "side ${SIDE}'s records"
info "published: $(addr_target "$SIDE") -> ${APP_ID}, ${DOMAIN}.${SIDE}.${DELEGATION_ZONE} -> _.${WAIT_RESULT}"
wait_for "$WAIT_READY" check_ready "the side's ${READY_PATH}"
# The side's cluster: the one it was just found ready on (check_ready's result,
# not a fresh lookup) — what switch.sh will read, and where the checks below go.
BASE="$WAIT_RESULT"
[[ "$BASE" == *.* ]] || die "internal: check_ready reported no cluster (${BASE:-empty})"
HOST="${APP_ID}-443s.${BASE}"
info "ready: https://${HOST}${READY_PATH}"
if [ -n "$EXPECTED" ] && [ "$BASE" != "$EXPECTED" ]; then
  warn "side ${SIDE} runs in ${BASE}, not $(expected_var "$SIDE")=${EXPECTED}: the platform put node ${NODE}'s new CVM there."
  warn "  switch.sh follows the side, so nothing breaks; update $(expected_var "$SIDE") if the move is permanent."
fi
if [ "$live" = a ] || [ "$live" = b ] || [ "$live" = c ]; then
  live_base="$(published_base_of "$(dns CNAME "${DOMAIN}.${live}.${DELEGATION_ZONE}")")"
  if [ -n "$live_base" ] && [ "$live_base" != "$BASE" ]; then
    # "serving alias across clusters": phala-deploy.yml looks for these words.
    warn "the live side ${live} runs in ${live_base} and side ${SIDE} in ${BASE}: \`switch.sh switch ${SIDE}\` moves the"
    warn "  serving alias across clusters, and clients holding the old one fail for up to its TTL (blue-green.md, \"Cross-cluster fallback\")."
  fi
fi
wait_for "$WAIT_IDENTITY" check_identity "/v1/gateway/identity"
IDENTITY="$(identity)"
if [ -n "$RELEASE" ]; then
  matched="$(jq -r '.matched_release.tag // empty' <<<"$IDENTITY")"
  [ "$matched" = "$RELEASE" ] \
    || die "the side reports matched_release ${matched:-<none>}, not ${RELEASE}: the compose deployed is not that release's"
fi
info "identity: app_id ${APP_ID}, compose_hash $(jq -r '.compose_hash // "?"' <<<"$IDENTITY"), release ${RELEASE:-not checked}"

info "side ${SIDE} is ready. Cut over with: switch.sh switch ${SIDE}"
printf 'app_id=%s\nurl=https://%s\n' "$APP_ID" "$HOST"

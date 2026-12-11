#!/usr/bin/env bash
# plan-record_test.sh — the plan job's "Gateway record" step of phala-deploy.yml,
# taken from the workflow as it stands and run against a fake 0g-pc-trust, a fake
# release and a fake pcverify. CI runs it (ci.yml); so can you: needs bash, jq, yq.
#
# What it pins is the step's verdict for every case, on a real run and a dry run:
# which runs it stops, and that a dry run — the one thing that produces a record —
# is never stopped for want of one.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
WF="$HERE/../../.github/workflows/phala-deploy.yml"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

fail=0
ok() { echo "ok   $*"; }
bad() { echo "FAIL $*"; fail=1; }

STEP="$WORK/step.sh"
yq -r '.jobs.plan.steps[] | select(.name == "Gateway record") | .run' "$WF" >"$STEP"
grep -q 'Gateway record' "$STEP" || { echo "could not extract the Gateway record step from $WF"; exit 1; }

# Fakes. gh: `release download` writes the release's compose. curl: serves
# $FAKE/trust/<path> for $TRUST/<path>. pcverify: answers the state a record file
# names in its _state field (none: prints something that is not JSON).
mkdir -p "$WORK/bin" "$WORK/tmp/bin" "$WORK/repo/client/registry"
cat >"$WORK/bin/gh" <<'EOF'
#!/usr/bin/env bash
[ "$1 $2" = "release download" ] || { echo "fake gh: unexpected: $*" >&2; exit 2; }
while [ $# -gt 0 ]; do [ "$1" = --dir ] && dir=$2; shift; done
cp "$FAKE/compose.yml" "$dir/docker-compose.release.yml"
EOF
cat >"$WORK/bin/curl" <<'EOF'
#!/usr/bin/env bash
out="" url=""
while [ $# -gt 0 ]; do
	case "$1" in -o) out=$2; shift ;; --retry) shift ;; -*) ;; *) url=$1 ;; esac
	shift
done
f="$FAKE/trust/${url#"$TRUST"/}"
[ -f "$f" ] || exit 22
cp "$f" "$out"
EOF
cat >"$WORK/tmp/bin/pcverify" <<'EOF'
#!/usr/bin/env bash
s=$(jq -r '._state // empty' "${!#}")
if [ -z "$s" ]; then echo "not json"; exit 2; fi
jq -n --arg s "$s" '{state: $s}'
[ "$s" = approved ] || exit 1
EOF
chmod +x "$WORK/bin/"* "$WORK/tmp/bin/pcverify"

export FAKE="$WORK/fake" TRUST="https://trust.invalid/registry" TARGET=staging TAG=release-9 REPO=o/r
export RUNNER_TEMP="$WORK/tmp" GITHUB_STEP_SUMMARY="$WORK/summary.md" PATH="$WORK/bin:$PATH"
printf 'services: {}\n' >"$WORK/compose.yml"

# fresh [deployments]: no records, the release's compose as given; the registry
# deployed unless told otherwise.
fresh() {
	rm -rf "$FAKE" "$RUNNER_TEMP/record"
	mkdir -p "$FAKE/trust/staging/gateway"
	cp "$WORK/compose.yml" "$FAKE/compose.yml"
	echo '{"records": []}' >"$FAKE/trust/staging/records.json"
	echo "{\"staging\": {\"deployments\": [${1-{\}}]}}" >"$WORK/repo/client/registry/deployments.json"
}
# record VERSION STATE [COMPOSE]: a GATEWAY record pcverify answers STATE for.
record() {
	local f="gateway/$1.json" c="$WORK/compose.yml"
	if [ -n "${3:-}" ]; then
		c="$WORK/other.yml"
		printf '%s\n' "$3" >"$c"
	fi
	jq -n --rawfile c "$c" --arg s "$2" \
		'{docker_compose_file: $c, allowed_envs: ["DOMAIN"]} + (if $s == "" then {} else {_state: $s} end)' \
		>"$FAKE/trust/staging/$f"
	jq --arg v "$1" --arg f "$f" '.records += [{kind: "GATEWAY", version: $v, file: $f}]' \
		"$FAKE/trust/staging/records.json" >"$WORK/r.json"
	mv "$WORK/r.json" "$FAKE/trust/staging/records.json"
}
RC=0 OUT=""
step() { : >"$GITHUB_STEP_SUMMARY"; RC=0; OUT=$(cd "$WORK/repo" && DRY_RUN=$1 bash "$STEP" 2>&1) || RC=$?; }
# expect WHAT DRY_RUN RC TEXT: the step's exit status, and TEXT in its summary or output.
expect() {
	step "$2"
	if [ "$RC" = "$3" ] && grep -qF -- "$4" <<<"$OUT$(cat "$GITHUB_STEP_SUMMARY")"; then
		ok "$1"
	else
		bad "$1 (dry_run=$2: rc $RC, want $3; want \"$4\")"
		printf '%s\n' "$OUT" "$(cat "$GITHUB_STEP_SUMMARY")" | sed 's/^/     | /'
	fi
}

fresh
expect "no record: a real run stops" false 1 "title=No gateway record"
expect "no record: a dry run goes on, to produce it" true 0 "This dry run produces it"

fresh; record release-8 approved 'services: {old: {}}'
expect "only another compose's record: a real run stops" false 1 "title=No gateway record"
expect "…and a dry run goes on" true 0 "This dry run produces it"

fresh; record release-9 approved
expect "in force: a real run goes on" false 0 "in force"
expect "…and a dry run" true 0 "in force"

for s in unknown ""; do
	fresh; record release-9 "$s"
	expect "registry not answering (${s:-pcverify failing}): a real run goes on, warned" false 0 "title=Gateway record not read"
	expect "…and a dry run" true 0 "title=Gateway record not read"
done

fresh; record release-9 pending
expect "published, not in force yet: a real run stops" false 1 "title=Gateway record not in force yet"
expect "…a dry run goes on" true 0 "not in force yet"

fresh; record release-9 absent
expect "listed, not published yet: a real run stops, saying wait" false 1 "title=Gateway record not published yet"
expect "…a dry run goes on" true 0 "listed, not published yet"

for s in revoked compromised retired; do
	fresh; record release-9 "$s"
	expect "only a $s record: as good as none, a real run stops" false 1 "title=No gateway record"
	expect "…saying which" false 1 ": $s;"
	expect "…a dry run goes on" true 0 "This dry run produces it"
done

fresh; record release-9a pending; record release-9 approved
expect "one in force beside one pending: it is in force" false 0 "in force —"

fresh ""
expect "registry not deployed: not checked" false 0 "title=No registry"
expect "…on a dry run too" true 0 "title=No registry"

fresh; rm "$FAKE/trust/staging/records.json"
expect "records.json unreadable: stops" true 1 "could not read registry/staging/records.json"

[ "$fail" = 0 ] && echo "all passed" || exit 1

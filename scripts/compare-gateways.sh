#!/usr/bin/env bash
#
# compare-gateways.sh — show that a gateway build answers requests that do not
# run the tool loop as a baseline build does. It builds the gateway at BASE
# (default: the merge-base of HEAD and origin/main, or main without one) and at this checkout, starts both
# against one cmd/mockupstream, and runs cmd/gwcompare, which sends both the
# same requests and compares status, headers and body (see its doc comment for
# what is taken out as varying from run to run, and the cases).
#
# It compares two pairs, each base and new with the same flags, mock-model as
# the 0g/auto classifier, and neither with a tool turned on (no tool: entry):
#   list  -seal-models mock-model: plain-model goes out in the clear.
#   star  -seal-models '*' (the default): every model sealed. "*" turns on no
#         tool (design v3 K1), so this is the list pair again with another
#         model list.
# Both must show no difference but the expected ones (gwcompare's expected:
# the /v1/tools namespace, which the new build closes). The runs with a tool
# on are for PR2 on: every tool: entry fails startup in this build (design v3
# K1a). They need -verify-responses, which in router mode needs -attest, which
# the fixture cannot pass (it has no quote): they are the dev machine's,
# against a real broker (pass its gateways to gwcompare directly, with
# -tools-on).
#
# USAGE
#   ./scripts/compare-gateways.sh                 # base = merge-base with origin/main
#   ./scripts/compare-gateways.sh --base f03b70f  # another base
#   ./scripts/compare-gateways.sh -- -run '^chat/' -out /tmp/answers.json
#   (gwcompare runs twice, list then star: an -out file is the star run's)
#
# Arguments after -- go to gwcompare. Ports: 18180 (fixture), 18181 and 18182
# (base and new, list), 18183 and 18184 (base and new, star); --port-base N
# moves them to N … N+4.
# Exit status: the worse of the two gwcompare runs' (0: no unexplained
# difference; 1: some; 2: a usage or transport error; 3: the baseline answered
# nothing usable), or 2 when the gateways could not be started, a build or
# the base's export among them.
set -euo pipefail

# cannot reports a step without which nothing can be compared, and exits 2.
cannot() { echo "compare-gateways: $*" >&2; exit 2; }

repo=$(cd "$(dirname "$0")/.." && pwd)
base=""
port=18180
while [ $# -gt 0 ]; do
	case "$1" in
	--base) base=$2; shift 2 ;;
	--port-base) port=$2; shift 2 ;;
	--) shift; break ;;
	*) echo "compare-gateways: unknown argument $1" >&2; exit 2 ;;
	esac
done
if [ -z "$base" ]; then
	# origin/main when there is one: a local main may be behind it.
	main=main
	if git -C "$repo" rev-parse --verify --quiet origin/main >/dev/null; then
		main=origin/main
	fi
	base=$(git -C "$repo" merge-base HEAD "$main") || cannot "no merge-base of HEAD and $main"
fi
commit=$(git -C "$repo" rev-parse --verify --quiet "$base^{commit}") || cannot "no commit $base"
base=$commit
head=$(git -C "$repo" rev-parse HEAD)
dirty=""
if [ -n "$(git -C "$repo" status --porcelain -- client protocol)" ]; then
	dirty=" (with uncommitted changes)"
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/compare-gateways.XXXXXX")
pids=""
cleanup() {
	for p in $pids; do kill "$p" 2>/dev/null || true; done
	wait 2>/dev/null || true
	rm -rf "$work"
}
trap cleanup EXIT

echo "base  $base"
echo "new   $head$dirty"
# The base tree is exported, not checked out: no worktree is made or left.
mkdir "$work/base"
git -C "$repo" archive "$base" client protocol | tar -x -C "$work/base" || cannot "could not export $base"
(cd "$work/base/client" && go build -o "$work/gateway-base" ./cmd/gateway) || cannot "the base gateway does not build"
(cd "$repo/client" && go build -o "$work/gateway-new" ./cmd/gateway &&
	go build -o "$work/mockupstream" ./cmd/mockupstream &&
	go build -o "$work/gwcompare" ./cmd/gwcompare) || cannot "this checkout does not build"

# A proxy in the environment would carry loopback requests elsewhere.
unset http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY

mock=$port
gw_base=$((port + 1))
gw_new=$((port + 2))
gw_base_star=$((port + 3))
gw_new_star=$((port + 4))
# Something already listening would answer /healthz in our place and be what
# gets compared.
for p in "$mock" "$gw_base" "$gw_new" "$gw_base_star" "$gw_new_star"; do
	if curl -s --max-time 2 -o /dev/null "http://127.0.0.1:$p/"; then
		echo "compare-gateways: port $p is already in use; pick another --port-base" >&2
		exit 2
	fi
done
# Three providers, so that a sealed request that fails on one can fall back to
# the next (the drop-before-first-frame cases need it).
"$work/mockupstream" -listen "127.0.0.1:$mock" -plaintext -providers 3 -ttft 0 -chunk-interval 0 -chunks 3 \
	>"$work/mockupstream.log" 2>&1 &
pids="$pids $!"

start_gateway() { # name binary port seal-models
	env -i PATH="$PATH" HOME="$HOME" "$2" -listen "127.0.0.1:$3" -router-url "http://127.0.0.1:$mock" \
		-seal-models "$4" -auto-classifier-model mock-model \
		>"$work/gateway-$1.log" 2>&1 &
	pids="$pids $!"
}
start_gateway base "$work/gateway-base" "$gw_base" mock-model
start_gateway new "$work/gateway-new" "$gw_new" mock-model
start_gateway base-star "$work/gateway-base" "$gw_base_star" '*'
start_gateway new-star "$work/gateway-new" "$gw_new_star" '*'

for p in "$mock" "$gw_base" "$gw_new" "$gw_base_star" "$gw_new_star"; do
	for _ in $(seq 1 100); do
		if curl -fsS --max-time 2 "http://127.0.0.1:$p/healthz" >/dev/null 2>&1; then
			continue 2
		fi
		sleep 0.1
	done
	echo "compare-gateways: nothing answers on port $p; logs:" >&2
	tail -n 20 "$work"/*.log >&2
	exit 2
done

# The worse of the two runs' statuses is the script's: gwcompare's are
# ordered by how much of the run they void (see its doc comment).
status=0
worst() { [ "$1" -le "$status" ] || status=$1; }
echo "=== list: -seal-models mock-model"
s=0
"$work/gwcompare" -gateway "main=http://127.0.0.1:$gw_base" -gateway "new=http://127.0.0.1:$gw_new" \
	-mock "http://127.0.0.1:$mock" -sealed-model mock-model -plain-model plain-model ${1+"$@"} || s=$?
worst "$s"
echo "=== star: -seal-models '*' (every model sealed; no tool on)"
# Under '*' every model is sealed, so there is no plain model to send; the
# plain cases then show the sealed path again, which is still a comparison.
s=0
"$work/gwcompare" -gateway "main=http://127.0.0.1:$gw_base_star" -gateway "new=http://127.0.0.1:$gw_new_star" \
	-mock "http://127.0.0.1:$mock" -all-sealed -sealed-model mock-model -plain-model plain-model ${1+"$@"} || s=$?
worst "$s"
if [ "$status" -ne 0 ]; then
	echo "--- gateway logs (last lines)" >&2
	tail -n 20 "$work"/gateway-*.log >&2
fi
exit "$status"

#!/usr/bin/env bash
#
# compare-gateways.sh — show that a gateway build answers requests that do not
# run the tool loop as a baseline build does. It builds the gateway at BASE
# (default: the merge-base of HEAD and origin/main, or main without one) and at this checkout, starts both
# against one cmd/mockupstream, and runs cmd/gwcompare, which sends both the
# same requests and compares status, headers and body (see its doc comment for
# what is taken out as varying from run to run, and the cases).
#
# It compares four pairs, mock-model as the 0g/auto classifier in each, and
# unsealable-model, whose provider serves no encryption key, sealed too:
#   list  -seal-models mock-model,unsealable-model, base and new:
#         plain-model goes out in the clear, no tool on.
#   star  -seal-models '*' (the default), base and new (named new-star):
#         every model sealed. "*" turns on no tool (design v3 K1), so this is
#         the list pair again with another model list.
#   tool:web_search  base with the list pair's -seal-models, new (named
#         new-tool) with tool:web_search added: Web Search on. A base of its
#         own, fresh as the new one is: the list pair's has seen the
#         key-expired cases, which leave it on the fixture's newer key. The
#         loop cannot run against the fixture: it needs -verify-responses,
#         which in router mode needs -attest, which the fixture cannot pass (it
#         has no quote). So this new gateway is gwcompare's
#         -tools-unavailable: every sealed request listing a server tool must be its 501 tools_not_enabled
#         (design v3 K3, K6, K19), but not a preferred caller's, and every
#         other request, file parts included, as the base answers it. The loop
#         running is the dev machine's to compare, against a real broker (pass
#         its gateways to gwcompare directly, with -tools-on), and the in-process tests'
#         (cmd/mockupstream TestToolLoop*, which run it against the fixture
#         with -attest left out alone: every round's and every tool call's
#         signature is fetched and checked as -verify-responses does;
#         TestToolLoopOnLeavesOtherRequestsAsOff is what they check of the
#         requests it leaves).
#   tools  as the last, with tool:web_fetch and tool:datetime added too (the new
#         gateway named new-tools): every tool this build has.
# Each must show no difference but those 501s, in the tool pairs, and the ones a
# change records (gwcompare's expected).
#
# A protocol change that the base and this checkout's mockupstream do not both
# speak cannot be compared: its sealed cases are BROKEN whatever is listed.
#
# WHAT IT DOES NOT SHOW
# The tool loop's answers, response verification, attestation and the on-chain
# check, all off here; CORS; when the parts of a stream arrive; logs and
# metrics. And both sides run against this checkout's mockupstream: a change to
# it can hide what the same change does to the gateway, so read it by hand.
#
# A CHANGE THAT IS MEANT
# CI runs this on every pull request (ci.yml, compare-gateways). One that means
# to change an answer adds the difference to `expected` in
# client/cmd/gwcompare/main.go: the gateways it is seen on (new, new-star,
# new-tool, new-tools), the cases, what the new build answers, the headers that change,
# and in `why` the reason. The run then prints it as explained, and fails if it
# is not there on a gateway named. Once merged, the base answers so too and the
# entry explains nothing: take it out in the next pull request that touches
# `expected`, and at the latest in one that changes an answer it covers. Left
# in, it passes in that pull request and fails every later one, on both sides
# alike. (With it gone, a --base from before the change shows it as DIFFERS.)
# `expected` is not enough for what a case itself requires; loosen that too, in
# the same pull request:
#   - of the base (checkBaseline): the scripted upstream status
#     (X-0G-Mock-Status), no 5xx (mayFail), no dropped connection (mayDrop),
#     the unsealable model's way out in the clear (inClear) or its refusal
#     (refused). Take the old answer, this one's base, and the new, every later
#     one's: a base it does not take is BROKEN (exit 3), and this pull request
#     may pass without it.
#   - of every gateway: that the request reaches the router (forwarded).
#   - of the new one, in the tool pairs: the 501s (notEnabledFor).
#
# USAGE
#   ./scripts/compare-gateways.sh                 # base = merge-base with origin/main
#   ./scripts/compare-gateways.sh --base f03b70f  # another base
#   ./scripts/compare-gateways.sh -- -run '^chat/' -out /tmp/answers.json
#   (gwcompare runs four times, list, star, tool:web_search, tools: an -out file is the last run's)
#
# Arguments after -- go to gwcompare. Ports: 18180 (fixture), 18181 and 18182
# (base and new, list), 18183 and 18184 (base and new, star), 18185 and
# 18186 (base and new, tool:web_search), 18187 and 18188 (base and new, tools);
# --port-base N moves them to N … N+8.
# Exit status: the worst of the gwcompare runs' (0: no unexplained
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
gw_base_tool=$((port + 5))
gw_new_tool=$((port + 6))
gw_base_tools=$((port + 7))
gw_new_tools=$((port + 8))
# Something already listening would answer /healthz in our place and be what
# gets compared.
for p in "$mock" "$gw_base" "$gw_new" "$gw_base_star" "$gw_new_star" "$gw_base_tool" "$gw_new_tool" "$gw_base_tools" "$gw_new_tools"; do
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
sealed=mock-model,unsealable-model
start_gateway base "$work/gateway-base" "$gw_base" "$sealed"
start_gateway new "$work/gateway-new" "$gw_new" "$sealed"
start_gateway base-star "$work/gateway-base" "$gw_base_star" '*'
start_gateway new-star "$work/gateway-new" "$gw_new_star" '*'
start_gateway base-tool "$work/gateway-base" "$gw_base_tool" "$sealed"
start_gateway new-tool "$work/gateway-new" "$gw_new_tool" "$sealed,tool:web_search"
start_gateway base-tools "$work/gateway-base" "$gw_base_tools" "$sealed"
start_gateway new-tools "$work/gateway-new" "$gw_new_tools" "$sealed,tool:web_search,tool:web_fetch,tool:datetime"

for p in "$mock" "$gw_base" "$gw_new" "$gw_base_star" "$gw_new_star" "$gw_base_tool" "$gw_new_tool" "$gw_base_tools" "$gw_new_tools"; do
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

# The worst of the runs' statuses is the script's: gwcompare's are
# ordered by how much of the run they void (see its doc comment).
status=0
worst() { [ "$1" -le "$status" ] || status=$1; }
echo "=== list: -seal-models $sealed"
s=0
"$work/gwcompare" -gateway "main=http://127.0.0.1:$gw_base" -gateway "new=http://127.0.0.1:$gw_new" \
	-mock "http://127.0.0.1:$mock" -sealed-model mock-model -plain-model plain-model -unsealable-model unsealable-model ${1+"$@"} || s=$?
worst "$s"
echo "=== star: -seal-models '*' (every model sealed; no tool on)"
# Under '*' every model is sealed, so there is no plain model to send; the
# plain cases then show the sealed path again, which is still a comparison.
s=0
"$work/gwcompare" -gateway "main=http://127.0.0.1:$gw_base_star" -gateway "new-star=http://127.0.0.1:$gw_new_star" \
	-mock "http://127.0.0.1:$mock" -all-sealed -sealed-model mock-model -plain-model plain-model -unsealable-model unsealable-model ${1+"$@"} || s=$?
worst "$s"
echo "=== tool:web_search: -seal-models $sealed,tool:web_search (Web Search on; the loop cannot run here)"
if ! grep -q "tool loop: cannot run" "$work/gateway-new-tool.log"; then
	echo "compare-gateways: the tool:web_search gateway logged no K19 warning, which fails the run; log:" >&2
	tail -n 20 "$work/gateway-new-tool.log" >&2
	worst 1
fi
s=0
"$work/gwcompare" -gateway "main=http://127.0.0.1:$gw_base_tool" -gateway "new-tool=http://127.0.0.1:$gw_new_tool" \
	-mock "http://127.0.0.1:$mock" -tools-unavailable new-tool -tools web_search \
	-sealed-model mock-model -plain-model plain-model -unsealable-model unsealable-model ${1+"$@"} || s=$?
worst "$s"
echo "=== tools: -seal-models $sealed,tool:web_search,tool:web_fetch,tool:datetime (every tool on; the loop cannot run here)"
if ! grep -q "tool loop: cannot run" "$work/gateway-new-tools.log"; then
	echo "compare-gateways: the tools gateway logged no K19 warning, which fails the run; log:" >&2
	tail -n 20 "$work/gateway-new-tools.log" >&2
	worst 1
fi
s=0
"$work/gwcompare" -gateway "main=http://127.0.0.1:$gw_base_tools" -gateway "new-tools=http://127.0.0.1:$gw_new_tools" \
	-mock "http://127.0.0.1:$mock" -tools-unavailable new-tools -tools web_search,web_fetch,datetime \
	-sealed-model mock-model -plain-model plain-model -unsealable-model unsealable-model ${1+"$@"} || s=$?
worst "$s"
if [ "$status" -ne 0 ]; then
	echo "--- gateway logs (last lines)" >&2
	tail -n 20 "$work"/gateway-*.log >&2
fi
if [ "$status" -eq 1 ]; then
	echo "compare-gateways: each DIFFERS line above is an answer of this checkout's that is not the base's. One that" >&2
	echo "this change means (not one already on main, with an older --base) goes in \`expected\`, with its reason, in" >&2
	echo "client/cmd/gwcompare/main.go: see \"A CHANGE THAT IS MEANT\" in this script's header." >&2
	echo "\"An expected difference is missing\" is the reverse: an entry there to remove or narrow." >&2
elif [ "$status" -eq 3 ]; then
	echo "compare-gateways: the base's answer to each BROKEN case above is not one to compare with. If a change already" >&2
	echo "merged meant it, the case must follow: see \"A CHANGE THAT IS MEANT\" in this script's header. If this one" >&2
	echo "changes the protocol and mockupstream with it, the base cannot be compared with it." >&2
fi
exit "$status"

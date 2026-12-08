#!/usr/bin/env bash
# Regenerates scenario.json and rpc.json: two real PCRegistry deployments on a local
# anvil (chain id 16602), driven through every lifecycle state the §8 check
# distinguishes, then every check case run once against it with its RPC traffic
# recorded. The unit tests replay that traffic, so they exercise the contract's real
# ABI, revert encoding and block numbering without a node.
#
#   TRUST=../0g-pc-trust FOUNDRY=~/.foundry/bin client/registry/testdata/record.sh
#
# TRUST is a checkout of 0gfoundation/0g-pc-trust at the commit named in
# client/registry/README.md (its contracts/ must build). Run from the e2ee repo root.
set -euo pipefail

: "${TRUST:?set TRUST to a 0g-pc-trust checkout}"
FOUNDRY=${FOUNDRY:-$HOME/.foundry/bin}
PORT=${PORT:-8597}
RPC=http://127.0.0.1:$PORT
OUT=$(cd "$(dirname "$0")" && pwd)
cast() { "$FOUNDRY/cast" "$@"; }

# anvil's well-known development keys: account 0 publishes, account 1 guards.
PK0=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
PK1=0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d
A0=$(cast wallet address $PK0)
A1=$(cast wallet address $PK1)

T0=1800000000 # 2027-01-15T08:00:00Z; every scenario time is T0 + seconds
"$FOUNDRY/anvil" --chain-id 16602 --port "$PORT" --timestamp $T0 --silent &
ANVIL=$!
trap 'kill $ANVIL' EXIT
for _ in $(seq 50); do cast chain-id --rpc-url $RPC >/dev/null 2>&1 && break; sleep 0.2; done

at() { cast rpc evm_setNextBlockTimestamp $((T0 + $1)) --rpc-url $RPC >/dev/null; }
blk() { cast block-number --rpc-url $RPC; }
send() { cast send --rpc-url $RPC --private-key "$1" "$2" "${@:3}" >/dev/null; }
deploy() {
	(cd "$TRUST/contracts" && "$FOUNDRY/forge" create --rpc-url $RPC --private-key $PK0 --broadcast \
		src/PCRegistry.sol:PCRegistry --constructor-args $A0 $A1 2>/dev/null) |
		sed -n 's/^Deployed to: //p'
}

SCOPE=$(cast abi-encode 'f(string,address[])' testnet '[]')
DSTACK=$(cast format-bytes32-string dstack)
INFO='("v","uri","review")'
SIG='publish(uint8,bytes32,bytes32,bytes,(string,string,string))'
digest() { printf '0x%064s' "$1" | tr ' ' 0; }

cast rpc anvil_mine 10 --rpc-url $RPC >/dev/null           # deployments do not start at 0
at 100; REG1=$(deploy); D1=$(blk)
at 200; send $PK0 $REG1 "$SIG" 0 $DSTACK "$(digest a1)" $SCOPE "$INFO"
at 300; send $PK0 $REG1 "$SIG" 0 $DSTACK "$(digest b1)" $SCOPE "$INFO"
at 400; send $PK0 $REG1 "$SIG" 0 $DSTACK "$(digest c1)" $SCOPE "$INFO"
at 500; send $PK0 $REG1 "$SIG" 1 $DSTACK "$(digest e1)" $SCOPE "$INFO"; EFF_E=$(blk)
id() { cast call $REG1 'recordId(uint8,bytes32,bytes32,bytes)(bytes32)' "$1" $DSTACK "$(digest "$2")" $SCOPE --rpc-url $RPC; }
at 600; send $PK0 $REG1 'retire(bytes32)' "$(id 0 b1)"
at 700; send $PK1 $REG1 'revoke(bytes32,string)' "$(id 0 c1)" key-rotation
at 800; send $PK1 $REG1 'markCompromised(bytes32,uint64,string)' "$(id 1 e1)" $EFF_E leaked
at 1000; REG2=$(deploy); D2=$(blk)
at 1050; send $PK0 $REG2 'setTimelock(uint8,uint64)' 1 200 # os images: 200 blocks, in force 200 blocks on
at 1100; send $PK0 $REG2 "$SIG" 0 $DSTACK "$(digest a2)" $SCOPE "$INFO"
cast rpc anvil_mine 210 12 --rpc-url $RPC >/dev/null      # 12 s apart; the timelock is now in force
send $PK0 $REG2 "$SIG" 1 $DSTACK "$(digest 91)" $SCOPE "$INFO" # eff = this block + 200
cast rpc anvil_mine 70 12 --rpc-url $RPC >/dev/null       # anvil finalizes latest-64: 91 is final, its eff is not
send $PK0 $REG2 "$SIG" 0 $DSTACK "$(digest 92)" $SCOPE "$INFO"
cast rpc anvil_mine 10 12 --rpc-url $RPC >/dev/null       # 92 is not final
LATE=$(cast block --rpc-url $RPC -f timestamp)

cat > "$OUT/scenario.json" <<JSON
{
  "t0": $T0,
  "late": $LATE,
  "deployments": [
    {"address": "$REG1", "fromBlock": $D1, "toBlock": $D2},
    {"address": "$REG2", "fromBlock": $D2, "toBlock": null}
  ]
}
JSON

cd "$OUT/.." && REGISTRY_RECORD_RPC=$RPC go test -tags registryrecord -run TestRecord -count=1 .

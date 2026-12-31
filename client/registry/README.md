# registry

Reads the 0G Private Computer approval registry (`PCRegistry`) and applies the rule of
[GATEWAY-EVIDENCE.md §8](../../protocol/GATEWAY-EVIDENCE.md#8-approval-source).

Two callers. Certificates (`certverify`, `pcverify cert`) are judged at their issuance
time. Providers (`Providers`, used by the gateway's `provider_record` check and by
`pcverify -provider`) are judged now: the `PROVIDER_COMPOSE` record for (compose hash,
provider address) must be in force at the latest finalized block. `Providers` reads the
chain afresh on each call, because a `Registry` keeps the first finalized block it read,
which is right for one verification run and wrong for a process that runs for weeks.

Pinned from `0gfoundation/0g-pc-trust`:

- [`deployments.json`](deployments.json), copied from `contracts/deployments.json` at
  `90e68d7` on main (mainnet's deployment, 0g-pc-trust#83).
  Embedded in the build; never fetched. Keyed by environment (mainnet,
  staging), each with its chain id. staging has two deployments on Galileo:
  `0xB6aE…C389` from block 69765842 (2026-12-08 08:54:38 UTC) to block 70991252,
  then `0xb1Eb…8952` from block 70991252 (2026-12-15 02:51:23 UTC). A certificate is
  judged by the deployment in force at its issuance; the first also decides those
  issued before it, by their backfilled records (§8). mainnet has one deployment on 0G mainnet,
  `0xc64a…3395` from block 54302709 (2026-12-31 04:15:11 UTC); certificates issued before
  it are judged by its backfilled records.
- The ABI the package hand-decodes, as of `bfa427b`: `getRecord(bytes32)` returning eight static words,
  and the `UnknownRecord(bytes32)` revert. No Ethereum library is used. The second
  staging deployment is the contract as of `953aaeb`, which adds `changeBlocks` (where
  its events are, for the trust site) and leaves both unchanged; the fixtures are
  recorded from it.

When the contract or its deployments change, update both here in one commit that
names the new trust commit, and re-record the fixtures:

```
TRUST=../0g-pc-trust FOUNDRY=~/.foundry/bin client/registry/testdata/record.sh
```

`record.sh` deploys the contract twice on a local anvil (chain id 16602), drives
records (empty scope) through every state the rule distinguishes (effective, timelocked, retired,
revoked, compromised, replaced deployment, not yet finalized), runs each test case
against it, and writes the JSON-RPC traffic to `testdata/rpc.json`. The unit tests
replay that traffic, so they exercise the real contract's encoding without a node.

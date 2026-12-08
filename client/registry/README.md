# registry

Reads the 0G Private Computer approval registry (`PCRegistry`) and applies the rule of
[GATEWAY-EVIDENCE.md §8](../../protocol/GATEWAY-EVIDENCE.md#8-approval-source).

Pinned from `0gfoundation/0g-pc-trust`:

- [`deployments.json`](deployments.json), copied from `contracts/deployments.json` at
  `d7f287b` (`chore(contracts): drop the testnet environment until it has a service`).
  Embedded in the build; never fetched. Keyed by environment (mainnet,
  staging), each with its chain id. Every environment is empty until its first
  deployment, so today the registry covers no certificate and the §8 stand-in decides.
- The ABI the package hand-decodes, as of `bfa427b`: `getRecord(bytes32)` returning eight static words,
  and the `UnknownRecord(bytes32)` revert. No Ethereum library is used.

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

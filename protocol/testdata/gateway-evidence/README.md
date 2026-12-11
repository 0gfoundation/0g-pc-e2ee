# Gateway evidence test vectors

The vectors of [`GATEWAY-EVIDENCE.md` §9](../../GATEWAY-EVIDENCE.md#9-test-vectors):
one JSON file per vector, and `blobs/<sha256>` for each file the vectors reference as
`sha256:<hex>`. They run as `TestGatewayEvidenceVectors` in `client/evidence`, offline,
with the real DCAP verifier and the collateral each record carries:

```sh
cd client && go test ./evidence/ -run TestGatewayEvidenceVectors
```

Every vector is derived from real records in the archive (0g-pc-records' `evidence`
branch) by the mutation its `description` names; the sources are fixed in
`client/evidence/internal/vectorgen`. To regenerate, check out that branch and run:

```sh
cd client
rm -rf ../protocol/testdata/gateway-evidence/*.json ../protocol/testdata/gateway-evidence/blobs
go run ./evidence/internal/vectorgen -archive <evidence checkout> -out ../protocol/testdata/gateway-evidence
```

Generation is deterministic, so a rerun against the same records changes nothing.
The generator fetches the approved releases' `docker-compose.release.yml` from GitHub;
everything else comes from the records. Every release a vector names is a fixed tag in
the generator, never "the newest" of anything, so a release published since does not
change the set; a tag that is no longer published stops the generator rather than
being replaced.

The expected step outcomes are written by hand in the generator, not recorded from
a run: a vector whose outcome changes is a finding, not something to regenerate away.

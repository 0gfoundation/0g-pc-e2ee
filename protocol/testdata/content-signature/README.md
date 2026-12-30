# Content signature test vectors

The vectors of the content signature ([`SPEC.md` §8.3](../../SPEC.md#83-content-signature)),
shared by every implementation: the broker that signs, the gateway, `pcverify` and
the website. `vectors.json` holds one salt, proof ID and signing key, and a list of
`cases`:

| Field | Meaning |
|---|---|
| `request`, `response` | The bodies as text: what the person sent and received |
| `same_request`, `same_response` | Other bodies that must give the same hash |
| `request_canonical`, `response_canonical` | What is hashed, after the salt |
| `request_hash`, `response_hash` | The two hashes |
| `text`, `signature` | The signed text, and its signature by `signer_private_key` |
| `jq` | Whether the `jq`-only shell commands of SPEC §8.3 give these hashes too; the ones with `canonicalize` always do |

An implementation should check that each body gives its hash, that the signature
recovers to `signer_address`, and that changing any one of the request, the
response, the salt and the address fails.

`signer_private_key` is the example key of EIP-155, published for years. It signs
nothing real. With it a signer can check its own output byte for byte.

They run in `protocol/proof`, and against the real signature recovery in
`client/sig`:

```sh
cd protocol && go test ./proof/ -run Content
cd client && go test ./sig/ -run Content
```

The expected values are computed by `generate.py` with the Python packages
`rfc8785` and `eth-account`, not by the Go code they test. To add a case, edit that
script and run it:

```sh
pip install rfc8785 eth-account
python3 protocol/testdata/content-signature/generate.py
```

A rerun without a change writes the same file. A hash that changes for a case
already here means the scheme changed, which needs a new scheme tag (SPEC §9).

# TeeTLS on the staging Gateway

The checked-in profile is disabled. Keep it disabled for the isolated, fake-key injection rehearsal. Deploy a matching Shell and Gateway before enabling the line. Both must support the sealed `_teetls_route.vendor` field for synchronous requests. Verify in isolation that rewriting the model to a different public vendor returns HTTP 403 with zero upstream calls.

## Prepare the trust policy

1. Copy [the template](teetls-staging.json.example) to a private directory outside the checkout. It assumes the Router line name `teetls`. A different name needs the synthetic address produced by Router's `supplyline.Address`. Match the exact HTTPS origin in Router, without a path or trailing slash. Router must use group `teetls` with the line enabled in both server and worker.
2. Obtain independent approval for the TeeTLS CVM boot measurements (96 lowercase hex characters each), its app-compose SHA-256 and upstream TLS leaf certificate SHA-256 values (64 lowercase hex characters each). The two Tencent channels share a public identity and the union of their approved pins. List a shared pin only once. Never copy an unverified observation into the approved policy. Leave the signer out. It comes from the verified Quote.
3. From the private directory, produce the approved digest and a single-line secret input. The digest covers the exact JSON file, including its final newline. Base64 only transports the bytes. Protect the file like a deployment secret.

```sh
umask 077
sha256sum policy.json
printf 'ZG_GATEWAY_TEETLS_POLICY_B64=' > gateway.env
base64 < policy.json | tr -d '\n' >> gateway.env
printf '\n' >> gateway.env
```

## Enable in a separate reviewed release

- Set the literal `ZG_GATEWAY_TEETLS_POLICY_SHA256=` in the Gateway service in [docker-compose.yml](docker-compose.yml) to the approved file digest. The measured compose binds this value. Never source the digest from a secret. A policy change requires a new release. The policy digest, the TeeTLS app-compose digest and the Gateway app-compose digest are three distinct values.
- Change `TEETLS_STAGING` to `1` in [env/staging.env](env/staging.env) only once the line is available. The deploy script appends eight chat model names and their distinct registry aliases to the existing seal list. This affects **all** requests for those names, including models also served by Standard. Validate the full set before enabling.
- Have the owner add the generated line and a separate `TEETLS_PROOF_TOKEN` line to the existing `CVM_SECRET_ENV` secret of the **deploy-staging** GitHub Environment. Preserve unrelated lines and order. Use the same proof token as the TeeTLS Shell, at least 32 bytes without whitespace. Do not inject upstream keys or Router tokens. Do not set `ZG_GATEWAY_TEETLS_LINES_FILE` alongside the injected policy.
- Use the [normal blue-green procedure](blue-green.md). Check the release digest and record the exact new Gateway app-compose before creation. The shared compose changes the next release's measurement even with the feature off. Mainnet must retain its own record and must receive neither staging secret.
- Before cutover, confirm the eight aliases with Router preview, check TeeTLS Quote warming separately from overall readiness, then verify sealed chat and streaming calls, proof retrieval and billing. Require encrypted transit and check the selected line and vendor. Test rejection of an incorrect pin in isolation. Roll back by switching traffic to the previous side. To prepare a later release without TeeTLS, disable the flag and remove both staging secret lines together.

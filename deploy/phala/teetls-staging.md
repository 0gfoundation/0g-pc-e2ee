# TeeTLS on the staging Gateway

The [staging profile](env/staging.env) enables TeeTLS. Mainnet keeps it off.
Complete the following checks before deploying or switching traffic.

1. Deploy a Shell that signs `zg-sig-v1/teetls-route:requestHash:responseHash:vendor`. Unversioned four- and five-field proofs are incompatible. Confirm the Shell rejects a changed sealed vendor before dispatch.
2. Configure the same supply line in Router server and worker with `tee_enabled: true`. Use the Phala HTTPS origin without a path or trailing slash. Deploy the Router catalog change first. Confirm that public `GET /v1/providers` returns the synthetic address, HTTPS endpoint and a nonempty `provider_identity` for a sealable model. Confirm the authenticated preview agrees. Verify the running Router has `FEATURES_ROUTING_POLICY_ENABLED=true` by repeating the preview with `X-0G-Provider-Block: <synthetic address>` and checking that it excludes the line.
3. Have the owner approve the OS image (`PROVIDER_OS_IMAGE`, Kind 3) and app-compose SHA-256 (`PROVIDER_TEETLS_COMPOSE`, Kind 4) in the staging PC Trust registry on platform `dstack`. Both use an empty scope (`0x`). Do not encode a zero address or the Router's synthetic address. Address-scoped Kind 2 approvals only cover ordinary brokers. Confirm the staging Gateway runs with provider enforcement, on-chain signer checks for ordinary brokers, runtime checks, warming and response verification. Provider enforcement affects the whole fleet. Check other providers before enabling it.
4. With `TEETLS_STAGING=1`, the deploy script enables `ZG_GATEWAY_TEETLS` and appends `TEETLS_SEAL_MODELS` to `CVM_ENV_ZG_GATEWAY_SEAL_MODELS`. Check all aliases because this affects those names even when Standard also serves them. Remove obsolete TeeTLS policy secrets. No Gateway line JSON, certificate pins, proof tokens or upstream credentials are required.
5. Follow the [blue-green procedure](blue-green.md). With TeeTLS enabled, `/readyz` requires at least one ready on-chain provider and at least one ready TeeTLS line. Check that the warmer verified the target Shell even if another line is already ready. Verify a sealed request and a stream with required encrypted transit. Check the returned vendor and proof verification.

After verifying sealing through the deployed Gateway, mirror the combined model IDs (excluding `tool:` entries) in the Router staging `gateway_seal_models` setting. This controls the `e2ee` field in `/v1/models`. On rollback, withdraw the catalog claims and allow caches to expire before disabling TeeTLS.

Use a release whose Gateway service forwards `ZG_GATEWAY_TEETLS`. The staging preflight rejects older templates when TeeTLS is enabled. Monitor `zg_gateway_warmer_ready_teetls_lines` separately from the on-chain count. Investigate any increase in `zg_gateway_cleartext_provider_checks_total` with a verdict of `unverified`, `no_record` or `refuted`.

For a later Shell update, keep both approvals active through the cutover. Switch the Router origin, verify the new instance and drain the old one before retiring its approval. An endpoint-only change does not require a Gateway release.

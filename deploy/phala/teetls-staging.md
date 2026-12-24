# TeeTLS on the staging Gateway

The checked-in profile is disabled. Keep it off until the prerequisites below are met.

1. Deploy a Shell that signs `requestHash:responseHash:centralized:vendor`. Older five-field proofs are incompatible. Confirm the Shell rejects a changed sealed vendor before dispatch.
2. Configure the same supply line in Router server and worker with `tee_enabled: true`. Use the Phala HTTPS origin without a path or trailing slash. Deploy the Router catalog change first. Confirm that public `GET /v1/providers` returns its synthetic address and HTTPS endpoint, and authenticated routing preview selects the same address with the intended public vendor.
3. Have the owner approve the OS and the app-compose in PC Trust. Scope the compose record to the full synthetic address. Confirm the staging Gateway runs with provider enforcement, on-chain signer checks for ordinary brokers, runtime checks, warming and response verification. Provider enforcement affects the whole fleet. Do not enable it solely for TeeTLS without checking other providers.
4. Set `TEETLS_STAGING=1` in [env/staging.env](env/staging.env) in a reviewed release. The deploy script enables `ZG_GATEWAY_TEETLS` and appends the configured aliases to the existing seal list. Check all aliases because this affects those names even when Standard also serves them. Remove obsolete TeeTLS policy secrets. No Gateway line JSON, certificate pins, proof tokens or upstream credentials are required.
5. Follow the [blue-green procedure](blue-green.md). Verify a sealed request and a stream with required encrypted transit. Check the returned vendor and proof verification. Confirm the startup warmer discovers and verifies the Shell before the first user request. Overall Gateway readiness alone does not demonstrate TeeTLS readiness.

For a later Shell update, keep both approvals active through the cutover. Switch the Router origin, verify the new instance and drain the old one before retiring its approval. An endpoint-only change does not require a Gateway release.

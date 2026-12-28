# TeeTLS supply lines in the Gateway

## Enable TeeTLS

Set `tee_enabled: true` on the same supply line in the Router server and worker.
The Router derives a synthetic address with the prefix `0x00000001` from the
line name. This address identifies a route. It carries no on-chain approval,
and the line does not need to register with InferenceServing.
The Router must enable `FEATURES_ROUTING_POLICY_ENABLED=true` to honor
`X-0G-Provider-Block` on previews and inference requests.

In Router mode, set `ZG_GATEWAY_TEETLS=true` on the Gateway. It defaults to
`false`. Enable quote verification, response signature verification and
`ZG_GATEWAY_PROVIDER_ENFORCE` with its usual on-chain verification, warmer,
runtime release and registry prerequisites. The Gateway discovers lines
without a local TeeTLS policy file. The TeeTLS deployment manages model
mappings, prices and upstream configuration.

Deploy a Shell that supports the routing proof described below before enabling
the Gateway. Older proofs that include a leaf certificate fingerprint in the
signed text will fail verification.

## Discovery and verification

1. At startup the Gateway reads synthetic addresses and endpoints from the
   Router's public `GET /v1/providers` catalog. Rows for sealable models at the
   same address must agree on the endpoint. The Gateway ignores rows tagged
   `standard` with an explicitly unsupported service type, such as speech
   synthesis or image editing, when comparing origins. If an address has only
   such rows, it remains blocked for cleartext traffic.
2. The Gateway accepts only Phala origins of the form
   `https://<40 lowercase hex app ID>-<port>.dstack-<region>.phala.network`.
   It checks the destination IP on connection and rejects private destinations,
   environment proxies and HTTP redirects.
3. During warmup, periodic refresh and endpoint changes, the Gateway checks
   the DCAP quote, the application ID in the event log replayed against RTMR3,
   the launch manifest digest, the quote response signature and support for
   response binding. The encryption key and signer come from the same verified
   quote. A failure parsing the application ID rejects that quote.
4. PC Trust must approve both the global `PROVIDER_OS_IMAGE` and the
   empty-scope `PROVIDER_TEETLS_COMPOSE` (Kind 4). The OS digest is SHA-256
   over the concatenated raw bytes of MRTD, RTMR1 and RTMR2, in that order.
   The compose digest is SHA-256 over the app-compose bytes. Runtime release
   checks still apply. The Gateway checks the verdicts even on quote cache
   hits. Registry refresh and outage grace periods govern when revocations
   take effect.
5. For inference, the authenticated `POST /v1/routing/preview` selects an
   address and a nonempty vendor identity. The endpoint in the preview is
   optional. A missing line or an endpoint mismatch triggers a catalog refresh.
   If another candidate is available, the Gateway skips the unresolved line
   and refreshes in the background. Otherwise it waits up to three seconds
   for the batch. Only the public catalog can supply a network destination.
   The Gateway seals the chosen vendor in
   `_teetls_route.vendor`. The Shell rejects a mismatch with HTTP 403 before
   forwarding. This field does not distinguish channels or models behind the
   same public vendor.
6. After the response, the Gateway fetches `GET /v1/signature/{ZG-Res-Key}`
   directly from the verified endpoint used for that request. No token is
   required. A transport error, including a broken response body, can trigger
   up to two more GETs to that endpoint. This never repeats inference.
   Oversized or invalid proofs fail immediately. The primary signature binds
   the request and response ciphertext.
   The routing signature binds `zg-sig-v1/teetls-route:requestHash:responseHash:vendor`.
   Both must verify against the same attested signer. Egress verifies the
   upstream TLS certificate inside the CVM. The Gateway does not pin the
   upstream leaf certificate separately.

Use `X-0G-Encrypted-Transit: required` when sealing is mandatory. TeeTLS serves
synchronous requests, including streams. The Router preview determines the
available models and endpoints. Asynchronous jobs are excluded. The upstream
may already have billed the request by the time verification finishes. A
streaming client may have received partial results and must check the final
completion status.

## Refresh and failure recovery

By default, the warmer refreshes the public catalog and quotes every four
minutes without user credentials or routing headers. Concurrent callers share
one bounded catalog fetch. Each can stop waiting independently. The two-second
cooldown for request-triggered refreshes starts when the fetch finishes,
including on failure. Each endpoint has its own five-minute quote cache.
New addresses get independent verifiers.
Removed addresses stop receiving new requests. If discovery fails, the Gateway
can use the last successful catalog for up to ten minutes, subject to the
usual quote and approval checks.

The warmer verifies up to four TeeTLS lines concurrently. A failed quote
refresh evicts that quote immediately. Between full sweeps the warmer
rechecks unavailable lines every 30 seconds, even without encrypted traffic.
Rechecks use the current directory, reuse valid quotes and preserve the last
full sweep's timestamp. They cannot keep a stale catalog or sweep alive.

After a Shell restart, a stale encryption key can trigger a forced quote
refresh up to once every 30 seconds per TeeTLS endpoint. Concurrent requests
share the refresh. A second restart inside that window can still fail requests.

The Gateway blocks cleartext routing to unverified lines by default. A line
that previously passed at the same address and endpoint can keep serving
cleartext for up to 15 minutes from its last pass during a temporary outage,
such as HTTP 503 from the quote endpoint, a DNS failure or an Intel collateral
timeout. This includes the time spent waiting for a refresh after quote expiry.
Failed retries never extend that window. The Gateway keeps checking registry
and runtime verdicts. A rejected quote, missing approval, observed revocation
or conflicting endpoint blocks the line immediately. The grace period never
supplies encryption keys or counts toward readiness.

The cleartext block list sent to the Router is address-based. It cannot
control traffic that bypasses the Gateway or detect a Router switching instances
behind the same address during a request.
An unknown address or conflicting endpoint in preview blocks that address
across requests. A stale catalog alone cannot clear the conflict. New endpoints
require their own quote and approvals. Other providers remain eligible. If
more than 32 unresolved addresses would need tracking, the affected request
cannot downgrade to cleartext. A successful catalog read removes absent
addresses after ten minutes without another hint.

## Readiness and cutover

When TeeTLS is enabled, `GET /readyz` requires at least one ready on-chain
provider and one ready TeeTLS line. A probe rechecks the current directory
and cached approvals. Only lines with a sealable service and a usable
`provider_identity` count. Each source must have completed a recent
sweep. A missing, stale or empty result returns HTTP 503 and identifies the
failing source. With TeeTLS disabled, the existing on-chain check applies.
`/healthz` remains a liveness probe.

Several CVMs can share approval for the same compose. Each needs its own
verified quote. Ordinary Kind 2 approval cannot replace Kind 4. Kind 4
approves the forwarding software. Anyone can boot an approved compose.
Kind 4 does not prove that 0G operates the machine or that the external
vendor runs inside a TEE. The Gateway relies on the Router catalog to
identify the intended deployment. Verify that Egress enforces the on-chain vendor origin
allowlist before granting approval.

Approve the new compose and keep the old approval during cutover. After the
Router changes the endpoint and the Gateway discovers it, new requests use a
separate cache. In-flight requests still fetch signatures from their original
instance. Drain it before shutdown. If the Router switches instances between
preview and execution, the keys may differ. With multiple lines, verify the
specific target before switching. A successful readiness probe alone only
establishes that at least one line is ready.

### Emergency cutover during a TeeTLS outage

If an unrelated Gateway fix cannot wait for TeeTLS recovery, an operator can
use the following commands from `deploy/phala` with the usual environment,
release and standby settings. Here `b` is the standby.

```sh
./deploy-side.sh b --compose "$COMPOSE" --release "$RELEASE" --ignore-teetls-readiness
./switch.sh switch b --ignore-teetls-readiness
```

Pass the flag separately for each operation. It selects
`/readyz?ignore_teetls=1` for that probe only. A failed on-chain sweep still
blocks cutover. The emergency probe never falls back to `/healthz`. It cannot
be combined with a custom probe or `--no-verify` on the switch command.
Certificate and identity checks remain in effect. The flag does not change the
CVM configuration, normal readiness, or any request verification. TeeTLS
requests may remain unavailable. Monitor the ordinary `/readyz` until it
returns 200 again.

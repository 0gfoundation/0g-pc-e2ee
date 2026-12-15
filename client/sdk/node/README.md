# pc-gateway-verify (Node, prototype)

Verify **before sending** that a TLS connection to a 0G Private Computer gateway ends
inside an attested CVM running an approved OS image and an approved compose. The
trust site and `pcverify` answer "was this gateway attested?" after the fact; this
answers it on the connection a request is about to use, and refuses the connection
otherwise.

```js
import OpenAI from 'openai';
import { fetch } from 'undici';
import { createGatewayDispatcher } from '@0gfoundation/pc-gateway-verify';

const dispatcher = createGatewayDispatcher({ domains: ['router-api.0g.ai'] });
const client = new OpenAI({
  baseURL: 'https://router-api.0g.ai/v1',
  apiKey: process.env.ZG_API_KEY,
  fetch,                       // undici's fetch, so the dispatcher applies
  fetchOptions: { dispatcher },
});
```

Each new connection is held after the TLS handshake until the certificate it
presents is attested. If it is not, the connection is closed before any byte of the
request is written, and the call fails with an `APIConnectionError` whose cause is a
`GatewayNotAttested` naming the step that did not pass. The verdict is kept per
certificate (10 minutes by default, never past `notAfter`), so the check costs one
round of fetches per certificate, not per request. A failed verdict is not kept.

```sh
npx pc-gateway-verify router-api-staging.0g.ai     # the same check, from a shell
```

## What it checks

`protocol/GATEWAY-EVIDENCE.md` V1–V6, on the bundle the gateway serves at
`/evidences/`, fetched over connections that present the same certificate:

| Step | Live |
|---|---|
| V1 | The bundle's leaf **is** the certificate this connection presented; the manifest's files match; the leaf names the domain. |
| V2 | DCAP: Intel signature chain, QE identity, TDX module, TCB `UpToDate` — with collateral fetched from Intel PCS now. A PCK revoked since fails here. |
| V3 | `report_data = SHA-256(sha256sum.txt) ‖ 0×32`. |
| V4 | The OS image (MRTD, RTMR1, RTMR2) is approved: by the registry where it is deployed (staging), else by the pinned `osimages.json`. |
| V5 | The event log replays to RTMR3. |
| V6 | The compose hash (from `mr_config_id`, rebuilt for v3) is approved: by the registry for a certificate issued when it was (SCT time), else it equals a published release's `docker-compose.release.yml`. |

Why that is enough: the certificate's key is generated inside the CVM and never
leaves it, and the quote binds the bundle that names the certificate. A handshake
with that certificate ends in that CVM, whatever DNS, a CDN or the network did. A
TLS-intercepting proxy is refused at V1 even when the machine trusts its CA.

The registry deployments and OS images are copies of `client/registry/deployments.json`
and `client/evidence/osimages.json` (`npm run sync-pins`; a test fails when they
differ). The same code verifies archived records offline (`verifyArchivedCert`) and
passes every vector in `protocol/testdata/gateway-evidence`.

## Platforms

The evidence format is dstack's. dstack on Phala Cloud today and dstack on GCP later
are the same code; GCP's firmware gives a different MRTD/RTMR1/RTMR2, so it needs its
OS_IMAGE record (or `osimages.json` entry), and nothing else. tapp has a different
evidence format and needs its own adapter.

## Prototype limits

- **Timestamps** (§5.4, archive mode only) are not cryptographically verified: the
  vector test reads a Sigstore bundle's `integratedTime` once its digest matches. Live
  checks do not use timestamps.
- **TCB policy is strict** (`UpToDate`, as §6.2 requires). After an Intel TCB recovery,
  gateways fail V2 until their hosts are updated — clients then refuse them.
- **First connection per certificate** waits for evidence, Intel PCS and the chain:
  about 1–3 s.
- **Mainnet stand-in** reads GitHub releases (60 anonymous API calls an hour per IP;
  set `GITHUB_TOKEN`). Goes away once mainnet has a registry.
- **No HTTP CONNECT proxy support** yet.
- **DCAP library**: `@phala/dcap-qvl` 0.7.5 (pure JS). Not `@phala/dcap-qvl-node` ≤0.3.3,
  which skips QE identity verification (GHSA-796p-j2gh-9m2q). `npm audit` reports a
  low-severity `elliptic` advisory; dcap-qvl uses `elliptic` only in browsers, Node
  uses `node:crypto`.

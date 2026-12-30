# 0g-pc-e2ee/client

Client for **0G Private Computer** — end-to-end-encrypted (E2EE) inference on the
0G Compute Network. E2EE here is the broad sense, both halves of a secure channel
to an attested provider enclave: **authenticity** — verify that a response really
came from an attested TEE provider — and **confidentiality** — on the router path,
keep your prompt unreadable to everything between you and the provider enclave.

> Status: **beta** — the gateway form is deployed; interfaces will change. The design
> lives in [`docs/design`](../docs/design): `cloud-gateway.md` (the deployed form),
> `trust-chain.md`, `router-e2e.md`, `request-envelope-and-integrity.md`.

## One core, three forms

The same client core (verify attestation quote → verify response signature →
optional payload sealing → provider pin + fallback → key cache) ships in three
shapes:

| Form | What it is | Use when |
|------|-----------|----------|
| **Sidecar** | A local process exposing the OpenAI API on `localhost` | You want zero code change — just point your existing OpenAI SDK at it |
| **In-process SDK** | The core imported as a library | You want it inside your app, no extra process |
| **Cloud-TEE gateway** | The same core run as an attested server | Browser / thin / no-install clients (introduces one attested trust party) |

> **Which of the three is offered today:** the **gateway** — it is what 0G deploys
> and what [`docs/verifying-the-gateway.md`](../docs/verifying-the-gateway.md)
> teaches users to verify. The sidecar and the in-process SDK are built and tested
> here, but are not currently offered as supported entry points; the table above
> describes the architecture, not a menu.

Sealing (end-to-end confidentiality) is **required on the router path** (an L7
reseller router terminates TLS there by design) and **optional on the direct
path** (direct TLS terminates inside the provider CVM, and every response is
signed — see the design doc).

> **Scope, stated explicitly.** This client is the **E2EE layer**. On the router
> path that means both halves — sealing *and* verification. On the direct path
> with sealing off, confidentiality is already provided by the CVM-terminated
> TLS, so the client's distinctive job there is **authenticity** (attestation +
> response-signature verification). A caller who wants *neither* can talk to the
> provider directly and skip this client entirely — that is a deliberate product
> boundary (we do not wrap plain, unverified passthrough), not a missing feature.

## Layout

```
core/            # client core: quote + response-signature verification, seal, pin, fallback, key cache
route/           # gateway route mode: pick the provider per request via the router's route-preview + broker pubkey APIs
evidence/        # verify a deployed gateway's OWN attestation: /evidences bundle, served cert, code identity, OS image
openaiproxy/     # shared OpenAI-compatible HTTP handler over core (used by both server forms)
dstack/          # CVM identity: read instance_id/app_id from the dstack guest agent, and pass it between containers as a file
cmd/
  sidecar/       # local sidecar binary (OpenAI-compatible proxy on localhost) — user-operated, no new trust party
  gateway/       # cloud-TEE gateway — SAME core, but SERVER-RUN + 0G-operated, runs in an attested CVM (adds one attested trust party)
  cvmid/         # init container shipped in the gateway image: publishes the CVM's identity to its sibling containers, then exits
  certrevoke/    # operator tool: revoke a retired gateway release's certificates at the CA (../deploy/phala/blue-green.md) — run by a workflow, never deployed
  mockupstream/  # load-test FIXTURE (never deployed): a protocol-exact stand-in for the router, broker and provider enclave — see ../loadtest/
sdk/
  go/            # in-process Go SDK (thin wrapper over core; shares the Go core)
  ts/            # (planned) TS / WASM build for the browser — aligns to protocol/SPEC.md, does NOT import the Go core
```

> **On the layout:** `core/` is the center of gravity — all three forms are thin
> shells over it and must not reimplement seal/verify. The two server forms
> (`cmd/sidecar`, `cmd/gateway`) share one more layer: `openaiproxy/`, the
> OpenAI-compatible HTTP handler over `core` (seal request → open response,
> buffered and streaming). The sidecar serves it as-is; the gateway adds `GET /healthz`,
> the public attestation bundle at `/evidences/`, its own self-description at
> `GET /v1/gateway/identity` (display material, not evidence — see `identity.go`),
> what it verified about each provider it sealed to at
> `GET /v1/providers/{address}/identity` (relayed verdicts, not evidence — see
> `provideridentity.go`),
> a catch-all `/` that proxies to the router for non-inference routes, and — on a
> separate internal listener the compose never publishes — `GET /metrics` plus an
> optional pprof (see `-metrics-listen` / `-pprof`). `cmd/sidecar`,
> `cmd/gateway` and `sdk/go` are Go and share `core/`; `cmd/gateway` is the one
> form that is **server-run and 0G-operated** (attested), not user-side, despite
> living here — it runs client-core logic on behalf of browser/thin clients.
> `sdk/ts` is a separate language stack that cannot share the Go core and stays
> byte-for-byte aligned only through the frozen wire spec (`protocol/SPEC.md`).

Design docs live at the repo root under [`docs/design`](../docs/design):
`cloud-gateway.md`, `trust-chain.md`, `router-e2e.md` and
`request-envelope-and-integrity.md`. The user-facing verification guide is
[`docs/verifying-the-gateway.md`](../docs/verifying-the-gateway.md).

Depends on **`github.com/0gfoundation/0g-pc-e2ee/protocol`** — the shared wire
format and verification/sealing crypto used by the broker, the router, and this
client, so all three agree byte-for-byte. (Provider scoring is not part of the
protocol; the router owns it and exposes the best provider + fallback list via
its candidate API.)

## Quickstart (sidecar)

```bash
# run the sidecar (details TBD)
0g-pc-e2ee-sidecar --listen localhost:8787
```

Point any OpenAI SDK at it:

```python
from openai import OpenAI
client = OpenAI(base_url="http://localhost:8787/v1", api_key="<your 0G key>")
resp = client.chat.completions.create(model="gpt-4o", messages=[...])
```

The sidecar transparently verifies attestation and the per-response signature,
and (where enabled) seals the sensitive request fields (prompt, tool defs) to the
provider enclave.

Your `api_key` is forwarded verbatim as the `Authorization` header on the
request to the provider, so the router/broker can authenticate and bill it. It
travels in cleartext alongside the other routing/billing fields — it is
**not** one of the sealed (confidential) fields, since the provider needs it to
identify the caller. Send no key and the request goes upstream unauthenticated.

Any request header in the **`X-0G-*`** namespace is forwarded verbatim to the
provider — the router's cleartext routing directives (`X-0G-Provider-Address`
and `X-0G-Provider-Identity` to pin a provider, `-Sort`, `-Trust-Mode`,
`-Allow-Fallbacks`, `-Require-Parameters`, and the
`-Max-Price-Usd-{Prompt,Completion,Image}` caps, which the router accepts as
headers only). In route mode the resolved candidate's address is written over any
forwarded one, so the pin always names a candidate this client actually resolved
and sealed to. The identity is written over only when the router reported one for
that candidate (either a value or an explicit "none"); when the router's preview
does not carry the field at all, a forwarded `X-0G-Provider-Identity` is left
alone — it still narrowed the preview, so clearing it would drop a pin that is
working. No other header is forwarded: arbitrary client headers
(cookies, app-internal metadata) must not leak to the router, which terminates
TLS on the router path.

One exception inside the namespace: `X-0G-Client-IP`, `X-0G-Client-IP-Ts`,
`X-0G-Client-IP-Sig` and `X-0G-Client` are dropped, never forwarded. The cloud
gateway may set them itself — the client's address, HMAC-signed for the router, and
the name of the client program it was sent from (`clientip`, deploy/phala/README.md
"Client address") — and they are not a caller's to set.

## What it verifies

- **Attestation** — the provider quote is genuine TEE hardware (DCAP-verified;
  enforced). Whether it runs an *approved* image is decided by the 0G Private Computer
  registry's `PROVIDER_OS_IMAGE` records where `-provider-registry` names an environment
  with a registry deployed (staging), and otherwise against `attest.BootChainPolicy` —
  one entry per OS image, from the embedded `client/evidence/brokerimages.json`. Off by
  default in the library (`-attest-enforce`), and **on** in the deployed gateway, where a
  provider on an unapproved image is refused rather than warned about; `pcverify
  -provider` prints the observed boot chain in the shape an entry wants. See
  [`trust-chain.md`](../docs/design/trust-chain.md) hop 3.
- **Response authenticity** — each response carries a §8 TEE signature, checked
  fail-closed against the **quote-bound** signer. Opt-in in the library
  (`-verify-responses`, off by default); the deployed gateway turns it on, so a response
  whose signature does not verify is not returned. Whether that signer is the one
  *registered on chain* is a separate hop, also opt-in in the library
  (`-onchain-enforce`) and also enforced by the deployed gateway, so a provider the
  registry does not vouch for is skipped rather than sealed to — see
  [`trust-chain.md`](../docs/design/trust-chain.md) hops 5 and 11.
- **Routing / confidentiality** — on the router path, the sensitive request
  fields (prompt, tool defs) are sealed to the provider enclave; the router reads
  only the cleartext fields — routing params (model, sampling) and billing
  (`usage`, on the response) — not your prompt.

See [`docs/design/router-e2e.md`](../docs/design/router-e2e.md) for the full trust
model, the control-plane / data-plane split, and the encryption-key lifecycle.

## Proving one request to someone else

The signature above covers ciphertext, so only this client can check it. A caller that
wants to show a request and its response to an outside party asks for a second one, over
the plaintext ([SPEC §8.3](../protocol/SPEC.md)). It is off unless the gateway or the
sidecar runs with `-content-proof` (`ZG_GATEWAY_CONTENT_PROOF`, `ZG_SIDECAR_CONTENT_PROOF`),
which needs `-warm` and `-verify-responses`.

1. Send the request with the header `X-0G-Proof: content`, and keep the request JSON, the
   response as received, and the response header `X-0G-Proof-Id`.
2. Whoever holds the three runs:

   ```sh
   pcverify content -id pf1_… -request request.json -response response.txt
   ```

   For a stream, `response.txt` is the text of the event stream. The hashing is local; the
   provider is asked only for its signature. It keeps one for 24 hours: `-save` writes it to
   a file, and `-signature` checks from that file later.

The ID contains the salt of the hashes, so it is as private as the conversation.

A request with the header goes only to a provider that makes proofs. It works on
`POST /v1/chat/completions` and `POST /v1/messages` with an encrypted model, and is refused
where there can be none: another endpoint, a model sent unencrypted, 0G server tools
(`0g:web_search`), Anthropic's `tool_addition`, JSON that names a field twice.

| `error.code` | HTTP | meaning |
|---|---|---|
| `unsupported_proof` | 400 | the header has a value other than `content` |
| `proof_unavailable` | 400, 503 | this request cannot have a proof (400), or no provider of the model makes them right now (503); nothing was sent |
| `proof_not_enabled` | 501 | this gateway does not run with `-content-proof` |

Once the provider has answered, you get the answer, with or without a proof, and it is
charged as usual. When there is none, which is rare, the header `X-0G-Proof-Error` says why, in
place of `X-0G-Proof-Id`. A stream has sent its headers by the time this is known, so its ID
leads to no proof, and `pcverify content` gives the reason. Check a stream's ID soon: the
provider keeps the reason for 24 hours, like a proof.

| `X-0G-Proof-Error` | meaning |
|---|---|
| `not_canonical` | the response cannot be hashed, for example because the model wrote a number out of range into a tool call |
| `incomplete` | the response was cut short |
| `sign_failed` | the provider could not make the signature; send the request again for a proof |
| `missing` | the provider gave no reason |

A proof says that this provider received this request and returned this response. It does not
say which model answered, who asked, or when. `pcverify content` lists what a pass leaves
open. It fails for a provider registered as running its model outside a TEE or as passing
requests to a vendor. It refuses a file that could show something else than what was signed:
JSON that names a field twice, or an event stream that is not exactly as the gateway wrote it.

## Checking the trust chain yourself

**If you are a user of a 0G-hosted gateway and want to verify it, start here:**
[**docs/verifying-the-gateway.md**](../docs/verifying-the-gateway.md) — what each check
proves, what you have to trust and what you do not, and the by-hand procedure for
auditors who would rather not run our binary.

`cmd/pcverify` is a read-only diagnostic with one mode per attested party:

```sh
pcverify -provider 0x…            # a provider: DCAP quote + on-chain signer (trust-chain hops 2–5), then its hash-gated app-compose
pcverify -gateway <domain>        # the cloud-TEE gateway: its /evidences bundle + served certificate
pcverify cert -domain <domain> -archive <records> <cert_sha256>   # a certificate, long after: the archived gateway evidence and the CA's CRL (protocol/GATEWAY-EVIDENCE.md §6)
pcverify record -environment <env> <app-compose.json>              # before a deploy: would a certificate issued now pass for this app-compose (its GATEWAY record in force)
pcverify content -id pf1_… -request request.json -response response.txt   # one request and its response: did a TEE provider receive and return them (below)
```

Provider mode goes one step past the hops: hop 3 pins the provider's **OS image** and
says nothing about the containers inside it, so the run also checks the provider's
`app-compose` against the `compose_hash` its verified quote binds, then prints what it
authenticated — each service's image reference, whether it is digest-pinned, whether it
is ours or upstream, and a structural review of the manifest (unpinned images,
`privileged`, host mounts, `allowed_envs` that hand the host a way in, and every field
the review has no rule for). A manifest that does not match the hash fails the run; a
provider that publishes none makes the run incomplete (exit 3). The review itself
**gates nothing** — it is what a human reads before the registry admits a compose, and
the registry record, looked up by the exact compose hash, is what adjudicates (below).

Each service also carries its **canonical block** fingerprint, and `-blocks` prints the
canonical text. That is the form services are compared in:
comments, indentation and quoting are dropped, everything that changes what runs is kept,
and the image **identity** is held out separately so a broker release does not move the
rest of the fingerprint.

Both the review and the blocks read the compose text **with docker compose's own
loader**: compose-go v2.0.2, the version dstack's docker compose v2.26.0 links, held at
that build's versions of the dependencies that parse port specs and image references
(`evidence/compose/composeload.go`; a test fails if either module drifts). Every YAML
document is merged as docker compose merges them, compose's `!reset` / `!override` tags
and anchors are applied, interpolation's type casts run (`privileged: "true"` is the
boolean docker compose sees), and its short syntax is rewritten long. Whatever docker
compose refuses — a duplicate key, a wrong shape, a key its schema does not know — is
refused as a whole file and reported as blocking.
Three stages are deliberately not run: `${VAR}` substitution, since the values are in the
CVM's encrypted environment (every `$` is reported as provider-controlled instead), and
`include` and `extends`, which compose-go resolves by reading files on whatever machine
runs it; both are reported as blocking. A short-syntax mount, port or ulimit that holds a
template is not parsed either, since docker compose parses it only after substitution: it
is kept as written (so `/data:/d:${MODE}` cannot reduce to `/data:/d`), and a templated
mount is blocking. The canonical form is therefore key-sorted and in long syntax except
for those entries, and services are listed by name. Where docker compose de-duplicates a
list by an identity a template decides (a mount's target, an environment variable's key)
and the list holds other entries, which of them run is the environment's choice, and the
block has no canonical form. The loading runs docker compose's own per-document loop with
compose-go's functions — validation before the transforms, as docker compose does, so a
malformed manifest is refused rather than crashing the verifier — and is held to
compose-go's loader by a differential test. A manifest past 16 YAML documents (docker
compose re-validates after each one) is not read, and is reported as such. Every reviewed key whose value holds a template is
reported at the worst its rule can find. The loader lives in its own package, which
only pcverify imports: the gateway's and sidecar's linked dependencies do not change.

Identity rather than the `image` key, because a real manifest defeats the simpler
version: cn-20's broker services copy the digest into an environment variable
(`IMAGE_DIGEST=sha256:…`), so deleting the key left the copy behind and the held-out
fingerprint moved on every release anyway. The reference and its digest are erased
wherever they appear in the block — and no further: a value that merely looks like a
digest is left alone, because erasing too much hides a real change while erasing too
little only churns. See `evidence/compose/composeblock.go`.

What **adjudicates** the manifest is the 0G Private Computer registry, not the review.
`pcverify -provider` looks up the `compose_hash` the verified quote binds as a
`PROVIDER_COMPOSE` record for the provider's address, in the registry `-registry` names
(an environment, `mainnet` by default, or a gateway domain pinned to one, for the registry
that gateway reads; `none` skips it). A record is written when a provider's compose is
merged into 0g-pc-trust after a human review (`registry/README.md` there) — the review
this section prints is what that human reads. The lookup needs only the hash, so it runs
whether or not the provider serves its app-compose text, and nothing the provider wrote
is parsed to decide it. A record in force passes; a record that is revoked, marked
compromised, retired or still in its timelock fails the run; **no record is not a
finding** — nobody admitted the compose, which is unverified, not refuted — and the run
says so and exits 3, as it does when the registry has no deployment or cannot be read.
The gateway makes the same lookup (`route/providerrecord.go`).

The block fingerprints are for that review: a reviewer sees which services of a new
compose are identical to ones already admitted, and a fleet sweep which services are
identical across providers. They replaced a per-service baseline
(`brokercompose.json`) that compared every provider's services against a deployment
recorded in this repository; the registry records a whole compose per provider instead,
reviewed once, so nothing here has to be released when a provider is admitted.

**Which KMS holds the keys** is not in the compose, so the registry record says nothing
about it: the same compose on another KMS has the same hash. The guest logs the KMS's root
public key in RTMR3, and the run prints it (`kms root key`). `-expect-kms-root` makes it a
check: a KMS known by name (`phala`, Phala Cloud's KMS of that slug;
`evidence/kmsroot.go`) or the root public key itself, in hex. Any other KMS fails the run,
and so does a provider whose log does not say.

**Before acknowledging a new broker.** A new broker registers its signer on chain itself,
which clears the acknowledgement, and the gateway seals nothing to it until it is
acknowledged again. That is the moment to check it, and `-pre-ack` is for that run: a
missing acknowledgement is printed and not counted, and every other check stands.

```sh
pcverify -provider 0x… -registry staging -expect-kms-root phala -strict -pre-ack   # PASS (PRE-ACK), exit 0: acknowledge it
pcverify -provider 0x… -registry staging -expect-kms-root phala -strict            # then, once acknowledged: PASS, exit 0
```

`-strict` matters in both: without it a compose with no record is only an incomplete run
(exit 3).

0G's broker builds are **judged by their signed provenance at run time**
(`provenance`): the build a provider runs now (below), and the build the controller
exception names. pcverify — and the gateway and the sidecar, for the build a provider runs
now — fetches the Sigstore bundle attached to the digest
in the registry and accepts the build only when its SLSA provenance verifies against
Sigstore's trust root and was signed by the broker repository's release workflow
(`build.yml`) on a release tag, on a GitHub-hosted runner, at or above v0.5.4 — the first
release carrying the controller's container-creation limits (#759) and the change that
lets broker-ingress drop `dstack.sock` (#763). No list is edited when the broker ships.
v0.5.1 and v0.5.2 are signed by the same workflow and refused by the version floor;
manual branch builds (`docker-publish.yml`) are refused by the workflow check. When the
image registry cannot be read, the build is reported as not checked and the run exits 3,
never 0.

Sigstore's trust root is fetched each run over TUF (`tuf-repo-cdn.sigstore.dev`, as
cosign does), so a Sigstore key rotation needs no pcverify release either. If TUF cannot
be reached, pcverify falls back to a snapshot embedded in the binary; a bundle that does
not verify against that snapshot is reported as not checked (exit 3) rather than refused,
since it may be signed under a newer key. What the broker repository must keep doing for
its releases to verify is written down in 0gfoundation/0g-serving-broker#765, and
`.github/workflows/broker-release.yml` checks the broker's newest release this way every
day and files an issue when it stops verifying.

pcverify is its own Go module (`cmd/pcverify/go.mod`), so that Sigstore's verifier and
the dependency versions it requires never enter the gateway's build. Build it from that
directory: `cd client/cmd/pcverify && go build .`

**Admission does not silence the review.** It reports on every run whatever it finds,
whether the registry admits the compose or not. The one finding the review relaxes
is `0g-controller`'s `docker.sock`, reported as *justify* rather than *blocking* when the
controller runs a verified release as the `0g-controller` program, using only the service
keys, environment variables and healthcheck every controller on the fleet uses, with
nothing interpolated in its own service, no host path beyond the two sockets, only
declared local volumes, and `ZG_CONTROLLER_ENGINES` absent — the conditions under which
#759 limits what it does with the socket. On any other build it stays blocking and says
which condition failed (`evidence/compose/composecontroller.go`). What it does NOT bound: the
repository image swaps pull from is `controller.imageRepo` in the controller's config
file, which the provider supplies and can rewrite at runtime, so what broker and event
run after boot is bounded by the RTMR3 replay below, not by the review.

**What runs now, not only what booted.** The controller records every image swap and
config change in RTMR3 before making it. `pcverify -provider` replays the event log from
the provider's `/v1/quote` reply into the verified quote's RTMR3. A log that does not
replay fails the run. It then reads the controller's records as the broker repository
specifies them (`doc/rtmr3-records.md`). This is an independent implementation in
`evidence/rtmr3.go`, tested against the broker's own vector and two live replies, not an
import of the broker's code. The last `zg-image-update` names the build broker and event
run now. That build must be an accepted release by the same provenance policy, for every
provider whether its compose is admitted or not, and its signer and enc_pub must equal
the quote's report_data. A `zg-engine-set` record fails the run. Several things leave the
run incomplete (exit 3): a reply without an event log, a record name this reader does not
know, an upstream set the controller marked `invalidated`, an aborted instance change,
and a release check that could not run. The upstream set (where plaintext may go, inside
or outside the CVM) and the config hash are printed, not judged. The records are only as
trustworthy as the confinement of `dstack.sock`, which only a reviewed compose — one the
registry admits — establishes, and the report says so when there is none. On 2026-10-16 this check found
cn-19, cn-20 and cn-41 running manual branch builds swapped in after boot, behind
manifests pinning v0.5.2, v0.5.1 and a branch build.

The **top-level sections** — `volumes`, `networks`, and anything else besides `services`
and `x-` extensions — are fingerprinted the same way. A service block names a volume; the
declaration says what it is, and changing only the declaration (to an `nfs` driver,
`external: true`, another device) moves the data behind the name while every service
block stays identical — so a reviewer compares these too.

The gateway mode matters for the third form above, which adds one attested trust
party: it verifies the dstack-ingress cert-binding quote, confirms the certificate
the domain **actually serves** is the one that quote committed to, and — given the
CVM's `app-compose.json` — establishes which configuration booted and whether its
compose text is the manifest you published (`evidence/`):

```sh
pcverify -gateway <domain>   # the whole chain, incl. which release is live
```

`compose_hash` comes from the verified quote's `mr_config_id`; the platform base
domain is derived from the served domain's CNAME chain and the `app_id` from the
quote, so the app-compose is located without anything being typed in — and its bytes
can come from anywhere (`-app-compose <file>`), because the hash anchors them. The
compose text is then matched against the newest 5 published releases by default
(`-releases N`, `0` to disable); `-expect-compose-file` pins one manifest instead.

Both modes exit non-zero on a failed check, so either works as a deploy gate, and both
separate "failed" (1) from "did not run" (3) so a skipped check cannot read as a full
pass. `-strict` makes every check mandatory and turns the latter into the former. In
provider mode a 3 means one of four things — hop 3's allowlist held no entry, the
provider published no app-compose, no deployment is recorded for the provider, or
`-no-quote` skipped hops 2–4 by request — and the verdict line names every one that
applies. The third applies to most of the fleet as shipped, so `-strict` fails every
provider nobody has recorded. See
[`docs/design/cloud-gateway.md`](../docs/design/cloud-gateway.md) §10 for what the
result does and does not cover.

A deployed gateway also *describes itself* at `GET /v1/gateway/identity` — the same
`app_id`, `compose_hash`, OS image, container list and matching release, assembled
server-side so a browser panel can display them (`cmd/gateway/identity.go`). That
endpoint is **not** a substitute for this tool and does not try to be: it verifies
nothing, signs nothing, and exists only so there is something to show. `pcverify`
rederives every one of those values independently — and does the endpoint binding, the
one step no web page can perform. If the two disagree, `pcverify` is right.

The provider side is a different kind of claim, and has its own route: `GET
/v1/providers/{address}/identity` reports what the gateway **verified** about a
provider — the DCAP verdict on that provider's quote, the on-chain signer
comparison, the boot-chain verdict against the audited allowlist (hop 3), its `compose_hash`
(`cmd/gateway/provideridentity.go`, `route/provideridentity.go`). Those checks really
happened, on a third party, before any seal; what the endpoint cannot do is make them
*yours*. It answers only for providers it has checked itself — the ones it has sealed
to, plus every provider the `-warm` sweep covers, which is what lets a panel describe
the catalog before the first prompt — never fetches a quote for an address on demand,
and returns no quote bytes: anyone re-verifying should fetch that provider's
`/v1/quote` direct, which is what the response's `verify` string names.

`-allow-untrusted-cert` (gateway mode) is for a hostname on the ACME staging CA. Every
check runs either way — the evidence fetch does not verify PKI, since it rides the same
connection whose certificate is being compared — so what the flag decides is whether the
reported chain-trust failure blocks the verdict. It relaxes no attestation check, but
chain trust is what ties the connection to the domain you named: waive it and an
interceptor running its own attested CVM passes everything else. Smoke-test your own
deployment with it; never audit someone else's.

`-pccs-url` applies to whichever mode verifies a quote, pointing DCAP collateral
fetches at a PCCS mirror (e.g. `https://pccs.phala.network`) instead of Intel PCS.
It defaults to Intel PCS — the authority — rather than to a mirror, since a mirror
can serve older-but-still-valid CRL / TCB Info. Pass it when Intel PCS rate-limits
a repeated or CI run, or to match the deployment's own collateral source.

## Related repositories & products

This repo (**`0g-pc-e2ee`**) holds two Go modules:

| Module (this repo) | Role |
|------|------|
| `protocol` | shared wire format + verification/sealing crypto — the E2EE contract |
| `client` (this) | client core + its forms: sidecar, in-process SDK, and the 0G-operated gateway |

External:

| Repo/Product | Role |
|------|------|
| `0g-serving-broker` | provider-side broker (server) |
| `Private Computer` | L7 aggregating router (product: Private Computer) |

### TeeTLS supply lines

For the Gateway's opt-in encrypted inference paths, see [TeeTLS line policy](route/TEETLS.md).

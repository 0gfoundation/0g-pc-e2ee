# Trust chain — how each hop is trusted

A single end-to-end picture of the 0G Private Computer E2EE path and **where the
trust of every hop bottoms out**. The normative details are spread across
[`../../protocol/SPEC.md`](../../protocol/SPEC.md) (§4.4 pre-seal checks, §5.2 AAD
integrity, §8 response signature) and [`router-e2e.md`](./router-e2e.md) (trust
boundary, limitations); this doc assembles them into one chain so a reviewer can
see there are no gaps — and where the gaps still are.

> Status: every link below is **implemented**; what differs is how far each one is
> actually carried in the deployed gateway. Four are worth a note, and the notes are not
> the same kind:
>
> - **hop 3** (the *code root*) — enforce is **on**: an unapproved OS image is refused,
>   not warned about. What approves one is the 0G Private Computer registry's
>   `PROVIDER_OS_IMAGE` record where the environment has a registry deployed (staging),
>   and the populated allowlist built into the gateway
>   (`client/evidence/brokerimages.json`, one entry per audited OS image) where it has
>   none (mainnet, until its registry is deployed). Its OS half is closed. The
>   container half below it is adjudicated by the 0G Private Computer registry — a
>   `PROVIDER_COMPOSE` record admits one compose hash for one provider after a human
>   review — in `pcverify -provider` and in the gateway's sealing path, together with the
>   build a provider runs NOW (its RTMR3 runtime records) (`provider_record`,
>   `runtime_release`). The two are a gate under `-provider-enforce`, which is on in
>   staging and **off** in mainnet, where no registry is deployed yet.
> - **hop 5** — wired, observed, and enforce is **on**: a provider the registry does not
>   vouch for is skipped, not warned about.
> - **hop 11** — enforced, but only because `-verify-responses` is on; it is off by default.
> - **hop 12** — replay is defeated client-side only; a server-side freshness field is TODO.
>
> Everything else is enforced. [Implementation status](#implementation-status) has the
> per-link detail; the enforced-versus-observed split under its table is what determines
> what a request actually guarantees.

## The three trust roots

The whole chain hangs off three anchors. Every hop's trust traces back to one of
them — nothing is trusted "because the router said so."

| Root | What it is | What it anchors |
|------|-----------|-----------------|
| **Hardware root** | Intel TDX quote signature chain up to the Intel root | "this code really runs in a genuine TEE" |
| **Code root** | measurement allowlist | "the enclave runs the exact code I audited, not code the router swapped in" |
| **On-chain root** | on-chain `teeSignerAddress` | "this enclave is a publicly-registered, known identity — not a look-alike" |

**The router is explicitly _untrusted_.** It transports quotes, reads cleartext
routing fields, and forwards the sealed body opaquely. Every claim it makes is
either independently verified by the client against a root above, or bound by a
signature/AEAD it cannot forge.

```mermaid
flowchart TB
    subgraph ROOTS["Trust anchors"]
        HW["Hardware root: Intel TDX quote chain"]
        CODE["Code root: measurement allowlist"]
        CHAIN["On-chain root: teeSignerAddress"]
    end

    HW -->|"proves genuine TEE"| V["client pre-seal verification (SPEC 4.4, fail-closed)"]
    CODE -->|"proves audited code"| V
    CHAIN -->|"proves known identity"| V

    V -->|"all pass: enc_pub is trusted"| SEAL["HPKE seal (confidentiality) + AAD binding (integrity)"]
    CHAIN -->|"verify only accepts on-chain addr"| SIG["response signature verify (SPEC 8, fail-closed)"]

    SEAL --> TRUST["end-to-end trust established"]
    SIG --> TRUST
```

## End-to-end sequence

```mermaid
sequenceDiagram
    autonumber
    participant App as App/Browser
    participant C as Client Core
    participant R as Router(untrusted)
    participant E as Provider Enclave
    participant M as Upstream model

    Note over R: only relays, reads cleartext, cannot read prompt or alter signed content

    Note over App,E: Control plane — discovery + authentication
    App->>C: request (cleartext prompt)
    C->>R: ask for candidates (model + constraints, no body)
    R-->>C: ordered candidates, each with quote + on-chain teeSignerAddress
    C->>C: 1 verify TDX quote (hardware root)
    C->>C: 2 measurement in allowlist (code root)
    C->>C: 3 decode report_data -> enc_pub and signer_addr
    C->>C: 4 signer_addr equals on-chain address (on-chain root)
    Note right of C: any step fails -> skip candidate, never seal (fail-closed)

    Note over C,E: Data plane — request
    C->>C: HPKE-seal messages and tools to enc_pub, cleartext into AAD, carry client_eph_pub and pin
    C->>R: send envelope (JSON)
    R->>R: read cleartext (model etc), authenticate itself, honor pin
    R->>E: forward opaquely
    E->>E: select key_id, recompute AAD, HPKE-Open (decrypt in TEE, tamper is fail-closed)
    E->>M: cleartext request (inside TEE only)
    M-->>E: completion

    Note over C,E: Data plane — response
    E->>E: fresh HPKE-seal choices to client_eph_pub, usage etc into AAD and covered by signature
    E->>E: ECDSA-secp256k1 sign = SHA256(req aad,ct) + SHA256(resp aad,ct)
    E->>R: sealed response (+ chatKey header naming the cached signature)
    R->>R: read usage for billing (cannot alter, covered by signature)
    R->>C: forward
    C->>E: GET /v1/proxy/signature/{chatKey} — DIRECT, the router does not proxy this route
    E-->>C: ChatSignature
    C->>C: open frames (in order, final required) then verify signature: ecrecover accepts on-chain addr only
    C->>App: cleartext response
```

## Trust per hop

| # | Hop | Threat | How trust is established | Root |
|---|-----|--------|--------------------------|------|
| 1 | Router returns candidates | Router forges/swaps a quote | Router is **not trusted**; it only relays. A forgery is caught at hop 2. | — (explicitly untrusted) |
| 2 | Verify quote authenticity | Fake TEE / software impersonating one | Quote signature chain verifies to the Intel root | Hardware |
| 3 | Boot-chain check | Routed to a genuine TEE running **malicious** code | The quote's boot chain (MRTD + RTMR1 + RTMR2) must be in the audited allowlist | Code |
| 4 | Extract & bind `enc_pub` | MITM injects its own recipient key | `enc_pub` is read from the **verified quote's** `report_data`, no side channel | Hardware |
| 5 | On-chain identity check | An unknown/substituted enclave | `signer_addr` must equal on-chain `teeSignerAddress` (router cannot forge chain state) | On-chain |
| 6 | Request confidentiality | Router reads the prompt | HPKE seal to `enc_pub`; only the enclave's private key (derived in-TEE, never exported) can open | Hardware |
| 7 | Request integrity | Router downgrades `model`, inflates `max_tokens`, flips `sealed_fields`, swaps `client_eph_pub` | Every cleartext + `_e2ee` field is bound as AAD; any bound byte changed → `Open` fail-closed | AEAD |
| 8 | Enclave opens | Tampered input slips through | In-TEE checks: `keys == sealed_fields`, no collision, `signer_addr` matches | Hardware |
| 9 | Response confidentiality | Router reads the completion | Fresh HPKE seal to `client_eph_pub` | Client ephemeral key |
| 10 | Response integrity / billing | Router lies about `usage` | `usage` etc. are in the AAD **and covered by the signature**; router can read and bill but not alter | On-chain (via signature) |
| 11 | Response authenticity | Impersonating the enclave | `ecrecover` address is accepted **only if** it equals on-chain `teeSignerAddress`, never the self-reported `signing_address` | On-chain |
| 12 | Replay | Replaying an old signed proof | Per-request nonce in a sealed field; its hash is signed, so a stale proof fails the content-binding check | Client-side (server freshness still TODO) |

## Why the on-chain root exists

The quote alone proves *"a genuine TEE running audited code"* (hardware + code
roots) but says **nothing about whose enclave it is**. A malicious router can
stand up **its own** genuine TDX enclave running the exact same audited code: it
produces a perfectly valid quote, with a valid measurement, binding **its own**
`enc_pub` and `signer_addr`. Without an external identity anchor the client would
seal the prompt straight to the attacker's enclave — confidentiality holds
against the router's L7 process, but the plaintext went to the wrong operator.

The measurement answers *"is the code right?"*; the on-chain root answers *"is it
the right enclave?"* — two different questions. The chain supplies a
**router-unforgeable, globally-consistent registry** of which `teeSignerAddress`
is a legitimate provider:

- **Unforgeable**: the provider registers its address on-chain (the broker's
  `SyncQuote` path). The router only *relays* quotes — it cannot forge a chain
  record binding an address it controls to the provider identity the client
  expects.
- **Consistent view**: chain state is consensus-backed and public — the router
  cannot show the client a binding different from the one everyone else sees.
- **Narrow trust surface**: the on-chain root holds **no keys and sees no
  prompts**. The client trusts it only as a correct, tamper-evident
  `identity → address` lookup — a far weaker assumption than trusting the router.

It is anchored at two points (see [Implementation status](#implementation-status)
for the current wiring state): **hop 5** (seal the prompt only to a registered
provider) and **hop 11** (accept a response signature only from that provider's
registered address).

**In one line:** the hardware and code roots let you trust *an* enclave; the
on-chain root lets you trust *that* enclave — defeating the "real TEE, real code,
wrong operator" impersonation that an untrusted router is best positioned to
mount.

### What hop 5 concludes, and what it does not

Hop 5 compares two independently-cached readings — the quote-bound signer and the
chain's acknowledged `teeSignerAddress` — so a negative can be about either the
provider or the *readings*. Two rules follow, both enforced in `client/route`:

- **A failed lookup is not a verdict, and not a pass.** Under `-onchain-enforce` an
  unreadable chain fails the candidate, so enforce means the chain was actually
  read; but it is counted as its own class, never as a `mismatch`, so a problem with
  our own RPC never reads as an accusation against a provider. There is deliberately
  no switch to proceed ungrounded: a check an adversary can turn off by degrading
  one RPC endpoint is not one anything may call proven.
- **Cached evidence may confirm, never condemn.** A cached reading that agrees with
  the quote is accepted; one that disagrees is re-read live before any rejection,
  on either side of the comparison. The reason is the rotation window in
  [What is *not* in the trust chain](#what-is-not-in-the-trust-chain), not
  fastidiousness.

One reading refuses a provider that passes the comparison, in warn mode as well: a
`Service.verifiability` of `SPML`, or of `standard`. An SPML provider's answers are checked by sampled
audit, not by where they were computed. Its broker is an enclave with a good quote and an
acknowledged signer, so hops 3–5 all hold, but the GPU behind it is outside the TEE, and a
prompt sealed to the broker is opened there. The quote covers the broker alone and cannot
say so; the chain does. A `standard` provider only forwards to somebody else's API, and
claims no TEE at all. Nothing is sealed to either (`gpu_outside_tee`), and
`GET /v1/providers/{address}/identity` reports nothing about them.

None of these hops cover a request the gateway does not seal: the router picks its
provider and reads its prompt. The gateway can still keep such a request off a TEE
provider that does not pass (`client/route/cleartext.go`), by naming it to the router;
that binds an honest router and proves nothing about a dishonest one.

The consequence for the layers above: under enforce, grounding cannot silently
lapse, so a panel labelling the provider address *proven* can say so from the mode
alone rather than carrying a per-request grounding flag.

Operating it — the metrics to watch before enabling enforce, and the caches and
backoffs that keep the strict default affordable — is in
[`deploy/phala/README.md`](../../deploy/phala/README.md) and
[`deploy/grafana/README.md`](../../deploy/grafana/README.md).

## What is *not* in the trust chain

Honest gaps — half the value of this diagram is marking them (see
[`router-e2e.md` Limitations](./router-e2e.md#limitations)):

- **A signer rotation cannot be expressed atomically.** The registry holds exactly
  one `teeSignerAddress` and one `teeSignerAcknowledged` flag per provider, so it
  cannot say "old and new are both valid for the next few minutes". A broker upgrade
  rotates `enc_pub` and `signer_addr` together (both out of one `report_data`, so
  they never split), which means that during any rollout the chain and the quote
  name different signers for a while — in whichever order the operator does it. The
  resolver narrows the window by re-reading live rather than ruling on a cached
  reading, but it cannot close it: what remains is a deployment-ordering concern,
  and the runbook is in [`deploy/phala/README.md`](../../deploy/phala/README.md).

- **Metadata leaks to the router**: `model`, timing and packet sizes remain
  visible — and token usage **exactly**, not approximately: [`SPEC.md` §7](../../protocol/SPEC.md#7-sealed-response-envelope-v1)
  leaves `usage` cleartext so the router can bill on it. Sizes are exact for the
  same kind of reason: ChaCha20-Poly1305 adds a 16-byte tag and no padding, so a
  ciphertext's length is its plaintext's length plus a constant. On a stream,
  per-frame timing is visible too. What the router cannot do is *alter* any of
  it — `usage` is in the AAD and covered by the §8 signature, so it reads and
  bills but cannot forge (hop 10).
- **Verifiable relay, not verifiable computation**: the chain proves the enclave
  produced this exact response to this exact request; it does **not** prove the
  upstream model (`M`) behaved. The segment past hop 12 into `M` is outside the
  chain.
- **Cloud-gateway mode adds one attested trust party**: plaintext lands in 0G's
  TEE rather than the user's machine, so the gateway itself must be attested —
  otherwise it degrades to today's plaintext L7 router. That attestation is a
  separate artifact from this chain and is checked separately
  (`pcverify -gateway`, below), including code identity: the OS-image allowlist that
  grounds it is populated for the deployed image, so that link is closed for the images
  listed, and an unlisted one fails rather than being skipped.
- **Replay**: defeated client-side by a per-request nonce; a server-side
  freshness field in the signed proof is still TODO.

## Implementation status

The chain is fully *specified* and wired, including the on-chain identity grounding
(hop 5). Read the Status note above for how far the deployment carries each link, which
the table below does not say — it says what exists in the code. Hops 3 and 5 now have
both: the mechanism, and the switch turned on.

| Link | Status | Where |
|------|--------|-------|
| Hop 2 — TDX quote signature-chain verification | **Implemented.** A real go-tdx-guest DCAP verifier (quote chain → Intel root + QE identity + TCB status) fills the `WithQuoteParser` seam, wired into the sidecar, gateway, and route resolver. The seam stays in `protocol/attest` by design (keeps `protocol` lean/portable); the heavy verifier lives in the client. | `client/dcap/tdxverify.go`, `client/cmd/{sidecar,gateway}/main.go`, #29 / #31 |
| Hop 3 — boot-chain allowlist | **Implemented, enforced; the registry decides where deployed.** Where the environment has a 0G Private Computer registry deployed (staging), a `PROVIDER_OS_IMAGE` record in force approves an image, and the list below is compared in warn mode and reported only (`client/route/provideros.go`). Elsewhere (mainnet): `Verifier.Verify` compares the quote's `BootChain` (MRTD + RTMR1 + RTMR2) against `BootChainPolicy` in enforce/warn modes (`-attest-enforce`). The expected values are **published as an embedded file in this repository** — `client/evidence/brokerimages.json`, one entry per audited OS image, beside the gateway's own `osimages.json` — which answers what used to be the open half of this hop. Each entry records the release it was computed from with `dstack-mr` and confirmed against a live quote; an entry that cannot say that is refused in review. `-attest-enforce` is **on** in deployment, so an unlisted image is refused before anything is sealed to it; the allowlist ships with the gateway build, which makes a provider's guest-OS upgrade something to sequence against a gateway release. | `attest/verify.go`, `attest/measurement.go`, `client/evidence/brokerimage.go`, #31 |
| Hop 4 — `report_data` → `enc_pub`/`signer_addr` | **Implemented.** `ParseReportData` (SPEC §4.2 layout). | `attest/reportdata.go` |
| Hop 5 — `signer_addr == on-chain teeSignerAddress` | **Implemented (warn/enforce), enforced in deployment.** `-onchain-enforce` is **on**, spelled out as a literal in the deployed compose so `app_id` commits to the verdict mode. The route resolver cross-checks the DCAP-quote-bound signer against the provider's *acknowledged* `teeSignerAddress` read from the on-chain InferenceServing registry (`getService`), keyed on the provider's on-chain account — a mapping the untrusted router cannot forge. This is what catches a *genuine* enclave running audited code but operated by an unregistered party ([Why the on-chain root exists](#why-the-on-chain-root-exists)). Enforce skips a missing/unacknowledged/mismatched candidate; warn observes only. A failed *lookup* is fail-closed too, with no opt-out — so enforce means the chain was actually read — but is counted as its own class rather than as a provider accusation; and a negative is never returned on stale or cached evidence without a live re-read ([What hop 5 concludes, and what it does not](#what-hop-5-concludes-and-what-it-does-not)). Reads the chain over a client-trusted RPC (`-onchain`, `-chain-rpc-url`), not the router. | `client/chain/registry.go`, `client/route` `WithOnChainVerification`, #18 |
| Hops 6–9 — HPKE seal/open, AAD binding | **Implemented.** | `crypto/`, `wire/` |
| Hop 11 — signature verify against signer | **Implemented (opt-in, `-verify-responses`).** The client recomputes the §8 ciphertext binding over the on-wire `aad‖ciphertext` it received (non-stream, and streamed via an ordered per-frame aggregate), recovers the EIP-191 signer, and accepts only if it equals `provider.SignerAddr` — the quote-bound signer, itself grounded on-chain when `-onchain` is on (hop 5) — never the self-reported `signing_address`. The signature is fetched **directly from the provider's broker endpoint** (the router does not proxy `/v1/proxy/signature`). Fail-closed; off by default. The versioned signed-text/binding contract is shared with the broker in `protocol/proof` (no drift). | `protocol/proof`, `client/sig`, `client/core` (verify.go), `client/route` (sigfetch.go) |

Every link in the table above is now **enforced** as well as wired — a distinction this
section existed to draw while hop 5 was still only observed. (Hop 12 is not in the table:
replay is defeated client-side only, and that gap is unchanged.)

- **Enforced** — hop 2 (quote authenticity, with `-attest`), hop 3 (the boot-chain
  allowlist, with `-attest-enforce`), hop 4 (`report_data` → `enc_pub`), hop 5 (the
  on-chain signer, with `-onchain-enforce`), hops 6–9 (seal/open and AAD binding), and
  hop 11 (the §8 response signature, with `-verify-responses`; fail-closed by
  construction). A candidate or a response that fails any of these is refused.

Hop 5 was the last of these to flip, and it moved from "warn only" to enforced once warn
mode had supplied the baseline that says the flip is free: `mismatch` and `lookup_failed`
sitting at zero mean every outcome observed was one enforce would also have allowed.
Softening it again means editing the deployed compose and redeploying, which is what
`app_id` committing to the verdict mode buys — a verifier can tell an enforcing gateway
from a warning one.

What the switch costs in practice is not a risk of false accusations — a negative is
never returned on stale or cached evidence without a live re-read — but a routine
availability nick: a provider re-registering its signer drops out of the fleet for the
gap between its enclave coming up and the registry re-acknowledging it. That makes a
spare candidate an operational requirement, the same shape hop 3's allowlist gave the
fleet (`deploy/phala/README.md`, "Notes").

The code root's OS half is therefore closed in the deployment as well as in the code: a
provider whose MRTD/RTMR1/RTMR2 is not an entry the gateway build carries is refused
before anything is sealed to it, rather than sealed to and logged. That makes the
allowlist an operational dependency of the fleet — a provider moving to a guest-OS
release with no entry is refused until an entry is computed and shipped in a new gateway
build, which is a migration to sequence rather than a gap in the mechanism (see
`deploy/phala/README.md`, "When a PROVIDER upgrades its broker"). And with hop 5 enforced
beside it, the deployment no longer merely seals to "an attested enclave" but to "the
**expected** attested enclave" — the audited image *and* the registered operator.

The code root's OTHER half — hop 3 pins the guest OS and says nothing about the
containers inside it — is now **adjudicated by the registry**: the compose hash the
verified quote binds is looked up as a `PROVIDER_COMPOSE` record for the provider's
address; a record in force admits it, a record revoked, compromised, retired or still in
its timelock refuses it, and a compose with no record is reported as not admitted (see
below). What runs AFTER boot is read too: the RTMR3 event
log is replayed into the verified quote, and the build the controller last swapped to
must be an accepted release whose keys are the quote's (`evidence/rtmr3.go`). The gateway
and the sidecar make that runtime judgement too, on every quote they verify, and report it
as `runtime_release`, and look the compose up in the registry and report it as
`provider_record` (`route/runtimerelease.go`, `route/providerrecord.go`), and
`-provider-enforce` makes the two a gate together (`route/enforce.go`). It is on in
staging. What is not done is turning it on in mainnet, whose registry is not deployed yet,
and judging the upstream set the records carry, for which there are no rules.

Hop 3 is no longer blocked on either of the two things that used to hold it — the shape
of an allowlist entry, and having no published source for its values. Its allowlist takes one entry per OS image
(`attest.BootChain`), computable from a published release before any deployment exists,
and the values are published as `client/evidence/brokerimages.json` — embedded, so a
verifier needs no configuration and cannot be pointed at a friendlier list by accident.
Publishing them on-chain beside the provider registry, or as broker release assets,
remains possible later; embedding them beside the gateway's own allowlist was the
smaller step and the same trust argument. The deployment decision that used to wait on
the fleet is taken: enforce is on, so an unlisted image is refused, and keeping the
fleet on listed images is now a standing operational requirement rather than a
precondition for flipping a switch.

The "on-chain" option is now taken where it can be. Where the environment has a 0G
Private Computer registry deployed, a provider's OS image is approved by a
`PROVIDER_OS_IMAGE` record (kind 3; its digest is SHA-256 of the same three registers),
and that record — not the embedded list — decides hop 3, in the gateway
(`client/route/provideros.go`) and in `pcverify -provider -registry <environment>`. The
record gives the decision what the embedded list lacked: it is public, it has a history,
and it can be retired, revoked or marked compromised without a gateway release. Staging
runs that way; mainnet keeps the embedded list until its registry is deployed, after
which the list can be deleted.

> **Why the allowlist stayed empty, and what changed.** It used to compare the full
> `Measurement` — all five registers, including **RTMR3**. In dstack, RTMR3 is where
> per-app *and per-instance* runtime events land, including `instance_id`, derived from
> a random seed at first boot (`Sha256(seed ‖ app_id)`). So RTMR3 differs between two
> replicas of the *same* deployment, and a full-equality entry pinned **one instance**,
> not one audited version: an allowlist of that shape needed a new entry per CVM rather
> than per upgrade, and could never be published ahead of a deployment. It was
> unfillable, not merely unfilled.
>
> `Verifier` now uses the same split the gateway already made (`attest.BootChain` +
> `BootChainPolicy`): pin **MRTD + RTMR1 + RTMR2** for the OS image, and leave the
> application to its compose hash. Two questions with two lifetimes, so two mechanisms.
> **RTMR0 is excluded too**, because it records the VM shape (vCPU count, memory,
> ACPI/device layout), which this check does not need to establish — the code performing
> the boot-time binding check lives in the firmware, kernel and rootfs, which the three
> registers above measure. Including it would have cost an entry per (image, VM shape)
> pair for no gain.
>
> So the allowlist is **one entry per image**, computed with `dstack-mr` from the
> published release and confirmed against a live quote — never copied off a running
> machine. (An image has to be listed *before* it can be deployed on, so an entry may
> be added ahead of the quote that confirms it; the entry records that.) `attest.Policy` remains only as a deprecated type, documenting why the
> obvious shape does not work.
>
> The other half — pinning the *application* rather than the OS — is **read but not
> yet adjudicated**. The `quoteParser` seam does not return `mr_config_id`, so the
> compose hash is recovered by structurally re-parsing the same bytes the verifier
> authenticated, admitted only when that parse's measurement equals the verified one
> (`route.composeHashOf`, and the same shape in `pcverify`). With it, the provider's
> `app-compose` is checked against the hash the quote binds, and what it authenticates
> is reported: the container list on the identity endpoint, and in `pcverify -provider`
> a structural review of the manifest as well. The review deliberately gates nothing (see
> `client/evidence/compose/composereview.go`) — its rules are heuristics about a manifest we do
> not write, and the adjudicating check has to be exact: the compose hash against a
> registry record, which the review exists to help a human decide to write.
>
> That check is the 0G Private Computer registry (0g-pc-trust `registry/README.md`). A
> provider's operator proposes its compose in a pull request; a reviewer reads this
> review and `pcverify -provider`'s output, and merging writes a `PROVIDER_COMPOSE` record
> keyed by (compose hash, provider address). `pcverify -provider` and the gateway look the
> verified quote's compose hash up under the provider's address: in force admits it; a
> record revoked, marked compromised, retired or still in its timelock refuses it; no
> record is a third state — not admitted, exit 3 in pcverify and `no_baseline` in the
> gateway — because a compose nobody reviewed is unverified, not refuted. Nothing the
> provider wrote is parsed to decide it, only the hash its quote binds. It replaced a
> per-service baseline (`brokercompose.json`) shipped inside the verifier, which compared
> each provider's services against a deployment recorded in this repository and let the
> broker image move between releases without a new record; the registry records a whole
> compose instead, so a broker upgrade is a new record, and admitting a provider needs no
> release of this repository.
>
> Broker builds are judged at run time by their signed provenance: the Sigstore bundle
> attached in the image registry must carry SLSA provenance signed by the broker
> repository's release workflow on a release tag at or above v0.5.4. Two broker builds
> running on mainnet were manual branch builds from `docker-publish.yml`, validly signed
> but not releases; v0.5.1 and v0.5.2 are signed releases refused by the version floor, as
> predating the controller and ingress fixes v0.5.4 carries. Sigstore's own trust root is
> fetched each run over TUF, with an embedded snapshot as the fallback; against the
> snapshot, a bundle that does not verify is reported as not checked rather than refused.
> A daily workflow verifies the broker's newest release the same way, so drift on either
> side is seen before a provider check reports it.
>
> Admission does not silence the review: it reports what it finds on every run. Its one
> exception is 0g-controller's `docker.sock`, every provider's, which the broker team
> accounts for as #759 — the controller may create no container unless
> `ZG_CONTROLLER_ENGINES=on`, and swaps an image only as repo@digest after recording the
> swap in RTMR3. The review reports it as justify rather than blocking only on a verified
> release, run as the controller program, with nothing beyond the keys, variables and
> healthcheck the fleet's controllers use, nothing interpolated in its service, no extra
> host paths and the engine flag absent; anywhere else it stays blocking and names the
> condition that failed. Those limits are the controller's code, which a manifest review
> cannot see, so the finding stays — relaxed, not removed. And "repo@digest" is a
> repository the provider names: `controller.imageRepo` comes from the controller's
> config file, which the provider supplies and can rewrite, so only an RTMR3 replay
> against the release policy bounds what broker and event run after boot. pcverify runs
> that replay: the event log must replay to the verified quote's RTMR3, the last
> `zg-image-update` must name an accepted release, and its signer and enc_pub must be
> report_data's.
>
> The record check is in the SEALING path, with the runtime check beside it: the gateway
> and the sidecar look every verified provider's compose up in the registry
> (`provider_record`, read in the background and cached per (provider, compose hash), so
> no request waits on the chain) and judge the build the controller swapped in since
> (`runtime_release`) — the compose describes what BOOTED, and on v0.5.4 the controller
> may swap images and change the upstream set at runtime, recorded only in RTMR3. The two
> are only enforceable together — the runtime check says nothing about a provider that
> never swapped, which only the record judges — so `-provider-enforce` is one switch for
> both, fail-closed like `-onchain-enforce` and requiring it (it binds the router-supplied
> address the record is keyed by). The registry the gateway reads follows its domain
> (`-provider-registry`), so a host cannot point a CVM at another environment's registry
> without it serving that environment's domain. It is off, because enforcing today would
> refuse every provider: none is admitted yet. The upstream set still has no rules to
> judge it by.
>
> For the review, `client/evidence/compose/composeblock.go` reduces each service to a
> **canonical block** and prints its fingerprint, keeping every difference that changes
> what runs and dropping every one that does not (comments, indentation, quoting,
> flow-versus-block style, key order and short-versus-long syntax, since the manifest is
> loaded with docker compose's own loader, compose-go v2.0.2). It emits two forms per
> service — the whole block, and the block with the image **identity** held out — so a
> reviewer can see that a new compose differs from an admitted one only by the broker
> release. `-blocks` prints the text.
>
> And where the expected values are *published* remains open: on-chain alongside the
> provider registry, or as release assets of the broker repo (which `pcverify` could
> consume with the same machinery `-releases` already uses for the gateway).

**Checking a provider (`client/cmd/pcverify -provider`).** A read-only diagnostic
walks hops 2–5 for one provider in a single command — DCAP-verify its quote
(genuine TDX + measurement + report_data) and cross-check the quote-bound signer
against its acknowledged on-chain `teeSignerAddress`. Use it as the pre-enable gate
before flipping the sidecar/gateway into `-attest` / `-onchain`. The provider's
endpoint is read from the chain (`Service.url`), so only `-provider` is required.
`-no-quote` restricts the run to the on-chain hop. `-pre-ack` leaves a missing
acknowledgement out of the verdict, for checking a new broker before acknowledging it, and
`-expect-kms-root` requires the CVM's keys to come from a given KMS
([`client/README.md`](../../client/README.md#checking-the-trust-chain-yourself)).

It then reads one thing beyond the hops: the provider's `app-compose`, gated on the
`compose_hash` its verified quote binds. Hop 3 pins the OS and stops there, so this is
where "what runs inside that OS" becomes visible — every service with its image
reference, whether that reference is digest-pinned, whether it comes from our namespace
or upstream, and a structural review of the manifest. A manifest that does not match
the hash **fails** the run; a provider that publishes none is an incomplete run (exit
3), not a pass. The review itself is reported and gates nothing, for the reason above.

**Checking the gateway itself (`pcverify -gateway <domain>`).** The chain above
covers the *provider* hop; in cloud-gateway mode there is one more attested party
in front of it, and it is not on this chain — the gateway emits no quote and signs
no responses. Its identity rests on the dstack-ingress cert-binding quote at
`/evidences/` ([`cloud-gateway.md` §6.1](./cloud-gateway.md#61-mechanism)), which
the gateway mode verifies: bundle integrity against its own `sha256sum.txt`, DCAP
verification of `quote.json`, the `report_data` → manifest binding, and — the step
that actually ties the quote to the endpoint you are talking to — the **served**
certificate compared against the bundle's.

It also covers **code identity**, which the provider chain's hop 3 does for the
broker but which the gateway needs separately: the verified quote's `mr_config_id`
carries `compose_hash = SHA-256(app-compose.json)` in the clear. The app-compose bytes
are then located without anything being typed in — the platform base domain from the
served domain's CNAME chain, the `app_id` from the quote itself (`-base-domain`
overrides the former, `-app-compose` supplies the bytes from a file instead) — and the
hash is what makes any source acceptable. The tool authenticates them against
`compose_hash` before reading them, then compares the `docker_compose_file` they embed
against the manifest that was published (`-expect-compose-file`, or by default the
newest published releases).

Underneath that sits the **gateway CVM's own OS image**, which plays the role hop 3
plays for the broker. `mr_config_id` is written by the untrusted host; the compose hash
is truthful only because the guest OS refuses to boot when that register disagrees with
the app-compose actually delivered, so the OS doing that check is part of the chain. The
tool compares the quote's image registers — `MRTD` + `RTMR1` + `RTMR2`, excluding
`RTMR3` (the compose hash already pins the app, more precisely) and `RTMR0` (the VM
shape, which this check does not need) — against an allowlist embedded in the binary
(`client/evidence/osimages.json`). **That allowlist is populated** for the image the
gateway is deployed on: the three values were computed with `dstack-mr` from the
published guest-OS release whose `digest.txt` equals the CVM's `os_image_hash`, and then
confirmed to equal what a live quote reports. (It also carries images queued for a
deployment that has not happened yet — those entries name what is still unconfirmed.) So the step checks rather than reports, and
an image that is not listed FAILS — a new OS image version needs an entry before it is
deployed. Hop 3's broker allowlist is a separate file on the same mechanism
(`client/evidence/brokerimages.json`) and is populated too; it is enforced in the
deployed gateway as well, so what waits on the fleet is the layer below it — the
registry's provider records, which adjudicate in the verifier and are observed, not yet
enforced, in the sealing path.

Two further limits are worth stating: the compose hash is only as strong as the image
pinning inside the compose text — a floating tag keeps it stable while the code changes
— and waiving chain trust (`-allow-untrusted-cert`) drops the link between the
connection and the domain, so an interceptor with its own attested CVM would satisfy
everything else.

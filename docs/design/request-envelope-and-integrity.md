# Request envelope & integrity model — design notes

Scope: the **field-level semantics** of the v1 request envelope and the
**integrity (AAD) model** that binds them. This refines `protocol/SPEC.md` §5–§6
and is a companion to [`router-e2e.md`](./router-e2e.md) (which covers the
*deployment* / trust-boundary and migration story — not repeated here).

> Status: **design notes, pre-launch.** Items marked 🆕 are decisions taken in
> discussion that are **not yet in `SPEC.md` or the code**; everything else
> describes what exists today. `SPEC.md` remains normative once these land.

## Decision log

| # | Decision | Status |
|---|---|---|
| **D0** | Router blind to prompt/completion; seal boundary is client↔provider | ✅ decided (§7 relocation is follow-up work) |
| **D1** | Sealed body is not JCS'd; §8 content hash binds the on-wire bytes (`aad ‖ ciphertext`), not a re-derived canonical form | ✅ **implemented** (SPEC §6–§8; `wire`) — §8 signing itself lives in the broker |
| **D2** | ~~`model` stays bound~~ → **`model` is unbound by default** (`wire.DefaultUnboundFields`): the router may rewrite it (alias resolution / fallback) in transit; trust in the served model comes from the TEE response signature (D4), not the AAD. A deployment can re-bind it via `core.WithUnboundFields`. | ✅ **implemented** (reversed) |
| **D3** | AAD binds all except a declared `unbound_fields` denylist (fail-closed) | ✅ **implemented** (`wire`, SPEC §5.2) |
| **D4** | `unbound_fields` is authenticated; unbound field values are untrusted (trust via signature) | ✅ **implemented** |
| **D5** | Response envelope mirrors D3/D4 | ✅ **implemented** |
| **D6** | Sealing stays a `sealed_fields` allowlist; fail-open on new fields accepted | ✅ decided |
| **H2** | Reserved `_e2ee` key rejected in sealed content | ✅ **implemented** (`wire`) |
| — | `x_0g_trace`: router-injected, `unbound`, **unsigned/untrusted** — billing trust comes from on-chain settlement, not the signature | ✅ resolved (option B) |
| — | Request↔response binding (§8 covers the request hash) | ✅ confirmed present |
| — | Forward secrecy: enc key lives only in the TEE, re-derived per enclave lifecycle → de-facto FS; no static long-lived key | ✅ resolved |
| — | Replay / freshness (server-side timestamp/nonce beyond the client nonce) | 🕗 TODO, not urgent |
| — | Metadata / length leakage (cleartext params + ciphertext length ≈ prompt length) | 📌 accepted limitation |

Follow-up execution (decided, not yet built): relocate the router's
content-touching features off the routing layer (§7); implement the §8 signature
in the broker per D1; resolve `model` aliases at an endpoint (D2).

---

## 0. Background: what the AAD actually protects

Two things are easy to conflate, so state them plainly:

1. **The sealed body's confidentiality & integrity do *not* depend on the AAD.**
   The AEAD auth tag protects the ciphertext unconditionally — even with an empty
   AAD, `messages`/`tools` stay secret and tamper-proof.
2. **Cleartext fields are tamper-evident *only* because they are bound as AAD.**
   A cleartext field that is not in the AAD can be added / changed / removed by
   any intermediary, undetectably.

So "is the AAD necessary?" → only for the cleartext fields whose integrity you
care about. That is the entire lever this document turns.

### Why JCS (canonicalization) is in the path

The AEAD authenticates *exact bytes*, but JSON is not byte-unique (key order,
whitespace, number/string encoding all vary). JCS (RFC 8785) maps a logical JSON
value to one canonical byte string, which is needed because:

- an **untrusted router** may parse and re-serialize the cleartext while routing;
  canonicalization lets a *benign* re-serialization survive while *tampering*
  still fails closed;
- **Go / TS / Rust** implementations must derive identical bytes (see the TS
  browser build in `client/sdk/ts`);
- the **§8 content hash** must match across the parties that compute it.

Reasons 1 and 3 are language-independent, so JCS does not go away just because
only Go ships today.

> **Perf motivation for D1.** Profiling `SealRequest` shows `canonicalJSON`
> dominates at large payloads (~40% CPU, ~65% of allocations at a 1 MiB body;
> ~3.7× / ~16×-alloc headroom if the body's *pre-encryption* canonicalization is
> dropped). The AEAD and the X25519 handshake are comparatively cheap. That cost
> is what D1 targets — without weakening the AAD, which stays over the (small)
> cleartext manifest.

---

## 1. Three categories of request field

| Category | Examples | Router can read? | Router can modify? | Who trusts the value |
|---|---|---|---|---|
| **① Sealed** (encrypted) | `messages`, `tools` | no (only after `Open`) | no — tamper → tag fails | fully trusted |
| **② Cleartext + bound** (default) | `temperature`, `max_tokens`, `stream` | yes (routing / billing) | no — tamper → AAD fails closed | fully trusted |
| **③ Cleartext + unbound** 🆕 (listed in `unbound_fields`) | `model`, `x_0g_trace`, `route_options` | yes | **yes** — freely | **not trusted** — trust must come from elsewhere (the TEE signature), never from the AAD |

`model` is in **③** by default (`wire.DefaultUnboundFields`): the router may both
*read* it to route and *rewrite* it in transit — resolving an alias or picking a
fallback candidate — without breaking `Open`. Because it is unbound it is
**untrusted by the transport crypto**; trust in the model actually served comes
from the TEE response signature (D4), never from the AAD. A deployment that needs
`model` tamper-evident on the wire can bind it by dropping it from the unbound set
(`core.WithUnboundFields`).

Category ③ is the new construct. Its members are, by definition, unauthenticated
by the transport crypto — so nothing security-relevant may depend on them.

---

## 2. The request envelope, field by field

**Caller's original OpenAI request:**

```json
{
  "model": "glm-5.1",
  "temperature": 0.7,
  "max_tokens": 1000,
  "stream": true,
  "messages": [{"role":"user","content":"the confidential prompt"}],
  "tools": [{"type":"function","function":{"name":"calc"}}]
}
```

**On the wire after `SealRequest` (`messages`/`tools` removed and sealed):**

```json
{
  "model": "glm-5.1",
  "temperature": 0.7,
  "max_tokens": 1000,
  "stream": true,
  "_e2ee": {
    "v": 1,
    "kem_id": "0x0020",
    "key_id": "9Qk2…",
    "signer_addr": "0x992e6396157Dc4f22E74F2231235D7DE62696db5",
    "client_eph_pub": "Uj3f…",
    "enc": "b0aZ…",
    "sealed_fields": ["messages","tools"],
    "unbound_fields": ["x_0g_trace"],
    "ciphertext": "k7Xp…"
  }
}
```

### `_e2ee` field dictionary

| Field | Meaning | Notes |
|---|---|---|
| `v` | Envelope version (`1`). Defines the whole byte contract. | Changing its semantics is a **breaking** bump (v2), coordinated across broker+client — even if wire bytes look unchanged. |
| `kem_id` | HPKE KEM id. `0x0020` = DHKEM(X25519, HKDF-SHA256). | Pins the suite on the wire; unknown → reject (anti-downgrade). |
| `key_id` | `base64url(SHA-256(enc_pub)[0:8])`. **Selector** for which recipient key this is sealed to. | Lets the recipient pick the right private key across rotation. Not secret. |
| `signer_addr` | The pinned recipient's on-chain TEE signer address (`0x…`). Client asserts "I sealed to *this* provider/gateway." | Recipient checks `signer_addr == self`; a router cannot silently reroute to another provider. **Bound.** |
| `client_eph_pub` | Client's **ephemeral** X25519 public key; the enclave seals the **response** to it (§7). | Stored at request time, used at response time. **Must be bound** — else a MITM swaps its own key and reads the response. |
| `enc` | HPKE **encapsulated key** (sender's ephemeral KEM output). Recipient derives the shared secret from `enc` + its private key. | **Bound.** |
| `sealed_fields` | **Allowlist** of which fields were encrypted ({`messages`, `tools`, `tool_choice`} plus the fields sealed by default but not yet required — `response_format`, `metadata`, `user`, `prompt_cache_key`, `stop`, `logit_bias` — for chat; per profile, see SPEC §5.1, which also covers narrowing the default to the fields a request actually carries). After `Open`, decrypted keys must equal this set exactly; must include `messages`. | **Bound** — prevents lying about what was sealed. Fail-open on unknown fields is accepted (D6). |
| `unbound_fields` 🆕 | **Denylist** of cleartext fields intermediaries may add/modify/remove; these are **excluded from the AAD**. Everything else (except `ciphertext`) is bound by default. | The **list itself is bound** (it lives in `_e2ee`), so a router cannot enlarge it. Must be disjoint from `sealed_fields`. |
| `ciphertext` | AEAD output (sealed body + tag), base64url. | The one field **always** excluded from the AAD (can't bind the ciphertext into its own AAD). |

---

## 3. The AAD formula 🆕

```
AAD = JCS( envelope
           − _e2ee.ciphertext                    # always excluded
           − { top-level fields named in _e2ee.unbound_fields } )
```

- Everything else — category ② fields plus all `_e2ee` metadata except
  `ciphertext` — is bound.
- Subtlety: the **names** in `unbound_fields` are bound; the **values** of the
  fields they name are not. So the router may write `x_0g_trace`'s value but
  cannot add `model` to the list.

Today (`aadFromEnvelope`) the formula is just "envelope − `_e2ee.ciphertext`".
D3 generalizes the exclusion to also drop the declared unbound set.

---

## 4. Decisions

### D0 — the router is blind to prompt & completion by default 🆕
The seal boundary is **client ↔ provider enclave**; the router is a blind
forwarder that reads only the cleartext manifest and never the prompt or the
completion. This is the framing decision the rest depend on. Consequence: any
feature that must read/rewrite prompt or completion content — web-search
injection, file/attachment expansion, response `model`/annotation/`reasoning`
rewriting — does **not** run at the router. It moves either client-side (before
seal / after open) or to a dedicated attested TEE node. The router keeps only
routing, billing off cleartext manifest + response `usage`, and provider auth.

### D1 — the §8 content hash binds produced/decrypted bytes, not a re-derived canonical form 🆕
The plaintext body is JCS-canonicalized today only to feed the §8 signature hash;
the AEAD already protects exact bytes. If §8 hashes the bytes **as produced by
the client and decrypted by the enclave** (both see the identical byte string via
the AEAD) instead of an independently re-canonicalized form, the expensive body
pass disappears. **Get this right now (pre-launch) — defining it wrong and fixing
later is a v2 break.** The AAD over the cleartext manifest is unaffected and stays.

### D2 — `model` is unbound by default (TEMPORARY); trust the served model via the response signature 🆕 (reversed)
> **Temporary measure.** This reverses the original D2 only because the 0G router
> currently still rewrites `model` in transit — binding it would fail `Open`.
> Once the router stops modifying `model`, revert `wire.DefaultUnboundFields` to
> an empty set so `model` becomes bound (tamper-evident) again, restoring the
> original decision below.

Originally `model` was kept **bound** so a compromised router could not silently
downgrade the served model on the wire. For now that is **reversed**: `model`
ships in `wire.DefaultUnboundFields`, so the router may rewrite it in transit
(alias resolution `glm-5.1` → a provider's canonical id, or picking a fallback
candidate) without breaking `Open`.

The tradeoff is explicit: an unbound `model` is **not** tamper-evident on the wire
— the AAD no longer covers it. Trust in the model that actually ran therefore
comes **only** from the TEE response signature (D4), which attests what the
enclave executed; it must never be inferred from the request's cleartext `model`.
Re-binding `model` on the wire means dropping it from the unbound set. That is a
code change to `wire.DefaultUnboundFields` (see its `TODO(model-binding)`), or
`core.WithUnboundFields` for a library caller — deliberately **not** a deployment
setting, and the proxy binaries expose no flag for it. Widening an AAD-exclusion
set is not an operational knob: `ValidateUnboundFieldsFor` rejects only the
fields a profile *pins*, so `model,max_tokens` validates clean while granting
the untrusted router exactly the tampering this section is about.

### D3 — AAD binds everything except a declared unbound set (denylist, not allowlist) 🆕
Choose **bind-all-except** over **bind-only-these**. Rationale:

- **Secure by default.** An omission fails *closed* (a benign mutation is
  rejected) rather than opening a silent tamper hole. An allowlist's default
  (empty) binds nothing.
- **Small, auditable list.** The set of intermediary-mutable fields is a short,
  reviewable statement of exactly what may change; an allowlist would have to
  enumerate every routing/billing-relevant field and miss one.
- **Future-proof.** A field added later is bound automatically; you relax it only
  by a conscious opt-out.

### D4 — the unbound-set is authenticated; unbound fields are untrusted 🆕
The `unbound_fields` list must live inside the authenticated region (it does, in
`_e2ee`, covered by the AAD) so an attacker cannot enlarge it — otherwise the
attack merely moves from "change the field" to "add the field to the ignore
list." Corollary: any value in an unbound field is **untrusted**. `x_0g_trace`
billing data is fine to carry in the body, but it is only trustworthy if the
party that folds it in is inside the TEE and it rides inside the **signed**
response (or is settled on-chain) — the AAD gives it no protection.

### D5 — the response envelope mirrors D3/D4 🆕
The response `_e2ee` needs the same `unbound_fields` denylist, declaring exactly
what an intermediary may touch on the return path (e.g. an injected
`x_0g_trace`). Same red line: the list is bound; unbound response fields are
untrusted unless signed. Note that under D0 the router does **not** rewrite
response *content* (`model`, annotations, `reasoning` mirroring); any such
transform moves inside the trust boundary — the denylist is for genuinely
intermediary-owned metadata only.

### D6 — sealing stays an explicit `sealed_fields` allowlist; fail-open on new fields is accepted
The mirror of D3 for confidentiality (seal-by-default via a `visible_fields`
allowlist) was **considered and declined**. Sealing keeps today's model:
`sealed_fields` explicitly lists what is **encrypted** ({`messages`, `tools`,
`tool_choice`} by default for chat, plus the fields sealed by default but not
yet required; per profile, see SPEC §5.1), and unknown/new fields stay
**cleartext** — fail-*open*.

*Update:* on the profiles that carry them — `user` on chat, image,
async-image and embedding; `metadata` on chat and `/v1/messages`; with `response_format`,
`stop`, `prompt_cache_key`, `logit_bias` on chat and `stop_sequences` on
`/v1/messages` — these are now in the DEFAULT sealed set, without being required — SPEC §5.1, "Sealed
by default, not yet required". The argument below for leaving them to the
developer is kept as the record of the original decision.

Rationale for accepting fail-open:

- The always-present **content** (`messages`, `tools`) is always sealed — the
  data that matters is never at risk from this default.
- The fields this would otherwise catch (`user`, `metadata`, …) are
  **developer-added and never auto-injected** by the OpenAI SDK (confirmed). A
  leak requires a developer to both add PII *and* not seal it — an explicit
  opt-in, not a silent trap sprung by the framework.
- The allowlist is simpler on the wire and to reason about; the residual risk is
  judged acceptable pre-launch.

**Intentional asymmetry with D3.** Integrity binding is fail-*closed* (a
denylist, D3); confidentiality sealing is fail-*open* (an allowlist, D6). This is
deliberate: tampering is adversarial and must fail closed, whereas leaking a
field the developer chose to add is opt-in and acceptable. If a field later
proves commonly sensitive, add it to the default sealed set.

**Read ≠ mutate.** A cleartext param is still **bound** (category ②): the router
reads it to route but may not rewrite it — else it could downgrade your sampling
or cap `max_tokens` undetectably. A field the router genuinely *rewrites* today
(e.g. forcing `stream_options.include_usage=true`) must therefore be either
listed in `unbound_fields` (low-stakes, untrusted) or — cleaner — set by the
client up front so no rewrite is needed.

**Explicit declaration stays.** Independent of the fail-open default: the
seal/cleartext split is declared *explicitly and bound* via `sealed_fields`
(inside `_e2ee`, covered by the AAD), and the enclave verifies decrypted keys ==
`sealed_fields`. That declaration is what stops an intermediary shifting a field
across the line; it is unaffected by the D6 decision.

Two declarations, deliberately **asymmetric** defaults:

| Dimension | Declares | Default | A new/unknown field is |
|---|---|---|---|
| Confidentiality (D6) | `sealed_fields` (what is encrypted) | cleartext | cleartext (fail-open, **accepted**) |
| Integrity (D3) | `unbound_fields` (who may mutate) | bind all | bound (fail-closed) |

---

## 5. Open / verify flow (how the fields chain together)

1. Select the private key by `key_id`; check `v`, `kem_id`.
2. Recompute the AAD from the **received** envelope (drop `ciphertext` and the
   fields named in `unbound_fields`).
3. `SetupReceiver(enc, priv)` then `Open(ciphertext, aad)` — any tampered **bound**
   field fails closed here.
4. Check decrypted keys == `sealed_fields`, no collision with cleartext names.
5. Check `signer_addr == self` (recipient policy; `OpenRequest` leaves this to the
   broker deliberately).
6. Reconstruct request = cleartext ∪ decrypted; resolve the `model` alias here
   (post-`Open`, inside the boundary).

---

## 6. Still open / other considerations

Beyond the field model above, these deserve a decision (some already tracked):

- **The seal boundary (meta-decision) — RESOLVED as D0:** router blind by
  default, seal boundary is client↔provider. The consequence to still execute is
  *relocating* the router's content-touching features (search/file injection,
  response content rewrites) off the routing layer — to the client or a dedicated
  attested TEE node. Tracked as follow-up work, not a protocol-format question.
- **Forward secrecy of requests — RESOLVED.** Only the *sender* is ephemeral per
  request; the request is sealed to the provider's *recipient* enc key, so
  `shared = DH(client_eph, provider_enc)`, and the per-request client ephemeral
  alone would not give FS (its public half is `enc`, on the wire). But the
  provider **enc key lives only inside the TEE, is never persisted, and is
  re-derived per enclave lifecycle** — so it is not a long-lived static key, and
  recovering a captured request means breaking a live TEE, already outside the
  trust model. That yields de-facto forward secrecy across enclave restarts; no
  ephemeral-ephemeral handshake is needed. (The **response** direction is
  ephemeral-ephemeral and forward-secret independently.)
- **Sealing default is fail-*open* — DECIDED (D6): accepted.** Sealing keeps the
  `sealed_fields` allowlist; unknown/new fields stay cleartext. Accepted because
  the sensitive fields it would catch (`user`, `metadata`) are developer-added,
  never auto-injected, and the content is always sealed. See D6. (Since then
  those fields are sealed by default, not yet required — SPEC §5.1.)
- **Request↔response binding — RESOLVED.** Confirmed present: the §8 signature
  covers the request hash (not just the response), so a router cannot splice a
  different or stale response. `client_eph_pub` additionally scopes
  decryptability per request.
- **Replay / freshness — TODO (not urgent).** The client-side per-request nonce
  (its hash is signed) defeats basic replay; a server-side timestamp/nonce in the
  signed text is the belt-and-suspenders addition, deferred. Relevant to billing.
  Also tracked in `router-e2e.md` "Limitations".
- **Metadata / length leakage.** Cleartext `model`/flags and the **ciphertext
  length** (≈ prompt length) leak to the router/TLS terminator. Padding helps only
  if the router is not the decryptor. Already noted in `router-e2e.md`.

---

## 7. Router-rewrite disposition (D0 follow-up)

The router today rewrites the request and response in many places. Under D0 the
router may not touch prompt/completion content, and under D2–D6 it may not mutate
bound fields. Each rewrite therefore needs a new home. This is the executable
checklist for the D0 follow-up (router repo, not this module).

**Request side (before the provider):**

| Rewrite today | Disposition | Why |
|---|---|---|
| Strip `route_options` (address / sort / allow_fallbacks / require_parameters / trust_mode) | Move to `X-0G-*` headers, or client strips pre-seal | Router inputs, never provider body — keep out of the sealed JSON entirely |
| Strip `plugins` + inject web-search results | Move off router → client or a dedicated attested TEE | Content transform on `messages` — forbidden by D0 |
| Strip `attachments` + inject file text | Move off router → client or a dedicated attested TEE | Content transform on `messages` — forbidden by D0 |
| Strip `verify_tee` | Header / client-side directive. ✅ The client drops the top-level field before sealing (`core.withoutVerifyTEE`) | Router directive, not a provider input. The router gives no `tee_verified` on a sealed request, so nothing is lost; a plaintext request keeps the field for the router |
| Rewrite `model` (alias → provider ModelID) | Resolve at an endpoint (D2): client pre-seal, or enclave post-`Open` | `model` stays bound; no router mutation |
| Force `stream_options.include_usage=true` | Client sets it up front (preferred), else list in `unbound_fields` | Avoid a router mutation of a bound field. Chat only: `stream_options` is an OpenAI chat convention, so the image profile (no stream) and the Anthropic one (usage on its own frames) never carry it — and because it is bound-but-unsealed, a router that added one there would break `Open` rather than pass unnoticed |
| Replace auth header | Header layer — unchanged | Not in body AAD |

**Response side (before the client):**

| Rewrite today | Disposition | Why |
|---|---|---|
| Rewrite `model` back to the requested name | Enclave emits the requested name, or client maps it | Response content is not router-rewritten under D0 |
| Inject `x_0g_trace` (billing) | Enclave folds it in before sealing → rides the signed response; otherwise `unbound_fields` + treated as untrusted | Trust via signature, not AAD (D4) |
| Inject `url_citation` annotations | Enclave (inside the boundary) | Content transform |
| `reasoning` → `reasoning_content` mirror | Enclave or client normalization | Content transform |
| Buffer final `usage` chunk to fold in trace | Revisit with response framing / per-frame sealing | Interacts with streaming frame layout |
| Header rewrites (Content-Type, X-Request-ID, …) | Header layer — unchanged | Not in body AAD |
| Router's `X-Provider` (its claim about where it routed) | Not relayed — the gateway emits its own, from the address it pinned | Freely mutable is fine for transport metadata, but this one is shown to a user as an *identity*; see below |

Pattern: **headers** (routing directives, auth, trace transport) stay at the HTTP
layer, freely mutable; **content** transforms (search, files, annotations,
reasoning) move inside the trust boundary; **bound params** (`model`) are resolved
at an endpoint, never mutated in transit; genuinely intermediary-owned metadata
(`x_0g_trace`) is either signed by the enclave or declared `unbound` and treated
as untrusted.

**One header is not just transport.** "Freely mutable at the header layer" is the
right disposition for a correlation id or a content type, because nothing downstream
treats those as claims about identity. `X-Provider` is different: a user reads it as
a fact about the trust chain — *which provider am I talking to*. Leaving it mutable
costs nothing in confidentiality or integrity — the routing is pinned, and with §8
verification on, a response that reaches the caller came from the pinned provider
whatever the header says — but it does let the router state something untrue about a
route it executed correctly, with no other link in the chain positioned to notice,
precisely because nothing was tampered with. So the gateway does not relay it: it emits its own, from
the address it resolved and pinned (`core.ResponseMeta.Provider`, surfaced by
`openaiproxy.setProvider`), which makes "this field names the provider we sealed to"
true by construction rather than by a comparison someone has to remember to make.
Note what that sentence does and does not say. It names what the request was
**sealed to and pinned to**, not who produced the bytes: the response is HPKE-sealed
to `client_eph_pub` (SPEC §7), which the request carries in `_e2ee` (SPEC §5) —
AAD-protected, so an intermediary cannot swap it, but readable, and reading it is all
one needs to seal a response the client will open, since HPKE base mode does not
authenticate the sender. Who *answered* is established by the §8
signature (hop 11, `-verify-responses`) and whether that answerer is the registered
provider by the on-chain grounding (hop 5, `-onchain-enforce`) — both properties of
the deployment's trust mode, not of this header. Anything presenting the field as a
verified identity therefore depends on those modes being on; the header alone
guarantees only that the router did not get to choose the value.

The general lesson for this table: ask not only whether a mutation can break the
seal, but whether the mutated value is later **displayed as a claim**. Those two
questions have different answers, and only the first one is about AAD.

---

## 8. Implementation hardening — strict parsing (review items)

Two rules that are **safe by construction** in the model above but depend on
strict, *identical* parsing across implementations (Go / TS / Rust). Both are
mandatory; a lenient parser reintroduces the hole. Neither is an attack the
crypto misses — the risk is implementation divergence.

### H1 — `unbound_fields` is a control field; parse it strictly
`unbound_fields` steers the AAD computation itself (it decides what is *excluded*
from the bound bytes), so every implementation must interpret it identically or
the byte-for-byte AAD agreement silently desynchronizes.

- It **MUST** be a JSON array of strings. A non-array (`null`, string, number,
  object) → **fail-closed reject before unsealing**; no implicit coercion.
- **Absent or `[]` → exclude nothing** (bind everything). `null` MUST be treated
  as absent, never as "exclude something."
- Each entry **MUST** name a present top-level cleartext field; the recipient
  **MAY reject** an envelope that lists a field it requires to stay bound (e.g.
  `model`) — the broker's minimum-binding policy (D4).
- *Why this is otherwise safe:* the `unbound_fields` **list value is itself
  bound** (it lives in `_e2ee`, inside the AAD); only the *values of the fields it
  names* are excluded. An attacker cannot enlarge the set — changing the list
  changes the AAD and `Open` fails closed. H1 closes the remaining gap, which is
  not the attacker but a **loose extractor** on one side excluding a field the
  other side bound.

### H2 — reconstruct by strict disjoint union, never override
After `Open`, the request is rebuilt as `cleartext ∪ decrypted`. This merge
**MUST** be a **disjoint union, fatal on overlap** — never a last-writer-wins
assign (`Object.assign` / spread), or a decrypted field could shadow an
AAD-bound cleartext field (e.g. inject a second `model`) or the `_e2ee` object
itself.

- Decrypted keys **MUST equal `sealed_fields`** exactly (already specified).
- Decrypted payload **MUST NOT contain `_e2ee`**, nor **any** key present in the
  outer cleartext → fatal reject.
  - *Concrete gap to close:* the Go reference rejects cleartext collisions, but
    builds the output with `_e2ee` pre-excluded, so a decrypted `_e2ee` key would
    slip past the collision check. Add an explicit `_e2ee` guard, and mandate the
    whole rule for non-reference implementations (dynamic languages especially).
- Constrain the decrypted payload to its expected shape; unexpected top-level
  keys → reject rather than pass upstream.

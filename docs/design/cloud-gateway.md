# Cloud-TEE gateway — zero-client-code E2EE with separated validation

> Status: **implemented and deployed** for the path described in §5–§7 and §10 steps
> 1–2; §10 steps 3–4 and §12 are still design. Sibling of
> [`router-e2e.md`](./router-e2e.md). Remaining cloud specifics (GCP
> confidential-compute APIs, some dstack feature details) are marked **[verify]** —
> confirm against current docs before building on them.

## 1. Goal

Let a client with **zero of our code** — a plain browser `fetch`, an unmodified
OpenAI SDK pointed at a `base_url` — get **end-to-end confidential** chat
inference, while keeping **verifiability available as a separate, opt-in step**.

Concretely, the target is to **separate two planes**:

- **Inference (data plane)** — 0 client code, confidentiality delivered by the
  transport.
- **Validation (control plane)** — an *extra step* (a tool, a monitor, an
  audit), decoupled from any individual inference request.

This split is not a compromise; it is the **only** way to have both "0 client
code" and "verifiable". Per-request client verification requires client-side
attestation + sealing — i.e. client code (the sidecar or a WASM SDK). If the
client runs no code, verification cannot happen *on the request path* and must
move out of band.

## 2. The fundamental constraint

A plain browser can only do **WebPKI** (validate a CA-issued cert + hostname).
It cannot parse a TDX quote, verify a measurement, or HPKE-seal. Therefore:

| Want | Requires |
|------|----------|
| Per-request, client-verified E2EE | client code (sidecar / WASM SDK) — **not** "0 code" |
| 0 client code + confidentiality | TLS terminated **inside** the enclave |
| 0 client code + *verifiability* | confidentiality (above) **+** out-of-band validation |

So "0 client code" fixes the shape of the whole design: confidentiality is a
**transport** property (TLS into the TEE), and verifiability is a **separate**
property (validate the endpoint out of band).

## 3. Architecture: two planes

```
                          ┌─────────────────── attested CVM (TEE) ───────────────────┐
 plain browser / OpenAI   │  TLS terminates HERE (key never leaves the TEE)           │
 SDK  ──── HTTPS ─────────┼─▶ gateway = client-core + server shell                    │
 (0 client code)          │     • unseal N/A: receives plaintext inside the enclave   │
                          │     • seal request to the pinned provider enclave (§ wire)│──▶ router ──▶ provider TEE
                          │     • open the sealed response; stream plaintext back     │◀── (sealed) ─┘
                          └───────────────────────────────────────────────────────────┘
        ▲
        │  (separate, out-of-band)
   validation step  ──▶  cert-binding quote (dstack-ingress) + transparency log  ──▶  "endpoint == attested measurement X"
```

- **Data plane**: browser → TLS (terminated in the enclave) → gateway does the
  E2EE hop to the provider (reusing the sidecar's client core) → plaintext
  streamed back over the same TLS. Nothing on the client but standard HTTPS.
- **Control plane**: anyone who cares verifies, out of band, that the endpoint
  is a genuine enclave running the expected code.

## 4. Where this sits in the trust hierarchy

| Tier | Client | Transport | Who *cannot* see the prompt | Client can *verify* the enclave? |
|------|--------|-----------|-----------------------------|----------------------------------|
| 1 | plain browser | TLS terminates at the **LB** | — (LB sees plaintext) | ❌ no privacy — a plaintext proxy |
| **2.5 (this design)** | **plain browser** | TLS terminates **in the enclave** | LB / cloud infra / operator's other systems | **❌ not per-request** — cheating is *publicly detectable* out of band |
| 3 | WASM/SDK | app-layer seal to the enclave | everyone but the enclave | ✅ per-request |

This design delivers **tier 2.5: confidential by default, cheating publicly
detectable** — analogous to Certificate Transparency / key transparency. It is
**weaker than tier 3 in exactly one way: detection, not prevention**, and it
relies on *someone* actually running the validation. A user who never runs the
extra step trusts by default. Market it as *verifiable / auditable*, never as
"your browser verified this request".

## 5. Data plane (inference) — details

### 5.1 The gateway *is* the sidecar, in a TEE — not a new server

In the 0-client-code model the browser sends **plaintext over TLS** and gets
plaintext back, so the gateway's client-facing side is **identical to the
sidecar's** (plaintext OpenAI in/out), and the only sealed hop is
gateway→provider — which is `client/core` verbatim. The gateway therefore needs
**no new server wrapper and no browser-facing sealing**; it reuses the sidecar's
HTTP handler.

**Structure.** Extract the sidecar's OpenAI-compatible HTTP handler (today in
`cmd/sidecar`'s `package main`) into a shared, importable package (e.g.
`client/openaiproxy`); `cmd/sidecar` and `cmd/gateway` both mount it. The gateway
adds only what the sidecar lacks:

- **attestation** — the CVM's cert-binding quote, supplied by dstack-ingress
  (§6/§7), not a gateway-issued quote API; the gateway adds no attestation
  surface of its own;
- **multi-tenant concerns** — auth, per-user billing attribution, rate limiting,
  abuse handling, and logging that never records plaintext (the sidecar is
  single-user and needs none of these);
- **dstack packaging** — TLS-in-enclave + fleet, mostly runtime not app code (§7).

> Browser-facing **sealing** (the gateway unsealing a request the browser
> app-layer-sealed to it) is a **tier-3-only** concern — a browser running our
> WASM SDK. The 0-client-code path here has none: the browser is plaintext over
> TLS, so that "double seal" does not apply.

### 5.2 What sees plaintext

The gateway enclave **necessarily sees the prompt in plaintext** — it must, to
seal it to the provider. So "E2EE" here means:

```
user  ──TLS──▶  [gateway TEE]  ──HPKE seal──▶  [provider TEE]
```

plaintext exists **only inside the two enclaves**. This is **one more attested
party than sealing directly to the provider** (two TEEs vs one). That extra
exposure is the price of moving the client core into the cloud; it is acceptable
because the gateway is *attested* (a verifiably-trusted party, not a blind one).
If a client *can* run crypto and reach providers directly, direct-seal is
strictly less exposure — see §8.

### 5.3 TLS must terminate in the enclave

If TLS terminates at a load balancer (the default for managed HTTPS LBs), the LB
sees plaintext and the TEE buys nothing — the leak already happened upstream.
So the TLS session **must terminate inside the enclave**, with the private key
**generated in and never leaving** the TEE. This needs an **L4 / passthrough**
load balancer (encrypted TCP forwarded to the enclave), not an L7 HTTPS LB.
dstack provides this as a managed feature — see §7.

### 5.4 Response direction

Only the gateway→provider hop is sealed. The provider seals the response to a
gateway-held key; the gateway opens it (SPEC §7, reusing `client/core`) and
streams **plaintext** back to the browser over the in-enclave TLS. In the
0-client-code model the gateway does **not** re-seal to the browser (there is no
browser-side key) — re-sealing to the client is the tier-3 (WASM SDK) path only.

### 5.5 Server-side tools: what is in place

Server tools (`0g:web_search`, `0g:web_fetch`, `0g:datetime`, files) are to run in the gateway's
own tool loop, so that for a sealed request neither the conversation, the queries,
the pages nor the files reach the router in the clear (contract v2). What is in
place, and what it changes:

**Turning a tool on.** Only by name, in `-seal-models` (`ZG_GATEWAY_SEAL_MODELS`):
`tool:web_search`, `tool:web_fetch`, `tool:file_parse`, `tool:file_ocr`, `tool:datetime`, or `tool:*` for
all of them, beside the chat models it is for. `*` turns on no tool, and may stand beside `tool:`
entries (`*,tool:web_search`: every model sealed, Web Search on) though still
not beside a model. A `tool:` entry is never a model name, and any other entry is one,
`0g:web_search` included, read as before. Startup fails for a `tool:`
name it does not know, for `tool:` entries beside nothing that seals chat or messages
(`tool:web_search` alone, `embedding:*,tool:web_search`), and for `tool:file_ocr` without
`tool:file_parse`. No deployment turns on Web Fetch, file parsing or the reading of scanned pages. A list with no `tool:` entry, the
default `*` included, means what it did.

**The loop.** With its tool on, a sealed chat or messages request that lists
`0g:web_search`, `0g:web_fetch`, `openrouter:web_fetch` or `0g:datetime` is served by the gateway,
and with `tool:file_parse` on so is one that attaches a file, whether or not it lists a
tool (without `tool:file_parse`, a request with a file is served as it would be
without the loop): each model round and each tool call (but datetime's, below)
is a sealed request through the router, verified (`-verify-responses`, `-attest`;
without them, or in direct-broker mode, such a request is `501 tools_not_enabled`, unless its caller
sent `preferred`: see the end of this section). A tool that is on but has no client here
is `501` alone, by name: requests that do not need it are served (`file_ocr` is never needed: without a client, no scanned page is read).
The answer, and an error body (not a stream's error frame, below) once a call was answered or may have been charged, carry one `x_0g_trace` for the
whole request, in the format of the router's own: the `request_id` of the last model
round that was answered, `request_ids`, those of the answered calls in order (the router
lists what it charged for a call under its id; one that cost nothing is there too), the `provider` the gateway sealed the model rounds to (not the
router's claim of who served them; left out when round 1 got no `200`) and its
`provider_identity` (the router's word: from before the round, or else from the round's
own trace if that names the same provider), and in `billing` what the
calls cost together (`input_cost`, `output_cost`, `total_cost`, `currency`, in whole wei or
micro-USD). A scanned page read is a request to a model and is
counted as a model round is, in input, output and total. The fees of searches, fetches and parsed PDFs are part of `input_cost` and `total_cost`, and
`web_search_cost`, `web_fetch_cost` and `file_parse_cost` say how much of them each is. `billing` is all or nothing: it is left
out when nothing was charged, when any call's cost is not known (one sent and never
answered, one that may have been charged, a model round or a scanned page the router gave no `billing`
for), and when the calls were charged in two currencies. When something
was or may have been charged but no total can be given, two currencies included,
`billing_unknown` is `true`, and is all there is when no call was answered; an `x_0g_trace` with
neither says that nothing was charged. An error frame, with no `x_0g_trace`, says nothing of the cost. A search, a fetch or a parse whose own trace has
no `billing` cost nothing. The router's `total_cost_usd_micro` and its separate fees
other than those three are not in it. A whole answer has `x_0g_trace` at its top level; a chat
stream, in its last chunk before `[DONE]`, whose `choices` is empty and which carries
the `usage` too when asked for; a messages stream, in its `message_delta`. The calls are
not listed with their costs. When any may have been charged, the access log has the
same ids (`tool_request_ids`), to match the router's charges by, and how many more calls
may have been charged under an id the gateway does not know (`tool_calls_without_id`):
never answered, or answered without one. A search result whose link is not an `http` or
`https` one with a host name is left out, of the model's text and the citations; one with no link at all is given to the model, and not cited. A call sent and never answered (the connection
dropped, or a time limit ran out before its status came) may have been charged, and so makes
a failure say `X-Should-Retry: false`. Round 1 may go out in the clear for
a caller that sent `X-0G-Encrypted-Transit: preferred` when no provider could be
sealed to and nothing was sent,
except when a candidate was skipped for having no address to pin later rounds to:
that is `503 no_available_provider`, never the clear. Every later round goes to
round 1's provider, sealed (its address, and the router's `provider_identity` for it
or, where the router names none, the caller's `X-0G-Provider-Identity` as round 1
was sent); one that cannot be sent there is `503 pinned_provider_unavailable`. A
failure before the answer is committed is a status code, as the same failure of
round 1 would be, with `X-Should-Retry: false` once anything may have been charged.
A streamed answer is committed when round 1 is sent (messages) or its first frame
comes (chat); a failure after that, a later round's included, ends the `200` stream
with an error frame (the same `error` object) and no `[DONE]`. That frame has no
`x_0g_trace` for now: the web UI's stream reader skips the rest of a frame that has
one, and would miss the error. It can come back once the web UI is fixed. A provider's own
error, in a `200` (an `error` that is not empty, a chat `finish_reason` of
`error`, or a messages answer of type `error`), ends a streamed answer so too, as
`provider_error`: what came before is not the whole answer. A caller who asked for no stream gets the provider's error body as it is.
A round holds at most 16 MiB of the provider's answer, and at most 64 tool calls:
a streamed round counts the answer's opened content, a buffered one
the sealed body as it comes from the router. Past either, it is
`invalid_sealed_response`. A caller that stops reading is given 30 seconds a
write (of at most 64 KiB); then it is taken as gone, the loop ends, and its slot is free. A web-search
answer past the bounds a tool-server answer keeps to (5 results; a title of
1000, a content of 800, a url of 2048 characters; a `published_date` other than
YYYY-MM-DD; a `sent_query` of more than 2000 characters; more than 100 `redactions`,
or a type of more than 64 characters) is refused as one that cannot be used
(`502 invalid_sealed_response`), never cut. A provider's own `x_0g_tools` and
`annotations` are dropped from a loop's answer: only the gateway writes them there. The answer's `usage` is the last
round's tokens; what all of them cost is in `x_0g_trace`, which adds up
the router's own report of each call (its `x_0g_trace`), which the gateway cannot
verify. A loop's answer carries no
`X-Provider`, `ZG-Res-Key` or header the router passed on with a round's answer: after
several calls they would describe one of them. A request
that lists a tool not on is `501`; one that lists no 0G tool, and attaches no file
the loop takes, is served as before.
Neither `501` is given to a caller that sent `X-0G-Encrypted-Transit: preferred`: its
request is served as with no tool on, sealed with its `tools` as written when a
provider can be sealed to, and else in the clear, where the router serves the
tool if it has it on. Sealed, the tool does not run: the provider sees an entry it does
not know, and usually answers `400` with an error about the entry, not about the tool
being off. These requests are not counted in the tool-loop metrics.

**Web Fetch.** The model may fetch only a link that stands in the text of a user
message of this conversation, or one this request's own searches returned; a link a
file or a fetched page contains is not enough. The tool's `allowed_domains`,
`blocked_domains`, `max_uses` and `max_content_tokens` hold. As on the router, a value
of the wrong type is not refused but ignored: an `allowed_domains` that is not a list
restricts nothing, and of a list the entries that are not strings are passed over. Also
as there, once the entry has `parameters`, `null` too, the options are read there and
those beside `type` are ignored, the domain filters among them; an empty
`allowed_domains` restricts nothing; and `max_content_tokens` of 0 or less is 1. An entry is a bare host name, which covers its
subdomains: `*.a.example`, `https://a.example`, `a.example/` or `a.example:443` match no
host, so that in `blocked_domains` they block nothing, and in `allowed_domains` they
allow nothing; an empty entry is dropped, and a list with no
usable entry left (`[""]`, `["."]`, `[5]`) restricts nothing. An IPv6 address matches only as the link
writes it, without brackets, and an IPv4 address only as it is written, not in its other
spellings (`127.0.0.1` does not match `2130706433`). The filters look at the link asked for, not at
where it may redirect. A refused link is the model's error result, never
sent; a page read once in a request is not fetched or charged again, and its text is given
to the model once; a fetch that failed may be tried again, but not one the tool answered
that this page cannot be read, or refused as input. A page's text is given to the model up
to 64 KiB, however large `max_content_tokens` is, and says so when it is not the whole page. A link the user writes without
`http://` or `https://` is not one the model may fetch. The tool itself refuses some links
the user did write, and the model is then told that the page cannot be read: one with a user name or
password, a parameter that looks like a credential (`?token=`, a pre-signed link's
signature), or a host that is not public.

**Datetime.** `0g:datetime` lets the model ask for the current date and time, through a
function `current_datetime` that takes nothing. The gateway answers it itself: no request
goes out for it, it costs nothing beyond the model rounds, and it is not in
`x_0g_trace`, nor a comment in a stream. It counts towards the rounds that may call a
tool, not towards any limit of its own. The model is given
`{"datetime": "2026-07-15T14:30:05.007-04:00", "timezone": "America/New_York"}`, in the
entry's `timezone`: an IANA name, under `parameters` when the entry has that, else beside
`type`; of several entries, the last one's. A name that is none, `Local` included, is
`UTC`, and the answer's `timezone` says so. The model cannot choose the zone. The time is the
CVM's clock, which its host can set: a wrong clock gives the model a wrong time, and
nothing else. OpenRouter's `openrouter:datetime` is not read as this tool, and goes to the
provider as written. The router has no such tool: a request that goes out in the clear
takes `0g:datetime` to the provider as written too. An `0g/auto` request that lists it, unlike
one that lists the web tools, may be given a sealed model or not: with a sealed one it
runs the loop (or is `501` when another tool is on and this one is not), and with any
other the tool does not run. A caller that needs the tool names a sealed model.

**Files.** Every file of the request is read before the first model round: UTF-8 text
by the gateway itself, a PDF by `file-parse`, sealed. Its text, cut at 200,000 bytes and
a PDF's also at 200 pages, takes the file part's place. `n` must be 1, as with a tool: anything else is
`400 invalid_n`, for `preferred` too. More than 20 files, a PDF over
7 MiB, one given by URL or `file_id`, or one that is neither is refused before any PDF or
model round is sent (`400 file_parse_failed` or `unsupported_file_type`), named by its
position and file name (too many files: by their number); so, once `file-parse` has had
it, is a PDF it cannot read, or one with no text, as a scan (but see **Scanned pages**). Only files in `messages` are read: a top-level
`input` is not sealed on these endpoints, and a request with a file there is refused
(`400 sealed_request_file_part`), but with `X-0G-Encrypted-Transit: preferred` goes on as
without the loop, where the router can read that file even when the request is sealed. An Anthropic document's `citations` setting is
ignored, as on the router. Before a loop slot is taken and a PDF is sent, the gateway asks the router whether
round 1 can be sealed at all, so that no PDF is charged for a request that cannot be, and
then goes out in the clear (`preferred`) or is refused. What fails later (round 1, or
another of the files) does not undo a parse already charged: its fee is in the error's `x_0g_trace`. A parse that fails ends the request: a file
is never left out silently. `-tool-loop-max-pdf-inflight` bounds the parses at once, and
`-tool-loop-max-pdf-per-caller` those of one API key; a request past either retries for a few seconds, then is `429 tool_busy`. Parsed text is kept in memory for the API
key that sent the PDF (`-file-cache-ttl`, `-file-cache-bytes`): sent again while it
is kept, the same PDF is neither parsed nor charged again (with scanned pages read, below, if as many of them come before it in the request: how many
of its own may be read depends on that). What the parses cost is
`file_parse_cost` in `x_0g_trace`. "0g/auto" with a file still avoids sealed models
(but for a malformed `messages`, with an entry that is no object).

**Scanned pages.** With `tool:file_ocr` on too, the pages of a PDF that are scans are read by
the model `unlimited-ocr`: `file-parse` returns a picture of each, and each picture is one chat
request of the gateway's, sealed, verified, made with the caller's key and charged to it
(there is no page fee of `file-parse` for such a page). The caller asks for nothing: a PDF with scanned pages
is enough. A page is never sent in the clear, whatever the caller permits, and the
caller's provider preferences, being about its own model, do not apply. The model need not be among the
sealed ones of `-seal-models`; a key that may not use it gets its `403` when a file has no other text.

At most 10 scanned pages are read for one request, given out in the order of its files; the same PDF attached twice
is read once. All PDFs are parsed first, then the pages are read at once, in 60 seconds for all,
`-tool-loop-max-ocr-inflight` at a time over all requests and 10 for one API key; a page past
either waits its turn, which comes first to the key with the fewest being read. A `429` is followed by two more tries, after 1 and 2 seconds.

What is read takes the page's place in the file's text, at most 32 KiB a page, without the model's
layout marks (tables stay HTML), after a line that says it was read from a scanned image and that dates, numbers and
names in it may be wrong: a faded page comes back as fluent text with other dates and names, and handwriting is mostly not read. Text the PDF has on that page and its reading lacks (as whole words) is kept. One with no text on it, as a photograph,
is `[Page 5: no text was found on this scanned page]`. A page that was not
read does not end the request: `[Page 5 could not be read]` stands in its place, or
`[Pages 11-40 were not read: over the limit for scanned pages in one request]`. So does a page the model ran to its
limit of tokens on with hardly a word (less than a tenth of the answer is text, the tags of table cells with something in them aside), as on some handwriting; that one was charged, and is not tried again
while it is kept. An answer that is a provider's error, or was broken off, is one that cannot be used. Only a file with no text at all may
end the request, by the first of these that holds:

- the router refused the caller, as for its key, its balance or its rate: that `401`, `402`, `403` or `429`, passed on;
- a page's call failed in any way but the next: `503 ocr_unavailable`, with `X-Should-Retry: false`;
- a page's answer cannot be used or verified: `502 invalid_sealed_response`, with `X-Should-Retry: false`;
- no page is past the limit: there is nothing on its pages, or nothing that can be read, `400 file_parse_failed`.

When none holds, the request goes on, with the lines that say what is missing.
Pages read are kept as parsed text is, each for itself, so that the conversation sent again pays for
the missing ones alone (not for those `file-parse` could make no picture of: they stay so while its answer is kept); one that may have been charged for and was not read three times is not tried again while
that is remembered, and ends a file the same way until then. A page cut off because the caller left, or the whole request's time ran out, does not
count among the three, though it may have been charged for: a caller that keeps leaving before its pages are read can pay for them each time. Two requests of one key that need the same page read it once.
A `file-parse` that does not know scanned pages answers as before, and nothing is read.

**`/v1/tools`.** `GET /v1/tools` and `HEAD /v1/tools`, the router's tool catalog, are
forwarded through the catch-all as before. Every other method, path and spelling in
the namespace (`POST /v1/tools`, `/v1/tools/run`, `/v1/tools/`, `/V1/tools`, `//v1/tools`,
`/v1%2Ftools`: `/v1/tools` itself and every path under `/v1/tools/`, without regard to
case, judged on the path as sent and on its cleaned form, and on its spelling for the
catalog's exact path; `/v1/tools-x`, `/v1/tools.`, `/v1/tools;x/run`, `/v1/tools%20`,
`/v1/toolsx` and `/v1/tools2` are other paths, forwarded as before) is
the gateway's own `404 not_found`, whatever `-seal-models` says:
the body is not read, the connection is closed when one may still be arriving, and
nothing is forwarded (contract v2 §4.3). A CORS preflight is answered by the CORS
layer first, as for every path, and a path the evidence route takes (with
`-evidence-dir`, any path as sent under `/evidences/`, `/evidences/../v1/tools/run`
among them) is that route's file server's, as on main, and never forwarded. On main a clean spelling of these was forwarded to the
router, and one the mux would clean (`//v1/tools`, `//v1/tools/run`, `/v1/./tools/run`,
`/v1/tools/../tools/run`) was answered by main's mux with a `307` redirect to the
cleaned path, which was then forwarded if followed; here both are the `404`.

**Settings.** `-tool-loop-max-inflight` (default 64; 0: no cap beyond `-max-inflight`),
`-tool-loop-max-per-caller` (default 16, counted by API key; 0: no cap; past it a
request is answered `429` `tool_loop_caller_limit` with `Retry-After`),
`-tool-loop-max-pdf-inflight` (default 4; 0: no cap), `-tool-loop-max-pdf-per-caller`
(default 2, counted by API key; 0: no cap), `-tool-loop-max-ocr-inflight` (scanned pages; default 24; 0: no cap but
10 for one API key), `-file-cache-ttl` (default
`1h0m0s`) and `-file-cache-bytes` (default 268435456; either at 0 turns the cache
off). A negative value, or a duration that does not parse, fails startup. None turns a
tool on. Both deploy targets' compose files pass them in as
`ZG_GATEWAY_TOOL_LOOP_MAX_INFLIGHT`, `ZG_GATEWAY_TOOL_LOOP_MAX_PER_CALLER`,
`ZG_GATEWAY_TOOL_LOOP_MAX_PDF_INFLIGHT`, `ZG_GATEWAY_TOOL_LOOP_MAX_PDF_PER_CALLER`,
`ZG_GATEWAY_TOOL_LOOP_MAX_OCR_INFLIGHT`, `ZG_GATEWAY_FILE_CACHE_TTL` and `ZG_GATEWAY_FILE_CACHE_BYTES` with these defaults, so
that turning a tool on later is a change of env file alone; adding them changed both
measured compose files, and so their hashes.

**Tool clients.** With a tool on and `-verify-responses`, the gateway builds a client
for each tool turned on but datetime, which needs none, and file_ocr, which uses the chat surface's (`endpoint.WebSearch`, `WebFetch`,
`FileParse`: sealed under the `tool` profile, `POST /v1/tools/run`), and with `-warm`
the warmer prepares the providers of the
tools turned on, and no other tool's (nor, for `file_ocr`, those of its model, unless that is among the sealed ones) (`service_type=tool`, `canonical_id=<tool>`; an
entry naming another or no `canonical_id` is dropped), after each sweep has published
its result and without counting them: `/readyz`, the warm state and the warmer's own
counters are what they are without tools (the quote, provider-record and on-chain
metrics count those providers, as any provider's). A tool client reads at most
1 MiB (web-search), 2 MiB (web-fetch) or 8 MiB (file-parse) of a 200, and refuses a
larger answer as unusable.

**Metrics.** `zg_gateway_tool_loop_inflight` and `zg_gateway_tool_loop_inflight_limit`
show at 0 with no tool on; the limit shows `-tool-loop-max-inflight` once one is and
the loop can run, and 0 when the loop cannot run (it refuses with 501 every request the
loop would serve; one with a file part while `tool:file_parse` is off, from a `preferred` caller, or that lists no 0G
tool and attaches no file it takes, passes as before, and is not counted here); the
loop's counters (`tool_loop_calls_total`, `tool_loop_results_total`,
`tool_loop_failed_charged_total`, `tool_loop_failed_calls_total`,
`tool_loop_failed_cost_total`, `tool_loop_failed_cost_unknown_calls_total`,
`tool_response_refusals_total`) are registered and show nothing until counted. The
`route` label of a request whose decoded path is in the namespace but is not exactly
`/v1/tools` (`/v1/tools/run`, `/V1/tools`, `//v1/tools/x`) is `/v1/tools/` (it was
`other`); a request for `/v1/tools` itself stays `other`, whatever its method, as does
`/v1%2Ftools`, which decodes to it. Those gauges and this label are all that /metrics
of a gateway with no tool on shows and main's did not. The access log is main's: a
refused request is logged with its path as sent, as on main.

## 6. Validation plane — details

The validation step answers one question: **"is the endpoint I (or an auditor)
am talking to a genuine enclave running measurement X, and is its TLS cert
controlled only by that enclave?"**

### 6.1 Mechanism

> **Deployment decision (resolved).** The cert binding that point 2 asks for is
> **supplied by dstack-ingress's `/evidences`, not by a self-issued gateway
> quote.** (dstack-ingress *produces* the bundle; the gateway *serves* it over HTTP,
> so that the responses can carry CORS headers the upstream image cannot send — see
> `deploy/phala/README.md` "Public evidence bundle". A self-authenticating bundle does
> not trust its transport, so this does not move the quote's origin.) The gateway runs in one dstack app — one *or more* CVMs, each with its own
> ingress and therefore its own certificate and quote (§7, `blue-green.md`) — behind dstack-ingress
> (see `deploy/phala/docker-compose.yml`), whose `/evidences` quote has
> `report_data = SHA-256(sha256sum.txt)` covering the served certificate, and a
> `mr_config_id` committing to `compose_hash = SHA-256(the whole app-compose)`
> (`app_id` is a separate, platform-assigned value — see §6.1). That register is
> part of the signed TD report, so it needs no event-log replay — see
> `attest.ComposeHashFromMRConfigID`. Because the compose hash covers the whole
> app-compose, it attests **every** container in the CVM at once — ingress and
> gateway on the request path, plus the `cvm-identity` init container and the
> `prometheus-agent` sidecar.
>
> What that quote proves is "a CVM running exactly this app-compose obtained this
> certificate inside the TEE". Getting from there to "the endpoint I am talking to
> is that CVM" needs one step the quote cannot carry: the verifier's own handshake
> with the domain, compared against `cert-<DOMAIN>.pem` in the bundle (the CAA
> record dstack-ingress pins to its own ACME account is what stops a third party
> obtaining a different cert for the name). So this closes point 2 and moves point
> 1 rather than deleting it: the artifact exists, but it is **not** consumable by
> §4's `protocol/attest` path as written. That parser expects
> `enc_pub‖signer_addr‖version` in `report_data` and fails closed on anything
> else, so verifying `/evidences` needs a second verifier. That verifier now
> exists: `attest.EvidenceReportData` / `VerifyEvidenceReportData` for the
> cert-binding layout, and `client/evidence` for the bundle, the handshake and the
> certificate comparison — driven by `pcverify -gateway` (§10 step 2).
>
> The gateway therefore needs no quote of its own and exposes **no `/quote`
> route**. The only thing that could have required a distinct gateway quote — a
> value the cert quote cannot carry — was a gateway-issued per-response signature
> binding its own signing key; we have **decided not to add gateway response
> signing** (see §6.2), so no gateway quote is needed at all. Inference
> authenticity rides the provider's own SPEC §8 signature instead.
>
> **One narrow exception: `GET /evidence?nonce=` (nonce-bound quote).** A verifier
> that is not on the TLS connection — e.g. an AntSeed buyer, which only sees what
> its seller relays — cannot do the handshake step above, so a quote fixed at
> certificate issuance gives it no freshness. For that case the CVM mints a quote
> per request with `report_data[0:32] = SHA-256(nonce_hex ‖ e2e_pubkey_b64)` (zero
> padded; AntSeed's `nonce-pubkey-sha256-v1`), where `e2e_pubkey` is the served
> certificate's SubjectPublicKeyInfo. This does not reopen the decision above:
> - **no new key** — it binds the same ingress certificate key `/evidences` binds,
>   only refreshed with a caller's nonce;
> - **no gateway response signing** — §6.2 is unchanged;
> - **hardware-signed, not self-described** — §6.3 is unaffected.
>
> The quote is minted by a separate `quoter` container that holds the guest-agent
> socket; the gateway only relays it. The quoter accepts only a nonce and reads the
> public key from the certificate file itself, so a compromised gateway still cannot
> obtain a quote over any other `report_data`. What the quote proves is freshness and
> "a CVM running this compose holds this certificate key"; tying that to the
> connection a request actually used remains the consumer's job.

1. **Cert-binding quote**: a TDX quote from inside the CVM that commits to the served
   cert (via `report_data`) and to the deployment's `compose_hash` (via
   `mr_config_id`). Emitted by **dstack-ingress** (`/evidences`, see the decision box
   above), not by a gateway-issued quote API.
2. **Bind the TLS cert into that quote**: dstack-ingress puts
   `SHA-256(sha256sum.txt)` (which covers the served cert) in the quote's
   `report_data`, so the quote proves "measurement X controls *this* cert".
3. **Publish `measurement X ↔ cert fingerprint`** in a transparency log / on
   chain, and rely on **Certificate Transparency** for the cert itself.
4. **Continuous monitoring** (ideally run by 0G and/or a third party), so the
   guarantee is not left solely to end users.

### 6.2 What it proves / does not prove

- **Proves**: a genuine enclave with measurement X exists and controls the cert;
  swapping in a different endpoint requires either a different cert (**visible in
  CT**) or extracting the enclave key (**attestation says impossible**) — so
  cheating is **publicly detectable**.
- **Does not prove**: that *this specific browser request* went to that enclave.
  A plain browser only checks WebPKI, so the binding between "what the auditor
  validated" and "what the user connected to" is **detected, not enforced**.
- **On response signatures**: the gateway signs **no** response of its own. A
  gateway signature would only attest "the attested gateway enclave handled this
  response", not "the inference is genuine" — the gateway relays, it does not run
  the model — and endpoint identity is already covered by the cert binding, so it
  would add only a transferable, after-the-fact proof (a tier-3 nicety) at the
  cost of a second enclave key to attest. We skip it. Inference authenticity comes
  from the **provider's** own SPEC §8 signature, which the gateway verifies
  (`ZG_GATEWAY_VERIFY_RESPONSES`) and can carry through to the client; verifying
  that is client code, an out-of-band / after-the-fact check for a 0-code browser,
  not a live one.

Closing the "which endpoint did my request hit" gap is exactly what tier 3
(client code) does; by choosing "0 client code" we accept detection instead of
prevention.

### 6.3 The gateway's self-description is *not* part of this plane

`GET /v1/gateway/identity` returns what this CVM says it is: `app_id`,
`compose_hash`, the OS image its boot chain matched, the container list from its
`app-compose.json`, and which published release that compose text equals. It exists
because a browser panel has to be able to *show* what it is connected to, and a
browser cannot compute any of it: parsing a TDX quote, fetching Intel collateral and
reading the platform's `app-compose` are all cross-origin, and the load-bearing step
— comparing the served TLS certificate against the one the quote binds — is
impossible in JavaScript, which cannot see its own connection's peer certificate.

**It carries no evidential weight, and the implementation is written to keep it that
way.** The gateway signs nothing here and does not DCAP-verify its own quote — doing
so would prove nothing to a caller, since a gateway willing to lie about these values
would equally happily lie about having verified them. The response contains no
`"verified"` field of any shape. What makes it worth serving is that every value is
independently rederivable: `pcverify -gateway <domain>` reaches the same ones from
the published bundle, and it is the artifact to point at when the question is "is
this true?" rather than "what is this?".

Two properties follow, and both are enforced in code (`client/cmd/gateway/identity.go`):

- **The container list comes only from authenticated bytes.** The `app-compose.json`
  is checked against the quote's `compose_hash` before anything is read out of it; a
  mismatch reports `containers: null` rather than a list. Publishing a container list
  out of unchecked bytes would be the gateway vouching for itself, which is precisely
  what §6.2 says it must not do.
- **`containers[].source` says who published each image.** All the containers are
  covered by `compose_hash`; what differs is who answers for the contents. The label
  reads the reference's registry and namespace — our namespace on `ghcr.io`, the only
  registry we publish through — so it is a fact about the
  authenticated compose text rather than about whether a release lookup succeeded —
  `matched_release` is a property of the *deployment*, `source` of each *image*, and
  third-party images (`dstack-ingress`, `prometheus`) get a digest and never a release
  link. The same label, computed the same way, appears on §6.4's provider list.

This does not reopen the "no `/quote` route" decision (§6.1, including its one
exception for `GET /evidence`): publishing a parsed *description* of an attestation
is a different act from signing one.

### 6.4 What the gateway says about a *provider* is a relay — and it does carry verdicts

`GET /v1/providers/{address}/identity` answers the other half of the same panel: the
provider hop. For a provider this gateway has verified itself, it returns that
provider's serving `endpoint`, the `compose_hash` out of its verified quote, the
`containers` that hash commits to, and — unlike §6.3 — **verdicts**: `quote_dcap`,
`onchain_signer`, `measurement`.

"Verified itself" has two writers, and the second one is what makes the endpoint
usable in a panel. A served request records the provider it sealed to; the background
warmer (`-warm`, §4) records **every** provider in the router catalog, running the same
DCAP verification and the same on-chain signer comparison on each sweep. Without the
warmer the endpoint could only ever describe a request that had already happened, so
"show me what I would be sealed to" was unanswerable and a provider stayed invisible
until it was picked. With it, and with the sweep interval under the record TTL, the
whole catalog is continuously describable.

The two source a provider's endpoint from different places — a request from the
router's route preview, a sweep from the on-chain registry — so for one address they
can, in principle, verify two different enclaves and reach two different verdicts.
They agree in any healthy deployment, and where they agree the fresher verification
replaces the older one. Where they disagree the **served** record wins, and that
ordering is load-bearing rather than a preference: reporting the on-chain endpoint's
`pass` for a provider whose signer this gateway could not ground at the router's
endpoint would state something the gateway does not believe. That is wrong under either
verdict mode, and differently wrong in each — under warn the request went through, so
the record would vouch for the enclave a prompt was actually sealed to ungrounded;
under `-onchain-enforce` (the deployed setting) the candidate was refused, so it would
vouch for one the gateway declined to seal to at all. Either way it is the same failure
the request path avoids by recording rejected candidates instead of leaving an older
`pass` standing, and it must not return through the warmer.

That widens what the *set* of records discloses, and the widening is deliberate:
probing address by address now confirms catalog membership. It leaks nothing, because
the catalog is `GET /v1/providers` — proxied to the router unauthenticated, and read
without a credential by the warmer itself. The endpoint still exposes no **list**,
which is a separate property worth keeping: the set of providers a gateway recently
*served* is fleet telemetry, and covering every provider uniformly is exactly what
stops a per-address probe from revealing it.

`containers` reaches the wire only through a hash gate, and the gate is the whole of
its standing. The compose text rides in the quote reply's `tcb_info`, which Intel
does not sign, so it is worth nothing until SHA-256 over it equals the `compose_hash`
the *verified* quote commits to in `mr_config_id`. Past that gate it is the manifest
the enclave actually booted; short of it, it is discarded — a mismatch reports no
containers rather than a probably-right list, and logs, because the same shape covers
both a stale reply and a substitution attempt.

What it is **not** is a check. Nothing compared those images against an expected set, so
a panel may render the list but must not read its existence as approval. Hop 3 is not
that set: its allowlist is populated, but it pins the guest **OS image** and would say
nothing about container images even fully enforced. The missing piece is a per-service
baseline — see `client/evidence/compose/composereview.go`, which reads the same authenticated
manifest and reports how far it is from being one, and deliberately adjudicates nothing. The one finding it carries unaided is an **empty digest**:
an image pinned by tag leaves `compose_hash` committing to a *name* whose contents can
be republished under it, so the absence is rendered rather than hidden.

Each entry carries §6.3's `source` label, in the same two values, and making that
possible meant narrowing what the label claims. It cannot mean "traceable to a GitHub
release": no per-provider manifest is published, so for a provider there is no release
to trace to. It means **who published the image**, which an authenticated compose text
answers for a provider exactly as well as it does for us — and which one classifier
now answers for both endpoints, reading the reference's registry and namespace rather
than this repository's release namespace. That is the load-bearing part: a repo-scoped
rule stamps "third-party" on 0G's own broker image for shipping from another
repository, which is why the label was withheld here until it was replaced. Our
namespace on a registry we do *not* publish through collapses into `third-party`, a
direction that can fail to flag a lookalike but can never bless one; `pcverify`'s
origin column keeps that case distinct for a reader who needs it.

Which registries count is therefore the narrow set we actually publish through —
`ghcr.io`, and nothing else. Docker Hub sat in that set on the argument that a Hub
namespace is globally unique, so `0gfoundation/x` there names one specific account. It
came out when the label started describing a *provider's* compose text, which the
provider writes: the namespace does name one account, but nothing in this repository
establishes that the account is **ours**, since we never push there — so an
unregistered or squatted name was one unqualified reference away from a "published by
0G" stamp on a stranger's image. A registry we do not publish through cannot vouch for
a namespace, whether or not the name is unique.

The label is not a check either, and for a sharper reason than the list is: "0G
published it" says nothing about *which build* of it this is, so an image of ours with
a year-old CVE carries the same label as the current one. It sorts a list into "ask 0G"
and "ask upstream", and does not adjudicate.

The asymmetry with §6.3 is the point, so state it precisely. There, the gateway is
describing **itself**, and nothing verified anything, so a verdict of any shape would
be self-vouching. Here the gateway is reporting checks it genuinely **performed on a
third party** — a DCAP verification of that provider's quote against Intel's roots, a
comparison of the quote-bound signer against the on-chain `teeSignerAddress` — the
checks that decide whether it is willing to seal a user's prompt to that enclave at
all (`client/route`). Those are real
verifications. Withholding them would not make the endpoint humbler; it would hide the
only verification in the picture.

What they are not is the *reader's* verification. They are **relayed**, and their
weight rests entirely on trust chain A: the reader can verify this gateway itself
(§6.2, `pcverify -gateway`). So a UI must render them as "the gateway verified this
for you", never as "verified" — a compromised gateway would serve whatever it liked
here, exactly as in §6.3. Every response carries that caveat inline, in `verify`.

Three rules the implementation holds to (`client/cmd/gateway/provideridentity.go`,
`client/route/provideridentity.go`):

- **It fetches nothing.** The record is a byproduct of a verification that already
  happened — a served request, or a warmer sweep; an address this gateway has not
  verified itself is a `404`, not a lookup. That is what keeps the route from becoming
  a quote proxy — or a scanner — for arbitrary addresses, whichever writer filled the
  store: the warmer enumerates from the catalog on its own schedule, never from a
  caller's path parameter. Records are bounded in count and expire, because a verdict
  attests a point in time.
- **A verification that stops holding is withdrawn, not left to expire.** A sweep that
  can no longer verify a provider's quote drops that provider's record, the same
  eviction it performs on the quote cache. Declining to *write* is not enough once the
  warmer is running: a record then exists for practically every provider, so a failing
  sweep would leave the previous one's `pass` standing for the rest of its TTL —
  reporting an enclave as verified minutes after the gateway established it cannot
  verify it at all. The withdrawal is re-established per sweep, so a provider
  recovering from a blip is described again on the next one.
- **It returns no raw quote and no boot-chain registers.** Anyone who wants to redo
  the work should fetch the quote **direct from the provider** (`verify` names the
  URL), not through the party whose claims are under examination — the same reasoning
  that keeps the §8 signature off the router. Three hex registers are not actionable
  without a baseline anyway; the reader who needs observed values is the operator
  filling hop 3's allowlist, and that is `pcverify`'s job.
- **Every verdict is an explicit enum, never a null to be interpreted.** `pass` /
  `no_match` / `no_baseline` / `unavailable` / `not_checked` separate a finding about
  the provider from a gap in our own configuration. The distinction is the reason the
  vocabulary exists: `no_match` says this provider's image is not one we audited, while
  `no_baseline` says we audited none — and a panel that rendered the second as a failure
  would accuse every provider of running unaudited code. With
  `client/evidence/brokerimages.json` populated, `no_baseline` means a build whose
  allowlist was emptied; a provider on an unlisted image is `no_match` — in warn mode.
  Where the registry decides hop 3 (an environment with one deployed — staging), the
  verdict is its `PROVIDER_OS_IMAGE` record's: `no_match` for an image with no record in
  force, and `unavailable` when the registry could not be read; `no_baseline` does not
  occur there.
  Under `-attest-enforce` (the deployed setting) that provider has no record at all:
  the verification fails, nothing is sealed to it, and the address 404s, exactly as for
  a quote that fails DCAP. Whether an enforced check's `no_match` survives to this
  endpoint turns on **where the check sits relative to the record write**, not on
  whether it gates: the measurement is adjudicated inside quote verification, which
  fails before there is anything to record, whereas hop 5 is adjudicated after —
  `recordProviderIdentity` runs before the grounding error is returned — so a candidate
  refused by `-onchain-enforce` is recorded, carrying `onchain_signer: no_match`. Which
  is why a hop 5 fleet survey stays readable under enforce and a measurement survey has
  to be taken from a warn-mode gateway or `pcverify`.
- **A passing measurement names the image it matched.** `os_image` carries the
  allowlist entry's `name` (`client/evidence/brokerimages.json`, e.g.
  `dstack-nvidia-0.5.9`), so hop 3 reads as "this audited image" rather than a bare
  `pass`. Where the registry decides, the name is still the allowlist's, a label beside
  the record's `pass`, and absent for an image the registry approves and the list does
  not carry. The name comes from the verifier — `attest.BootChainPolicy` labels its
  entries and `attest.Verified.MeasurementImage` reports the one that matched — rather
  than from a second pass over the allowlist, which could name an entry other than the
  one the comparison actually accepted. It is a *label on the verdict*, not a check of
  its own: it is non-null only alongside `measurement: pass`, and what stands behind it
  is that file's audit — where the entry's values came from and whether they were
  recomputed from a published release. `null` still means nothing matched, and, as
  above, the verdict says which case produced it.

It lives on the gateway rather than the router for the same reason the rest of this
document exists: the router is untrusted by design, so its account of a provider's
identity could only ever be marked "does not participate in trust". The gateway is the
party that did the verifying.

## 7. Deployment: use dstack, not hand-rolled confidential TLS

The hard parts of §5.3/§6 — terminating TLS in a TEE, proving the cert is
TEE-controlled, keeping the key in the enclave, doing this across a scaled fleet
— are exactly what **dstack** (the runtime the broker already uses) provides as
managed features:

- **ZT-HTTPS / Zero-Trust TLS**: dstack-gateway terminates TLS inside a TEE and
  auto-provisions ACME certs, on the platform hostname
  `<app-id>-<port>.<base_domain>`. **Verified, with a caveat that decided the
  deployment:** the cert it serves is a *shared cluster wildcard*
  (`CN=*.<base_domain>`), so it proves the **gateway app** controls it — nothing
  about *our* app. The only link from the TLS session to our measured code is that
  the hostname carries our `app_id` and the gateway routes by it, i.e. trust in
  the platform's routing rather than a cryptographic binding.
- **What we deploy instead**: dstack-ingress inside our own CVM, on our own
  domain, with dstack-gateway doing **L4 passthrough** (the `…-<port>s` form, and
  the default for any SNI the gateway holds no cert for). TLS then terminates in
  *our* enclave and the cert is bound to *our* `app_id` (§6.1).
- **Fleet + LB**: dstack selects among replicas by app id, with TLS passthrough
  available — so the "which instance holds the key" routing problem is handled by
  the runtime rather than by us. **Verified in the gateway source, with a caveat
  that matters for capacity planning:** the custom-domain (passthrough) path uses
  the *same* selection as the platform hostname, but that selection is neither
  round-robin nor load-aware — it takes the few instances with the freshest
  WireGuard handshake, caches that candidate set for ~30s, races a TCP connect
  against them and keeps the first to answer, **per TCP connection** (so a
  keep-alive client stays pinned to one replica). Treat replicas as HA and
  headroom, not as an even split. See `deploy/phala/blue-green.md` "Scaling one
  side".
- **Runs on Phala Cloud, and on GCP / AWS**: dstack is one framework across
  clouds, so scaling on GCP does **not** require hand-building confidential TLS
  — run **dstack on GCP** to get GCP's scale *and* dstack's confidential
  plumbing. **[verify]**

### 7.1 Consequence: one attestation format

The broker already runs on Phala CVM (dstack, Intel TDX). Running the gateway on
dstack too means **the gateway and the broker emit the same TDX quote format**,
so the client's `attest` verification (issue #7) supports **one** flavor. Hand
-rolling on raw GCP would have added a second (Google attestation-token) flavor
— avoided by using dstack.

### 7.2 GCP vs Phala, honestly

Choosing GCP for *scale* is reasonable, but the confidential-TLS / attestation
work is the part GCP makes **more** DIY (managed HTTPS LBs terminate TLS at the
edge — the wrong place). The resolution is not "GCP vs Phala" but **dstack as
the framework** (on Phala Cloud to start; on GCP when scale demands), which
gives scale without the DIY confidential-TLS burden and keeps the single
attestation format.

## 8. When NOT to host the gateway

The gateway adds convenience/reachability (0-code clients, centralized routing/
fallback) but **adds one attested party that sees plaintext** and delivers only
tier 2.5. So:

- **Client can run our crypto (sidecar or WASM SDK)** → prefer **direct-seal to
  the provider** (tier 3, one fewer plaintext-seeing party). The gateway's only
  remaining value is centralizing routing or reachability (e.g. browsers that
  cannot reach provider endpoints directly due to CORS / network).
- **Client is a plain browser and tier 2.5 is acceptable** → the gateway is
  worth it, and this design (in-CVM TLS via dstack-ingress on our own domain, §7,
  + out-of-band validation) is how.

Do not host the gateway expecting it to *increase* privacy over direct-seal; it
does not.

## 9. Relationship to existing components

- Reuses **`client/core`** (`Complete` / `CompleteStream`) unchanged for the
  gateway→provider hop.
- Reuses **`protocol/wire`** for sealing to the provider and opening the sealed
  response.
- Depends on **`protocol/attest`** (issue #7) for quote verification on the
  gateway→provider hop. The gateway's *own* cert-binding quote comes from
  dstack-ingress's `/evidences` (§6.1); its `report_data` layout is a second,
  separate entry point in `attest` (`VerifyEvidenceReportData`) precisely because
  the §4.2 parser must keep failing closed on it.
- The **router** must accept the sealed request (0g-router#618) regardless of
  which client form produced it; the gateway is just another such client.

## 10. Phasing

1. **Gateway = the shared sidecar handler (`openaiproxy`) in a dstack CVM**, TLS
   terminated in that CVM by dstack-ingress on our own domain (§7,
   `deploy/phala/`). 0-code inference works, and the cert-binding quote is already
   published at `/evidences/`. **Done.** (It was tier "2, un-auditable" while step 2 was
   outstanding — internal/testing only; step 2 is what lifted it to 2.5.)
2. **A verifier for that cert-binding quote.** The cert binding itself is done
   (§6.1); what was missing is code that checks it. **Endpoint identity is now
   done** — `pcverify -gateway <domain>` (`client/evidence`, `client/cmd/pcverify`)
   verifies the bundle against its own `sha256sum.txt`, DCAP-verifies
   `/evidences/quote.json`, recomputes the `report_data` binding
   (`attest.VerifyEvidenceReportData`), and compares the **served** certificate
   against the bundle's, so an operator or auditor validates out of band with one
   command that exits non-zero on failure. Inference authenticity is the provider's
   SPEC §8 signature, verified independently on the gateway→provider hop; the
   gateway issues no signature of its own.

   **Code identity is also done**, via a shorter route than this doc first
   assumed. The verified quote's **`mr_config_id`** carries the dstack
   `compose_hash` directly — `0x01 ‖ SHA-256(app-compose.json) ‖ padding`
   (`dstack-types/src/mr_config.rs`, `MrConfig::V1`) — and that register is inside
   the signed TD report, so **no event-log replay is needed**: whatever verified
   the quote already authenticated it. `attest.ComposeHashFromMRConfigID` reads it.
   dstack 0.6 launches with **V3** instead, which carries only
   SHA-256 of a launch document the host writes; `evidence.ComposeHashOf` rebuilds
   that document from the event log — replayed to the verified RTMR3 first, so it
   does need the replay — and accepts the `compose-hash` it names only when the
   rebuilt document reproduces `mr_config_id` exactly (`client/evidence/mrconfig.go`).
   V2 is still not read.

   **`app_id` is not in that register, and is not derivable from it.** dstack assigns
   an app its id at creation and keeps it across compose upgrades
   (`dstack-util` derives `truncate(compose_hash, 20)` only when nothing assigned
   one), so the two agree only until a deployment's first upgrade.
   `attest.AppIDFromComposeHash` is that creation-time derivation and nothing more.

   From there `pcverify -gateway` closes the chain with no extra arguments: it reads
   the `app_id` from the served domain's `_dstack-app-address` TXT record — the
   record the platform's own gateway routes this domain by (`evidence.DiscoverAppID`)
   — fetches the app-compose from Phala Cloud's public attestations API
   (`evidence.FetchAppComposeFromCloud`, no API key), falling back to the CVM's guest
   agent at `<app_id>-8090.<base_domain>` with the base domain derived from the served
   domain's CNAME chain (`evidence.DeriveBaseDomain` — the served name ends at
   `gw.<base_domain>`, or dstack's `_.<base_domain>`), and checks `sha256 == compose_hash`
   (`evidence.VerifyAppCompose`) before believing anything in it. With several
   instances the one whose manifest hashes to *this* quote's `compose_hash` is the one
   read, so a blue/green pair cannot be reported as a mismatch. `-app-compose`
   supplies those bytes from a file instead — a deploy record, a release asset, a
   copy-paste — because the compose hash anchors them; nothing here needs Phala Cloud
   credentials, and `-no-cloud-api` drops the API entirely.

   Naming what *should* be running defaults to the newest 5 published releases
   (`-releases`), so the report says which release is live and flags "none of them";
   `-expect-compose-file` overrides that with a single pinned manifest. Neither DNS
   nor GitHub is trusted to decide anything: DNS only *locates* the app-compose — which
   `app_id` to ask about and which host to ask (a wrong or hijacked answer yields a
   failed lookup or a failed binding, never a false pass) — and a release asset is only
   ever compared against text the quote already authenticated. Both lookups are
   advisory when they happen by default and fatal when
   explicitly requested (or under `-strict`), so a network problem is never reported as
   a verification failure — nor silently as a pass: an advisory skip exits **3**, the
   code for "nothing failed, and not everything ran", never 0.

   **Code identity's remaining dependency — the OS image — is now pinned.**
   `mr_config_id` is host-chosen, so the compose hash is truthful only because the
   guest OS refuses to boot when it disagrees with the app-compose delivered; the
   verifier therefore also compares the quote's image registers — `MRTD` + `RTMR1` +
   `RTMR2`, via `attest.BootChainPolicy`, excluding `RTMR3` (`compose_hash` pins the app
   more precisely) and `RTMR0` (the VM shape, which this check does not need to
   establish) — against an allowlist embedded in the binary
   (`client/evidence/osimages.json`). **That allowlist is now populated** for the image
   the deployment runs, derived from the published guest-OS release and confirmed
   against a live quote, so the step checks rather than reports. An image that is not
   listed is a failure, so a new OS image version needs an entry before it is deployed
   — per version, not per deployment. Hop 3's broker allowlist in `trust-chain.md` is a
   separate file on the same mechanism (`client/evidence/brokerimages.json`) and is
   populated too; enforcing it waits on the provider fleet, not on the mechanism.
3. **Publish `measurement ↔ cert` (transparency log / on-chain) + monitoring**,
   so cheating is publicly detectable without per-user effort.
4. **Optional tier-3 path**: a WASM verify+seal SDK for clients that want
   per-request verification (reuses `attest` + `wire`); these may also bypass the
   gateway and seal directly to the provider.

## 11. Limitations & caveats

- **Tier 2.5, not tier 3**: detection, not prevention; relies on someone running
  validation (`pcverify -gateway`); default-trust for users who skip it. The
  user-facing statement of exactly this — what a pass proves, what remains trusted,
  and the current limits — is [`../verifying-the-gateway.md`](../verifying-the-gateway.md);
  keep product copy consistent with it rather than restating it.
- **The gateway CVM's OS measurement is pinned, with two stated caveats.**
  `mr_config_id` is
  host-supplied, and what makes it truthful is the guest refusing to boot when it
  disagrees with the real `app-compose.json`
  (dstack `config_id_verifier.rs`) — a check whose integrity rests on `MRTD` / `RTMR1` /
  `RTMR2` being the audited dstack OS. Those three measure the firmware, kernel and
  rootfs, i.e. every piece of code performing that check; `RTMR0` is excluded because it
  records the VM shape, which the check does not depend on, and pinning it would have
  cost an entry per (image, shape) pair rather than per image. The allowlist
  (`attest.BootChainPolicy`, `client/evidence/osimages.json`) carries the deployed
  image, computed with `dstack-mr` from the published guest-OS release matched to the
  CVM's `os_image_hash` and confirmed against a live quote — so a modified OS image that
  skipped the boot check no longer passes. (An image must be listed before it can be
  deployed on, so an entry can precede the quote that confirms it and says so.) The two caveats: the values come from the
  published release rather than a source rebuild, so that tarball is in the trust path
  until `reproduce.sh` runs in CI; and `MRTD` also depends on the host's page-add mode
  (`two_pass_add_pages`), recorded per entry. Both are properties of the derivation, not
  of what a match proves about the image.
- **Two enclaves see plaintext** (gateway + provider), vs one for direct-seal.
- **Metadata** (model, sizes, timing) is visible as in the router path.
- **The browser origin allowlist is not authentication.** Serving no-install
  browser clients requires CORS, so the gateway ships an allowlist (default: the 0G
  first-party app origins — a subset of what the router accepts — overridable per
  deployment via `ZG_GATEWAY_ALLOWED_ORIGINS`). It constrains which *web pages* a browser will let
  talk to the gateway; it constrains nothing else, because only browsers enforce it
  — any non-browser caller simply omits or forges `Origin`. Authorization remains
  the front-door credential gate plus the router's authoritative validation. The
  public evidence bundle is the one route deliberately outside that allowlist: it
  answers `Access-Control-Allow-Origin: *`, because it is static public data any
  `curl` already fetches and gating it on first-party origins would put "the evidence
  is checkable by anyone" out of reach of every web client (issue #73). Serving it
  from the gateway rather than from dstack-ingress changes nothing about what the
  bundle proves — it is self-authenticating, so the transport is not trusted.
- **A second container in the CVM opens the dstack guest-agent socket** —
  `cvm-identity`, an init container that reads this CVM's `instance_id` / `app_id`
  once at boot, writes them to a shared volume, and exits
  (`deploy/phala/docker-compose.yml`, `client/cmd/cvmid`). That socket is a
  privileged surface: the same agent derives keys and issues quotes. **dstack-ingress
  already mounts it** — it must, for the cert binding §6.1 rests on — and it is
  long-lived, so the socket is not and never was exclusive to one container. The
  narrower claim this design does support: the socket is kept off the **gateway**,
  the long-lived container that sees user prompts (it reads a plain JSON file
  instead), and adding `cvm-identity` introduces no new long-lived holder. Every
  mount is part of the measured compose, so a verifier sees exactly which
  containers hold it and for how long.
  It buys the one thing a replica cannot otherwise have: a name. Without it,
  replicas of one `app_id` produce unattributable interleaved logs and colliding
  Prometheus series (identical external and target labels), which makes running
  more than one CVM per side impractical.
  It does **not** change §6: the gateway still publishes no quote of its own and
  still exposes no `/quote` route, and endpoint identity still rests on
  dstack-ingress's cert-binding attestation. Note the identifiers are **not merely
  self-reported** — `dstack-util` extends both `app-id` and `instance-id` into
  RTMR3 at boot, so a verifier replaying the event log against a quote can confirm
  them. We do not verify them here (they feed operational labels, not decisions),
  but the attested path exists should they ever need to be evidence.
- Cloud/runtime specifics marked **[verify]** must be confirmed against current
  GCP / dstack documentation before implementation.

## 12. Open questions

- Per-instance keys vs a shared fleet key (via attestation-gated KMS): dstack's
  model likely dictates this — confirm how dstack-kms scopes derived keys across
  replicas. **[verify]**
- Where to publish `measurement ↔ cert` — reuse the on-chain registry the broker
  uses, or a dedicated transparency log?
- ~~Does the gateway pin one provider per request (like the sidecar) or offer
  provider selection to the 0-code client via a request field/header?~~
  **Resolved:** the gateway always routes (`client/route`). Per request it asks
  the router's route-preview API (`POST /v1/routing/preview`) which provider to
  use, then fetches that provider's enc key **and** signer address from the
  broker (`GET /v1/e2ee/pubkey`) — so nothing about the provider (endpoint, enc
  key, signer) is configured up front. The sealed fields are withheld from the
  preview call, so the prompt stays confidential. The sealed request itself is
  still POSTed to the **router** (at the surface's own path there — see
  `client/endpoint`, whose row carries it; the router is the centralized
  auth/billing point), pinned to the chosen candidate (`X-0G-Provider-Address`
  **plus** `X-0G-Provider-Identity`, fallback off) so the router forwards to
  exactly the provider whose key it was sealed to; the provider `endpoint` from
  preview is used only to fetch the enc key. Both halves of the pin, because the
  router keys a provider row `(model, address, provider_identity)`: an address
  fronting several same-model upstreams is re-ranked by price at execute time,
  so the address alone does not name the candidate that was previewed. The seal
  survives that substitution — the enc key is per broker — which is why it has
  to be pinned rather than caught: what changes is the price, the capabilities,
  and the upstream the broker names in its routing proof. A caller selects a
  specific provider by setting `X-0G-Provider-Address`,
  which the gateway forwards to preview so it returns that provider (this
  replaces a separate "pin/direct" mode). Client-side fallback over the
  remaining candidates, verifying the enc key out of an attestation quote, and
  resolving the provider **endpoint on chain** rather than trusting the router's
  reply are later steps (the last tracked in issue #18).
- Streaming through the in-enclave TLS + L4 LB — confirm no buffering is
  introduced on the dstack path (the sidecar already sets `X-Accel-Buffering:
  no`; the router's nginx sets `proxy_buffering off`).

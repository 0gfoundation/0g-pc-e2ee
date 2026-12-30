# Grafana dashboard — 0G-PC Gateway

[`0g-pc-gateway.json`](./0g-pc-gateway.json) is a ready-to-import Grafana
dashboard for the gateway's Prometheus metrics (see
[`client/metrics`](../../client/metrics) for the metric set, and
[`deploy/phala`](../phala) for how the `prometheus-agent` sidecar ships the
samples to your store).

## Import

Grafana → **Dashboards → New → Import** → upload the JSON (or paste it). On
import you pick the dashboard variables:

- **Data source** — any Prometheus-compatible source that holds the gateway's
  `remote_write` data.
- **Service** — filters by the `service` label. The `prometheus-agent` sets
  `external_labels: { service: 0g-pc-gateway }`, so pick that; the default (`All`)
  matches everything, including data that carries no `service` label.
- **Environment** — filters by the `env` label (`staging` / `mainnet`), which the
  agent stamps from `ZG_PROM_ENV`. When both environments remote_write into the
  same store this is how you scope the board to one; `All` shows both.
- **Instance** — filters by the `instance_id` label: which CVM produced the
  series. `service` and `env` are external labels and so are byte-identical
  across the replicas of one `app_id`; `instance_id` is the only label that
  separates them. It is a *target* label, written per CVM by the `cvm-identity`
  init container into the file_sd documents both scrape jobs discover from (see
  [`client/cmd/cvmid`](../../client/cmd/cvmid)), which is what puts it on `up`
  and the other synthesised per-scrape series too — not just on the exposition.
  Default `All` sums the replicas together, which is what you want for the RED
  panels; pick one when you are chasing a single replica. The option list comes
  from `up`, not from request traffic, so a replica that has served nothing still
  appears.

  `All` expands to `.*`, which also matches series carrying no `instance_id` at
  all — the shape you get when the guest-agent lookup failed at boot and
  `cvm-identity` wrote its file_sd documents unlabelled. Those series are visible
  under `All` and under no specific instance.

It can also be provisioned as a file-based dashboard (drop it in a folder your
Grafana `dashboards` provider watches). The `uid` is `0g-pc-gateway`.

## Layout

One dashboard, ten collapsible rows — one service, so cross-metric correlation
(latency vs quote-cache misses, open failures vs a bad provider) stays on one
screen:

1. **Overview — traffic & health**: request rate, 5xx/4xx ratio, in-flight,
   completion success ratio, E2EE open-failure rate; rate by route/status; HTTP
   latency p50/p90/p99 by route; in-flight against its configured limit, with the
   shed rate on the same axes. That last panel is where saturation and its
   consequence are visible together: a shed is a 503, so it is already in the
   "5xx ratio" and "rate by status" panels above, where it reads as a fault the
   gateway committed rather than as the limiter doing its job — subtract this
   series to get faults alone. It is also the panel that confirms or refutes the
   premise behind `route.retryGate` (row 4): that a router outage becomes
   gateway-wide shedding, because each retrying request holds its concurrency
   slot for the whole retry ceiling.
   Under it, **refused at the door**: the 503 sheds and the 408 body-read timeouts
   (an admitted request whose body did not arrive within the 60 s body-read deadline) as a
   count over the selected range, and again as rates on their own axis — on the
   in-flight panel shed/s is drawn against hundreds of in-flight requests and does
   not show. `body-read unbounded` there must stay 0: it counts requests the
   deadline could not be set on.
   A 499 in these panels is a tool-loop request whose caller went away before
   anything was written to it (design v3 E17), logged as a front proxy would:
   it is in the 4xx ratio and in rate by status, the caller's leaving, not a
   refusal. A loop answer already started when the caller left stays a 200.
2. **Completions**: outcome by result, and errors broken down by
   `source`/`stage` (gateway fault vs router/provider).
3. **Auto routing — model "0g/auto"**: from `zg_gateway_auto_routed_total`, one
   count per chat request naming "0g/auto" or a tier of it ("0g/auto-eco",
   "0g/auto-perf"). The share of each model the router chose over the selected
   range, and the rate by chosen model, by classified task, by result, by tier,
   by tier and chosen model, and failures by tier and result. `tier` is what the
   router says it applied, or, for a request that failed before it said so, what
   the model name asks for ("0g/auto" is `balanced`). `tier="none"` is a request
   the router chose a model for without naming a tier: its tiers are off. While
   they are, "0g/auto" successes count as `none` and its early failures as
   `balanced`, so a failure share per tier means nothing yet;
   "0g/auto-eco" and "0g/auto-perf" are refused as unknown models and count as
   `eco` and `performance` client errors, as does a caller refused for its own key
   or rules at any time. `tier="other"` is a
   tier or a name this gateway does not know: one this build predates, a
   misspelt one, or a malformed answer.
   `model="none"` is a request no model was settled for; it keeps its tier when
   the gateway refused the router's choice (encrypted_transit=required and a
   model it cannot seal). `task="general"` is one that was not classified.
   `model="other"`
   appearing means more than 128 distinct models were seen since the gateway
   started, more than the whole chat catalog: look at what the router is
   answering, or raise `maxAutoModelLabels` if the catalog has grown past it.
   With `-auto-retry` on, a request the chosen model refused (too long, or a
   parameter it does not take) still
   counts once here, under the model whose answer the caller got: the second on
   success, the first when the retry found no model or failed too.
   `zg_gateway_auto_retries_total{reason,result}` counts the refusals the retry
   acted on, and what came of each (no panel yet). It is not a count of all
   refusals: only ones the retry may act on (a 400/422 with the router's
   refusal_reason, at most 64 KiB, uncompressed or gzip, on a
   request that pins no provider and does not turn fallbacks off itself; an
   account's or API key's fallback setting is not visible here). A failing route
   preview counts as `no_alternative` too; the "auto retry" log line's `why` has
   its status and code when the router refused it, else `preview failed`. `success` is counted
   when the second answer starts; a stream that breaks later is still one.
   `zg_gateway_seal_decisions_total` counts such a request once, as
   `passthrough` if either attempt went to a model the gateway does not seal.
   A model it seals can still be sent in the clear (`encrypted_transit` `off`, or
   a `preferred` downgrade): that counts as `sealed` there, retried or not, and
   shows in the next one.
   `zg_gateway_encrypted_transit_decisions_total` is counted per attempt, so
   such a request can count there twice. `zg_gateway_completions_total` covers
   the sealed path only: a refused sealed attempt whose retry was answered in the
   clear is not in it.
4. **Route preview — the uncached control plane**: retried-preview ratio, failure
   rate, calls by outcome, preview latency p50/p99, attempts by result, and
   suppressed retries. This row exists because preview is the only outbound
   dependency on the request path with no cache in
   front of it — deliberately, since the ranking must reflect the live fleet — so
   its latency is a floor on every sealed request's latency, and its health is
   request health. Read **"Retried previews"** first: it is where a degrading
   router shows up while the error rate is still flat, because the retries are
   absorbing it. A ratio that climbs and stays up is the signal to go look at the
   router, not at this gateway. Two outcomes are broken out of `failed` on purpose,
   and neither belongs in a router alert: `canceled` is a caller that gave up
   mid-flight, and `rejected` is the router *answering* — a 4xx/429 for a caller's
   own bad credential or unknown model, or a well-formed reply with no candidates
   for the model asked for. Fold either in and one misconfigured tenant can hold
   the panel red forever. `failed` is what is left: we could not get a usable answer
   out of the router. The retried-ratio denominator is an allowlist of exactly those
   three retry-relevant outcomes (`ok`, `ok_retried`, `failed`) rather than "all but
   canceled": anything else in the denominator dilutes the ratio and hides the
   degradation it exists to show, and a denylist stops being right the moment an
   outcome is added.
   - **Calls and attempts answer different questions.** "Calls by outcome" is one
     series per chat request; "attempts by result" is one per HTTP attempt, and it
     is the triage view the calls series cannot give — whether the router is *flaky*
     (`retryable` climbing, the retries absorbing it) or *refusing us* (`rejected`
     climbing, nothing to absorb).
   - **The retry ceiling is budget + one attempt, not one attempt.** The budget
     (`route.previewRetryBudget`) only gates whether another attempt may *start*;
     an attempt already in flight is bounded by `previewAttemptTimeout` instead. So
     a router that fails slowly — say a proxy that 502s after 20s — gets one more
     attempt, and the end-to-end worst case is about twice the header timeout. Both
     bounds are real: without the per-attempt one, the shared client caps only the
     wait for headers and a dribbled body would leave a preview unbounded.
   - **`retries suppressed` rising means the router is fully down, not flaky.**
     Retrying an uncached dependency multiplies load on it exactly when it can
     least take it, and each retrying request holds its gateway concurrency slot
     for the ceiling above rather than for one attempt — so a router outage would
     turn into gateway-wide shedding, which the in-flight/limit/shed panel in row 1
     is what confirms. After a few consecutive answerless calls the
     retries switch themselves off (`route.retryGate`) until an answer comes back.
     The first attempt of every request is still made, so callers still get their
     real error; what stops is the amplification. Read it next to `failed`: both
     up together is an outage, `ok_retried` up with this flat is a degradation.
     The panel counts the retry ATTEMPTS not made, not the calls affected, so it
     reads as load shed — an upper bound, since the budget might independently have
     declined some of them.
5. **Data plane — the sealed request to the provider**: upstream failure ratio and
   candidate-fallback rate; attempts by outcome; buffered completion latency;
   stream time-to-first-frame and open duration; the §8 signature fetch and its
   latency. Rows 1–2 measure what this gateway *served*, which is preview +
   materialization + this; only this row isolates the hop that dominates it.
   Eight things to know when reading it:
   - **Why this ratio uses a denylist when the preview one uses an allowlist.** The
     rule is which way an omission fails. A *failure* ratio built as a denylist
     fails LOUD: a new outcome nobody classified lands in the numerator, the number
     goes up, and somebody looks. Built as an allowlist it would fail SILENT — a new
     failure mode simply would not count — and it would need every current failure
     outcome enumerated correctly. The retried-preview ratio is the mirror
     image: there a denylist fails silent (a new outcome dilutes the fraction), so it
     is an allowlist. Allowlist when omission causes silence, denylist when omission
     causes noise.
   - **`canceled`, `internal` and `http_4xx` are not provider failures** and are
     excluded from the failure ratio on both sides of the fraction. `canceled` means
     the caller went away mid-attempt — a closed tab, not a bad provider; `internal`
     is a fault in this gateway, which deserves its own attention and not a
     provider's blame; `http_4xx` is what `completeOnce` calls a client fault (auth,
     bad request, unknown model), and leaving it in was the §4 rule "a caller's own
     fault is never a router alert" applied to preview via `rejected` and then not to
     the data plane — a tenant spraying malformed requests moved a provider-health
     number. Excluded from BOTH sides, not just the numerator: kept in the
     denominator it would instead *dilute* a real provider failure rate, which is the
     same failure the preview ratio's allowlist exists to prevent. What is left is
     the honest base for this number — attempts where the provider had a chance to
     succeed. A 4xx spike is still visible in "attempts by outcome" next door; it
     just does not accuse anybody. The residual judgement call: a provider's own
     404 or 401 can be infrastructure rather than the caller, and those go
     uncounted here.
     `timeout` is the neighbouring case that *is* the provider: our own deadline
     fired because it went quiet.
   - **`unverified` and `unverifiable` are very different findings.** `unverified`
     means a §8 signature *was* retrieved and did not verify against the grounded
     signer — an integrity claim about a provider, and what the alert below pages
     on. `unverifiable` means it could not be retrieved at all, so nothing was
     proven either way; that is the broker having a bad minute, or us, and it is
     deliberately outside the integrity alert. The §8 fetch panel draws the same
     line for itself: `timeout` is OUR attempt deadline expiring mid-fetch,
     `canceled` is the caller leaving, and `internal` is a fetch that never
     happened (no endpoint to fetch from, or an endpoint/chatKey that would not
     form a URL). Only `failed` means the broker was asked and did not deliver,
     which is the one an operator can act on. All three used to be `failed` or
     `canceled`, which put our own deadline and our own gaps in the broker's
     number.
   - **`budget cut` is our ceiling firing, not anything upstream.** It counts
     requests where `core.resolveBudget` running out actually truncated the walk —
     it cut a candidate's materialization short, or it denied a fallback the walk
     would otherwise have made — and it is the only way to tell whether that
     ceiling is set anywhere near right, so read it against the buffered-latency
     p99. It is deliberately NOT on the failure ratio: the request failed, but the
     thing that failed it was us. Two cases are deliberately absent, both because
     the number is worthless if it also counts requests the ceiling did not change.
     A caller disconnecting mid-walk ends the walk silently — and is not a fallback
     either, since filing a closed tab as bad routing is what the fallback series
     exists not to do. And a failed attempt on the *last* candidate: a running
     attempt is never cut by the budget, so there the budget only decides whether
     to move on, and there was nothing to move on to. Counting it would book every
     request whose upstream is slower than the budget (90s, against a 1230s provider
     timeout) as a ceiling cut — manufacturing exactly the correlation with the
     latency p99 this bullet asks you to read, and on a single-provider deployment
     turning the panel into a slow-failure counter.
   - **A failing chain is bounded, in both factors.** `core.resolveBudget` charges
     materialization AND failed attempts, so the walk stops instead of paying
     `bufferedTimeout` once per candidate; `route.maxPreviewCandidates` bounds how
     many candidates the router can put in front of us in the first place. The
     ceiling is the budget plus the one attempt already running when it ran out —
     a running attempt is never cut, because that would cut a completion mid-stream.
     Watch `fallbacks` next to the completion-latency p99: if the p99 sits near the
     budget while fallbacks climb, requests are spending their whole allowance
     walking a bad chain.
   - **Candidate fallbacks are the only signal that the router's ranking is putting
     bad providers first.** The requests they cover *succeed*, so nothing else
     records them — not the error rate, not the completion outcome. A rate that
     climbs while everything looks green is a routing problem, not a gateway one.
     Failures on the *last* candidate are deliberately not counted: nothing was
     fallen back to, and counting them would light this panel up on any
     single-provider deployment.
   - **Stream TTFF and stream open duration answer different questions.** Open
     duration is set by how much the model has to say, so it is not a latency SLI;
     TTFF is what a streaming caller experiences. They are separate panels, and
     buffered latency is a third series again — mixing a 10-minute stream into the
     completion histogram is what makes such a panel unreadable.
   - **Both duration panels filter `result="ok"`.** `kind` alone was not enough:
     a 4xx rejected in 20ms and a caller who left after 200ms are attempts, but
     they are not completion latency, and while they were in the histogram they
     pulled down the same p99 the budget-cut bullet above tells you to read the
     resolve ceiling against. `upstream_attempt_duration_seconds` is therefore
     labelled `kind` × `result` (`ok|failed|canceled`) — coarser than the counter
     next door, which keeps the full outcome, because every outcome here would
     multiply the bucket series by it. `canceled` is its own value rather than part
     of `failed` for the same reason it is its own bucket on the counter, plus one
     specific to a histogram: its duration says when the caller left, not how long
     anything took. To ask "how long do doomed attempts take to give up", chart
     `result="failed"`; the panels here deliberately do not.
6. **Attestation & E2EE**: quote-cache hit ratio, verifications by result, verify
   latency, response-signature verification failures by reason (fetch vs
   signature), untrusted-measurement rate, E2EE open failures. Read the
   untrusted-measurement rate against the mode: with `ZG_GATEWAY_ATTEST_ENFORCE` on
   (as deployed) it is zero **by construction** — an unapproved OS image (unlisted, or
   with no registry record in force where the registry decides) fails the
   verification instead of taking the warn path, so it lands in "verifications by
   result" as an `error`. It is a signal only in warn mode, where it is the baseline
   that says whether enforce can be turned on.
7. **On-chain grounding (hop 5)**: ready-provider count, chain-RPC lookup-failure
   and signer-mismatch rates, all grounding outcomes, and revalidations. This row
   is what said whether `ZG_GATEWAY_ONCHAIN_ENFORCE` could be turned on — the criterion
   was `lookup_failed` and `mismatch` sitting at zero in warn mode, since every other
   outcome is one enforce would also have allowed — and now that it is on, the row is
   what says whether the gate is costing anything. Read the two failure classes
   separately — `mismatch`/`not_acknowledged` are verdicts about a provider,
   `lookup_failed` is our own chain RPC, and under enforce both are refused candidates —
   and note "Ready providers" uses `min` across the selected replicas, not a sum: one
   replica that can ground nothing is the number that matters, since it is the one
   failing every request.
8. **Provider checks**: the two judgements of what a provider runs, per quote
   verification — `runtime_release` (the broker build the CVM's RTMR3 records say it
   runs now, against the broker's signed release policy) and `provider_record` (the
   compose it booted, against the 0G Private Computer registry) — as `no_match` rates and
   by verdict, and the candidates `ZG_GATEWAY_PROVIDER_ENFORCE` refused, by check. Both
   verdicts are counted once per verification and provider, not per request. With
   enforce off (mainnet; staging has it on) the refusals panel stays empty and this row is
   the survey enforce is decided on, in the role row 7 played for on-chain enforce: turn it
   on when every provider being routed to reads `pass` in the provider-record panel, and
   `pass` or `not_checked` in the runtime-release one. Read `no_match` as the only finding;
   `no_baseline` (no registry record for the provider's compose), `not_checked` (no
   runtime image record, or the check is off) and `unavailable` (a check that did not run
   — on a new build or compose, for the moment its provenance is fetched or the registry
   read in the background) say nothing against a provider, and on mainnet, until its
   registry is deployed, `no_baseline` is all the provider-record panel shows.
   The row's second line is the provider's guest OS image looked up as a
   `PROVIDER_OS_IMAGE` record (`zg_gateway_provider_os_record_checks_total{verdict,list}`),
   split by what the built-in allowlist said about the same quote. Where the environment
   has a registry deployed (staging) the registry decides hop 3 and the allowlist is
   reported only; elsewhere (mainnet) the allowlist decides and this is observed. Either
   way agreement is `pass`/`pass`, and a series where one side is `pass` and the other is
   not is a disagreement — the warn log names the provider, the image and which side
   decides. On staging, a `verdict` other than `pass` under enforce is a provider that was
   refused at quote verification, the way an unlisted boot chain was.
   The third line is the providers of requests this gateway does not seal
   (`deploy/phala/README.md`, "It covers the requests that are not sealed as well"):
   `zg_gateway_cleartext_providers{verdict}`, how many of the providers the chain
   acknowledges the check's last sweep left under each verdict, and
   `zg_gateway_cleartext_provider_checks_total{verdict}`, which of them served. Read both.
   Under enforce a refused provider stops serving, so the second goes quiet and only the
   first still shows it.
9. **Warmer & DCAP collateral**: warmer last-success age (with alert-colored
   thresholds), sweep/provider outcomes, collateral cache + fetch latency.
10. **Process runtime**: goroutines, resident memory, CPU. These are the panels
   that are not summed, so they draw one line per replica; the legend is
   `{{instance_id}}` rather than Prometheus' own `instance`, which is the scrape
   address (`gateway:9464`) and therefore the same string in every replica.

## Server-tool metrics (not on the dashboard yet)

The gateway registers the series of its server-tool loop (docs/design/cloud-gateway.md
§5.5). They stay at rest on a gateway with no tool on; with `tool:web_search` on they
count its requests and calls.

- Gauges, always shown: `zg_gateway_tool_loop_inflight` (the loop's requests now) and
  `zg_gateway_tool_loop_inflight_limit` (its cap; 0 means no cap, no tool on, or a
  loop that cannot run on this gateway, which refuses its requests with 501, but
  not a `preferred` caller's: those pass as with no tool on and are not counted).
- Counters, which show no series until first counted:
  `zg_gateway_tool_loop_calls_total{tool,outcome,round}`,
  `zg_gateway_tool_loop_results_total{result,failure,round,stream,format}`,
  `zg_gateway_tool_loop_failed_charged_total{charge,failure,stream,format}`,
  `zg_gateway_tool_loop_failed_calls_total{kind,charge}`,
  `zg_gateway_tool_loop_failed_cost_total{kind,currency}`,
  `zg_gateway_tool_loop_failed_cost_unknown_calls_total{kind}` and
  `zg_gateway_tool_response_refusals_total{tool,reason}` (`reason`: `no_signature`,
  `unverified`, `invalid_output`, `wrong_tool`, `unusable`). Every label takes its value
  from a fixed set (anything else is `other`), and none carries request content.
- `tool_loop_results_total` takes the place of `tool_loop_requests_total{tool_rounds}`,
  which an earlier, unmerged version of the loop had and no release of the gateway
  ever exported; its labels differ, hence the new name. A panel or alert written
  against that branch must be rewritten for the new series.
- The `route` label of `zg_gateway_http_*` has one new value, `/v1/tools/`, instead of
  `other`, for a request whose decoded path is in the tools namespace but is not exactly
  `/v1/tools`: a path under `/v1/tools/`, or another spelling of `/v1/tools` itself
  (`/V1/tools`, `//v1/tools`), without regard to case, as sent or cleaned. The label
  is by path alone, so a path the evidence route serves that cleans into the
  namespace (`/evidences/../v1/tools/run`) is `/evidences/`, the evidence route's own
  label, which comes first. A request
  for exactly `/v1/tools` stays `other` whatever its method (so does `/v1%2Ftools`,
  which decodes to it), and so do paths that only start with the letters
  (`/v1/tools-x`, `/v1/tools.`, `/v1/toolsx`).

## Suggested alerts

The dashboard is for eyeballs; wire the actual alerts in your alerting stack. The
highest-signal ones:

- `rate(zg_gateway_response_open_failures_total[5m]) > 0` — sustained E2EE open
  failures (key/enc/AAD mismatch or frame tampering).
- `rate(zg_gateway_response_verification_failures_total{reason="signature"}[5m]) > 0`
  — a response failed §8 signature verification against the grounded signer: an
  integrity/authenticity failure of a provider (the `reason="fetch"` bucket is
  the softer, operational proof-retrieval failure; `reason="content_proof"` is a
  provider that offered content proofs and returned none).
- `sum by (tool, reason) (increase(zg_gateway_tool_response_refusals_total[10m])) > 0`
  — a tool ran, was as a rule charged for, and its answer was thrown away. The request goes on
  without it and succeeds, so no error rate shows it. By `reason`: `unverified` (the
  answer did not open, or its signature came and is wrong; an answer with no envelope at
  all is here too, since a stripped one looks the same) and `wrong_tool` are
  integrity failures of the provider: page. `no_signature` (the signature could not be
  fetched), `invalid_output` (too large, or not shaped as the tool's answer) and
  `unusable` (cut off while it was read) are operational: notify, and stop the tool if
  it goes on, since the calls are paid for nothing. A new series starts at 1, which
  `increase` does not see, so pair it with
  `sum by (tool, reason) (zg_gateway_tool_response_refusals_total unless zg_gateway_tool_response_refusals_total offset 10m) > 0`
  (after a gap in scraping, that one can fire once for an old count).
- `sum by (tool) (increase(zg_gateway_tool_loop_calls_total{outcome="failed"}[10m])) > 0`
  — wider than the one above: also calls that had no answer in time, and calls cut
  short by the caller leaving. Notify on a sustained rate.
- `time() - max(zg_gateway_warmer_last_success_timestamp_seconds) > 900` — the
  warmer has stalled (only meaningful when `-warm` is enabled).
- `sum(rate(zg_gateway_candidate_fallbacks_total[5m])) > 0.1` — the client keeps
  having to move off the provider the router ranked first. Every request this covers
  *succeeded*, so no other series shows it: the fallback repaired the outcome and
  charged the caller a second attempt for it. Sustained, it means the ranking is
  wrong, which is a router-side fix, not a gateway one. Split by `reason` before
  escalating — `upstream` is providers failing under load, `materialize` is
  candidates we cannot even prepare (quote, key or on-chain grounding).
- `sum(rate(zg_gateway_key_refreshes_total{outcome="unchanged"}[5m])) > 0.1` — a
  provider keeps rejecting requests for a stale enc key (409 `e2ee_key_mismatch`)
  while its own freshly verified quote still carries that key. The 409 comes through
  the router, so sustained, this is the router (or the broker) sending 409s the
  enclave's quote contradicts. `outcome="resealed"` is the healthy case: a broker
  rotated its key, our cached quote still held the old one, and the request was
  re-sealed to the new key and sent again; expect a burst per broker rollout.
- `sum(rate(zg_gateway_upstream_attempts_total{outcome=~"undecodable|unverified"}[5m])) > 0`
  — a provider answered 2xx with a body that would not open, or one whose §8
  signature was retrieved and did not verify. Both are integrity signals, not
  capacity ones, and they pair with the two E2EE alerts above; keep them out of any
  ratio built on `http_*`/`transport`, which are ordinary operational failures. Note
  what is deliberately absent: `unverifiable` (the signature could not be fetched at
  all) proves nothing about the provider, so it belongs to whoever owns the broker,
  not to a provider-integrity page. Same for `internal`, which is ours.
- `sum(rate(zg_gateway_preview_calls_total{outcome="ok_retried"}[5m])) /
  clamp_min(sum(rate(zg_gateway_preview_calls_total{outcome=~"ok|ok_retried|failed"}[5m])), 1e-9) > 0.05`
  — more than 5% of chat requests needed a route-preview retry to succeed. Nothing is
  failing yet, which is exactly why this is worth an alert: the retries are paying for
  a degrading router out of every caller's latency budget, and the request error rate
  will not show it until they stop being enough. Pair it with
  `sum(rate(zg_gateway_preview_calls_total{outcome="failed"}[5m])) > 0`, which is
  when they have. The denominator is an allowlist — `ok|ok_retried|failed`, the three
  outcomes where retry logic was actually in play — rather than "everything except
  canceled". That is deliberate: a denylist has to be revisited every time an outcome
  is added, and when `rejected` and `internal` arrived it was not, so a tenant
  spraying 401s could dilute a real 20% retry rate down to 0.2% and keep the alert
  quiet. `canceled` is a caller that disconnected, `rejected` is the router answering
  that caller's own 401/404/429 or reporting an empty fleet, and `internal` is a
  request this gateway could not even build; none of the three says anything about
  whether the router is degrading, so none belongs on either side of the fraction.
- `sum(rate(zg_gateway_encrypted_transit_decisions_total{reason="no_encrypted_provider"}[5m])) > 0`
  — requests whose caller permitted plaintext (`X-0G-Encrypted-Transit: preferred`)
  went out in the clear because no provider of their model could be sealed to. A
  broker outage — or a router listing nothing sealable — turns into plaintext for
  every such caller, quietly: each request succeeds. (A quote that does not verify or
  an on-chain signer mismatch does not: those are returned as errors.) Notify, and
  look at `materialize` fallbacks and the quote verification series alongside it.
- `zg_gateway_encrypted_transit_unknown_total > 0` (increase over any window) — the
  router sent an `encrypted_transit` value this gateway does not know; it is read as
  `required`, so callers may be refused. Upgrade the gateway.
- `rate(zg_gateway_onchain_grounding_total{outcome="mismatch"}[5m]) > 0` — a
  provider's quote-bound signer disagreed with the chain, and still disagreed after
  a live re-read. Not an operational blip: it means the enclave that answered is not
  the one the registry says it should be. Alert on any of it.
- `rate(zg_gateway_onchain_grounding_total{outcome="lookup_failed"}[5m]) > 0` — our
  chain RPC could not be read, past the retry AND the cache's grace window. With
  `ZG_GATEWAY_ONCHAIN_ENFORCE` on (as deployed) these are refused requests, so this is
  an availability alert on our own dependency, not a finding about a provider.
- `min by(instance)(zg_gateway_warmer_ready_providers) == 0 and on(instance)
  sum by(instance)(zg_gateway_warmer_sweeps_total) > 0` — a replica is up but has no
  usable provider at all, so it can serve nothing. This is the shape of a cold start
  during an upstream outage; it is also what the blue/green standby probe (`/readyz`)
  gates the cutover on, so a firing alert here explains a refused switch. The gauge is
  registered unconditionally but only ever set by a warmer sweep, so **without `-warm`
  it reads a constant 0** and a bare `== 0` would page forever on a healthy replica;
  the `and on(instance)` clause restricts it to replicas that have actually swept.
  Gated on sweep *attempts* rather than on `warmer_last_success_timestamp_seconds`
  deliberately: a replica whose every sweep fails outright never stamps a success, and
  that is the case most worth paging on, not one to suppress. Shipped compose sets
  `ZG_GATEWAY_WARM=true`, so the clause is a no-op there.
- `rate(zg_gateway_warmer_signer_refreshes_total{result="mismatch"}[5m]) > 0` — the
  warmer found a provider whose on-chain signer does not vouch for its quote-bound
  one. Under enforce that provider is unusable, and enough of them turn `/readyz`
  red and hold back a blue/green cutover; it is the same condition as a grounding
  `mismatch`, seen from the sweep rather than from a request.
- `sum(rate(zg_gateway_runtime_release_checks_total{verdict="no_match"}[15m])) > 0` and
  the same on `zg_gateway_provider_record_checks_total` — a provider runs a broker build
  that is not a release, or a compose whose registry record is no longer in force.
  Notify, do not page: with enforce off both are observed, so the gateway is still sealing
  to that provider (with it on, the next alert is the one to act on), and on today's fleet they fire (cn-19, cn-20, cn-41 run builds the policy
  refuses). The provider and the reason are in the warn log line of the same name; the
  provider-identity record has the verdicts.
- `sum(rate(zg_gateway_provider_enforce_refusals_total[5m])) > 0` — with
  `ZG_GATEWAY_PROVIDER_ENFORCE` on, candidates are being refused because what a provider
  runs does not pass. Page-worthy then, as an on-chain `mismatch` is: either a provider
  moved off its recorded deployment or off a release, or the release check cannot reach
  ghcr.io / Sigstore (`check="runtime_release"` and the log line say which). With
  enforce off it never fires.
- `max(sum by(instance_id)(zg_gateway_cleartext_providers{verdict=~"no_record|refuted|unverified"})) > 0`
  for 10m — a TEE provider the chain acknowledges does not pass the provider checks: no
  registry record for its compose (an upgrade, or a new machine, that was not registered
  first), a build that is not a release, or no answer for its quote. With
  `ZG_GATEWAY_PROVIDER_ENFORCE` on it is out of routing. The warn log names it.
- `sum(rate(zg_gateway_cleartext_provider_checks_total{verdict=~"no_record|refuted|unverified"}[15m])) > 0`
  — a request that was not sealed was answered by a TEE provider that does not pass. With
  `ZG_GATEWAY_PROVIDER_ENFORCE` off (mainnet) this is part of the survey for turning
  it on, and fires until every such provider has a registry record. On, notify: the router
  used a provider it was told not to, or one that stopped passing while it was answering.
- `rate(zg_gateway_onchain_revalidations_total{result="ok"}[5m]) > 0` — informational
  rather than a page: a stale or cached reading disagreed but a live re-read agreed,
  which is the signature of a benign broker-signer rotation. Worth noticing during a
  provider upgrade, worth investigating if it happens with no upgrade under way.
- quote-cache hit ratio falling toward 0, or `quote_verification` errors rising —
  providers failing verification, or the warmer not keeping the cache hot.

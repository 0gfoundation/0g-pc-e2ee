// Package metrics defines the Prometheus instrumentation shared by the two
// client-core proxy forms and exposes the /metrics handler the gateway serves.
//
// The collectors are process-global and registered once here; every proxy form
// that (transitively) imports this package increments them, but only the
// gateway mounts Handler() — on a SEPARATE internal listener that is not
// published through the dstack tproxy ingress — so the local sidecar carries the
// instrumentation without ever exposing or shipping it (cmd/sidecar starts no
// metrics server).
//
// Redaction discipline (load-bearing): the gateway is a confidential-TEE enclave
// (docs/design/cloud-gateway.md), so its operator-visible metrics must not become
// a side channel for the plaintext the E2EE seal protects — the same constraint
// openaiproxy.LogRequests keeps for the access log. Every label defined here is
// low-cardinality and content-free: route templates, HTTP methods, status codes,
// and fixed outcome enums. A provider address, endpoint URL, request id, model
// name, or any other caller-supplied value must NEVER become a label value. The
// two model labels that exist are bounded where they are declared: the seal
// gate's to the configured allowlist, auto routing's to a capped set of the
// router's own answers (see autoRouted).
//
// Which CVM produced a series is deliberately NOT decided here. It is a TARGET
// label, applied by the scraper from the file_sd document cmd/cvmid writes (see
// deploy/phala/docker-compose.yml). Stamping it exporter-side instead — via
// WrapRegistererWith, which this package briefly did — cannot work: Prometheus
// synthesises up, scrape_duration_seconds and the other per-scrape series from
// target labels alone, so they would never carry it. `up` is the extreme case;
// it exists precisely when the exposition could NOT be read, so no label this
// process produces can ever reach it — and `up` per replica is the signal most
// worth alerting on. client_golang says the same thing about its own API:
// WrapRegistererWith "should not be used to add fixed labels to all metrics
// exposed".
package metrics

import (
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
)

// namespace/subsystem prefix every metric with zg_gateway_ (the scraped form is
// always the gateway; the sidecar shares the code but is never scraped).
const (
	namespace = "zg"
	subsystem = "gateway"
)

// registry is a dedicated registry rather than the global default: it keeps the
// exposition to exactly the collectors registered here (plus Go/process), and
// avoids cross-test double-registration panics on the global default.
var registry = prometheus.NewRegistry()

// verifyBuckets sizes latency histograms for the DCAP verify + collateral paths,
// which range from a warm-cache few milliseconds to multi-second cold fetches —
// wider and longer-tailed than the default HTTP buckets.
var verifyBuckets = []float64{0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60}

// previewBuckets sizes the route-preview latency histogram: verifyBuckets with one
// bucket ABOVE that call's own ceiling — retry budget plus one attempt, ~2x
// controlPlaneHeaderTimeout — so a preview that runs all the way to the ceiling is
// measurable instead of collapsing into +Inf right at the boundary.
var previewBuckets = []float64{0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120}

// upstreamBuckets sizes the data-plane attempt histogram, which needs a far wider
// range than verifyBuckets: a buffered completion can legitimately run up to
// core's bufferedTimeout (20m30s) and a stream can stay open up to the router's
// whole-stream cap (3540s, under Cloud Run's 3600s), so the buckets run to 3600 —
// without that, every long-but-healthy stream would pile into +Inf and the p99
// would be unreadable exactly when it matters. The stream first-frame histogram
// shares these buckets: that wait is bounded by the response-header wait (20m30s)
// and the stream idle watchdog (10m30s), so its top bucket stays empty.
var upstreamBuckets = []float64{0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120, 300, 600, 900, 1800, 3600}

// httpBuckets sizes the per-route HTTP latency histogram: Prometheus's default
// buckets, which resolve the fast routes (catalog, health, evidence) down to 5ms,
// continued with upstreamBuckets' long tail. A streamed completion is handled
// for as long as it streams — up to the router's 3540s whole-stream cap — and
// with the default's 10s top bucket every one of them landed in +Inf, leaving
// the inference routes' quantiles unreadable.
var httpBuckets = append(slices.Clone(prometheus.DefBuckets), 30, 60, 120, 300, 600, 900, 1800, 3600)

var (
	// HTTP layer (openaiproxy.LogRequests) — the RED signals for every request.
	httpRequests = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "http_requests_total",
		Help: "Total HTTP requests handled, by route template, method, and status code.",
	}, []string{"route", "method", "status"})
	httpDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "http_request_duration_seconds",
		Help: "HTTP request handling latency, by route template.", Buckets: httpBuckets,
	}, []string{"route"})
	httpInFlight = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "http_requests_in_flight",
		Help: "HTTP requests currently being served.",
	})

	// Overload shedding (openaiproxy.LimitInFlight) — the sealed inference path's
	// concurrency ceiling. The limit is exported alongside the counter so an alert
	// can watch headroom (in-flight approaching the cap) without hardcoding a
	// number only the deployment knows.
	//
	// Mind the scope mismatch if you write that ratio: http_requests_in_flight
	// counts EVERY request (health probes, the router passthrough), while this
	// limit bounds only the sealed path. Those extras are short-lived and sealed
	// requests are the long-held ones, so the ratio is a good approximation of
	// headroom — but it is an approximation, and it reads slightly high.
	inFlightLimit = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "inflight_limit",
		Help: "Configured max concurrent sealed inference requests; 0 when the cap is disabled.",
	})
	// Sheds also land in http_requests_total{status="503"}, so a naive 5xx alert
	// pages on the limiter doing its job. Subtract this series to get faults
	// alone; the access log makes the same split with shed=true at Warn.
	requestsShed = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "requests_shed_total",
		Help: "Sealed inference requests refused with 503 because the in-flight limit was reached. Also counted in http_requests_total{status=\"503\"} — subtract this to isolate genuine faults.",
	})
	// Request bodies that missed openaiproxy.BoundBodyRead's deadline — a client that
	// sent its headers and then did not finish its body in time — each answered 408.
	bodyReadTimeouts = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "body_read_timeouts_total",
		Help: "Inference requests whose body did not arrive within the body-read deadline, answered 408.",
	})
	// Requests BoundBodyRead could not bound because the response writer chain does
	// not reach the connection. Expected to stay 0; any count is a wiring bug.
	bodyReadUnbounded = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "body_read_unbounded_total",
		Help: "Inference requests served without a body-read deadline because the response writer could not carry one. Should stay 0.",
	})

	// Completion outcome (openaiproxy) — attributes each chat completion to where
	// a failure originated (core.Error.Source/Stage), so a gateway-side fault is
	// distinguishable from a router/provider one without parsing logs.
	completions = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "completions_total",
		Help: "Chat completions by result (success|error), originating source, and stage.",
	}, []string{"result", "source", "stage"})

	// E2EE open failures (core.logOpenFailure) — an AEAD open failure is a
	// security-relevant signal (key/enc/AAD mismatch, dropped/reordered frame, or
	// an intermediary-injected bound field); a rising rate is worth alerting on.
	openFailures = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "response_open_failures_total",
		Help: "Sealed-response frames that failed to open (AEAD authentication failure).",
	})
	// Which way each inference request was routed by the per-model seal gate
	// (cmd/gateway/sealmodels.go), and why. This is the only signal for the one
	// failure this feature has: a model gains E2EE support on the network, nobody
	// adds it to the gateway's list, and its traffic keeps going to the router in
	// the clear — correct-looking, and silent. Watch `decision="passthrough"`.
	//
	// `model` is bounded to the CONFIGURED list plus the literal "other". The raw
	// value is caller-supplied and unbounded, so labelling by it would let one
	// client mint a time series per request; "other" keeps the cardinality equal
	// to the config's size while still answering "is model X being sealed".
	//
	// One per request. An "0g/auto" request the retry sent twice counts for the
	// attempt that was answered with, except that when only the other one was a
	// passthrough it counts as that. As for any request, sealed here is the
	// gate's decision: one the sealed path then sent in the clear
	// (encrypted_transit off, or a preferred downgrade) is in
	// encrypted_transit_decisions_total.
	sealDecisions = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "seal_decisions_total",
		Help: "Inference requests by seal decision (sealed|passthrough) and reason, " +
			"with the model bucketed to the configured allowlist or \"other\". " +
			"A retried \"0g/auto\" request counts once, as passthrough if either attempt was.",
	}, []string{"model", "decision", "reason"})
	// Auto routing (cmd/gateway/autoroute.go): one per chat request naming
	// "0g/auto" or a tier of it ("0g/auto-…"), by the task it was classified
	// as, its tier, the model the router chose for it, and how the request
	// ended. This is the selected-model distribution: sum by
	// (model), or by (task, model) to see the ranking at work.
	//
	// task is the classifier's tag (a fixed set of 34), "general" when the
	// request was not classified, or "none" when it failed before a task was
	// settled. model is the router's choice, "none" when none was chosen
	// (the preview refused, or the gateway refused the choice), "other" past
	// the cap. Neither is caller-supplied, and neither tells the operator
	// anything the router does not already get per request: the task rides the
	// model-choice preview in the clear, and the router picks the model. The
	// router is not trusted, though, so model is bounded here — a lowercase
	// id-shaped value, the first maxAutoModelLabels distinct ones by name and
	// "other" after that — and a misbehaving router cannot mint a series per
	// request.
	//
	// tier is what the router answered: eco, balanced or performance; "none"
	// when it chose a model and named no tier (a router without tiers); "other"
	// for any other value. A request that failed before the model-choice preview
	// named a tier counts under the one its model name asks for, so that a tier
	// with no model to offer shows as failing: "0g/auto" is balanced, a name the
	// gateway does not know is "other".
	//
	// result is the status class of the response this gateway wrote: ok (< 400),
	// client_error (4xx), server_error (5xx). A stream that fails after its 200
	// counts as ok; completions_total has that split, by source and stage.
	autoRouted = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "auto_routed_total",
		Help: "Chat requests naming model \"0g/auto\" or a tier of it, by classified task, tier " +
			"(eco|balanced|performance: what the router applied, or what was asked for if it failed first; \"none\" if " +
			"the router named none, \"other\" if unknown), the model routing chose " +
			"(\"none\" if none was chosen, \"other\" past the label cap) and result " +
			"(ok|client_error|server_error, from the response status).",
	}, []string{"task", "tier", "model", "result"})

	// "0g/auto" refusals the retry acted on, by reason (context_length |
	// unsupported_parameter) and result: success (the second model's answer, any
	// status below 400, started going out; a stream that breaks later is still
	// one),
	// no_alternative (nothing was sent again: no other model, the preview
	// failed, or the model could not be sent to), failed (the second model
	// failed too) or caller_gone (the caller left before the retry came to any
	// of these). On no_alternative and failed the caller got the first refusal.
	// Only refusals the retry may act on are counted: with -auto-retry on, a
	// request that pins no provider and leaves fallbacks on, a 400 or 422
	// carrying the router's refusal_reason, at most 64 KiB, uncompressed
	// or gzip. It is not a count of all refusals.
	autoRetries = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "auto_retries_total",
		Help: "\"0g/auto\" refusals (too long, or a parameter) the gateway's retry acted on, by reason " +
			"(context_length|unsupported_parameter) and result: success (another model started answering), " +
			"no_alternative (nothing was sent again), failed (the other model failed too) or " +
			"caller_gone (the caller left before an answer). " +
			"Not every refusal: only those the retry may act on, with -auto-retry on.",
	}, []string{"reason", "result"})

	// Requests on a sealed surface that went to the router in the clear, or were
	// refused, because of their encrypted_transit (0g-router #1215, G1) — by the
	// policy that applied (off | preferred | required | unknown, for a router that
	// sends none) and why: `policy_off` (the caller allowed plaintext), the
	// request field the encrypted channel cannot carry (`response_format_url`),
	// or `no_encrypted_provider` (no provider of the model could be sealed to).
	// The plaintext rows under `preferred` are the downgrades: the evidence for
	// retiring `response_format: "url"` once few callers still need it.
	// Counted per attempt, not per request: a "0g/auto" request the gateway's
	// retry sends twice can count twice.
	transitDecisions = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "encrypted_transit_decisions_total",
		Help: "Sealed-surface requests sent in the clear or refused because of encrypted_transit, " +
			"by outcome (plaintext|refused), policy and reason. Counted per attempt: " +
			"a retried \"0g/auto\" request can count twice.",
	}, []string{"outcome", "policy", "reason"})
	// route-preview answers whose encrypted_transit this build does not know,
	// read as required (route.normalizeTransit). Non-zero means the router has a
	// value the gateway predates: upgrade the gateway.
	unknownTransit = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "encrypted_transit_unknown_total",
		Help: "Route-preview answers with an encrypted_transit value this gateway does not know, read as required.",
	})
	verificationFailures = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "response_verification_failures_total",
		Help: "§8 response-signature verification failures by reason (fetch|signature|content_proof).",
	}, []string{"reason"})

	// Route preview (route.preview) — the ONE outbound dependency on the request
	// path with no cache in front of it, deliberately, since the ranking must
	// reflect the live fleet. So its health is request health directly, and its
	// latency is request latency: everything else (quote, collateral, on-chain
	// signer) is normally served from a warm cache and shows up in the counters
	// above only on a miss.
	previewAttempts = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "preview_attempts_total",
		Help: "Route-preview HTTP attempts by result: ok; retryable (transport failure, a body that " +
			"dropped, or a 5xx — another attempt follows); rejected (the router ANSWERED definitively — " +
			"a 4xx/429, or a well-formed reply with no candidates — usually about the caller or the " +
			"fleet, not about the router); broken (it answered with a body that will not decode, which " +
			"IS the router misbehaving); canceled (the caller gave up mid-attempt); internal (a " +
			"request this gateway could not even build — our own configuration).",
	}, []string{"result"})
	previewCalls = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "preview_calls_total",
		Help: "Route-preview CALLS (one per chat request, whatever its attempt count) by outcome: " +
			"ok, ok_retried, rejected, failed, canceled, internal. Watch ok_retried: it is where a degrading " +
			"router shows up while the error rate is still flat, because the retries are absorbing " +
			"it. Alert on failed, NOT on rejected: rejected is the router answering a caller (a bad " +
			"credential, an unknown model) or reporting an empty fleet, so folding it in lets one " +
			"misconfigured tenant pin an alert meant for the router. canceled is the caller leaving.",
	}, []string{"outcome"})
	previewRetrySuppressed = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "preview_retries_suppressed_total",
		Help: "Route-preview retry ATTEMPTS not made because the router had stopped answering " +
			"altogether (see route.retryGate). Retrying an uncached dependency multiplies load " +
			"on it exactly when it can least take it, and holds a gateway concurrency slot for " +
			"the retry ceiling rather than one attempt, so a router outage would become " +
			"gateway-wide shedding. The first attempt of every request is still made, so this " +
			"rising means requests are still being served their real error, just without the " +
			"amplification — read it next to preview_calls_total{outcome=\"failed\"}.",
	})
	previewDuration = prometheus.NewHistogram(prometheus.HistogramOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "preview_duration_seconds",
		Help: "End-to-end latency of one route-preview call, retries and their backoff included. " +
			"This sits in front of every sealed request, so it is a floor on request latency.",
		// previewBuckets, not verifyBuckets, whose top finite bucket is 60s — exactly
		// this call's own ceiling (retry budget + one attempt), so the worst case
		// would land in +Inf.
		Buckets: previewBuckets,
	})

	// Data plane (core) — the sealed POST to the router and what came back. This is
	// the expensive hop and the one that carries the long timeouts, the candidate
	// fallback and the streams, so it is metered on its own rather than left to be
	// inferred from the inbound http_* series: those measure the gateway's whole
	// handling, which is preview + materialization + this, and cannot say which
	// part moved.
	upstreamAttempts = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "upstream_attempts_total",
		Help: "Data-plane attempts against one provider, by kind (buffered|stream) and outcome: ok; " +
			"http_429/http_4xx/http_5xx/http_other (a status came back); transport (no response at " +
			"all — never reached it, or it never answered); body (the response dropped mid-read, or " +
			"a stream ended before its final frame); undecodable (a 2xx whose sealed body would not " +
			"decode or open); not_stream (a 200 that was not an event stream); unverified (the §8 " +
			"signature was retrieved and did not verify — an integrity claim about the provider); " +
			"unverifiable (the signature could not be retrieved at all, so nothing was proven either " +
			"way — operational, and deliberately apart from unverified so a broker's bad minute " +
			"cannot page anyone as a provider integrity failure); timeout (our own provider deadline " +
			"or stream idle watchdog — " +
			"the provider went quiet); canceled (the CALLER went away); internal (a fault in the " +
			"gateway itself). The last two are deliberately NOT failure buckets: a closed tab is not " +
			"a provider's fault, and our own bug should not be filed as one either.",
	}, []string{"kind", "outcome"})
	upstreamDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "upstream_attempt_duration_seconds",
		Help: "Duration of one data-plane attempt, split by kind because the two distributions are " +
			"different questions: buffered is the completion's whole latency, stream is how long the " +
			"stream stayed open (see upstream_stream_ttff_seconds for the latency a streaming caller " +
			"actually feels). Split by result (ok|failed|canceled) as well, because a histogram over " +
			"ALL attempts is not a latency series: a 4xx rejected in 20ms and a caller that left " +
			"after 200ms both drag the completion p99 down, and that p99 is what the budget-cut " +
			"runbook says to read the ceiling against. Chart result=\"ok\" for latency. canceled is " +
			"kept out of failed for the same reason it is kept out of every failure bucket next " +
			"door, and because its duration is set by when the caller left rather than by anything " +
			"upstream. Coarsened to three values on purpose: the counter next door carries the full " +
			"outcome vocabulary, which here would multiply every bucket series by it.",
		Buckets: upstreamBuckets,
	}, []string{"kind", "result"})
	streamTTFF = prometheus.NewHistogram(prometheus.HistogramOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "upstream_stream_ttff_seconds",
		Help: "Time to first delivered frame of a stream — the latency a streaming caller feels, " +
			"which the attempt duration cannot show (a stream that runs for minutes may have " +
			"produced its first token instantly).",
		// upstreamBuckets, not verifyBuckets: the wait for a first frame is bounded
		// only by the header wait (20m30s) and the stream idle watchdog (10m30s), so a 60s top
		// bucket would put every degraded stream in +Inf — unreadable exactly when
		// this panel matters.
		Buckets: upstreamBuckets,
	})
	walkBudgetExhausted = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "walk_budget_exhausted_total",
		Help: "Requests where core.resolveBudget running out actually truncated the candidate walk " +
			"— it cut a materialization short, or denied a fallback the walk would otherwise have " +
			"made. Not counted when a failed attempt on the LAST candidate happens to exhaust it: a " +
			"running attempt is never cut by the budget, so there it only decides whether to move " +
			"on, and there was nothing to move on to. This is " +
			"the only signal that a request was ended by OUR ceiling rather than by " +
			"anything upstream, and therefore the only way to tell whether that ceiling is set " +
			"anywhere near right. Read it next to the buffered completion-latency p99: this rising " +
			"with the p99 pinned near the budget means requests are spending their whole allowance " +
			"walking a bad chain.",
	})
	candidateFallbacks = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "candidate_fallbacks_total",
		Help: "Times the client moved on to the next provider candidate, by reason: upstream (an " +
			"attempt failed transiently and was re-sealed to the next) or materialize (the candidate " +
			"could not be prepared at all — its quote, key or on-chain grounding failed). Sustained " +
			"either way means the ranking the router hands us is putting bad providers first.",
	}, []string{"reason"})

	keyRefreshes = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "key_refreshes_total",
		Help: "Times a provider rejected a request for a stale enc key (409 e2ee_key_mismatch) and " +
			"the client re-read that key, by outcome: resealed (the key had rotated; re-sealed and " +
			"sent again), unchanged (the re-read key is the one just rejected; fell back), failed " +
			"(the re-read failed or was throttled; fell back) or unsupported (static provider). " +
			"resealed tracks broker key rotations meeting cached quotes; sustained unchanged means " +
			"409s the provider's own current key contradicts.",
	}, []string{"outcome"})

	// §8 response-signature fetch (route.SignatureFetcher), which goes DIRECT to the
	// provider's broker — the router does not proxy it — once per response.
	signatureFetchCalls = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "signature_fetch_calls_total",
		Help: "§8 signature fetches (one per verified response) by outcome: ok, ok_retried, failed " +
			"(the broker was asked and did not deliver), timeout (OUR deadline for the attempt " +
			"fired mid-fetch), canceled (the caller left), internal (we never asked it — no " +
			"endpoint to fetch from, or an endpoint/chatKey that would not form a URL). " +
			"ok_retried is expected traffic, not an incident: the broker writes the signature at " +
			"end-of-response, so a just-finished response can momentarily 404 — but a ratio that " +
			"climbs means every response is paying the backoff. timeout, canceled and internal are " +
			"split out of failed because none of them is the broker's; see route.endedBy for the " +
			"two cases that split imperfectly.",
	}, []string{"outcome"})
	signatureFetchDuration = prometheus.NewHistogram(prometheus.HistogramOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "signature_fetch_duration_seconds",
		Help: "End-to-end latency of one §8 signature fetch, retries and backoff included. It is " +
			"serial with the response, so it is added to every verified completion.",
		Buckets: verifyBuckets,
	})

	// Attestation / quote verification (route) — the trust-model core.
	quoteVerify = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "quote_verifications_total",
		Help: "DCAP quote verifications actually performed (cache misses), by result.",
	}, []string{"result"})
	quoteVerifyDuration = prometheus.NewHistogram(prometheus.HistogramOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "quote_verification_duration_seconds",
		Help: "Latency of a performed DCAP quote verification (quote fetch + verify).", Buckets: verifyBuckets,
	})
	quoteCache = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "quote_cache_lookups_total",
		Help: "Quote-cache lookups by result (hit|miss); the warmer exists to keep hit high.",
	}, []string{"result"})
	measurementUntrusted = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "quote_measurement_untrusted_total",
		Help: "Genuine quotes whose measurement was not in the allowlist (attest warn mode).",
	})
	// The broker build a provider's CVM runs now, judged from its RTMR3 runtime records
	// (route/runtimerelease.go), whether or not provider enforce acts on it. The verdict label is the
	// provider-identity vocabulary: pass, no_match, unavailable, not_checked.
	runtimeRelease = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "runtime_release_checks_total",
		Help: "Quote verifications by the verdict on the broker build the provider runs now.",
	}, []string{"verdict"})
	// Candidates refused under provider enforce (route/enforce.go), by which check did not
	// pass: runtime_release or provider_record. A candidate failing both counts in both.
	providerEnforceRefusals = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "provider_enforce_refusals_total",
		Help: "Candidates refused under provider enforce, by the check that did not pass (runtime_release, provider_record).",
	}, []string{"check"})
	// Requests this gateway did not seal, by the verdict on the provider the router says
	// answered (route/cleartext.go). Under its enforce, anything refused here
	// (no_record, refuted, unverified) is a router that did not honour the block list.
	cleartextProviders = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "cleartext_provider_checks_total",
		Help: "Cleartext responses by the verdict on the provider that served them " +
			"(pass|no_record|refuted|unverified|supply_line|gpu_outside_tee|unknown).",
	}, []string{"verdict"})
	// The on-chain providers those requests can reach, by the same verdict, as of the check's
	// last sweep.
	// The counter above cannot show a provider being refused: under enforce it stops
	// serving, which is what nothing being wrong looks like there.
	cleartextFleet = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "cleartext_providers",
		Help: "Providers the chain acknowledges, by the last sweep's verdict on them for cleartext requests " +
			"(pass|no_record|refuted|unverified|gpu_outside_tee).",
	}, []string{"verdict"})
	// The compose a provider's CVM booted against its record in the registry
	// (route/providerrecord.go), whether or not provider enforce acts on it. Counted once per
	// quote verification and provider, however many requests share that verification, when
	// the registry has answered.
	providerRecord = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "provider_record_checks_total",
		Help: "Provider quote verifications (once per verification and provider) by the verdict on the provider's compose against its registry record.",
	}, []string{"verdict"})
	// The OS image a provider's CVM booted against its PROVIDER_OS_IMAGE record in the
	// registry (route/provideros.go), labelled with the built-in allowlist's verdict on the
	// same quote. Observe only; counted like providerRecord.
	providerOSRecord = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "provider_os_record_checks_total",
		Help: "Provider quote verifications (once per verification and provider) by the verdict on the provider's OS image against its registry record (verdict), and by the built-in allowlist's verdict on the same image (list).",
	}, []string{"verdict", "list"})

	// On-chain signer grounding (route.groundSignerOnChain, trust-chain hop 5).
	// The outcome label separates the two classes an operator must not conflate:
	// mismatch/not_acknowledged are verdicts about the PROVIDER (the reason enforce
	// mode exists), while lookup_failed is a verdict about OUR OWN chain RPC. In
	// warn mode this counter is the baseline that says whether enforce can be
	// turned on at all; after that, a nonzero mismatch rate is the alert-worthy
	// signal, since it means a quote-bound signer disagreed with the chain.
	// gpu_outside_tee is neither: the chain says the provider's model does not run in a
	// TEE (SPML or standard), and it is skipped in both modes, counted once per candidate
	// dropped. A steady rate means requests for a model only such providers serve, "0g/auto"
	// ones it is ranked first for included, or a router that does not honour their exclusion
	// (route/sealable.go).
	onchainGrounding = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "onchain_grounding_total",
		Help: "On-chain signer grounding attempts by outcome " +
			"(ok|ok_stale|mismatch|not_acknowledged|lookup_failed|gpu_outside_tee).",
	}, []string{"outcome"})
	onchainRevalidations = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "onchain_revalidations_total",
		Help: "Live re-reads forced because a negative verdict rested on stale or cached " +
			"evidence, by what the fresh evidence then said (ok|negative|lookup_failed).",
	}, []string{"result"})

	// PROXY protocol on the listen port (cmd/internal/proxyproto). Deliberately no
	// address label: the client address leaves the TEE through remote_write if it is
	// ever put here, and its cardinality is unbounded.
	proxyHeaders = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "proxy_header_connections_total",
		Help: "Connections to the listen port by PROXY protocol outcome: proxied (a v2 header " +
			"named a TCP client), local (a valid header naming no client: LOCAL or a non-TCP " +
			"family), loopback (exempt, e.g. the -health probe), refused (header missing or malformed).",
	}, []string{"result"})

	// Log push (client/logpush) — the copy of the log sent to the operator's
	// receiver. A rise in unauthorized means the token is wrong or rotated away and
	// records are not being kept; any dropped entries are records lost for good.
	logPushBatches = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "log_push_batches_total",
		Help: "Log batches posted to the receiver, by outcome: ok, retry (a failed post that " +
			"will be retried), rejected (400/413, dropped), unauthorized (401, dropped).",
	}, []string{"outcome"})
	logPushDropped = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "log_push_dropped_entries_total",
		Help: "Log records not delivered to the receiver, by reason: queue_full, too_large " +
			"(over 8 KiB), rejected, unauthorized, shutdown, receiver (dropped by the receiver).",
	}, []string{"reason"})

	// Warmer (route/warmer.go) — the background sweep keeping the quote cache hot.
	warmerSweeps = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "warmer_sweeps_total",
		Help: "Warmer sweeps by result (ok|list_failed).",
	}, []string{"result"})
	warmerProviderRefresh = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "warmer_provider_refreshes_total",
		Help: "Per-provider warmer refreshes by result (ok|endpoint_failed|verify_failed|gpu_outside_tee).",
	}, []string{"result"})
	warmerSignerRefresh = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "warmer_signer_refreshes_total",
		Help: "Per-provider on-chain signer refreshes by the warmer, by result " +
			"(ok|failed|mismatch|unchecked). failed is our chain RPC; mismatch is the chain " +
			"declining to vouch for the quote-bound signer, which under enforce makes that " +
			"provider unusable and can hold back a blue/green cutover; unchecked is a reading " +
			"that acknowledged someone but had no quote-bound signer to compare against, " +
			"because the quote refresh failed first (see verify_failed).",
	}, []string{"result"})
	warmerReadyProviders = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "warmer_ready_providers",
		Help: "Providers the last warmer sweep prepared end to end (endpoint + quote + " +
			"on-chain signer). Zero while the process is up means no request could be " +
			"served — alert on it; it is also what the blue/green standby probe gates on.",
	})
	warmerReadyTeeLines = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "warmer_ready_teetls_lines",
		Help: "TeeTLS lines ready for sealed inference at the last sweep or recheck.",
	}, nil)
	warmerReadyToolLines = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "warmer_ready_tool_lines",
		Help: "Tool lines (TeeTool) a tool call could be sealed to at the last sweep or recheck. " +
			"Only with -teetool; 0 means every tool call fails. Not part of readiness.",
	}, nil)
	warmerLastSuccess = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "warmer_last_success_timestamp_seconds",
		Help: "Unix time of the last completed warmer sweep; alert if it stops advancing.",
	})

	// DCAP collateral fetch/cache (dcap/collateral.go) — the Intel PCS / PCCS
	// dependency and the dedup cache that shields it (quantifies #44).
	collateralCache = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "collateral_cache_lookups_total",
		Help: "DCAP collateral cache lookups by result (hit|miss).",
	}, []string{"result"})
	collateralFetch = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "collateral_fetches_total",
		Help: "DCAP collateral fetches to the upstream (PCCS/Intel PCS) by result.",
	}, []string{"result"})
	collateralFetchDuration = prometheus.NewHistogram(prometheus.HistogramOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "collateral_fetch_duration_seconds",
		Help: "Latency of an upstream DCAP collateral fetch (cache miss).", Buckets: verifyBuckets,
	})
)

// The gateway's tool loop (design v3 §7a, L2 and L7). Every label takes its
// value from a fixed set, whatever a caller passes: a value outside it is
// counted as "other" (an E code, an outcome) or clamped (a round), so no
// request can grow a label's values. None carries request content: no model
// name, query, link or file.
//
// All are registered whether or not a tool is on: the two gauges show at 0, and
// a counter shows nothing until it is first counted.

// The fixed values of the tool loop's labels.
const (
	// kind / tool: what a call was.
	ToolKindModel     = "model"
	ToolKindWebSearch = "web-search"
	ToolKindWebFetch  = "web-fetch"
	ToolKindFileParse = "file-parse"

	// outcome of one tool call (tool_loop_calls_total).
	ToolCallSuccess     = "success"
	ToolCallToolError   = "tool_error"
	ToolCallLinkRefused = "link_refused"
	ToolCallBusy        = "busy"
	ToolCallFailed      = "failed"

	// result of one loop request (tool_loop_results_total).
	ToolLoopCompleted     = "completed"
	ToolLoopFailedResult  = "failed"
	ToolLoopClientGone    = "client_gone"
	ToolLoopPlaintext     = "plaintext"
	ToolLoopShedResult    = "shed"
	ToolLoopRejected      = "rejected"
	ToolLoopMisconfigured = "misconfigured"

	// charge of a failed request or call (tool_loop_failed_*).
	ToolChargeCharged = "charged"
	ToolChargeMaybe   = "maybe"

	// format of a loop request.
	ToolFormatChat     = "chat"
	ToolFormatMessages = "messages"

	// Reasons for ToolResponseRefusal.
	ToolRefusalWrongTool     = "wrong_tool"     // the response's tool is another tool
	ToolRefusalInvalidOutput = "invalid_output" // the output cannot be returned as it is
	ToolRefusalUnusable      = "unusable"       // cut off, does not open, or does not verify

	// toolLabelOther stands for a value outside a label's set.
	toolLabelOther = "other"
	// toolLoopMaxRound is the loop's last model round (5 rounds of calls, then
	// the answer).
	toolLoopMaxRound = 6
)

var (
	toolKinds       = labelSet(ToolKindModel, ToolKindWebSearch, ToolKindWebFetch, ToolKindFileParse)
	toolOnlyKinds   = labelSet(ToolKindWebSearch, ToolKindWebFetch, ToolKindFileParse)
	toolOutcomes    = labelSet(ToolCallSuccess, ToolCallToolError, ToolCallLinkRefused, ToolCallBusy, ToolCallFailed)
	toolResults     = labelSet(ToolLoopCompleted, ToolLoopFailedResult, ToolLoopClientGone, ToolLoopPlaintext, ToolLoopShedResult, ToolLoopRejected, ToolLoopMisconfigured)
	toolCharges     = labelSet(ToolChargeCharged, ToolChargeMaybe)
	toolFormats     = labelSet(ToolFormatChat, ToolFormatMessages)
	toolCurrencies  = labelSet("0g", "usd")
	toolRefusalSet  = labelSet(ToolRefusalWrongTool, ToolRefusalInvalidOutput, ToolRefusalUnusable)
	toolFailureCode = labelSet("", "E3a", "E3b", "E8", "E8a", "E8c", "E8d", "E8e", "E8f", "E8g", "E8h", "E8i", "E8j",
		"E9", "E9a", "E9b", "E10", "E11", "E12", "E13", "E14", "E15", "E17", "E18", "E19")
)

func labelSet(vs ...string) map[string]bool {
	m := make(map[string]bool, len(vs))
	for _, v := range vs {
		m[v] = true
	}
	return m
}

// inSet is v when set has it, else toolLabelOther.
func inSet(set map[string]bool, v string) string {
	if set[v] {
		return v
	}
	return toolLabelOther
}

func roundLabel(round int) string { return strconv.Itoa(min(max(round, 0), toolLoopMaxRound)) }

// toolRefusals: one per tool response in the tool loop the gateway refused
// after the router answered 200, which the router may have charged for.
// wrong_tool is the one to alert on: the request's `tool` is bound (contract
// v2 §3.1), so a verified answer naming another tool means an enclave answered
// for a tool it was not asked to run.
var toolRefusals = prometheus.NewCounterVec(prometheus.CounterOpts{
	Namespace: namespace, Subsystem: subsystem, Name: "tool_response_refusals_total",
	Help: "Tool responses the tool loop refused after a 200, by tool (web-search|web-fetch|file-parse) and reason (wrong_tool|invalid_output|unusable).",
}, []string{"tool", "reason"})

// ToolResponseRefusal counts one response of tool refused after a 200; a tool
// or reason outside its set is counted as "other".
func ToolResponseRefusal(tool, reason string) {
	toolRefusals.WithLabelValues(inSet(toolOnlyKinds, tool), inSet(toolRefusalSet, reason)).Inc()
}

var (
	toolLoopCalls = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "tool_loop_calls_total",
		Help: "Tool calls the tool loop made, by tool (web-search|web-fetch|file-parse), outcome " +
			"(success|tool_error|link_refused|busy|failed) and model round (0 for files).",
	}, []string{"tool", "outcome", "round"})
	toolLoopResults = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "tool_loop_results_total",
		Help: "Requests the tool loop finished, by result (completed|failed|client_gone|plaintext|shed|rejected|misconfigured), " +
			"failure (the design's E code, empty when completed), round (0 before round 1), stream and format (chat|messages).",
	}, []string{"result", "failure", "round", "stream", "format"})
	toolLoopFailedCharged = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "tool_loop_failed_charged_total",
		Help: "Tool loop requests that did not complete after a call was charged (charge=charged) or may have been (maybe), by failure, stream and format.",
	}, []string{"charge", "failure", "stream", "format"})
	toolLoopFailedCalls = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "tool_loop_failed_calls_total",
		Help: "Calls of the requests in tool_loop_failed_charged_total, by kind (model|web-search|web-fetch|file-parse) and charge (charged|maybe).",
	}, []string{"kind", "charge"})
	toolLoopFailedCost = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "tool_loop_failed_cost_total",
		Help: "The router's total_cost (as its x_0g_trace reports it, unverified) of those calls, by kind and currency " +
			"(0g: wei; usd: micro-USD). For magnitude only: a large wei value is not exact in a float.",
	}, []string{"kind", "currency"})
	toolLoopFailedCostUnknown = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "tool_loop_failed_cost_unknown_calls_total",
		Help: "Those calls whose cost is not known (no answer, no trace, or no total_cost or currency in it), by kind.",
	}, []string{"kind"})
	toolLoopInFlight = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "tool_loop_inflight",
		Help: "Requests holding a tool loop slot now: from the slot taken to the slot given back, which is before the answer is written.",
	})
	toolLoopLimit = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace, Subsystem: subsystem, Name: "tool_loop_inflight_limit",
		Help: "The tool loop's own cap on requests served at once; 0 when there is none: no cap set, no tool on, or the loop cannot run on this gateway.",
	})
)

// ToolLoopCall counts one tool call of the loop.
func ToolLoopCall(tool, outcome string, round int) {
	toolLoopCalls.WithLabelValues(inSet(toolOnlyKinds, tool), inSet(toolOutcomes, outcome), roundLabel(round)).Inc()
}

// ToolLoopResult counts one loop request as it ends (design v3 L7): its
// result, the E code it failed with ("" when completed), the round it ended
// in, whether the caller streamed, and its format.
func ToolLoopResult(result, failure string, round int, stream bool, format string) {
	toolLoopResults.WithLabelValues(inSet(toolResults, result), inSet(toolFailureCode, failure), roundLabel(round),
		strconv.FormatBool(stream), inSet(toolFormats, format)).Inc()
}

// ToolLoopFailedCharged counts one loop request that did not complete and was
// or may have been charged.
func ToolLoopFailedCharged(charge, failure string, stream bool, format string) {
	toolLoopFailedCharged.WithLabelValues(inSet(toolCharges, charge), inSet(toolFailureCode, failure),
		strconv.FormatBool(stream), inSet(toolFormats, format)).Inc()
}

// ToolLoopFailedCall counts one call of such a request; cost is its
// total_cost, known only with a currency of the set ("0g", "usd") and a
// finite, non-negative value: with any other currency, or none, or a cost that
// is NaN, infinite or negative, the call is counted as one of unknown cost and
// adds nothing to the cost counter.
func ToolLoopFailedCall(kind, charge, currency string, cost float64) {
	kind = inSet(toolKinds, kind)
	toolLoopFailedCalls.WithLabelValues(kind, inSet(toolCharges, charge)).Inc()
	if !toolCurrencies[currency] || math.IsNaN(cost) || math.IsInf(cost, 0) || cost < 0 {
		toolLoopFailedCostUnknown.WithLabelValues(kind).Inc()
		return
	}
	toolLoopFailedCost.WithLabelValues(kind, currency).Add(cost)
}

// ToolLoopFailedFreeCall counts one tool call of such a request whose router
// trace had no billing at all: it cost nothing (toolloop.Call.Free), which is
// not a cost unknown.
func ToolLoopFailedFreeCall(kind, charge string) {
	toolLoopFailedCalls.WithLabelValues(inSet(toolKinds, kind), inSet(toolCharges, charge)).Inc()
}

// ToolLoopStarted and ToolLoopFinished bracket one loop request's slot.
func ToolLoopStarted()  { toolLoopInFlight.Inc() }
func ToolLoopFinished() { toolLoopInFlight.Dec() }

// SetToolLoopLimit publishes the loop's cap.
func SetToolLoopLimit(n int) { toolLoopLimit.Set(float64(n)) }

func init() {
	registry.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		httpRequests, httpDuration, httpInFlight, inFlightLimit, requestsShed, bodyReadTimeouts, bodyReadUnbounded,
		completions, openFailures, verificationFailures, sealDecisions, transitDecisions, unknownTransit, autoRouted, autoRetries,
		previewAttempts, previewCalls, previewDuration, previewRetrySuppressed,
		upstreamAttempts, upstreamDuration, streamTTFF, candidateFallbacks, keyRefreshes, walkBudgetExhausted,
		signatureFetchCalls, signatureFetchDuration,
		quoteVerify, quoteVerifyDuration, quoteCache, measurementUntrusted, runtimeRelease, providerRecord, providerOSRecord, providerEnforceRefusals, cleartextProviders, cleartextFleet,
		onchainGrounding, onchainRevalidations,
		proxyHeaders,
		logPushBatches, logPushDropped,
		warmerSweeps, warmerProviderRefresh, warmerSignerRefresh,
		warmerReadyProviders, warmerReadyTeeLines, warmerReadyToolLines, warmerLastSuccess,
		collateralCache, collateralFetch, collateralFetchDuration,
		toolRefusals, toolLoopCalls, toolLoopResults, toolLoopFailedCharged, toolLoopFailedCalls,
		toolLoopFailedCost, toolLoopFailedCostUnknown, toolLoopInFlight, toolLoopLimit,
	)
}

// Handler returns the HTTP handler that serves the Prometheus exposition format.
// The gateway mounts it on a separate internal listener that is NOT published
// through the dstack tproxy ingress, so the metrics stay reachable only from the
// CVM-internal docker network (the co-located Prometheus-agent scraper), never
// the public endpoint.
func Handler() http.Handler {
	return promhttp.HandlerFor(registry, promhttp.HandlerOpts{})
}

// RouteLabel maps a request path to a bounded route-template label, so the raw
// path (which could carry caller-controlled, high-cardinality, or sensitive
// content on an unexpected route) never becomes a label value. Only the routes
// the gateway serves itself get their own label; everything else — including the
// paths the gateway reverse-proxies to the router — collapses to "other".
//
// The sealed surfaces come from endpoint.All rather than being listed here. They
// used to be: the list named /v1/chat/completions and not /v1/images/generations,
// so every sealed image request was labelled "other" — indistinguishable on a
// dashboard from router passthrough — from the day that surface shipped. A row
// added to the table now gets its label the same day.
func RouteLabel(path string) string {
	switch path {
	case "/healthz", "/readyz":
		return path
	}
	for _, ep := range endpoint.All {
		if path == ep.Path {
			return path
		}
	}
	// The public evidence bundle, collapsed to ONE label rather than one per file:
	// it is a template, and the filenames are attacker-suppliable (a 404 for any
	// path under the prefix would otherwise mint a series). Worth separating from
	// "other" because it is the only unauthenticated, cacheable, browser-reachable
	// route the gateway serves — traffic to it says something different from traffic
	// bound for the router, and it must be visible when a verifier page hammers it.
	if path == "/evidences" || strings.HasPrefix(path, "/evidences/") {
		return "/evidences/"
	}
	// Async job polls, one label for all of them: the job id is caller-chosen
	// and, for a sealed job, carries the key that opens it.
	if len(path) >= len("/v1/async/jobs/") && strings.EqualFold(path[:len("/v1/async/jobs/")], "/v1/async/jobs/") {
		return "/v1/async/jobs/"
	}
	// The tools namespace but the catalog's own spelling, as one label since
	// the rest of the path is caller-chosen (endpoint.InToolsNamespace). The
	// catalog, forwarded in the clear, stays "other", as on main, whatever the
	// method.
	if in, catalog := endpoint.InToolsNamespace(path); in && !catalog {
		return endpoint.ToolsPath + "/"
	}
	return "other"
}

// HTTPRequest records one completed HTTP request: its count (by route/method/
// status) and its handling latency (by route).
func HTTPRequest(route, method string, status int, dur time.Duration) {
	httpRequests.WithLabelValues(route, method, strconv.Itoa(status)).Inc()
	httpDuration.WithLabelValues(route).Observe(dur.Seconds())
}

// IncInFlight / DecInFlight bracket a request for the in-flight gauge.
func IncInFlight() { httpInFlight.Inc() }
func DecInFlight() { httpInFlight.Dec() }

// SetInFlightLimit publishes the configured concurrency ceiling (0 = disabled).
// Called once at wiring time, so the series exists before any load arrives —
// otherwise an alert on the in-flight/limit ratio would have no denominator on a
// gateway that has not yet been busy.
func SetInFlightLimit(n int) { inFlightLimit.Set(float64(n)) }

// RequestShed records one request refused because the gateway was at capacity.
// Worth alerting on at any sustained non-zero rate: it means real requests are
// being turned away, which is the intended behavior but never a steady state.
func RequestShed() { requestsShed.Inc() }

// BodyReadTimeout records one request whose body missed the body-read deadline.
func BodyReadTimeout() { bodyReadTimeouts.Inc() }

// BodyReadUnbounded records one request served without a body-read deadline.
func BodyReadUnbounded() { bodyReadUnbounded.Inc() }

// Completion records one chat-completion outcome. For a success, source and
// stage are "none"; for a failure they carry core.Error.Source()/Stage.
func Completion(result, source, stage string) {
	completions.WithLabelValues(result, source, stage).Inc()
}

// ResponseOpenFailure counts one sealed-response frame that failed to open.
func ResponseOpenFailure() { openFailures.Inc() }

// ResponseVerificationFailure counts one §8 response-signature verification
// failure, by reason ("fetch", "signature" or "content_proof").
func ResponseVerificationFailure(reason string) {
	verificationFailures.WithLabelValues(reason).Inc()
}

// PreviewAttempt counts one route-preview HTTP attempt. result is a fixed
// low-cardinality label, and route.previewResult is its single definition —
// re-listing the values here is what let this comment drift to naming one that is
// never emitted while omitting two that are. See the metric's Help for what falls
// in each.
func PreviewAttempt(result string) { previewAttempts.WithLabelValues(result).Inc() }

// PreviewRetrySuppressed counts n retry attempts the retry gate declined to make.
// n is the attempts remaining when the gate closed, so this measures amplification
// shed rather than calls affected — the budget might independently have declined
// some of them, which makes it the ceiling removed rather than an exact saving.
func PreviewRetrySuppressed(n int) { previewRetrySuppressed.Add(float64(n)) }

// PreviewCall records one route-preview call — one per chat request, whatever its
// attempt count — and its end-to-end latency including any retries. outcome is a
// fixed low-cardinality label derived from the attempt result that ended the call
// (route.previewResult.callOutcome), plus ok_retried for a success that needed a
// retry; that method is the single definition.
func PreviewCall(outcome string, dur time.Duration) {
	previewCalls.WithLabelValues(outcome).Inc()
	previewDuration.Observe(dur.Seconds())
}

// UpstreamAttempt records one completed data-plane attempt against a provider and
// how long the upstream call took. kind is "buffered" or "stream"; outcome is a
// fixed low-cardinality label (see the metric's Help).
func UpstreamAttempt(kind, outcome string, dur time.Duration) {
	upstreamAttempts.WithLabelValues(kind, outcome).Inc()
	upstreamDuration.WithLabelValues(kind, attemptResult(outcome)).Observe(dur.Seconds())
}

// attemptResult coarsens an attempt outcome to the duration histogram's result
// label. Three values rather than the counter's full vocabulary, which here would
// multiply every bucket series by it — and three rather than two, because
// "canceled" is not a failure (the same rule the counter's Help states) and its
// duration is set by when the caller left, so folding it into either neighbour
// distorts that neighbour.
//
// The two literals are core's outcome vocabulary (core.UpstreamOK,
// core.UpstreamCanceled). This package deliberately does not import core, so they
// are pinned to it by TestAttemptResultMatchesCoreVocabulary rather than by the
// compiler: renaming an outcome without it would silently relabel every attempt.
func attemptResult(outcome string) string {
	switch outcome {
	case "ok":
		return "ok"
	case "canceled":
		return "canceled"
	default:
		return "failed"
	}
}

// StreamFirstFrame records the time to a stream's first delivered frame.
func StreamFirstFrame(dur time.Duration) { streamTTFF.Observe(dur.Seconds()) }

// WalkBudgetExhausted counts one request cut short by the candidate-walk budget.
func WalkBudgetExhausted() { walkBudgetExhausted.Inc() }

// CandidateFallback counts one move to the next provider candidate. reason is
// "upstream" (an attempt failed and was re-sealed) or "materialize" (the candidate
// could not be prepared at all).
func CandidateFallback(reason string) { candidateFallbacks.WithLabelValues(reason).Inc() }

// KeyRefresh records one re-read of a provider enc key after a stale-key rejection.
func KeyRefresh(outcome string) { keyRefreshes.WithLabelValues(outcome).Inc() }

// SignatureFetch records one §8 signature fetch — one per verified response — and
// its end-to-end latency including retries. outcome is a fixed low-cardinality
// label; the metric's Help is the one place the set is described, because this
// comment restated it and drifted from it twice.
func SignatureFetch(outcome string, dur time.Duration) {
	signatureFetchCalls.WithLabelValues(outcome).Inc()
	signatureFetchDuration.Observe(dur.Seconds())
}

// QuoteVerification records one performed (cache-miss) DCAP verification and its
// latency; ok distinguishes a successful verify from a failed one.
func QuoteVerification(ok bool, dur time.Duration) {
	quoteVerify.WithLabelValues(result(ok)).Inc()
	quoteVerifyDuration.Observe(dur.Seconds())
}

// QuoteCacheLookup records a quote-cache lookup outcome (hit or miss).
func QuoteCacheLookup(hit bool) { quoteCache.WithLabelValues(hitMiss(hit)).Inc() }

// MeasurementUntrusted counts a genuine quote whose measurement was not in the
// allowlist (only reachable in attest warn mode; enforce fails the verify).
func MeasurementUntrusted() { measurementUntrusted.Inc() }

// RuntimeRelease counts one quote verification by the verdict on the broker build the
// provider runs now: pass, no_match, unavailable or not_checked.
func RuntimeRelease(verdict string) { runtimeRelease.WithLabelValues(verdict).Inc() }

// ProviderEnforceRefusal counts one candidate refused under provider enforce because
// check (runtime_release or provider_record) did not pass.
func ProviderEnforceRefusal(check string) { providerEnforceRefusals.WithLabelValues(check).Inc() }

// ProviderRecord counts one provider verification by the verdict on its compose against
// its registry record: pass, no_match, no_baseline, unavailable or not_checked.
func ProviderRecord(verdict string) { providerRecord.WithLabelValues(verdict).Inc() }

// ProviderOSRecord counts one provider verification by the verdict on its OS image against
// the registry's PROVIDER_OS_IMAGE record, beside the built-in allowlist's verdict on the
// same image: where the two labels differ, switching hop 3 to the registry would change
// the decision.
func ProviderOSRecord(verdict, list string) { providerOSRecord.WithLabelValues(verdict, list).Inc() }

// CleartextProvider counts one cleartext response by the verdict on the provider that
// served it (route/cleartext.go).
func CleartextProvider(verdict string) { cleartextProviders.WithLabelValues(verdict).Inc() }

// CleartextFleet records how many providers the last sweep left under a verdict.
func CleartextFleet(verdict string, n int) {
	cleartextFleet.WithLabelValues(verdict).Set(float64(n))
}

// OnChainGrounding records the outcome of one on-chain signer-grounding attempt.
// outcome is a fixed low-cardinality label: ok, ok_stale, mismatch,
// not_acknowledged, lookup_failed, or gpu_outside_tee.
func OnChainGrounding(outcome string) { onchainGrounding.WithLabelValues(outcome).Inc() }

// ProxyHeader counts one connection to the listen port by its PROXY protocol
// outcome: proxied, local, loopback or refused. Never pass an address.
func ProxyHeader(result string) { proxyHeaders.WithLabelValues(result).Inc() }

// LogPushBatch records one post of a log batch by outcome (client/logpush).
func LogPushBatch(outcome string) { logPushBatches.WithLabelValues(outcome).Inc() }

// LogPushDropped records n log records that will never reach the receiver.
func LogPushDropped(reason string, n int) { logPushDropped.WithLabelValues(reason).Add(float64(n)) }

// OnChainRevalidation records a live re-read forced because a negative verdict
// would otherwise have rested on stale or cached evidence. result is what the
// fresh evidence said: ok (the negative was an artifact of staleness — typically
// a benign signer rotation), negative (the verdict survived), or lookup_failed
// (no fresh evidence could be obtained).
func OnChainRevalidation(result string) { onchainRevalidations.WithLabelValues(result).Inc() }

// WarmerSignerRefresh records one provider's on-chain signer refresh by the
// warmer: ok, failed (our chain RPC could not be read), or mismatch (it was read
// and did not vouch for the quote-bound signer). The last is the one that marks a
// provider unprepared under enforce, so it is not a variant of failed.
func WarmerSignerRefresh(result string) { warmerSignerRefresh.WithLabelValues(result).Inc() }

// WarmerReadyProviders records how many providers the last sweep prepared end to
// end (endpoint resolved, quote verified, on-chain signer read — and, under
// -onchain-enforce, in agreement: a signer the registry does not vouch for, or one
// that could not be read, leaves that provider out).
func WarmerReadyProviders(n int) { warmerReadyProviders.Set(float64(n)) }

// WarmerReadyTeeLines only exposes the gauge on gateways with TeeTLS enabled.
func WarmerReadyTeeLines(n int) { warmerReadyTeeLines.WithLabelValues().Set(float64(n)) }

// WarmerReadyToolLines only exposes the gauge on gateways with tool lines enabled.
func WarmerReadyToolLines(n int) { warmerReadyToolLines.WithLabelValues().Set(float64(n)) }

// WarmerSweep records the outcome of one warmer sweep.
func WarmerSweep(result string) { warmerSweeps.WithLabelValues(result).Inc() }

// WarmerProviderRefresh records one provider's refresh outcome within a sweep.
func WarmerProviderRefresh(result string) { warmerProviderRefresh.WithLabelValues(result).Inc() }

// WarmerSweepSucceeded stamps the last-completed-sweep gauge to now.
func WarmerSweepSucceeded() { warmerLastSuccess.SetToCurrentTime() }

// CollateralCacheLookup records a DCAP collateral cache lookup outcome.
func CollateralCacheLookup(hit bool) { collateralCache.WithLabelValues(hitMiss(hit)).Inc() }

// CollateralFetch records one upstream collateral fetch (cache miss) and its
// latency; ok distinguishes a successful fetch from a failed one.
func CollateralFetch(ok bool, dur time.Duration) {
	collateralFetch.WithLabelValues(result(ok)).Inc()
	collateralFetchDuration.Observe(dur.Seconds())
}

// CoreMetrics adapts this package to core.MetricsHook, so core can report
// redaction-safe counters without importing the Prometheus client itself
// (matching how core takes a *slog.Logger rather than a concrete sink).
type CoreMetrics struct{}

// ResponseOpenFailure implements core.MetricsHook.
func (CoreMetrics) ResponseOpenFailure() { ResponseOpenFailure() }

// ResponseVerificationFailure implements core.MetricsHook.
func (CoreMetrics) ResponseVerificationFailure(reason string) { ResponseVerificationFailure(reason) }

// UpstreamAttempt implements core.MetricsHook.
func (CoreMetrics) UpstreamAttempt(kind, outcome string, dur time.Duration) {
	UpstreamAttempt(kind, outcome, dur)
}

// StreamFirstFrame implements core.MetricsHook.
func (CoreMetrics) StreamFirstFrame(dur time.Duration) { StreamFirstFrame(dur) }

// WalkBudgetExhausted implements core.MetricsHook.
func (CoreMetrics) WalkBudgetExhausted() { WalkBudgetExhausted() }

// CandidateFallback implements core.MetricsHook.
func (CoreMetrics) CandidateFallback(reason string) { CandidateFallback(reason) }

// KeyRefresh implements core.MetricsHook.
func (CoreMetrics) KeyRefresh(outcome string) { KeyRefresh(outcome) }

func result(ok bool) string {
	if ok {
		return "success"
	}
	return "error"
}

func hitMiss(hit bool) string {
	if hit {
		return "hit"
	}
	return "miss"
}

// RecordSealDecision counts one routing decision by the per-model seal gate.
// The caller is responsible for bucketing `model` to the configured allowlist or
// "other" — see the metric's declaration for why that bound is not optional.
func RecordSealDecision(model, decision, reason string) {
	sealDecisions.WithLabelValues(model, decision, reason).Inc()
}

// EncryptedTransitDecision counts one request sent in the clear (outcome
// "plaintext") or refused ("refused") because of its encrypted_transit. policy
// is the effective value, "unknown" when the router sent none; reason is one of
// a small closed set (policy_off, response_format_url, no_encrypted_provider).
//
// policy is bounded here too, whatever the caller passes: off, preferred and
// required keep their name and anything else — "" included — is "unknown", so
// the label set cannot grow past four however the value was obtained.
func EncryptedTransitDecision(outcome, policy, reason string) {
	switch policy {
	case "off", "preferred", "required":
	default:
		policy = "unknown"
	}
	transitDecisions.WithLabelValues(outcome, policy, reason).Inc()
}

// maxAutoModelLabels caps the distinct model values auto_routed_total keeps
// over the life of the process. The router only chooses among the chat models
// 0G lists — 111 in November 2026, 27 of them in one ranking — but the ranking
// is re-fetched weekly, so a long-lived gateway sees its versions add up. The
// cap sits above the whole chat catalog, so "other" means the router answered
// something that is not one of them, or the catalog outgrew it.
const maxAutoModelLabels = 128

var autoModelLabels = struct {
	sync.Mutex
	seen map[string]struct{}
}{seen: map[string]struct{}{}}

// autoModelLabel bounds the router's chosen model to a label value: "none" for
// no model, the lowercased id while it is id-shaped and among the first
// maxAutoModelLabels seen, "other" otherwise.
func autoModelLabel(model string) string {
	m := strings.ToLower(strings.TrimSpace(model))
	if m == "" || m == "none" {
		return "none"
	}
	if len(m) > 128 || strings.IndexFunc(m, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || strings.ContainsRune("-_./:@", r))
	}) >= 0 {
		return "other"
	}
	autoModelLabels.Lock()
	defer autoModelLabels.Unlock()
	if _, ok := autoModelLabels.seen[m]; ok {
		return m
	}
	if len(autoModelLabels.seen) >= maxAutoModelLabels {
		return "other"
	}
	autoModelLabels.seen[m] = struct{}{}
	return m
}

// AutoRouted counts one "0g/auto" chat request. task and tier must already be
// bounded by the caller (a classifier tag, "general" or "none"; a known tier,
// "none" or "other"); model is bounded here, see autoRouted. status is the
// response status the gateway wrote.
func AutoRouted(task, tier, model string, status int) {
	result := "ok"
	switch {
	case status >= 500:
		result = "server_error"
	case status >= 400:
		result = "client_error"
	}
	autoRouted.WithLabelValues(task, tier, autoModelLabel(model), result).Inc()
}

// AutoRetry counts one auto retry. Both labels are bounded here: a value
// outside the closed sets is "other".
func AutoRetry(reason, result string) {
	switch reason {
	case "context_length", "unsupported_parameter":
	default:
		reason = "other"
	}
	switch result {
	case "success", "no_alternative", "failed", "caller_gone":
	default:
		result = "other"
	}
	autoRetries.WithLabelValues(reason, result).Inc()
}

// UnknownEncryptedTransit counts one route-preview answer whose
// encrypted_transit this build does not know.
func UnknownEncryptedTransit() { unknownTransit.Inc() }

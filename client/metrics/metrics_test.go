package metrics

import (
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	dto "github.com/prometheus/client_model/go"

	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
)

// Every tool loop label takes a value from its fixed set (design v3 L2): a
// round is clamped, and anything outside a set is "other", so no caller can
// grow a label's values.
func TestToolLoopLabelsAreBounded(t *testing.T) {
	count := func(c prometheus.Counter, do func()) float64 {
		before := testutil.ToFloat64(c)
		do()
		return testutil.ToFloat64(c) - before
	}
	for _, tc := range []struct {
		round int
		label string
	}{{-1, "0"}, {0, "0"}, {3, "3"}, {6, "6"}, {99, "6"}} {
		c := toolLoopCalls.WithLabelValues("web-search", "success", tc.label)
		if got := count(c, func() { ToolLoopCall("web-search", "success", tc.round) }); got != 1 {
			t.Errorf("round %d: label %q counted %v", tc.round, tc.label, got)
		}
	}
	if got := count(toolLoopCalls.WithLabelValues("other", "other", "1"), func() { ToolLoopCall("model", "a query", 1) }); got != 1 {
		t.Errorf("a call of no tool, with an unknown outcome: counted %v as other/other", got)
	}
	if got := count(toolLoopResults.WithLabelValues("completed", "", "2", "true", "chat"), func() { ToolLoopResult("completed", "", 2, true, "chat") }); got != 1 {
		t.Errorf("a completed result: %v", got)
	}
	if got := count(toolLoopResults.WithLabelValues("other", "other", "6", "false", "other"), func() { ToolLoopResult("glm-5", "E99", 42, false, "responses") }); got != 1 {
		t.Errorf("a result outside every set: %v", got)
	}
	if got := count(toolLoopFailedCharged.WithLabelValues("maybe", "E12", "true", "messages"), func() { ToolLoopFailedCharged("maybe", "E12", true, "messages") }); got != 1 {
		t.Errorf("a failed charged request: %v", got)
	}
	for _, tool := range []string{ToolKindWebSearch, ToolKindWebFetch, ToolKindFileParse} {
		for _, reason := range []string{ToolRefusalWrongTool, ToolRefusalInvalidOutput, ToolRefusalUnusable} {
			if got := count(toolRefusals.WithLabelValues(tool, reason), func() { ToolResponseRefusal(tool, reason) }); got != 1 {
				t.Errorf("%s %s: counted %v", tool, reason, got)
			}
		}
	}
	if got := count(toolLoopCalls.WithLabelValues(ToolKindDatetime, ToolCallSuccess, "1"), func() { ToolLoopCall(ToolKindDatetime, ToolCallSuccess, 1) }); got != 1 {
		t.Errorf("a datetime call: %v", got)
	}
	if got := count(toolRefusals.WithLabelValues("other", "other"), func() { ToolResponseRefusal(ToolKindModel, "because") }); got != 1 {
		t.Errorf("a refusal of no tool, for an unknown reason: %v", got)
	}
	if got := count(toolRefusals.WithLabelValues("web-fetch", "other"), func() { ToolResponseRefusal("web-fetch", "because") }); got != 1 {
		t.Errorf("an unknown reason: %v", got)
	}
	if got := count(toolRefusals.WithLabelValues("other", "unusable"), func() { ToolResponseRefusal("glm-5", "unusable") }); got != 1 {
		t.Errorf("an unknown tool: %v", got)
	}
}

// A failed request's call is counted, and its cost added under its currency;
// a cost in no currency of the set, or none, is counted as unknown instead of
// being added (design v3 L7 question 3).
func TestToolLoopFailedCall(t *testing.T) {
	calls := toolLoopFailedCalls.WithLabelValues("web-search", "charged")
	cost := toolLoopFailedCost.WithLabelValues("web-search", "usd")
	unknown := toolLoopFailedCostUnknown.WithLabelValues("web-search")
	c0, k0, u0 := testutil.ToFloat64(calls), testutil.ToFloat64(cost), testutil.ToFloat64(unknown)
	ToolLoopFailedCall("web-search", "charged", "usd", 1500)
	ToolLoopFailedCall("web-search", "charged", "usd", 0)
	ToolLoopFailedCall("web-search", "charged", "", 0)
	ToolLoopFailedCall("web-search", "charged", "eur", 7)
	ToolLoopFailedCall("web-search", "charged", "usd", math.NaN())
	ToolLoopFailedCall("web-search", "charged", "usd", math.Inf(1))
	ToolLoopFailedCall("web-search", "charged", "usd", math.Inf(-1))
	ToolLoopFailedCall("web-search", "charged", "usd", -2)
	if got := testutil.ToFloat64(calls) - c0; got != 8 {
		t.Errorf("calls +%v, want 8", got)
	}
	if got := testutil.ToFloat64(cost) - k0; got != 1500 {
		t.Errorf("usd cost +%v, want 1500 (NaN, ±Inf and a negative cost add nothing)", got)
	}
	// An unknown currency adds nothing: no cost series outside the set.
	ch := make(chan prometheus.Metric, 64)
	toolLoopFailedCost.Collect(ch)
	close(ch)
	for m := range ch {
		var pb dto.Metric
		if err := m.Write(&pb); err != nil {
			t.Fatal(err)
		}
		for _, l := range pb.GetLabel() {
			if l.GetName() == "currency" && !toolCurrencies[l.GetValue()] {
				t.Errorf("a cost series for currency %q", l.GetValue())
			}
		}
	}
	if got := testutil.ToFloat64(unknown) - u0; got != 6 {
		t.Errorf("unknown cost calls +%v, want 6", got)
	}
}

// The tool loop's two gauges are on /metrics whether or not a tool is on, so
// a panel reads 0 rather than no data (design v3 K6a). They are one of the two
// additions a gateway with no tool on shows on /metrics, the other being the
// route label "/v1/tools/" (TestRouteLabel); a counter with no series
// shows nothing.
func TestToolLoopGaugesAreServed(t *testing.T) {
	rec := httptest.NewRecorder()
	Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	for _, name := range []string{"zg_gateway_tool_loop_inflight ", "zg_gateway_tool_loop_inflight_limit "} {
		if !strings.Contains(rec.Body.String(), "\n"+name) {
			t.Errorf("/metrics has no %s", name)
		}
	}
}

// RouteLabel must map only the known served routes to themselves and collapse
// everything else to "other", so a raw (possibly caller-controlled or sensitive)
// path can never become a high-cardinality label value.
func TestRouteLabel(t *testing.T) {
	cases := map[string]string{
		"/v1/chat/completions":       "/v1/chat/completions",
		"/v1/images/generations":     "/v1/images/generations", // was "other" from #107 until the table drove this
		"/healthz":                   "/healthz",
		"/quote":                     "other", // no longer a gateway route (#59); proxied to router
		"/v1/models":                 "other",
		"/../etc/passwd":             "other",
		"/v1/chat/completions/extra": "other",
		"":                           "other",
		// The evidence bundle collapses to ONE label, filename and all: the names are
		// caller-suppliable (any 404 under the prefix would otherwise mint a series).
		"/evidences":                     "/evidences/",
		"/evidences/":                    "/evidences/",
		"/evidences/quote.json":          "/evidences/",
		"/evidences/cert-example.io.pem": "/evidences/",
		"/evidences/../etc/passwd":       "/evidences/",
		"/v1/tools":                      "other",      // the catalog, forwarded in the clear as on main
		"/v1/tools/web-fetch":            "/v1/tools/", // refused by the gateway, caller-chosen
		"/v1/tools/file-parse":           "/v1/tools/",
		"/v1/tools/":                     "/v1/tools/",
		"//v1/Tools/x":                   "/v1/tools/",
		"/V1/Tools":                      "/v1/tools/", // not the catalog's spelling
		"/V1/Tools/Web-Search/":          "/v1/tools/",
		"/v1/toolset":                    "other", // another name, forwarded as on main
		"/v1/tools-x":                    "other", // not under /v1/tools/: forwarded as on main
		"/v1/tools.":                     "other",
		"/v1/tools;x/run":                "other",
		"/v1/tools ":                     "other",
		"/evidences/../v1/tools/run":     "/evidences/", // the evidence route's, which comes first
		"/v1/tool":                       "other",
		"/evidencesfoo":                  "other", // prefix match must not be a substring match
	}
	// Every sealed surface gets its own label — asserted over the table so a new
	// row cannot ship labelled "other" the way images did.
	for _, ep := range endpoint.All {
		cases[ep.Path] = ep.Path
	}
	for path, want := range cases {
		if got := RouteLabel(path); got != want {
			t.Errorf("RouteLabel(%q) = %q, want %q", path, got, want)
		}
	}
}

func TestHTTPRequestMetered(t *testing.T) {
	c := httpRequests.WithLabelValues("/quote", "GET", "501")
	before := testutil.ToFloat64(c)
	HTTPRequest("/quote", "GET", 501, 3*time.Millisecond)
	if got := testutil.ToFloat64(c) - before; got != 1 {
		t.Fatalf("http_requests_total delta = %v, want 1", got)
	}
	// The duration histogram records under the route label; its observation count
	// (a distinct series) must advance too.
	if got := testutil.CollectAndCount(httpDuration); got == 0 {
		t.Fatal("http_request_duration_seconds recorded no series")
	}
}

func TestInFlightGauge(t *testing.T) {
	before := testutil.ToFloat64(httpInFlight)
	IncInFlight()
	if got := testutil.ToFloat64(httpInFlight) - before; got != 1 {
		t.Fatalf("in-flight after Inc = %v, want +1", got)
	}
	DecInFlight()
	if got := testutil.ToFloat64(httpInFlight) - before; got != 0 {
		t.Fatalf("in-flight after Dec = %v, want back to baseline", got)
	}
}

func TestCompletionLabels(t *testing.T) {
	ok := completions.WithLabelValues("success", "none", "none")
	upstream := completions.WithLabelValues("error", "upstream", "upstream")
	okBefore, upBefore := testutil.ToFloat64(ok), testutil.ToFloat64(upstream)

	Completion("success", "none", "none")
	Completion("error", "upstream", "upstream")

	if got := testutil.ToFloat64(ok) - okBefore; got != 1 {
		t.Errorf("success completion delta = %v, want 1", got)
	}
	if got := testutil.ToFloat64(upstream) - upBefore; got != 1 {
		t.Errorf("upstream error completion delta = %v, want 1", got)
	}
}

func TestQuoteCacheHitMiss(t *testing.T) {
	hit := quoteCache.WithLabelValues("hit")
	miss := quoteCache.WithLabelValues("miss")
	hitBefore, missBefore := testutil.ToFloat64(hit), testutil.ToFloat64(miss)

	QuoteCacheLookup(true)
	QuoteCacheLookup(false)
	QuoteCacheLookup(false)

	if got := testutil.ToFloat64(hit) - hitBefore; got != 1 {
		t.Errorf("hit delta = %v, want 1", got)
	}
	if got := testutil.ToFloat64(miss) - missBefore; got != 2 {
		t.Errorf("miss delta = %v, want 2", got)
	}
}

// CoreMetrics is the adapter core uses (via core.MetricsHook) so core need not
// import this package; it must land on the same counter as the direct call.
func TestCoreMetricsOpenFailure(t *testing.T) {
	before := testutil.ToFloat64(openFailures)
	CoreMetrics{}.ResponseOpenFailure()
	if got := testutil.ToFloat64(openFailures) - before; got != 1 {
		t.Fatalf("response_open_failures_total delta = %v, want 1", got)
	}
}

func TestVerificationFailureByReason(t *testing.T) {
	fetch := verificationFailures.WithLabelValues("fetch")
	sig := verificationFailures.WithLabelValues("signature")
	fetchBefore, sigBefore := testutil.ToFloat64(fetch), testutil.ToFloat64(sig)

	// Exercise both the package helper and the core adapter — they must land on
	// the same reason-labelled series.
	ResponseVerificationFailure("fetch")
	CoreMetrics{}.ResponseVerificationFailure("signature")

	if got := testutil.ToFloat64(fetch) - fetchBefore; got != 1 {
		t.Errorf("fetch-reason delta = %v, want 1", got)
	}
	if got := testutil.ToFloat64(sig) - sigBefore; got != 1 {
		t.Errorf("signature-reason delta = %v, want 1", got)
	}
}

// Handler serves the exposition format over the dedicated registry, including a
// metric a caller just incremented.
func TestHandlerServesExposition(t *testing.T) {
	MeasurementUntrusted()

	srv := httptest.NewServer(Handler())
	defer srv.Close()

	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatalf("scrape: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("scrape status = %d, want 200", resp.StatusCode)
	}
	body, _ := io.ReadAll(resp.Body)
	text := string(body)
	// A domain metric and the free Go-runtime collector should both be present.
	for _, want := range []string{"zg_gateway_quote_measurement_untrusted_total", "go_goroutines"} {
		if !strings.Contains(text, want) {
			t.Errorf("exposition missing %q", want)
		}
	}
}

// attemptResult carries two of core's outcome strings as literals, because this
// package deliberately does not import core (core defines the hook interface so it
// need not depend on Prometheus). Nothing but this test stops the two from
// drifting: rename core.UpstreamOK and every attempt would silently be labelled
// result="failed", turning the completion-latency panel into a panel of failures.
func TestAttemptResultMatchesCoreVocabulary(t *testing.T) {
	for outcome, want := range map[string]string{
		core.UpstreamOK:          "ok",
		core.UpstreamCanceled:    "canceled",
		core.UpstreamHTTP4xx:     "failed",
		core.UpstreamHTTP5xx:     "failed",
		core.UpstreamTransport:   "failed",
		core.UpstreamTimeout:     "failed",
		core.UpstreamUnverified:  "failed",
		core.UpstreamInternal:    "failed",
		core.UpstreamUndecodable: "failed",
	} {
		if got := attemptResult(outcome); got != want {
			t.Errorf("attemptResult(%q) = %q, want %q", outcome, got, want)
		}
	}
}

// The duration histogram must observe under the coarsened result label while the
// counter keeps the full outcome — the split that stops a 4xx rejected in
// milliseconds from sitting in the completion-latency distribution.
func TestUpstreamAttemptSplitsCounterOutcomeFromHistogramResult(t *testing.T) {
	c4xx := upstreamAttempts.WithLabelValues(core.UpstreamBuffered, core.UpstreamHTTP4xx)
	hOK := upstreamDuration.WithLabelValues(core.UpstreamBuffered, "ok")
	hFailed := upstreamDuration.WithLabelValues(core.UpstreamBuffered, "failed")
	cBefore := testutil.ToFloat64(c4xx)
	okBefore, failedBefore := histCount(t, hOK), histCount(t, hFailed)

	UpstreamAttempt(core.UpstreamBuffered, core.UpstreamHTTP4xx, 20*time.Millisecond)

	if got := testutil.ToFloat64(c4xx) - cBefore; got != 1 {
		t.Errorf("counter{outcome=http_4xx} delta = %v, want 1 — the full outcome is the counter's job", got)
	}
	if got := histCount(t, hFailed) - failedBefore; got != 1 {
		t.Errorf("histogram{result=failed} delta = %v, want 1", got)
	}
	if got := histCount(t, hOK) - okBefore; got != 0 {
		t.Errorf("histogram{result=ok} delta = %v, want 0 — a rejection is not completion latency", got)
	}
}

// histCount reads a histogram child's sample count; testutil.ToFloat64 refuses
// histograms.
func histCount(t *testing.T, o prometheus.Observer) float64 {
	t.Helper()
	m, ok := o.(prometheus.Metric)
	if !ok {
		t.Fatalf("%T is not a prometheus.Metric", o)
	}
	var pb dto.Metric
	if err := m.Write(&pb); err != nil {
		t.Fatalf("write metric: %v", err)
	}
	return float64(pb.GetHistogram().GetSampleCount())
}

// The decision metric's policy label is bounded to off / preferred / required /
// unknown whatever the caller passes, so a value from the router (untrusted)
// can never mint a series of its own.
func TestEncryptedTransitDecisionBoundsPolicy(t *testing.T) {
	for _, in := range []string{"required_strict", "", "Off", "x\ny"} {
		EncryptedTransitDecision("refused", in, "test_bound")
	}
	EncryptedTransitDecision("refused", "required", "test_bound")
	if got := testutil.ToFloat64(transitDecisions.WithLabelValues("refused", "unknown", "test_bound")); got != 4 {
		t.Errorf("unknown = %v, want 4", got)
	}
	if got := testutil.ToFloat64(transitDecisions.WithLabelValues("refused", "required", "test_bound")); got != 1 {
		t.Errorf("required = %v, want 1", got)
	}
	n := 0
	ch := make(chan prometheus.Metric, 64)
	transitDecisions.Collect(ch)
	close(ch)
	for m := range ch {
		var d dto.Metric
		_ = m.Write(&d)
		for _, l := range d.GetLabel() {
			if l.GetName() == "reason" && l.GetValue() == "test_bound" {
				n++
			}
		}
	}
	if n != 2 {
		t.Errorf("series for reason=test_bound = %d, want 2 (unknown, required)", n)
	}
}

// The PROXY outcome counter is registered, counts by result, and has no label
// that could carry a client address.
func TestProxyHeaderCounter(t *testing.T) {
	c := proxyHeaders.WithLabelValues("proxied")
	before := testutil.ToFloat64(c)
	ProxyHeader("proxied")
	if got := testutil.ToFloat64(c) - before; got != 1 {
		t.Fatalf("proxied delta = %v, want 1", got)
	}

	srv := httptest.NewServer(Handler())
	defer srv.Close()
	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	var line string
	for _, l := range strings.Split(string(body), "\n") {
		if strings.HasPrefix(l, "zg_gateway_proxy_header_connections_total{") {
			line = l
		}
	}
	if line == "" {
		t.Fatal("zg_gateway_proxy_header_connections_total not exposed")
	}
	if labels := line[strings.Index(line, "{"):strings.Index(line, "}")]; strings.Count(labels, "=") != 1 || !strings.Contains(labels, "result=") {
		t.Fatalf("unexpected labels %q: only `result` is allowed", labels)
	}
}

// AutoRouted maps the status to a result class and bounds the router-chosen
// model: id-shaped values keep their (lowercased) name, anything else and
// anything past the cap is "other", and no model is "none".
func TestAutoRoutedBoundsModel(t *testing.T) {
	ok := autoRouted.WithLabelValues("math", "eco", "deepseek-v4-pro", "ok")
	bad := autoRouted.WithLabelValues("general", "none", "none", "client_error")
	srv := autoRouted.WithLabelValues("software.debugging", "performance", "glm-5", "server_error")
	okBefore, badBefore, srvBefore := testutil.ToFloat64(ok), testutil.ToFloat64(bad), testutil.ToFloat64(srv)
	AutoRouted("math", "eco", " DeepSeek-V4-Pro ", 200)
	AutoRouted("general", "none", "", 429)
	AutoRouted("software.debugging", "performance", "glm-5", 502)
	if d := testutil.ToFloat64(ok) - okBefore; d != 1 {
		t.Errorf("ok delta = %v, want 1", d)
	}
	if d := testutil.ToFloat64(bad) - badBefore; d != 1 {
		t.Errorf("client_error delta = %v, want 1", d)
	}
	if d := testutil.ToFloat64(srv) - srvBefore; d != 1 {
		t.Errorf("server_error delta = %v, want 1", d)
	}

	for _, m := range []string{"has space", "x\ny", "名字", strings.Repeat("a", 129)} {
		if got := autoModelLabel(m); got != "other" {
			t.Errorf("autoModelLabel(%q) = %q, want other", m, got)
		}
	}
	for i := 0; i < maxAutoModelLabels+5; i++ {
		autoModelLabel("cap-test-" + strconv.Itoa(i))
	}
	if got := autoModelLabel("one-more-past-the-cap"); got != "other" {
		t.Errorf("past the cap = %q, want other", got)
	}
	if got := autoModelLabel("deepseek-v4-pro"); got != "deepseek-v4-pro" {
		t.Errorf("a model seen before the cap keeps its label, got %q", got)
	}
}

// AutoRetry keeps both labels to their closed sets.
func TestAutoRetryLabelsBounded(t *testing.T) {
	AutoRetry("context_length\nx", "maybe")
	rec := httptest.NewRecorder()
	Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(rec.Body.String(), `zg_gateway_auto_retries_total{reason="other",result="other"} 1`) {
		t.Errorf("unknown labels not bounded:\n%s", rec.Body.String())
	}
}

// L7: a failed request's call whose trace had no billing cost nothing; it is
// counted, and neither adds cost nor counts as unknown.
func TestToolLoopFailedFreeCall(t *testing.T) {
	calls := toolLoopFailedCalls.WithLabelValues("model", "maybe")
	unknown := toolLoopFailedCostUnknown.WithLabelValues("model")
	cost := toolLoopFailedCost.WithLabelValues("model", "usd")
	c0, u0, k0 := testutil.ToFloat64(calls), testutil.ToFloat64(unknown), testutil.ToFloat64(cost)
	ToolLoopFailedFreeCall("model", "maybe")
	if testutil.ToFloat64(calls)-c0 != 1 || testutil.ToFloat64(unknown) != u0 || testutil.ToFloat64(cost) != k0 {
		t.Errorf("calls +%v unknown +%v cost +%v", testutil.ToFloat64(calls)-c0, testutil.ToFloat64(unknown)-u0, testutil.ToFloat64(cost)-k0)
	}
}

// M18: the metric's tool kinds are the tool rows' names, as the loop
// spells them.
func TestToolKindsAreTheToolRows(t *testing.T) {
	if ToolKindWebSearch != endpoint.WebSearch.Tool || ToolKindWebFetch != endpoint.WebFetch.Tool || ToolKindFileParse != endpoint.FileParse.Tool {
		t.Errorf("kinds %q %q %q, rows %q %q %q", ToolKindWebSearch, ToolKindWebFetch, ToolKindFileParse,
			endpoint.WebSearch.Tool, endpoint.WebFetch.Tool, endpoint.FileParse.Tool)
	}
}

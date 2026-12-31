package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/metrics"
	"github.com/0gfoundation/0g-pc-e2ee/client/openaiproxy"
	"github.com/0gfoundation/0g-pc-e2ee/client/route"
	"github.com/0gfoundation/0g-pc-e2ee/client/sig"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// unusableResult is what the model is told of a tool's 200 that cannot be used,
// whatever is wrong with it: the exact words are part of the contract.
const unusableResult = "Error: the search gave no usable result; answer with what you have."

// forgedMarker is in every byte a test adds to a tool's answer or its signature.
const forgedMarker = "okapi-forged"

// openedRounds wraps the fixture to keep what the model of each round was sent,
// opened.
type openedRounds struct {
	mu     sync.Mutex
	rounds []string
}

func (o *openedRounds) wrap(s *server) http.Handler {
	h := s.handler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, model := wire.ProfileChat, r.URL.Path == endpoint.Chat.Path
		if r.URL.Path == endpoint.Anthropic.Path {
			p, model = endpoint.Anthropic.Profile, true
		}
		if model {
			b, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(b))
			var env wire.Request
			_ = json.Unmarshal(b, &env)
			if opened, err := s.open(p, env); err == nil {
				// The messages alone: each content as the model reads it.
				o.mu.Lock()
				o.rounds = append(o.rounds, string(opened["messages"]))
				o.mu.Unlock()
			}
		}
		h.ServeHTTP(w, r)
	})
}

// loopAnswer is a completed answer's text, and the body or frame that has its
// x_0g_trace.
func loopAnswer(t *testing.T, path string, stream bool, raw []byte) (string, map[string]any) {
	t.Helper()
	if !stream {
		m := decode(t, raw)
		if path == endpoint.Anthropic.Path {
			return anthropicText(m), m
		}
		return chatText(m), m
	}
	_, _, data := readSSE(t, raw)
	var text strings.Builder
	var last map[string]any
	for _, d := range data {
		if d == "[DONE]" {
			continue
		}
		m := decode(t, []byte(d))
		if m["x_0g_trace"] != nil {
			last = m
		}
		if delta, ok := m["delta"].(map[string]any); ok {
			s, _ := delta["text"].(string)
			text.WriteString(s)
		}
		choices, _ := m["choices"].([]any)
		for _, c := range choices {
			delta, _ := c.(map[string]any)["delta"].(map[string]any)
			s, _ := delta["content"].(string)
			text.WriteString(s)
		}
	}
	return text.String(), last
}

// surfaces are the four ways a caller asks: chat and messages, buffered and
// streamed.
var surfaces = []struct {
	name, path, format string
	stream             bool
}{
	{"chat", endpoint.Chat.Path, "chat", false},
	{"chat stream", endpoint.Chat.Path, "chat", true},
	{"messages", endpoint.Anthropic.Path, "messages", false},
	{"messages stream", endpoint.Anthropic.Path, "messages", true},
}

func surfaceBody(path string, stream bool, user, extra string) string {
	if stream {
		extra += `,"stream":true`
	}
	if path == endpoint.Anthropic.Path {
		return anthropicBody(user, extra)
	}
	return chatBody(user, extra)
}

// ST6, ST7: a tool's 200 that cannot be used, for whatever reason, does not end
// the request. The caller gets the model's answer; the model is told the one
// fixed sentence; nothing of the refused answer reaches the model, the caller,
// the log or the metrics; it is run once, though there are two providers; it is
// listed, its cost known only when it was verified; and it is counted by reason.
// The request itself is a success, with nothing of a failure left on it.
func TestToolLoopUnusableToolAnswer(t *testing.T) {
	addMember := func(b []byte) []byte {
		return bytes.Replace(b, []byte(`{`), []byte(`{"`+forgedMarker+`-key":"`+forgedMarker+`-value",`), 1)
	}
	for _, tc := range []struct {
		name, query   string
		reason, state string
		charges       string
		tool          func(b []byte) []byte                    // changes the tool's answer
		signature     func(status int, b []byte) (int, []byte) // changes its signature's
	}{
		// Never verified: what it cost is not known.
		{name: "signature not found", reason: "no_signature", state: "ST6", charges: "no billing",
			signature: func(int, []byte) (int, []byte) { return 404, []byte(`{"error":"` + forgedMarker + `"}`) }},
		{name: "signature refused", reason: "no_signature", state: "ST6", charges: "no billing",
			signature: func(int, []byte) (int, []byte) { return 400, []byte(forgedMarker) }},
		{name: "signature not JSON", reason: "no_signature", state: "ST6", charges: "no billing",
			signature: func(int, []byte) (int, []byte) { return 200, []byte(forgedMarker) }},
		{name: "signature wrong", reason: "unverified", state: "ST6", charges: "no billing",
			signature: func(st int, b []byte) (int, []byte) {
				return st, bytes.Replace(b, []byte(`"text":"`), []byte(`"text":"`+forgedMarker), 1)
			}},
		{name: "does not open", reason: "unverified", state: "ST6", charges: "no billing", tool: addMember},
		{name: "repeated _e2ee member", reason: "unverified", state: "ST6", charges: "no billing", tool: func(b []byte) []byte {
			return bytes.Replace(b, []byte(`"_e2ee":{`), []byte(`"_e2ee":{"unbound_fields":[null],`), 1)
		}},
		{name: "not JSON", reason: "invalid_output", state: "ST6", charges: "no billing", tool: func([]byte) []byte { return []byte(forgedMarker) }},
		{name: "too large", reason: "invalid_output", state: "ST6", charges: "no billing", tool: func([]byte) []byte {
			return []byte(`{"x":"` + strings.Repeat(forgedMarker, 100_000) + `"}`)
		}},
		{name: "too many members", query: "mock-wide", reason: "invalid_output", state: "ST7", charges: "no billing"},
		// Verified: the cost is the router's, as ever.
		{name: "another tool", query: "mock-wrong-tool", reason: "wrong_tool", state: "ST6", charges: "model*2 web-search*1"},
		{name: "units", query: "mock-units-2", reason: "invalid_output", state: "ST6", charges: "model*2 web-search*2"},
		{name: "results not a list", query: "mock-bad-output", reason: "invalid_output", state: "ST7", charges: "model*2 web-search*1"},
		{name: "6 results", query: "mock-results-6", reason: "invalid_output", state: "ST6", charges: "model*2 web-search*1"},
		{name: "title", query: "mock-title-1001", reason: "invalid_output", state: "ST6", charges: "model*2 web-search*1"},
		{name: "content", query: "mock-content-801", reason: "invalid_output", state: "ST6", charges: "model*2 web-search*1"},
		{name: "url", query: "mock-url-2049", reason: "invalid_output", state: "ST6", charges: "model*2 web-search*1"},
	} {
		for _, sf := range surfaces {
			t.Run(tc.name+"/"+sf.name, func(t *testing.T) {
				var buf bytes.Buffer
				var mu sync.Mutex
				logger := slog.New(slog.NewJSONHandler(&lockedWriter{w: &buf, mu: &mu}, nil))
				model := &openedRounds{}
				cfg := testConfig()
				cfg.Providers = 2
				gw, tp := loopGateway(t, loopOpts{cfg: cfg, inner: model.wrap,
					wrap: func(h http.Handler) http.Handler { return openaiproxy.LogRequests(logger, h) },
					tool: func(up *httptest.Server) *core.Client {
						return core.NewWithResolver(route.New(up.URL), core.WithEndpoint(endpoint.WebSearch), core.WithDebugLogger(logger),
							core.WithResponseVerification(route.NewSignatureFetcher(up.Client()), sig.Recover))
					}})
				var toolKey string // the tool answer's chat key, which its trace names
				var keyMu sync.Mutex
				tp.rewrite = func(path string, status int, b []byte) (int, []byte) {
					keyMu.Lock()
					defer keyMu.Unlock()
					switch {
					case path == "/v1/tools/run":
						var m struct {
							Trace struct {
								ID string `json:"request_id"`
							} `json:"x_0g_trace"`
						}
						_ = json.Unmarshal(b, &m)
						if toolKey = strings.TrimPrefix(m.Trace.ID, "mock-"); toolKey == "" {
							t.Errorf("no chat key in %.200s", b)
						}
						if tc.tool != nil {
							out := tc.tool(b)
							if bytes.Equal(out, b) {
								t.Error("the tool's answer is not changed")
							}
							return status, out
						}
					case tc.signature != nil && toolKey != "" && strings.HasSuffix(path, "/signature/"+toolKey):
						st, out := tc.signature(status, b)
						if st == status && bytes.Equal(out, b) {
							t.Error("the signature is not changed")
						}
						return st, out
					}
					return status, b
				}
				stream := "false"
				if sf.stream {
					stream = "true"
				}
				reasons := []string{"wrong_tool", "invalid_output", "no_signature", "unverified", "unusable", "other"}
				count := func() map[string]float64 {
					m := map[string]float64{
						"completed": scrape(t, `tool_loop_results_total{failure="",format="`+sf.format+`",result="completed",round="2",stream="`+stream+`"}`),
						"failed":    scrape(t, `tool_loop_calls_total{outcome="failed",round="1",tool="web-search"}`),
						"cost":      scrape(t, `tool_loop_failed_calls_total{charge="charged",kind="web-search"}`),
					}
					for _, r := range reasons {
						m[r] = scrape(t, `tool_response_refusals_total{reason="`+r+`",tool="web-search"}`)
					}
					return m
				}
				before := count()
				query := tc.query
				if query == "" {
					query = "q"
				}
				resp, raw := post(t, gw, sf.path, surfaceBody(sf.path, sf.stream, searchIn(1, query), searchTool))
				if resp.StatusCode != http.StatusOK || strings.Contains(string(raw), `"error"`) {
					t.Fatalf("%d %.2000s", resp.StatusCode, raw)
				}
				text, body := loopAnswer(t, sf.path, sf.stream, raw)
				if text != "mock answer\n[result] "+unusableResult {
					t.Errorf("answer %.500q", text)
				}
				if sf.path == endpoint.Chat.Path && sf.stream && !strings.HasSuffix(strings.TrimSpace(string(raw)), "[DONE]") {
					t.Error("the stream has no [DONE]")
				}
				if got := chargesOf(body); got != tc.charges {
					t.Errorf("x_0g_trace %q, want %q", got, tc.charges)
				}
				trace, _ := body["x_0g_trace"].(map[string]any)
				if ids, _ := trace["request_ids"].([]any); len(ids) != 3 || (trace["billing_unknown"] == true) != (tc.charges == "no billing") {
					t.Errorf("x_0g_trace %v", trace)
				}
				// As any completed request: a stream says it at its commit, before
				// any tool runs.
				retry := ""
				if sf.stream {
					retry = "false"
				}
				if got := resp.Header.Get("X-Should-Retry"); got != retry {
					t.Errorf("X-Should-Retry %q, want %q", got, retry)
				}
				if n := len(tp.to("/v1/tools/run")); n != 1 {
					t.Errorf("%d tool runs, want 1", n)
				}

				model.mu.Lock()
				rounds := model.rounds
				model.mu.Unlock()
				if len(rounds) != 2 || strings.Count(rounds[1], unusableResult) != 1 {
					t.Fatalf("the model was sent %.2000q", rounds)
				}
				mu.Lock()
				log := buf.String()
				mu.Unlock()
				rec := httptest.NewRecorder()
				metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
				for where, s := range map[string]string{"model": rounds[1], "caller": string(raw), "log": log, "metrics": rec.Body.String()} {
					for _, m := range []string{forgedMarker, "mock result", "example.com", "another-tool", "x_wide", "界"} {
						if strings.Contains(s, m) {
							t.Errorf("%q of the refused answer reached the %s", m, where)
						}
					}
				}

				after := count()
				for _, k := range append(reasons, "completed", "failed", "cost") {
					want := 0.0
					if k == tc.reason || k == "completed" || k == "failed" {
						want = 1
					}
					if got := after[k] - before[k]; got != want {
						t.Errorf("%s +%v, want +%v", k, got, want)
					}
				}
				lines := strings.Split(strings.TrimSpace(log), "\n")
				line := decode(t, []byte(lines[len(lines)-1]))
				fails, _ := line["tool_call_failures"].([]any)
				if line["status"] != 200.0 || line["tool_loop_failure"] != nil || line["code"] != nil || len(fails) != 1 {
					t.Fatalf("access line %v", line)
				}
				if f, _ := fails[0].(map[string]any); f["state"] != tc.state || f["request_id"] == nil {
					t.Errorf("tool_call_failures %v, want %s", fails, tc.state)
				}
			})
		}
	}
}

// Every search failing, a request runs max_uses of them, no more, and is
// answered.
func TestToolLoopUnusableToolAnswersStopAtMaxUses(t *testing.T) {
	for _, sf := range surfaces {
		gw, tp := loopGateway(t, loopOpts{})
		tp.rewrite = func(path string, status int, b []byte) (int, []byte) {
			if path == "/v1/tools/run" {
				return status, []byte(`{}`)
			}
			return status, b
		}
		var script []string
		for round := 1; round <= 3; round++ {
			script = append(script, searchIn(round, "a"), searchIn(round, "b"))
		}
		resp, raw := post(t, gw, sf.path, surfaceBody(sf.path, sf.stream, strings.Join(script, "\n"), `,"tools":[{"type":"0g:web_search","max_uses":5}]`))
		text, _ := loopAnswer(t, sf.path, sf.stream, raw)
		if resp.StatusCode != http.StatusOK || strings.Count(text, unusableResult) != 5 || !strings.Contains(text, "search limit") {
			t.Errorf("%s: %d %s", sf.name, resp.StatusCode, raw)
		}
		if n := len(tp.to("/v1/tools/run")); n != 5 {
			t.Errorf("%s: %d tool runs, want 5", sf.name, n)
		}
	}
}

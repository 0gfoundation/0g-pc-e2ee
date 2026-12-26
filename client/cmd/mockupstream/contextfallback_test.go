package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/metrics"
	"github.com/0gfoundation/0g-pc-e2ee/client/openaiproxy"
	"github.com/0gfoundation/0g-pc-e2ee/client/route"
	"github.com/0gfoundation/0g-pc-e2ee/client/sig"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/proof"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

const (
	smallWindow = 655360
	largeWindow = 1048576
	turnTokens  = 700000
)

// tooLongFor is the router's answer to a request a provider's engine refused:
// the engine's message, tagged by the router.
func tooLongFor(limit int) string {
	return fmt.Sprintf(`{"error":{"message":"The input (%d tokens) is longer than the model's context length (%d tokens).","type":"invalid_request_error","code":400,`+
		`"metadata":{"refusal_reason":"context_length","requested_tokens":"%d","context_limit":"%d"}}}`, turnTokens, limit, turnTokens, limit)
}

// windowedRouter is the fixture behind a router whose providers have context
// windows: it keeps every conversation on the first, says the windows in its
// catalog only, and answers for a provider that refuses.
type windowedRouter struct {
	s     *server
	inner http.Handler
	// windows is each provider's window in the catalog, by candidate; 0 is left
	// out. Nil: the catalog answers 503.
	windows []int
	// second is the window of a second catalog row for the same address and
	// model, by candidate.
	second map[int]int
	// refuse answers a sealed request sent to candidate i; false lets the
	// enclave answer.
	refuse func(w http.ResponseWriter, r *http.Request, i int) bool

	mu       sync.Mutex
	tried    []int
	catalog  int
	sessions []string
}

func (wr *windowedRouter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/v1/routing/preview":
		wr.mu.Lock()
		wr.sessions = append(wr.sessions, r.Header.Get("X-Session-Id"))
		wr.mu.Unlock()
	case "/v1/providers":
		wr.mu.Lock()
		wr.catalog++
		wr.mu.Unlock()
		if wr.windows == nil {
			writeError(w, http.StatusServiceUnavailable, "catalog down")
			return
		}
		data := []map[string]any{}
		for i, n := range wr.windows {
			// Upper-cased hex and an identity the preview does not give, as the
			// router's catalog may have.
			row := map[string]any{"address": "0x" + strings.ToUpper(wr.s.providerAddrs[i][2:]), "canonical_id": wr.s.cfg.Model, "provider_identity": "0g"}
			if n > 0 {
				row["context_length"] = n
			}
			// Another model at the same address; its window must not count.
			data = append(data, row, map[string]any{"address": wr.s.providerAddrs[i], "canonical_id": "another-model", "context_length": 1000})
			if n, ok := wr.second[i]; ok {
				row := map[string]any{"address": wr.s.providerAddrs[i], "canonical_id": wr.s.cfg.Model}
				if n > 0 {
					row["context_length"] = n
				}
				data = append(data, row)
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"object": "list", "data": data})
		return
	case endpoint.Chat.Path, endpoint.Anthropic.Path:
		i := slices.Index(wr.s.providerAddrs, r.Header.Get("X-0G-Provider-Address"))
		wr.mu.Lock()
		wr.tried = append(wr.tried, i)
		wr.mu.Unlock()
		if wr.refuse(w, r, i) {
			return
		}
	}
	wr.inner.ServeHTTP(w, r)
}

// take returns and clears the candidates tried and the catalog reads.
func (wr *windowedRouter) take() (tried []int, catalog int) {
	wr.mu.Lock()
	defer wr.mu.Unlock()
	tried, catalog = wr.tried, wr.catalog
	wr.tried, wr.catalog = nil, 0
	return tried, catalog
}

func windowedGateway(t *testing.T, windows []int, providers int, on bool) (*httptest.Server, *windowedRouter) {
	t.Helper()
	cfg := testConfig()
	cfg.Providers = providers
	s, err := newServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	wr := &windowedRouter{s: s, inner: s.handler(), windows: windows}
	up := httptest.NewServer(wr)
	t.Cleanup(up.Close)
	router := route.New(up.URL)
	mux := http.NewServeMux()
	for _, ep := range []endpoint.Endpoint{endpoint.Chat, endpoint.Anthropic} {
		opts := []core.Option{core.WithEndpoint(ep), core.WithMetrics(metrics.CoreMetrics{}),
			core.WithResponseVerification(route.NewSignatureFetcher(up.Client()), sig.Recover)}
		if on {
			opts = append(opts, core.WithContextFallback())
		}
		openaiproxy.Register(mux, ep, core.NewWithResolver(router, opts...), openaiproxy.WithVerboseUpstreamErrors())
	}
	gw := httptest.NewServer(mux)
	t.Cleanup(gw.Close)
	return gw, wr
}

func status(code int, body string) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) { writeRaw(w, code, []byte(body)) }
}

// refuseBy refuses at candidate i with answers[i], nil letting it answer.
func refuseBy(answers ...func(http.ResponseWriter)) func(http.ResponseWriter, *http.Request, int) bool {
	return func(w http.ResponseWriter, r *http.Request, i int) bool {
		if i >= len(answers) || answers[i] == nil {
			return false
		}
		_, _ = io.Copy(io.Discard, r.Body)
		answers[i](w)
		return true
	}
}

type surface struct {
	name, path, body string
}

func surfaces() []surface {
	var out []surface
	for _, ep := range []endpoint.Endpoint{endpoint.Chat, endpoint.Anthropic} {
		for _, stream := range []bool{false, true} {
			out = append(out, surface{
				name: fmt.Sprintf("%s stream=%v", ep.Path, stream), path: ep.Path,
				body: fmt.Sprintf(`{"model":"mock-model","max_tokens":16,"stream":%v,"messages":[{"role":"user","content":"hi"}]}`, stream),
			})
		}
	}
	return out
}

// A conversation kept on the smaller provider that has outgrown it is answered
// by the larger one on every turn, on both surfaces, streamed or not. Off, each
// turn is the 400 it was.
func TestContextFallbackEveryTurn(t *testing.T) {
	refuse := refuseBy(status(http.StatusBadRequest, tooLongFor(smallWindow)))
	for _, sf := range surfaces() {
		t.Run(sf.name, func(t *testing.T) {
			gw, wr := windowedGateway(t, []int{smallWindow, largeWindow}, 2, true)
			wr.refuse = refuse
			before := scrape(t, `candidate_fallbacks_total{reason="context_length"}`)
			for turn := range 3 {
				resp, raw := post(t, gw, sf.path, sf.body, "X-Session-Id", "conv-1")
				if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), "xxxx") || strings.Contains(string(raw), "longer than") {
					t.Fatalf("turn %d: %d %s", turn, resp.StatusCode, raw)
				}
				if got := resp.Header.Get("X-Provider"); !strings.EqualFold(got, wr.s.providerAddrs[1]) {
					t.Errorf("turn %d: answered by %q, want the larger provider", turn, got)
				}
				if tried, catalog := wr.take(); !slices.Equal(tried, []int{0, 1}) || catalog != 1 {
					t.Errorf("turn %d: tried %v, %d catalog reads", turn, tried, catalog)
				}
			}
			if !slices.Equal(wr.sessions, []string{"conv-1", "conv-1", "conv-1"}) {
				t.Errorf("sessions at the preview: %q", wr.sessions)
			}
			if d := scrape(t, `candidate_fallbacks_total{reason="context_length"}`) - before; d != 3 {
				t.Errorf("context_length fallbacks = %v, want 3", d)
			}

			off, wr := windowedGateway(t, []int{smallWindow, largeWindow}, 2, false)
			wr.refuse = refuse
			resp, _ := post(t, off, sf.path, sf.body)
			if tried, catalog := wr.take(); resp.StatusCode != http.StatusBadRequest || !slices.Equal(tried, []int{0}) || catalog != 0 {
				t.Errorf("off: %d, tried %v, %d catalog reads", resp.StatusCode, tried, catalog)
			}
		})
	}
}

// What moves on, where to, and whose answer the caller gets.
func TestContextFallbackChoice(t *testing.T) {
	tooLong := status(http.StatusBadRequest, tooLongFor(smallWindow))
	plain400 := `{"error":{"message":"messages: field required","type":"invalid_request_error"}}`
	for _, tc := range []struct {
		name    string
		windows []int
		answers []func(http.ResponseWriter)
		status  int
		text    string // in the answer
		tried   []int
	}{
		{"a plain 400", []int{smallWindow, largeWindow}, []func(http.ResponseWriter){status(400, plain400)}, 400, "field required", []int{0}},
		{"a parameter refusal", []int{smallWindow, largeWindow}, []func(http.ResponseWriter){
			status(400, `{"error":{"message":"no","metadata":{"refusal_reason":"unsupported_parameter"}}}`)}, 400, `no`, []int{0}},
		{"a 400 that quotes the message", []int{smallWindow, largeWindow}, []func(http.ResponseWriter){
			status(400, `{"error":{"message":"bad content: The input (700000 tokens) is longer than the model's context length (655360 tokens)."}}`)}, 400, "bad content", []int{0}},
		{"a 422", []int{smallWindow, largeWindow}, []func(http.ResponseWriter){status(422, tooLongFor(smallWindow))}, 200, "xxxx", []int{0, 1}},
		{"a 401", []int{smallWindow, largeWindow}, []func(http.ResponseWriter){status(401, tooLongFor(smallWindow))}, 401, "", []int{0}},
		{"a 404", []int{smallWindow, largeWindow}, []func(http.ResponseWriter){status(404, tooLongFor(smallWindow))}, 404, "", []int{0}},
		{"one candidate", []int{smallWindow}, []func(http.ResponseWriter){tooLong}, 400, "655360", []int{0}},
		{"none larger", []int{largeWindow, smallWindow}, []func(http.ResponseWriter){status(400, tooLongFor(largeWindow))}, 400, "1048576", []int{0}},
		{"no larger, the count not stated", []int{smallWindow, smallWindow}, []func(http.ResponseWriter){
			status(400, `{"error":{"message":"too long","metadata":{"refusal_reason":"context_length","context_limit":"655360"}}}`)}, 400, "too long", []int{0}},
		{"the limit not stated", []int{smallWindow, largeWindow}, []func(http.ResponseWriter){
			status(400, `{"error":{"message":"too long","metadata":{"refusal_reason":"context_length"}}}`)}, 400, "too long", []int{0}},
		{"larger, but not enough", []int{smallWindow, 690000}, []func(http.ResponseWriter){tooLong}, 400, "655360", []int{0}},
		{"a window not known", []int{smallWindow, 0}, []func(http.ResponseWriter){tooLong}, 400, "655360", []int{0}},
		{"the catalog is down", nil, []func(http.ResponseWriter){tooLong}, 400, "655360", []int{0}},
		{"the catalog overstates the one that refused", []int{largeWindow, largeWindow}, []func(http.ResponseWriter){tooLong}, 200, "xxxx", []int{0, 1}},
		{"past one that is no larger", []int{smallWindow, smallWindow, largeWindow}, []func(http.ResponseWriter){tooLong}, 200, "xxxx", []int{0, 2}},
		{"the larger one is busy", []int{smallWindow, largeWindow}, []func(http.ResponseWriter){tooLong, status(429, `{"error":{"message":"busy"}}`)}, 429, "busy", []int{0, 1}},
		{"the larger one refuses too", []int{smallWindow, largeWindow}, []func(http.ResponseWriter){tooLong, status(400, tooLongFor(largeWindow))}, 400, "1048576", []int{0, 1}},
		{"after a busy one", []int{largeWindow, smallWindow, largeWindow}, []func(http.ResponseWriter){status(503, `{}`), tooLong}, 200, "xxxx", []int{0, 1, 2}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			providers := len(tc.windows)
			if tc.windows == nil {
				providers = 2
			}
			gw, wr := windowedGateway(t, tc.windows, providers, true)
			wr.refuse = refuseBy(tc.answers...)
			for _, sf := range surfaces() {
				resp, raw := post(t, gw, sf.path, sf.body)
				tried, _ := wr.take()
				if resp.StatusCode != tc.status || !strings.Contains(string(raw), tc.text) || !slices.Equal(tried, tc.tried) {
					t.Errorf("%s: %d, tried %v; want %d, %v\n%s", sf.name, resp.StatusCode, tried, tc.status, tc.tried, raw)
				}
			}
		})
	}
}

// An address the catalog lists twice for the model counts as its smallest
// window, and as unknown when one row states none.
func TestContextFallbackSecondUpstream(t *testing.T) {
	for _, second := range []int{smallWindow, 0} {
		gw, wr := windowedGateway(t, []int{smallWindow, largeWindow}, 2, true)
		wr.second = map[int]int{1: second}
		wr.refuse = refuseBy(status(http.StatusBadRequest, tooLongFor(smallWindow)))
		sf := surfaces()[0]
		resp, raw := post(t, gw, sf.path, sf.body)
		if tried, _ := wr.take(); resp.StatusCode != http.StatusBadRequest || !slices.Equal(tried, []int{0}) {
			t.Errorf("second row %d: %d, tried %v\n%s", second, resp.StatusCode, tried, raw)
		}
	}
}

// refuseInStream answers a sealed streaming /v1/messages request the way
// sglang does: a 200, then message_start, error, message_stop, sealed and
// signed by the broker. content, when set, comes before the error; without a
// msg the stream is cut there, unfinished and unsigned.
func (wr *windowedRouter) refuseInStream(t *testing.T, w http.ResponseWriter, r *http.Request, errType, msg string, content bool) {
	body, _ := io.ReadAll(r.Body)
	var env wire.Request
	if err := json.Unmarshal(body, &env); err != nil {
		t.Error(err)
		return
	}
	meta, err := env.E2EE()
	if err != nil {
		t.Error(err)
		return
	}
	ephPub, _ := b64.DecodeString(meta.ClientEphPub)
	reqH, err := proof.FrameBindingHash(env)
	if err != nil {
		t.Error(err)
		return
	}
	sealer, err := wire.NewResponseSealerFor(wire.ProfileAnthropic, ephPub)
	if err != nil {
		t.Error(err)
		return
	}
	text, _ := json.Marshal(map[string]string{"type": errType, "message": msg})
	frames := []wire.Response{{"type": json.RawMessage(`"message_start"`),
		"message": json.RawMessage(`{"id":"m","type":"message","role":"assistant","model":"mock-model","content":[],"usage":{"input_tokens":0,"output_tokens":0}}`)}}
	if content {
		frames = append(frames, wire.Response{"type": json.RawMessage(`"content_block_delta"`), "index": json.RawMessage(`0`),
			"delta": json.RawMessage(`{"type":"text_delta","text":"partial"}`)})
	}
	if msg != "" {
		frames = append(frames, wire.Response{"type": json.RawMessage(`"error"`), "error": text})
	}
	binder := proof.NewStreamBinderFromReqHash(reqH)
	var out bytes.Buffer
	for i, f := range frames {
		sealed, err := wr.s.sealAnthropicFrame(sealer, f, msg != "" && i == len(frames)-1)
		if err == nil {
			err = binder.AddFrame(sealed)
		}
		if err != nil {
			t.Error(err)
			return
		}
		b, _ := json.Marshal(sealed)
		fmt.Fprintf(&out, "data: %s\n\n", b)
	}
	if msg != "" {
		signed, err := binder.Text()
		if err != nil {
			t.Error(err)
			return
		}
		wr.s.sigs.put("chat-refused", wr.s.sign(signed))
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("ZG-Res-Key", "chat-refused")
	_, _ = w.Write(out.Bytes())
}

// A streamed /v1/messages request refused after its 200 moves on too, nothing
// of the refused stream reaching the caller. Any other in-stream error, one
// after content, and one no larger provider follows reach the caller whole.
func TestContextFallbackInStream(t *testing.T) {
	long := fmt.Sprintf("The input (%d tokens) is longer than the model's context length (%d tokens).", turnTokens, smallWindow)
	total := fmt.Sprintf("Requested token count exceeds the model's maximum context length of %d tokens. You requested a total of %d tokens: 1 tokens from the input messages and 2 tokens for the completion.", smallWindow, turnTokens)
	// 10 tokens of input: max_tokens alone fills the window, so the router would
	// not call it a length refusal either.
	maxTokens := func(n string) string {
		return fmt.Sprintf("Requested token count exceeds the model's maximum context length of %d tokens. You requested a total of %d tokens: 10 tokens from the input messages and %s tokens for the completion.", smallWindow, turnTokens, n)
	}
	for _, tc := range []struct {
		name    string
		windows []int
		msg     string
		content bool
		on      bool
		tried   []int
		events  string // of the answer; "" for the second provider's
	}{
		{"input too long", []int{smallWindow, largeWindow}, long, false, true, []int{0, 1}, ""},
		{"input and max_tokens too long", []int{smallWindow, largeWindow}, total, false, true, []int{0, 1}, ""},
		{"max_tokens just under the window", []int{smallWindow, largeWindow}, maxTokens("655359"), false, true, []int{0, 1}, ""},
		{"max_tokens alone fills the window", []int{smallWindow, largeWindow}, maxTokens("655360"), false, true, []int{0}, "message_start error"},
		{"max_tokens past any count", []int{smallWindow, largeWindow}, maxTokens("99999999999999999999"), false, true, []int{0}, "message_start error"},
		{"an error that quotes the message", []int{smallWindow, largeWindow}, "bad content: " + long, false, true, []int{0}, "message_start error"},
		{"off", []int{smallWindow, largeWindow}, long, false, false, []int{0}, "message_start error"},
		{"one candidate", []int{smallWindow}, long, false, true, []int{0}, "message_start error"},
		{"none larger", []int{smallWindow, smallWindow}, long, false, true, []int{0}, "message_start error"},
		{"another error", []int{smallWindow, largeWindow}, "tool_choice is invalid", false, true, []int{0}, "message_start error"},
		{"after content", []int{smallWindow, largeWindow}, long, true, true, []int{0}, "message_start content_block_delta error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gw, wr := windowedGateway(t, tc.windows, len(tc.windows), tc.on)
			wr.refuse = func(w http.ResponseWriter, r *http.Request, i int) bool {
				if i == 0 {
					wr.refuseInStream(t, w, r, "invalid_request_error", tc.msg, tc.content)
				}
				return i == 0
			}
			resp, raw := post(t, gw, endpoint.Anthropic.Path, `{"model":"mock-model","max_tokens":16,"stream":true,"messages":[{"role":"user","content":"hi"}]}`)
			tried, _ := wr.take()
			_, events, _ := readSSE(t, raw)
			if resp.StatusCode != http.StatusOK || !slices.Equal(tried, tc.tried) {
				t.Fatalf("%d, tried %v, want %v\n%s", resp.StatusCode, tried, tc.tried, raw)
			}
			got := strings.Join(events, " ")
			if tc.events != "" && (got != tc.events || !strings.Contains(string(raw), tc.msg[:20])) {
				t.Errorf("events %q, want %q\n%s", got, tc.events, raw)
			}
			if tc.events == "" && (strings.Contains(got, "error") || strings.Count(got, "message_start") != 1 || !strings.HasSuffix(got, "message_stop")) {
				t.Errorf("events %q, want the second provider's alone", got)
			}
		})
	}

	// The larger provider is down: its status is the answer, not the refusal,
	// since the request can still be served.
	gw, wr := windowedGateway(t, []int{smallWindow, largeWindow}, 2, true)
	wr.refuse = func(w http.ResponseWriter, r *http.Request, i int) bool {
		if i == 0 {
			wr.refuseInStream(t, w, r, "invalid_request_error", long, false)
		} else {
			writeRaw(w, http.StatusServiceUnavailable, []byte(`{"error":{"message":"down"}}`))
		}
		return true
	}
	resp, raw := post(t, gw, endpoint.Anthropic.Path, `{"model":"mock-model","max_tokens":16,"stream":true,"messages":[{"role":"user","content":"hi"}]}`)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("larger provider down: %d %s", resp.StatusCode, raw)
	}
}

// A stream that breaks after its message_start, which may have been charged, is
// not sent again: the switch adds the length refusal and nothing else.
func TestContextFallbackBrokenStream(t *testing.T) {
	for _, on := range []bool{false, true} {
		gw, wr := windowedGateway(t, []int{smallWindow, largeWindow}, 2, on)
		wr.refuse = func(w http.ResponseWriter, r *http.Request, i int) bool {
			if i == 0 {
				wr.refuseInStream(t, w, r, "", "", false)
			}
			return i == 0
		}
		resp, raw := post(t, gw, endpoint.Anthropic.Path, `{"model":"mock-model","max_tokens":16,"stream":true,"messages":[{"role":"user","content":"hi"}]}`)
		tried, catalog := wr.take()
		if !slices.Equal(tried, []int{0}) || catalog != 0 || strings.Contains(string(raw), "message_stop") {
			t.Errorf("on %v: %d, tried %v, %d catalog reads\n%s", on, resp.StatusCode, tried, catalog, raw)
		}
		if on && resp.StatusCode != http.StatusBadGateway {
			t.Errorf("on: %d, want 502, as nothing was delivered\n%s", resp.StatusCode, raw)
		}
	}
}

// Under WithoutRetryAfterAnswer (the tool loop's rounds) a 200 is the answer,
// so an in-stream refusal stays; a 400 was not charged and moves on.
func TestContextFallbackWithoutRetryAfterAnswer(t *testing.T) {
	_, wr := windowedGateway(t, []int{smallWindow, largeWindow}, 2, true)
	up := httptest.NewServer(wr)
	t.Cleanup(up.Close)
	c := core.NewWithResolver(route.New(up.URL), core.WithEndpoint(endpoint.Anthropic), core.WithContextFallback())
	ctx := core.WithoutRetryAfterAnswer(t.Context())
	req := wire.Request{"model": json.RawMessage(`"mock-model"`), "max_tokens": json.RawMessage(`16`), "stream": json.RawMessage(`true`),
		"messages": json.RawMessage(`[{"role":"user","content":"hi"}]`)}
	for _, tc := range []struct {
		inStream bool
		tried    []int
	}{{true, []int{0}}, {false, []int{0, 1}}} {
		wr.refuse = func(w http.ResponseWriter, r *http.Request, i int) bool {
			if i == 0 && tc.inStream {
				wr.refuseInStream(t, w, r, "invalid_request_error", fmt.Sprintf("The input (%d tokens) is longer than the model's context length (%d tokens).", turnTokens, smallWindow), false)
			} else if i == 0 {
				writeRaw(w, http.StatusBadRequest, []byte(tooLongFor(smallWindow)))
			}
			return i == 0
		}
		frames := 0
		err := c.CompleteStream(ctx, req, func(wire.Response) error { frames++; return nil })
		if tried, _ := wr.take(); err != nil || frames < 2 || !slices.Equal(tried, tc.tried) {
			t.Errorf("in stream %v: %v, %d frames, tried %v, want %v", tc.inStream, err, frames, tried, tc.tried)
		}
	}
}

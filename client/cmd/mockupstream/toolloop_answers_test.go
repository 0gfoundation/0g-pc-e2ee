package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/openaiproxy"
	"github.com/0gfoundation/0g-pc-e2ee/client/toolloop"
)

// loggedLoopGateway is loopGateway behind LogRequests, inner (when given)
// between the two; lines reads the access-log lines written so far.
func loggedLoopGateway(t *testing.T, o loopOpts, inner func(http.Handler) http.Handler) (gw interface{ URL() string }, tp *tap, lines func() []map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	var mu sync.Mutex
	logger := slog.New(slog.NewJSONHandler(&lockedWriter{w: &buf, mu: &mu}, nil))
	o.wrap = func(h http.Handler) http.Handler {
		if inner != nil {
			h = inner(h)
		}
		return openaiproxy.LogRequests(logger, h)
	}
	srv, tp := loopGateway(t, o)
	return serverURL{srv.URL}, tp, func() []map[string]any {
		mu.Lock()
		out := strings.TrimSpace(buf.String())
		mu.Unlock()
		var ls []map[string]any
		for _, l := range strings.Split(out, "\n") {
			if l != "" {
				ls = append(ls, decode(t, []byte(l)))
			}
		}
		return ls
	}
}

type serverURL struct{ u string }

func (s serverURL) URL() string { return s.u }

// waitLines waits for n access-log lines.
func waitLines(t *testing.T, lines func() []map[string]any, n int) []map[string]any {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		ls := lines()
		if len(ls) >= n || time.Now().After(deadline) {
			return ls
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// T2 (S3): a §8 signature fetch still running when the call's time (L3)
// runs out is no complete answer: the tool call is ST8, listed, and the model
// is told it did not answer in time; the request goes on.
func TestToolLoopToolSignatureFetchPastItsTime(t *testing.T) {
	defer openaiproxy.SetToolCallLimitForTest(time.Second)()
	gw, tp := loopGateway(t, loopOpts{})
	var toolDone atomic.Bool
	tp.rewrite = func(path string, status int, body []byte) (int, []byte) {
		if path == "/v1/tools/run" {
			toolDone.Store(true)
		} else if strings.Contains(path, "/signature/") && toolDone.CompareAndSwap(true, false) {
			time.Sleep(3 * time.Second)
		}
		return status, body
	}
	resp, raw := post(t, gw, endpoint.Chat.Path, chatBody(searchIn(1, "q"), searchTool))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%d %s", resp.StatusCode, raw)
	}
	body := decode(t, raw)
	if got := chargesOf(body); got != "no billing" {
		t.Errorf("x_0g_trace %q, want no billing: the cut call's cost is not known", got)
	}
	if !strings.Contains(chatText(body), "did not answer in time") {
		t.Errorf("text %q", chatText(body))
	}
}

// T2 (S3), E13: the request's time (L1) running out while a model round's
// signature is fetched is a 504 tool_loop_timeout (an error frame once the
// stream is committed), not a round that could not be used (E11); the round,
// whose 200 came, is listed.
func TestToolLoopRoundSignatureFetchPastTheDeadline(t *testing.T) {
	defer openaiproxy.SetLoopLimitsForTest(1500*time.Millisecond, 1500*time.Millisecond)()
	for _, tc := range []struct {
		path, body string
		stream     bool
	}{
		{endpoint.Chat.Path, chatBody("hello", searchTool), false},
		{endpoint.Anthropic.Path, anthropicBody("hello", searchTool), false},
		{endpoint.Chat.Path, chatBody("hello", searchTool+`,"stream":true`), true},
	} {
		gw, tp := loopGateway(t, loopOpts{})
		var n atomic.Int32
		tp.rewrite = func(path string, status int, body []byte) (int, []byte) {
			if strings.Contains(path, "/signature/") && n.Add(1) == 1 {
				time.Sleep(4500 * time.Millisecond)
			}
			return status, body
		}
		resp, raw := post(t, gw, tc.path, tc.body)
		var m map[string]any
		if tc.stream {
			m, _ = lastFrame(t, raw)
		} else {
			m = decode(t, raw)
			if resp.StatusCode != http.StatusGatewayTimeout {
				t.Errorf("%s: %d %s, want 504", tc.body, resp.StatusCode, raw)
			}
		}
		e, _ := m["error"].(map[string]any)
		want := "no billing"
		if tc.stream {
			want = "no trace"
		}
		if e["code"] != "tool_loop_timeout" || chargesOf(m) != want {
			t.Errorf("%s: %s", tc.body, raw)
		}
	}
}

// T2: a tool's 200 whose body is still being read when its time runs out is
// ST8: listed (the router charges a tool before its 200), the model told it
// did not answer in time. The request's own time cutting it is the request's
// end (E13), the call listed all the same.
func TestToolLoopToolBodyCutByADeadline(t *testing.T) {
	stallTool := func(path string) time.Duration {
		if path == "/v1/tools/run" {
			return 6 * time.Second
		}
		return 0
	}
	restore := openaiproxy.SetToolCallLimitForTest(2 * time.Second)
	gw, tp := loopGateway(t, loopOpts{})
	tp.stall = stallTool
	resp, raw := post(t, gw, endpoint.Chat.Path, chatBody(searchIn(1, "q"), searchTool))
	restore()
	body := decode(t, raw)
	if resp.StatusCode != 200 || chargesOf(body) != "no billing" || !strings.Contains(chatText(body), "did not answer in time") {
		t.Errorf("L3: %d %s", resp.StatusCode, raw)
	}

	defer openaiproxy.SetLoopLimitsForTest(3*time.Second, 3*time.Second)()
	gw, tp = loopGateway(t, loopOpts{})
	tp.stall = stallTool
	resp, raw = post(t, gw, endpoint.Chat.Path, chatBody(searchIn(1, "q"), searchTool))
	body = decode(t, raw)
	if e, _ := body["error"].(map[string]any); resp.StatusCode != http.StatusGatewayTimeout || e["code"] != "tool_loop_timeout" ||
		chargesOf(body) != "no billing" || resp.Header.Get("X-Should-Retry") != "false" {
		t.Errorf("L1: %d %s", resp.StatusCode, raw)
	} else if msg, _ := e["message"].(string); !strings.Contains(msg, "calls it made may have been charged") {
		// The message says that calls may have been charged.
		t.Errorf("L1: message %q", msg)
	}
}

// L5: a streamed round has at most 64 distinct tool-call indexes: 64 are the
// caller's, passed on; a 65th ends the committed stream as E11.
func TestToolLoopToolCallIndexBound(t *testing.T) {
	gw, _ := loopGateway(t, loopOpts{})
	for _, n := range []int{64, 65} {
		var lines []string
		for i := range n {
			lines = append(lines, fmt.Sprintf("MOCKTOOL 1 f%d {}", i))
		}
		resp, raw := post(t, gw, endpoint.Chat.Path, chatBody(strings.Join(lines, "\n"), searchTool+`,"stream":true`))
		if resp.StatusCode != 200 {
			t.Fatalf("%d: %d %s", n, resp.StatusCode, raw)
		}
		m, done := lastFrame(t, raw)
		e, _ := m["error"].(map[string]any)
		if n == 64 && (!done || e != nil || strings.Count(string(raw), `"name":"f`) != 64) {
			t.Errorf("64 calls: %.400s", raw)
		}
		if n == 65 && (done || e["code"] != "invalid_sealed_response" || chargesOf(m) != "no trace") {
			t.Errorf("65 calls: %v, [DONE] %v", m, done)
		}
	}
}

// L5, F4: a frame the loop does not take (here the first frame's id past 256
// bytes) is a round it cannot use (E11, its text not passed on), not a round
// that got no answer (E12).
func TestToolLoopFirstFrameBound(t *testing.T) {
	gw, _ := loopGateway(t, loopOpts{})
	for _, n := range []int{256, 257} {
		resp, raw := post(t, gw, endpoint.Chat.Path, chatBody(fmt.Sprintf("%s %d\n%s", frameIDMarker, n, searchIn(9, "q")), searchTool+`,"stream":true`))
		if resp.StatusCode != 200 {
			t.Fatalf("%d: %d %s", n, resp.StatusCode, raw)
		}
		m, done := lastFrame(t, raw)
		e, _ := m["error"].(map[string]any)
		if n == 256 && (!done || e != nil) {
			t.Errorf("256: %.300s", raw)
		}
		if n == 257 && (done || e["code"] != "invalid_sealed_response" || e["type"] != "api_error" || chargesOf(m) != "no trace" ||
			strings.Contains(string(raw), "first frame")) {
			t.Errorf("257: %s", raw)
		}
	}
}

// E8a: a name conflict the messages surface's PreSeal makes (a tool_addition
// named web_search, folded into tools) is refused as the caller's own is,
// before a slot or any call (here the one slot is held by another request),
// and counted rejected.
func TestToolLoopConflictFromToolAddition(t *testing.T) {
	gw, tp := loopGateway(t, loopOpts{maxInFlight: 1})
	ctx, cancel := context.WithCancel(context.Background())
	held := make(chan struct{})
	go func() {
		defer close(held)
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, gw.URL+endpoint.Chat.Path, strings.NewReader(chatBody(searchIn(1, "mock-slow"), searchTool)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer sk-test")
		if resp, err := http.DefaultClient.Do(req); err == nil {
			resp.Body.Close()
		}
	}()
	defer func() { cancel(); <-held }()
	for len(tp.to("/v1/tools/run")) < 1 {
		time.Sleep(5 * time.Millisecond)
	}
	before := len(tp.all())
	rejected := `tool_loop_results_total{failure="E8a",format="messages",result="rejected",round="0",stream="false"}`
	n := scrape(t, rejected)
	body := `{"model":"mock-model","max_tokens":64,"messages":[{"role":"user","content":[{"type":"text","text":"hi"},` +
		`{"type":"tool_addition","tool":{"type":"tool_definition","definition":{"name":"web_search","input_schema":{"type":"object"}}}}]}]` + searchTool + `}`
	resp, raw := post(t, gw, endpoint.Anthropic.Path, body)
	if e, _ := decode(t, raw)["error"].(map[string]any); resp.StatusCode != 400 || e["code"] != "tool_name_conflict" {
		t.Errorf("%d %s", resp.StatusCode, raw)
	}
	if got := scrape(t, rejected) - n; got != 1 {
		t.Errorf("rejected +%v", got)
	}
	if got := len(tp.all()) - before; got != 0 {
		t.Errorf("%d calls to the router", got)
	}
}

// K6: a tool that is not on is refused as the caller's own when a tool_addition
// adds it to a request of the loop's, before any call: declared, it would cost
// the caller a round for a call that cannot be made.
func TestToolLoopToolAdditionOfAToolOff(t *testing.T) {
	gw, tp := loopGateway(t, loopOpts{})
	body := `{"model":"mock-model","max_tokens":64,"messages":[{"role":"user","content":[{"type":"text","text":"hi"},` +
		`{"type":"tool_addition","tool":{"type":"tool_definition","definition":{"type":"0g:web_fetch","name":"web_fetch_x"}}}]}]` + searchTool + `}`
	rejected := `tool_loop_results_total{failure="E8",format="messages",result="rejected",round="0",stream="false"}`
	n := scrape(t, rejected)
	resp, raw := post(t, gw, endpoint.Anthropic.Path, body)
	e, _ := decode(t, raw)["error"].(map[string]any)
	if msg, _ := e["message"].(string); resp.StatusCode != 501 || e["code"] != "tools_not_enabled" || !strings.HasSuffix(msg, ": web_fetch") ||
		resp.Header.Get("X-Should-Retry") != "false" || len(tp.all()) != 0 || scrape(t, rejected)-n != 1 {
		t.Errorf("%d %v, %d calls: %s", resp.StatusCode, resp.Header, len(tp.all()), raw)
	}
	streamed := strings.Replace(rejected, `stream="false"`, `stream="true"`, 1)
	n = scrape(t, streamed)
	if resp, raw := post(t, gw, endpoint.Anthropic.Path, strings.Replace(body, "{", `{"stream":true,`, 1)); resp.StatusCode != 501 || scrape(t, streamed)-n != 1 {
		t.Errorf("streamed: %d %s", resp.StatusCode, raw)
	}
	// A caller's preferred leaves the loop for it, as for a tool of its own that
	// is not on: sealed as sent, one call.
	gw, tp = loopGateway(t, loopOpts{})
	if resp, raw := post(t, gw, endpoint.Anthropic.Path, body, "X-0G-Encrypted-Transit", "preferred"); resp.StatusCode != 200 ||
		len(tp.to(endpoint.Anthropic.Path)) != 1 || strings.Contains(string(raw), "x_0g_trace") {
		t.Errorf("preferred: %d, %d calls: %s", resp.StatusCode, len(tp.all()), raw)
	}
	gw, _ = loopGateway(t, loopOpts{on: map[string]bool{toolloop.NameWebSearch: true, toolloop.NameWebFetch: true}})
	if resp, raw := post(t, gw, endpoint.Anthropic.Path, body); resp.StatusCode != 200 || !strings.Contains(string(raw), "x_0g_trace") {
		t.Errorf("on: %d %s", resp.StatusCode, raw)
	}
}

// L4, L7: the access log says how a loop request ended: a committed stream's
// failure has its code and E code, as a status would; a shed request is
// shed=true, at warn.
func TestToolLoopAccessLogOfFramesAndShed(t *testing.T) {
	gw, tp, lines := loggedLoopGateway(t, loopOpts{maxInFlight: 1}, nil)
	url := gw.URL()
	do := func(ctx context.Context, body string) {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, url+endpoint.Chat.Path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer sk-test")
		if resp, err := http.DefaultClient.Do(req); err == nil {
			_, _ = bytes.NewBuffer(nil).ReadFrom(resp.Body)
			resp.Body.Close()
		}
	}
	do(context.Background(), chatBody(searchIn(1, "mock-wrong-tool"), searchTool+`,"stream":true`))
	ls := waitLines(t, lines, 1)
	if len(ls) != 1 || ls[0]["status"] != 200.0 || ls[0]["code"] != "invalid_sealed_response" || ls[0]["tool_loop_failure"] != "E14" {
		t.Fatalf("committed failure: %v", ls)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		do(ctx, chatBody(searchIn(1, "mock-slow"), searchTool))
	}()
	for len(tp.to("/v1/tools/run")) < 2 {
		time.Sleep(5 * time.Millisecond)
	}
	do(context.Background(), chatBody("hi", searchTool))
	ls = waitLines(t, lines, 2)
	cancel()
	<-done
	if len(ls) < 2 || ls[1]["status"] != 503.0 || ls[1]["shed"] != true || ls[1]["level"] != "WARN" || ls[1]["tool_loop_failure"] != "E8c" {
		t.Errorf("shed: %v", ls)
	}
	// A caller that leaves after the stream is committed: the status logged
	// is the 200 written, not 499. (The cancelled request's line first: its
	// slot is free by then.)
	waitLines(t, lines, 3)
	ctx, cancel = context.WithCancel(context.Background())
	runs := len(tp.to("/v1/tools/run"))
	go func() {
		for len(tp.to("/v1/tools/run")) <= runs {
			time.Sleep(5 * time.Millisecond)
		}
		cancel()
	}()
	do(ctx, chatBody(searchIn(1, "mock-slow"), searchTool+`,"stream":true`))
	ls = waitLines(t, lines, 4)
	var streamed map[string]any
	for _, l := range ls {
		if l["stream"] == true && l["tool_loop_failure"] == "E17" {
			streamed = l
		}
	}
	if streamed == nil || streamed["status"] != 200.0 {
		t.Errorf("caller gone after commit: %v", ls)
	}
}

// 8.1, L4: an answer that could not be written is no completion, and its
// charged calls' ids are logged, buffered or streamed.
func TestToolLoopUnwrittenAnswer(t *testing.T) {
	for _, extra := range []string{"", `,"stream":true`} {
		gw, _, lines := loggedLoopGateway(t, loopOpts{}, func(h http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				h.ServeHTTP(&brokenWriter{ResponseWriter: w, on: []byte("x_0g_trace")}, r)
			})
		})
		before := completions(t)
		req, _ := http.NewRequest(http.MethodPost, gw.URL()+endpoint.Chat.Path, strings.NewReader(chatBody(searchIn(1, "q"), searchTool+extra)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer sk-test")
		if resp, err := http.DefaultClient.Do(req); err == nil {
			// Read to the end: a caller that closes early is a caller gone.
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
		ls := waitLines(t, lines, 1)
		if got := completions(t) - before; got != 0 {
			t.Errorf("%q: counted %v completions", extra, got)
		}
		if len(ls) != 1 {
			t.Fatalf("%q: lines %v", extra, ls)
		}
		if ids, _ := ls[0]["tool_request_ids"].([]any); len(ids) != 3 || ls[0]["tool_loop_failure"] != "E17" {
			t.Errorf("%q: line %v", extra, ls[0])
		}
	}
}

// E22: a request handed to the clear (E3b) is not the auto retry's to send
// again either: the loop marked it as it came in.
func TestToolLoopPlaintextIsNotAutoRetried(t *testing.T) {
	var rec *openaiproxy.UpstreamError
	gw, tp := loopGateway(t, loopOpts{
		cleartext: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusTeapot) }),
		wrap: func(h http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				r, rec = openaiproxy.TrackUpstreamError(r)
				h.ServeHTTP(w, r)
			})
		}})
	tp.rewrite = func(path string, status int, body []byte) (int, []byte) {
		if path == "/v1/e2ee/pubkey" {
			return 500, []byte(`{}`)
		}
		return status, body
	}
	resp, _ := post(t, gw, endpoint.Chat.Path, chatBody("hi", searchTool), "X-0G-Encrypted-Transit", "preferred")
	if resp.StatusCode != http.StatusTeapot {
		t.Fatalf("%d, want the clear's", resp.StatusCode)
	}
	if b, ok := rec.Body(); !ok || b != "" {
		t.Errorf("the auto retry may retry it on %q (%v)", b, ok)
	}
}

// T5, T6: a streaming request has its own deadline, not the buffered one.
func TestToolLoopStreamDeadlineIsItsOwn(t *testing.T) {
	defer openaiproxy.SetLoopLimitsForTest(time.Millisecond, time.Minute)()
	gw, _ := loopGateway(t, loopOpts{})
	resp, raw := post(t, gw, endpoint.Chat.Path, chatBody(searchIn(1, "q"), searchTool+`,"stream":true`))
	if _, done := lastFrame(t, raw); resp.StatusCode != 200 || !done {
		t.Errorf("streamed: %d %.300s", resp.StatusCode, raw)
	}
	if resp, raw := post(t, gw, endpoint.Chat.Path, chatBody(searchIn(1, "q"), searchTool)); resp.StatusCode != http.StatusGatewayTimeout {
		t.Errorf("buffered: %d %.300s", resp.StatusCode, raw)
	}
}

// X15: include_usage false is no usage chunk, as none asked.
func TestToolLoopIncludeUsageFalse(t *testing.T) {
	gw, _ := loopGateway(t, loopOpts{})
	_, raw := post(t, gw, endpoint.Chat.Path, chatBody(searchIn(1, "q"), searchTool+`,"stream":true,"stream_options":{"include_usage":false}`))
	if _, done := lastFrame(t, raw); !done || strings.Contains(string(raw), `"usage"`) {
		t.Errorf("stream %s", raw)
	}
}

// The fixture's -plaintext mode still answers a sealed tool run as the tool,
// its results reaching the model (only an unsealed /v1/tools request is
// echoed), so the loop runs over it.
func TestToolLoopOverAPlaintextFixture(t *testing.T) {
	cfg := testConfig()
	cfg.Plaintext = true
	gw, _ := loopGateway(t, loopOpts{cfg: cfg})
	resp, raw := post(t, gw, endpoint.Chat.Path, chatBody(searchIn(1, "q"), searchTool))
	if body := decode(t, raw); resp.StatusCode != 200 || chargesOf(body) != "model*2 web-search*1" ||
		!strings.Contains(chatText(body), "mock result") {
		t.Errorf("%d %s", resp.StatusCode, raw)
	}
}

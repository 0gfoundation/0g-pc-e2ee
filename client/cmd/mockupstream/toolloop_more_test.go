package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/openaiproxy"
)

// E1, E9a, E9b, E3b: a streaming messages caller is committed as round 1 is
// sent; a round 1 never sent (SM1) leaves it uncommitted, so it is answered
// with a status code, not a 200 and an error frame, and goes to the clear
// (E3b) when the caller permits it. Nothing was sent: no X-Should-Retry.
func TestToolLoopMessagesUnsentRoundOneIsAStatus(t *testing.T) {
	var cleared atomic.Int32
	cleartext := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cleared.Add(1)
		w.WriteHeader(http.StatusTeapot)
	})
	body := anthropicBody(searchIn(1, "q"), searchTool+`,"stream":true`)
	for _, tc := range []struct {
		name, failure, result string
		rewrite               func(path string, status int, body []byte) (int, []byte)
		hdr                   []string
		status                int
		code                  string
	}{
		{"E9a", "E9a", "failed", func(path string, status int, body []byte) (int, []byte) {
			if path == "/v1/routing/preview" {
				return 500, []byte(`{"error":{"message":"preview failed","type":"api_error"}}`)
			}
			return status, body
		}, nil, 0, ""},
		{"E9b", "E9b", "failed", func(path string, status int, body []byte) (int, []byte) {
			if path == "/v1/routing/preview" {
				return status, bytes.ReplaceAll(body, []byte(`"address":"0x1`), []byte(`"x_address":"0x1`))
			}
			return status, body
		}, nil, http.StatusServiceUnavailable, "no_available_provider"},
		{"E3b", "E3b", "plaintext", func(path string, status int, body []byte) (int, []byte) {
			if path == "/v1/e2ee/pubkey" {
				return 500, []byte(`{}`)
			}
			return status, body
		}, []string{"X-0G-Encrypted-Transit", "preferred"}, http.StatusTeapot, ""},
	} {
		gw, tp := loopGateway(t, loopOpts{cleartext: cleartext})
		tp.rewrite = tc.rewrite
		series := `tool_loop_results_total{failure="` + tc.failure + `",format="messages",result="` + tc.result + `",round="1",stream="true"}`
		before, clearedBefore := scrape(t, series), cleared.Load()
		resp, raw := post(t, gw, endpoint.Anthropic.Path, body, tc.hdr...)
		if resp.StatusCode == http.StatusOK || resp.Header.Get("Content-Type") == "text/event-stream" || bytes.Contains(raw, []byte("event:")) {
			t.Errorf("%s: %d %v %s, want a status code", tc.name, resp.StatusCode, resp.Header, raw)
		}
		if tc.status != 0 && resp.StatusCode != tc.status {
			t.Errorf("%s: status %d, want %d", tc.name, resp.StatusCode, tc.status)
		}
		if tc.name == "E9a" && resp.StatusCode < 500 {
			t.Errorf("E9a: status %d", resp.StatusCode)
		}
		if tc.code != "" {
			if e, _ := decode(t, raw)["error"].(map[string]any); e["code"] != tc.code {
				t.Errorf("%s: %s", tc.name, raw)
			}
		}
		if v := resp.Header.Values("X-Should-Retry"); len(v) != 0 {
			t.Errorf("%s: X-Should-Retry %q though nothing was sent", tc.name, v)
		}
		if wantCleared := tc.name == "E3b"; (cleared.Load()-clearedBefore == 1) != wantCleared {
			t.Errorf("%s: %d in the clear", tc.name, cleared.Load()-clearedBefore)
		}
		if n := len(tp.to(endpoint.Anthropic.Path)); n != 0 {
			t.Errorf("%s: %d rounds sent", tc.name, n)
		}
		if d := scrape(t, series) - before; d != 1 {
			t.Errorf("%s: %s +%v, want +1", tc.name, series, d)
		}
	}
	// E9b on chat: no X-Should-Retry either, nothing was sent.
	gw, tp := loopGateway(t, loopOpts{cleartext: cleartext})
	tp.rewrite = func(path string, status int, body []byte) (int, []byte) {
		if path == "/v1/routing/preview" {
			return status, bytes.ReplaceAll(body, []byte(`"address":"0x1`), []byte(`"x_address":"0x1`))
		}
		return status, body
	}
	resp, raw := post(t, gw, endpoint.Chat.Path, chatBody("hi", searchTool))
	if e, _ := decode(t, raw)["error"].(map[string]any); resp.StatusCode != 503 || e["code"] != "no_available_provider" || len(resp.Header.Values("X-Should-Retry")) != 0 {
		t.Errorf("chat E9b: %d %v %s", resp.StatusCode, resp.Header, raw)
	}
}

// deadlineWriter records the write deadlines set on it (P2a), each with when
// it was set, and the deadline in force when a status or a body that
// contains on is written.
type deadlineWriter struct {
	http.ResponseWriter
	on []byte

	mu        sync.Mutex
	deadline  time.Time
	setAt     time.Time
	atHeader  time.Duration // deadline - setAt in force at WriteHeader; 0: none
	atBody    time.Duration // the same at the write of on
	headerSet bool
}

func (d *deadlineWriter) SetWriteDeadline(t time.Time) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.deadline, d.setAt = t, time.Now()
	return nil
}

func (d *deadlineWriter) inForce() time.Duration {
	if d.deadline.IsZero() {
		return 0
	}
	return d.deadline.Sub(d.setAt)
}

func (d *deadlineWriter) WriteHeader(code int) {
	d.mu.Lock()
	if !d.headerSet {
		d.headerSet, d.atHeader = true, d.inForce()
	}
	d.mu.Unlock()
	d.ResponseWriter.WriteHeader(code)
}

func (d *deadlineWriter) Write(b []byte) (int, error) {
	d.mu.Lock()
	if bytes.Contains(b, d.on) && d.atBody == 0 {
		d.atBody = d.inForce()
	}
	d.mu.Unlock()
	return d.ResponseWriter.Write(b)
}

func (d *deadlineWriter) Flush() { d.ResponseWriter.(http.Flusher).Flush() }

func (d *deadlineWriter) Unwrap() http.ResponseWriter { return d.ResponseWriter }

// P2a: every write to the caller is given the write timeout: a buffered
// answer's, an error written before the stream is committed, and a stream's
// commit (its head and first flush).
func TestToolLoopWritesHaveTheWriteTimeout(t *testing.T) {
	const timeout = 7 * time.Second
	defer openaiproxy.SetWriteTimeoutForTest(timeout)()
	routerErr := []byte(`{"error":{"message":"context too long","type":"invalid_request_error","code":"context_length_exceeded"}}`)
	for _, tc := range []struct {
		name, body, on string
		fail, commit   bool
	}{
		{"buffered answer", chatBody(searchIn(1, "q"), searchTool), `"x_0g_tools"`, false, false},
		{"error before commit", chatBody(searchIn(1, "q"), searchTool), `"error"`, true, false},
		{"stream commit", chatBody(searchIn(1, "q"), searchTool+`,"stream":true`), "[DONE]", false, true},
	} {
		var dw *deadlineWriter
		gw, tp := loopGateway(t, loopOpts{wrap: func(h http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				dw = &deadlineWriter{ResponseWriter: w, on: []byte(tc.on)}
				h.ServeHTTP(dw, r)
			})
		}})
		if tc.fail {
			tp.rewrite = func(path string, status int, body []byte) (int, []byte) {
				if path == endpoint.Chat.Path {
					return 400, routerErr
				}
				return status, body
			}
		}
		resp, raw := post(t, gw, endpoint.Chat.Path, tc.body)
		if (resp.StatusCode == http.StatusOK) == tc.fail {
			t.Fatalf("%s: %d %s", tc.name, resp.StatusCode, raw)
		}
		dw.mu.Lock()
		at := dw.atBody
		if tc.commit {
			at = dw.atHeader
		}
		dw.mu.Unlock()
		if at < timeout-time.Second || at > timeout+time.Second {
			t.Errorf("%s: write deadline %v ahead when written, want %v", tc.name, at, timeout)
		}
	}
}

// E1: a committed stream says it is not to be cached or buffered by a proxy
// on the way (Cache-Control: no-cache, X-Accel-Buffering: no), with
// X-Should-Retry: false.
func TestToolLoopStreamHead(t *testing.T) {
	gw, _ := loopGateway(t, loopOpts{})
	for _, tc := range []struct{ path, body string }{
		{endpoint.Chat.Path, chatBody(searchIn(1, "q"), searchTool+`,"stream":true`)},
		{endpoint.Anthropic.Path, anthropicBody(searchIn(1, "q"), searchTool+`,"stream":true`)},
	} {
		resp, raw := post(t, gw, tc.path, tc.body)
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "text/event-stream" ||
			resp.Header.Get("Cache-Control") != "no-cache" || resp.Header.Get("X-Accel-Buffering") != "no" ||
			resp.Header.Get("X-Should-Retry") != "false" {
			t.Errorf("%s: %d %v %.200s", tc.path, resp.StatusCode, resp.Header, raw)
		}
	}
}

// E2: a committed stream's error frame carries the error cut to message,
// type and code, whatever else the error body had.
func TestToolLoopErrorFrameIsCut(t *testing.T) {
	routerErr := []byte(`{"error":{"message":"context too long","type":"invalid_request_error","code":"context_length_exceeded","param":"messages","extra":{"a":1}}}`)
	gw, tp := loopGateway(t, loopOpts{})
	tp.rewrite = func(path string, status int, body []byte) (int, []byte) {
		if path == endpoint.Anthropic.Path {
			return 400, routerErr
		}
		return status, body
	}
	resp, raw := post(t, gw, endpoint.Anthropic.Path, anthropicBody(searchIn(1, "q"), searchTool+`,"stream":true`))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%d %s", resp.StatusCode, raw)
	}
	_, _, data := readSSE(t, raw)
	if len(data) == 0 {
		t.Fatalf("no frame: %s", raw)
	}
	e, _ := decode(t, []byte(data[len(data)-1]))["error"].(map[string]any)
	var keys []string
	for k := range e {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if strings.Join(keys, ",") != "code,message,type" || e["code"] != "context_length_exceeded" {
		t.Errorf("error frame's error %v, want message, type and code alone", e)
	}
}

// P1, P1a, E8c, E8j: a request the gateway's cap or the caller's sheds is
// counted shed (round 0) and logged so, and says no X-Should-Retry: nothing of
// it was sent.
func TestToolLoopShedIsCountedShed(t *testing.T) {
	for _, tc := range []struct {
		code   string
		opts   loopOpts
		status int
	}{
		{"E8c", loopOpts{maxInFlight: 1}, 503},
		{"E8j", loopOpts{maxInFlight: 4, maxPerCaller: 1}, 429},
	} {
		var mu sync.Mutex
		var buf bytes.Buffer
		tc.opts.wrap = func(h http.Handler) http.Handler {
			return openaiproxy.LogRequests(slog.New(slog.NewJSONHandler(&lockedWriter{w: &buf, mu: &mu}, nil)), h)
		}
		gw, tp := loopGateway(t, tc.opts)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			postCtx(t, ctx, gw, endpoint.Chat.Path, chatBody(searchIn(1, "mock-slow"), searchTool))
		}()
		for len(tp.to("/v1/tools/run")) == 0 {
			time.Sleep(5 * time.Millisecond)
		}
		series := `tool_loop_results_total{failure="` + tc.code + `",format="chat",result="shed",round="0",stream="false"}`
		before := scrape(t, series)
		resp, raw := post(t, gw, endpoint.Chat.Path, chatBody("hi", searchTool))
		if resp.StatusCode != tc.status || len(resp.Header.Values("X-Should-Retry")) != 0 {
			t.Errorf("%s: %d %v %s", tc.code, resp.StatusCode, resp.Header, raw)
		}
		if d := scrape(t, series) - before; d != 1 {
			t.Errorf("%s: shed +%v, want +1", tc.code, d)
		}
		var out string
		for deadline := time.Now().Add(5 * time.Second); out == "" && time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
			mu.Lock()
			out = buf.String()
			mu.Unlock()
		}
		if !strings.Contains(out, `"shed":true`) || !strings.Contains(out, `"tool_loop_failure":"`+tc.code+`"`) {
			t.Errorf("%s: access line %s", tc.code, out)
		}
		cancel()
		<-done
	}
}

// P1: chat and messages take their slots from one pool: one surface's
// request in the only slot sheds the other's.
func TestToolLoopSlotsAreShared(t *testing.T) {
	for _, tc := range []struct{ holdPath, holdBody, path, body string }{
		{endpoint.Chat.Path, chatBody(searchIn(1, "mock-slow"), searchTool), endpoint.Anthropic.Path, anthropicBody("hi", searchTool)},
		{endpoint.Anthropic.Path, anthropicBody(searchIn(1, "mock-slow"), searchTool), endpoint.Chat.Path, chatBody("hi", searchTool)},
	} {
		gw, tp := loopGateway(t, loopOpts{maxInFlight: 1})
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			postCtx(t, ctx, gw, tc.holdPath, tc.holdBody)
		}()
		for len(tp.to("/v1/tools/run")) == 0 {
			time.Sleep(5 * time.Millisecond)
		}
		resp, raw := post(t, gw, tc.path, tc.body)
		cancel()
		<-done
		if e, _ := decode(t, raw)["error"].(map[string]any); resp.StatusCode != 503 || e["code"] != "tool_loop_busy" {
			t.Errorf("%s while %s holds the slot: %d %s", tc.path, tc.holdPath, resp.StatusCode, raw)
		}
	}
}

// panickingFlusher panics on the first write that contains on, and can be
// flushed: a streamed answer that a bug cuts after the commit.
type panickingFlusher struct {
	http.ResponseWriter
	on       []byte
	panicked atomic.Bool
}

func (p *panickingFlusher) Write(b []byte) (int, error) {
	if bytes.Contains(b, p.on) && p.panicked.CompareAndSwap(false, true) {
		panic("writing the stream failed")
	}
	return p.ResponseWriter.Write(b)
}

func (p *panickingFlusher) Flush() { p.ResponseWriter.(http.Flusher).Flush() }

func (p *panickingFlusher) Unwrap() http.ResponseWriter { return p.ResponseWriter }

// E18 after the commit: a panic of the loop's own once the stream is
// committed is an error frame (gateway_error), the calls listed, no [DONE],
// counted as E18.
func TestToolLoopPanicAfterCommitIsAnErrorFrame(t *testing.T) {
	gw, _ := loopGateway(t, loopOpts{wrap: func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h.ServeHTTP(&panickingFlusher{ResponseWriter: w, on: []byte(`"x_0g_tools"`)}, r)
		})
	}})
	series := `tool_loop_results_total{failure="E18",format="chat",result="failed",round="2",stream="true"}`
	before := scrape(t, series)
	resp, raw := post(t, gw, endpoint.Chat.Path, chatBody(searchIn(1, "q"), searchTool+`,"stream":true`))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%d %s", resp.StatusCode, raw)
	}
	m, done := lastFrame(t, raw)
	e, _ := m["error"].(map[string]any)
	if done || e["type"] != "gateway_error" || e["message"] != "the request could not be completed" || toolsOf(m) != "model/1 web-search/1 model/2" {
		t.Errorf("last frame %v, [DONE] %v", m, done)
	}
	if d := scrape(t, series) - before; d != 1 {
		t.Errorf("E18 +%v, want +1", d)
	}
}

// L5, through serveLoop: a buffered round's reasoning_details are kept as
// the provider wrote them (toolloop.Decode), in the turn sent back with the
// next round and in the answer: key order and numbers as written.
func TestToolLoopBufferedReasoningDetailsAsWritten(t *testing.T) {
	gw, _ := loopGateway(t, loopOpts{})
	resp, raw := post(t, gw, endpoint.Chat.Path, chatBody(reasoningMarker+"\n"+searchIn(1, "q"), searchTool))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%d %s", resp.StatusCode, raw)
	}
	if text := chatText(decode(t, raw)); !strings.Contains(text, "[details] "+reasoningDetails) {
		t.Errorf("round 2 was sent the details as %q, want %s", text, reasoningDetails)
	}
	if !bytes.Contains(raw, []byte(`"reasoning_details":`+reasoningDetails)) {
		t.Errorf("answer %s, want its reasoning_details as written", raw)
	}
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	if toolsOf(m) != "model/1 web-search/1 model/2" {
		t.Errorf("x_0g_tools %q", toolsOf(m))
	}
}

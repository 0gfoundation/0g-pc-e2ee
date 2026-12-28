package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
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
	"github.com/0gfoundation/0g-pc-e2ee/client/toolloop"
)

const (
	previewPath = "/v1/routing/preview"
	runPath     = "/v1/tools/run"
	fileMarker  = "eland-3308-file"
)

func allTools() map[string]bool {
	return map[string]bool{toolloop.NameWebSearch: true, toolloop.NameWebFetch: true, toolloop.NameFileParse: true, toolloop.NameDatetime: true}
}

// calls is a file text that has the scripted model call a function of that name:
// its answer has the name only if the text reached it.
func calls(name string) string { return "MOCKTOOL 1 " + name + " {}" }

func pdfOf(text string) string { return "%PDF-1.7\n" + text }

// filePart is a file part of a surface.
func filePart(path, name, data string) string {
	b := base64.StdEncoding.EncodeToString([]byte(data))
	if path == endpoint.Anthropic.Path {
		return fmt.Sprintf(`{"type":"document","title":%q,"source":{"type":"base64","media_type":"application/pdf","data":%q}}`, name, b)
	}
	return fmt.Sprintf(`{"type":"file","file":{"filename":%q,"file_data":%q}}`, name, b)
}

func fileBody(more string, parts ...string) string {
	return `{"model":"mock-model","max_tokens":64,"messages":[{"role":"user","content":[{"type":"text","text":"read"},` + strings.Join(parts, ",") + `]}]` + more + `}`
}

func errorOf(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	e, _ := decode(t, raw)["error"].(map[string]any)
	return e
}

// A request that attaches files and lists no tool: a text file is read here, a
// PDF by file-parse, sealed; both reach the model; x_0g_trace has the parse's
// fee, in file_parse_cost, and a stream says it once committed. The router sees neither a
// file, its name nor its text.
func TestToolLoopFiles(t *testing.T) {
	for _, path := range []string{endpoint.Chat.Path, endpoint.Anthropic.Path} {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s stream=%v", path, stream), func(t *testing.T) {
				gw, tp := loopGateway(t, loopOpts{on: allTools()})
				more := ""
				if stream {
					more = `,"stream":true`
				}
				body := fileBody(more, filePart(path, fileMarker+".txt", calls("from_text")+"\n"+fileMarker), filePart(path, fileMarker+".pdf", pdfOf(calls("from_pdf")+"\n"+fileMarker)))
				resp, raw := post(t, gw, path, body, "X-0G-Encrypted-Transit", "preferred")
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("%d %s", resp.StatusCode, raw)
				}
				for _, want := range []string{"from_text", "from_pdf", `"file_parse_cost":"1000"`} {
					if !bytes.Contains(raw, []byte(want)) {
						t.Errorf("no %q in %s", want, raw)
					}
				}
				if stream != (bytes.Count(raw, []byte(": 0g file_parse\n\n")) == 1) {
					t.Errorf("progress: %s", raw)
				}
				if !stream {
					if got := chargesOf(decode(t, raw)); got != "model*1 file-parse*1" {
						t.Errorf("x_0g_trace %q", got)
					}
				}
				if tp.saw(fileMarker) || tp.saw(base64.StdEncoding.EncodeToString([]byte(pdfOf("MOCK")))[:12]) {
					t.Error("the router saw a file")
				}
				// Sent again, the PDF's text is reused: no call, nothing listed,
				// nothing said.
				_, raw = post(t, gw, path, body, "Authorization", "bearer  sk-test")
				if n := len(tp.to(runPath)); n != 1 || !bytes.Contains(raw, []byte("from_pdf")) || bytes.Contains(raw, []byte("file_parse_cost")) || bytes.Contains(raw, []byte("file_parse")) {
					t.Errorf("%d parses, %s", n, raw)
				}
				// Another caller's is its own.
				post(t, gw, path, body, "Authorization", "Bearer sk-other")
				if n := len(tp.to(runPath)); n != 2 {
					t.Errorf("another caller: %d parses", n)
				}
			})
		}
	}
	// With a server tool too: the text the file gave has the model search.
	gw, tp := loopGateway(t, loopOpts{on: allTools()})
	_, raw := post(t, gw, endpoint.Chat.Path, fileBody(searchTool, filePart(endpoint.Chat.Path, "a.pdf", pdfOf(`MOCKTOOL 1 web_search {"query":"q"}`))))
	if got := chargesOf(decode(t, raw)); got != "model*2 web-search*1 file-parse*1" || len(tp.to(runPath)) != 2 {
		t.Errorf("x_0g_trace %q, %s", got, raw)
	}
}

// E8d to E8h, E12, E14: how a file ends the request, before any model round, as
// a status even for a stream.
func TestToolLoopFileFailures(t *testing.T) {
	t.Cleanup(openaiproxy.SetFileParseLimitForTest(1500 * time.Millisecond))
	for _, tc := range []struct {
		name, data string
		status     int
		code       string
		typ        string
		failure    string
		result     string
		retry      string // X-Should-Retry
		retryAfter bool
		after      string // the router's Retry-After
		charges    string // chargesOf
		runs       int
		says       string // in the message
	}{
		{name: "not a file it reads", data: "\x89PNG\x00", status: 400, code: "unsupported_file_type", typ: "invalid_request_error", failure: "E8d", result: "rejected", charges: "no trace", says: `file 1 ("name.pdf")`},
		{name: "of a type file-parse does not read", data: pdfOf("mock-tool-error-400-unsupported_file_type"), status: 400, code: "unsupported_file_type", typ: "invalid_request_error", failure: "E8d", result: "rejected", retryAfter: true, charges: "no billing", runs: 1, says: `file 1 ("name.pdf"): only PDF and UTF-8`},
		{name: "refused by file-parse", data: pdfOf("mock-tool-error-400-file_parse_failed"), status: 400, code: "file_parse_failed", typ: "invalid_request_error", failure: "E8d", result: "rejected", retryAfter: true, charges: "no billing", runs: 1, says: `file 1 ("name.pdf")`},
		{name: "busy", data: pdfOf("mock-tool-error-429-tool_busy"), status: 429, code: "tool_busy", typ: "rate_limit_error", failure: "E8e", result: "failed", retryAfter: true, after: "3", charges: "no billing", runs: 3},
		{name: "rate limited", data: pdfOf("mock-tool-error-429-rate_limit_exceeded"), status: 429, code: "rate_limit_exceeded", typ: "ROUTER", failure: "E8h", result: "failed", retryAfter: true, charges: "no billing", runs: 1},
		{name: "refused by the router", data: pdfOf("mock-tool-error-402-insufficient_balance"), status: 402, code: "insufficient_balance", typ: "ROUTER", failure: "E8h", result: "failed", retryAfter: true, charges: "no billing", runs: 1},
		{name: "failed, maybe charged", data: pdfOf("mock-tool-error-500-billing_error"), status: 500, code: "billing_error", typ: "ROUTER", failure: "E8h", result: "failed", retry: "false", retryAfter: true, charges: "no billing", runs: 1},
		{name: "unusable", data: pdfOf("mock-wrong-tool"), status: 502, code: "invalid_sealed_response", typ: "api_error", failure: "E14", result: "failed", retry: "false", charges: "model*0 file-parse*1", runs: 1},
		{name: "too many units", data: pdfOf("mock-units-201"), status: 502, code: "invalid_sealed_response", typ: "api_error", failure: "E14", result: "failed", retry: "false", charges: "model*0 file-parse*201", runs: 1},
		{name: "no text", data: pdfOf("mock-bad-output"), status: 502, code: "invalid_sealed_response", typ: "api_error", failure: "E14", result: "failed", retry: "false", charges: "model*0 file-parse*1", runs: 1},
		{name: "not in time", data: pdfOf("mock-slow"), status: 504, code: "tool_loop_timeout", typ: "gateway_error", failure: "E8f", result: "failed", retry: "false", charges: "no billing", runs: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gw, tp := loopGateway(t, loopOpts{on: allTools()})
			series := `tool_loop_results_total{failure="` + tc.failure + `",format="chat",result="` + tc.result + `",round="0",stream="true"}`
			before := scrape(t, series)
			resp, raw := post(t, gw, endpoint.Chat.Path, fileBody(`,"stream":true`, filePart(endpoint.Chat.Path, "name.pdf", tc.data)))
			e := errorOf(t, raw)
			if tc.typ == "ROUTER" {
				// S13: the router's own words, and that they are.
				var sent string
				for _, r := range tp.to(runPath) {
					sent = r.resp
				}
				own := errorOf(t, []byte(sent))
				src, _ := decode(t, raw)["_0g"].(map[string]any)
				if tc.typ, _ = own["type"].(string); own["message"] != e["message"] || src["source"] != "upstream" {
					t.Errorf("not as the router sent it: %s, sent %s", raw, sent)
				}
			}
			if e["type"] != tc.typ {
				t.Errorf("type %v, want %q", e["type"], tc.typ)
			}
			if tc.failure == "E14" && !slices.Contains(resp.Header.Values("X-Request-ID"), "router-tool-request") {
				t.Errorf("X-Request-ID %v", resp.Header.Values("X-Request-ID"))
			}
			if resp.StatusCode != tc.status || e["code"] != tc.code || resp.Header.Get("X-Should-Retry") != tc.retry || (resp.Header.Get("Retry-After") != "") != tc.retryAfter {
				t.Errorf("%d %v %s", resp.StatusCode, resp.Header, raw)
			}
			if tc.after != "" && resp.Header.Get("Retry-After") != tc.after {
				t.Errorf("Retry-After %q", resp.Header.Get("Retry-After"))
			}
			if msg, _ := e["message"].(string); !strings.Contains(msg, tc.says) || (tc.says == "" && strings.Contains(msg, "name.pdf")) {
				t.Errorf("message %q", msg)
			}
			if got := chargesOf(decode(t, raw)); got != tc.charges {
				t.Errorf("charges %q, want %q", got, tc.charges)
			}
			if n := len(tp.to(runPath)); n != tc.runs {
				t.Errorf("%d parses, want %d", n, tc.runs)
			}
			if n := len(tp.to(endpoint.Chat.Path)); n != 0 {
				t.Errorf("%d model rounds", n)
			}
			if d := scrape(t, series) - before; d != 1 {
				t.Errorf("counted %v as %s %s", d, tc.result, tc.failure)
			}
		})
	}
}

// The most pages a parse may report is taken.
func TestToolLoopFileOfMostPages(t *testing.T) {
	gw, _ := loopGateway(t, loopOpts{on: allTools()})
	resp, raw := post(t, gw, endpoint.Chat.Path, fileBody("", filePart(endpoint.Chat.Path, "a.pdf", pdfOf("mock-units-200 \n"+calls("read")))))
	if resp.StatusCode != 200 || !bytes.Contains(raw, []byte(`"file_parse_cost":"200000"`)) {
		t.Errorf("%d %s", resp.StatusCode, raw)
	}
}

// L2 of round 1's review: the request's time runs out between two tries of a
// busy parser. E13, nothing charged, and the busy call is in the log.
func TestToolLoopFileTimeOutWhileBusy(t *testing.T) {
	defer openaiproxy.SetLoopLimitsForTest(900*time.Millisecond, 900*time.Millisecond)()
	var logs bytes.Buffer
	var mu sync.Mutex
	logger := slog.New(slog.NewJSONHandler(&lockedWriter{w: &logs, mu: &mu}, nil))
	gw, tp := loopGateway(t, loopOpts{on: allTools(), wrap: func(h http.Handler) http.Handler { return openaiproxy.LogRequests(logger, h) }})
	resp, raw := post(t, gw, endpoint.Chat.Path, fileBody("", filePart(endpoint.Chat.Path, "a.pdf", pdfOf("mock-tool-error-429-tool_busy"))))
	if resp.StatusCode != 504 || errorOf(t, raw)["code"] != "tool_loop_timeout" || resp.Header.Get("X-Should-Retry") != "" || len(tp.to(runPath)) != 1 {
		t.Errorf("%d %v %s", resp.StatusCode, resp.Header, raw)
	}
	gw.Close()
	mu.Lock()
	defer mu.Unlock()
	if line := logs.String(); !strings.Contains(line, `"tool_loop_failure":"E13"`) || !strings.Contains(line, `"upstream_status":429`) || !strings.Contains(line, `"SF4"`) {
		t.Errorf("logged %s", line)
	}
}

// The caller's choice of a model provider is not file-parse's: the router
// refuses a tool call that carries it.
func TestToolLoopFileProviderHeaders(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]string{}
	gw, _ := loopGateway(t, loopOpts{on: allTools(), inner: func(s *server) http.Handler {
		h := s.handler()
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			seen[r.URL.Path] = r.Header.Get("X-0G-Provider-Sort")
			mu.Unlock()
			h.ServeHTTP(w, r)
		})
	}})
	resp, raw := post(t, gw, endpoint.Chat.Path, fileBody("", filePart(endpoint.Chat.Path, "a.pdf", pdfOf("x"))), "X-0G-Provider-Sort", "price")
	mu.Lock()
	defer mu.Unlock()
	if resp.StatusCode != 200 || seen[endpoint.Chat.Path] != "price" || seen[runPath] != "" {
		t.Errorf("%d %s: %v", resp.StatusCode, raw, seen)
	}
}

// E8g, E12 and the request's own time (E13), which need the router to act.
func TestToolLoopFileCallNotAnswered(t *testing.T) {
	body := fileBody("", filePart(endpoint.Chat.Path, "a.pdf", pdfOf("x")))
	gw, tp := loopGateway(t, loopOpts{on: allTools()})
	tp.rewrite = func(path string, status int, b []byte) (int, []byte) {
		if path == previewPath && bytes.Contains(b, []byte(`"service_type":"tool"`)) {
			return 503, []byte(`{"error":{"message":"none","type":"server_error","code":"no_provider"}}`)
		}
		return status, b
	}
	resp, raw := post(t, gw, endpoint.Chat.Path, body)
	if resp.StatusCode != 503 || errorOf(t, raw)["code"] != "no_available_provider" || resp.Header.Get("X-Should-Retry") != "" || chargesOf(decode(t, raw)) != "no trace" {
		t.Errorf("E8g: %d %v %s", resp.StatusCode, resp.Header, raw)
	}

	gw, tp = loopGateway(t, loopOpts{on: allTools()})
	tp.fail = func(path string, _ []byte) bool { return path == runPath }
	e12 := `tool_loop_results_total{failure="E12",format="chat",result="failed",round="0",stream="false"}`
	n := scrape(t, e12)
	resp, raw = post(t, gw, endpoint.Chat.Path, body)
	if scrape(t, e12)-n != 1 || errorOf(t, raw)["type"] != "upstream_error" || resp.StatusCode != 502 || resp.Header.Get("X-Should-Retry") != "false" || chargesOf(decode(t, raw)) != "no billing" || bytes.Contains(raw, []byte("127.0.0.1")) {
		t.Errorf("E12: %d %v %s", resp.StatusCode, resp.Header, raw)
	}

	restore := openaiproxy.SetLoopLimitsForTest(300*time.Millisecond, 300*time.Millisecond)
	defer restore()
	gw, _ = loopGateway(t, loopOpts{on: allTools()})
	before := scrape(t, `tool_loop_results_total{failure="E13",format="chat",result="failed",round="0",stream="false"}`)
	resp, raw = post(t, gw, endpoint.Chat.Path, fileBody("", filePart(endpoint.Chat.Path, "a.pdf", pdfOf("mock-slow"))))
	if resp.StatusCode != 504 || resp.Header.Get("X-Should-Retry") != "false" ||
		scrape(t, `tool_loop_results_total{failure="E13",format="chat",result="failed",round="0",stream="false"}`)-before != 1 {
		t.Errorf("E13: %d %v %s", resp.StatusCode, resp.Header, raw)
	}
}

// E3a: whether round 1 can be sealed is asked before a slot is taken and a file
// is parsed.
func TestToolLoopFilePrecheck(t *testing.T) {
	body := fileBody("", filePart(endpoint.Chat.Path, "a.pdf", pdfOf("x")))
	var got []byte
	cleartext := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := new(bytes.Buffer)
		_, _ = b.ReadFrom(r.Body)
		got = b.Bytes()
		_, _ = w.Write([]byte(`{"plain":true}`))
	})
	noAddress := func(b []byte) []byte {
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		for _, p := range m["providers"].([]any) {
			p.(map[string]any)["address"] = ""
		}
		out, _ := json.Marshal(m)
		return out
	}
	for _, tc := range []struct {
		name, transit string
		stream        bool
		logged        int // upstream_status: the router's refusal, not core's own 503
		preview       func(status int, b []byte) (int, []byte)
		noQuote       bool
		status        int
		code, failure string
		result        string
	}{
		{name: "preferred, nothing to seal to", transit: "preferred", noQuote: true, status: 200, failure: "E3a", result: "plaintext"},
		{name: "preferred, streamed, nothing to seal to", transit: "preferred", stream: true, noQuote: true, status: 200, failure: "E3a", result: "plaintext"},
		{name: "nothing to seal to", noQuote: true, status: 500, failure: "E9a", result: "failed"},
		{name: "required, nothing to seal to", transit: "required", noQuote: true, status: 500, failure: "E9a", result: "failed"},
		{name: "preferred, none can be pinned", transit: "preferred", preview: func(s int, b []byte) (int, []byte) { return s, noAddress(b) },
			status: 503, code: "no_available_provider", failure: "E9b", result: "failed"},
		{name: "preferred, the preview fails", transit: "preferred", preview: func(int, []byte) (int, []byte) {
			return 401, []byte(`{"error":{"message":"no","type":"invalid_request_error","code":"invalid_api_key"}}`)
		}, status: 401, code: "invalid_api_key", failure: "E9a", result: "failed", logged: 401},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got = nil
			var logs bytes.Buffer
			var mu sync.Mutex
			logger := slog.New(slog.NewJSONHandler(&lockedWriter{w: &logs, mu: &mu}, nil))
			var rec *openaiproxy.UpstreamError
			gw, tp := loopGateway(t, loopOpts{on: allTools(), cleartext: cleartext, wrap: func(h http.Handler) http.Handler {
				return openaiproxy.LogRequests(logger, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					r, rec = openaiproxy.TrackUpstreamError(r)
					h.ServeHTTP(w, r)
				}))
			}})
			tp.rewrite = func(path string, status int, b []byte) (int, []byte) {
				switch {
				case path == previewPath && tc.preview != nil:
					return tc.preview(status, b)
				case path != previewPath && tc.noQuote:
					return 500, []byte(`{}`)
				}
				return status, b
			}
			series := `tool_loop_results_total{failure="` + tc.failure + `",format="chat",result="` + tc.result + `",round="0",stream="` + fmt.Sprint(tc.stream) + `"}`
			before := scrape(t, series)
			body := body
			if tc.stream {
				body = fileBody(`,"stream":true`, filePart(endpoint.Chat.Path, "a.pdf", pdfOf("x")))
			}
			var hdr []string
			if tc.transit != "" {
				hdr = []string{"X-0G-Encrypted-Transit", tc.transit}
			}
			resp, raw := post(t, gw, endpoint.Chat.Path, body, hdr...)
			if resp.StatusCode != tc.status || resp.Header.Get("X-Should-Retry") != "" {
				t.Errorf("%d %v %s", resp.StatusCode, resp.Header, raw)
			}
			if tc.code != "" && errorOf(t, raw)["code"] != tc.code {
				t.Errorf("%s", raw)
			}
			if plain := tc.result == "plaintext"; plain != (string(got) == body) || (!plain && got != nil) {
				t.Errorf("the clear got %d bytes", len(got))
			}
			if n := len(tp.to(runPath)) + len(tp.to(endpoint.Chat.Path)); n != 0 {
				t.Errorf("%d sealed requests", n)
			}
			if d := scrape(t, series) - before; d != 1 {
				t.Errorf("counted %v", d)
			}
			gw.Close() // the log line is written once the request is over
			mu.Lock()
			defer mu.Unlock()
			if line := logs.String(); !strings.Contains(line, `"tool_loop_failure":"`+tc.failure+`"`) {
				t.Errorf("logged %s", line)
			} else if got := strings.Contains(line, `"upstream_status":`); got != (tc.logged != 0) || got && !strings.Contains(line, fmt.Sprintf(`"upstream_status":%d`, tc.logged)) {
				t.Errorf("logged %s, want upstream_status %d", line, tc.logged)
			}
			// E22: not for another model to retry.
			if b, ok := rec.Body(); !ok || b != "" {
				t.Errorf("the auto retry may retry it on %q (%v)", b, ok)
			}
		})
	}
}

// E3a, E17: a caller that leaves during the precheck is counted as gone, and
// nothing is parsed.
func TestToolLoopFilePrecheckCallerGone(t *testing.T) {
	var logs bytes.Buffer
	var mu sync.Mutex
	logger := slog.New(slog.NewJSONHandler(&lockedWriter{w: &logs, mu: &mu}, nil))
	gw, tp := loopGateway(t, loopOpts{on: allTools(), wrap: func(h http.Handler) http.Handler { return openaiproxy.LogRequests(logger, h) }})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tp.rewrite = func(path string, status int, b []byte) (int, []byte) {
		if path == previewPath {
			cancel()
			time.Sleep(100 * time.Millisecond) // the gateway sees the caller go first
		}
		return status, b
	}
	series := `tool_loop_results_total{failure="E17",format="chat",result="client_gone",round="0",stream="false"}`
	before := scrape(t, series)
	postCtx(t, ctx, gw, endpoint.Chat.Path, fileBody("", filePart(endpoint.Chat.Path, "a.pdf", pdfOf("x"))), "X-0G-Encrypted-Transit", "preferred")
	for deadline := time.Now().Add(5 * time.Second); scrape(t, series)-before != 1; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("client_gone not counted")
		}
	}
	if n := len(tp.to(runPath)); n != 0 {
		t.Errorf("%d parses", n)
	}
	gw.Close() // the line is written
	mu.Lock()
	defer mu.Unlock()
	if line := logs.String(); !strings.Contains(line, `"status":499`) || !strings.Contains(line, `"tool_loop_failure":"E17"`) {
		t.Errorf("logged %s", line)
	}
}

// E8i: with a file and no tool listed, the answer names the file.
func TestToolLoopFileWithN(t *testing.T) {
	gw, tp := loopGateway(t, loopOpts{on: allTools()})
	resp, raw := post(t, gw, endpoint.Chat.Path, fileBody(`,"n":2`, filePart(endpoint.Chat.Path, "a.txt", "x")))
	if e := errorOf(t, raw); resp.StatusCode != 400 || e["code"] != "invalid_n" || e["message"] != "n must be 1 when a file is attached" || len(tp.all()) != 0 {
		t.Errorf("%d %s", resp.StatusCode, raw)
	}
}

// notSealableAfterPrecheck is a tap's rewrite: from the model's second preview on
// (the first is the precheck's), it names providers that cannot be sealed to.
func notSealableAfterPrecheck() func(string, int, []byte) (int, []byte) {
	var previews atomic.Int32
	return func(path string, status int, b []byte) (int, []byte) {
		if path == previewPath && bytes.Contains(b, []byte("mock-model")) && previews.Add(1) > 1 {
			var m map[string]any
			_ = json.Unmarshal(b, &m)
			for i, p := range m["providers"].([]any) {
				p.(map[string]any)["address"] = fmt.Sprintf("0x2%039d", i)
				p.(map[string]any)["endpoint"] = "http://127.0.0.1:1"
			}
			b, _ = json.Marshal(m)
		}
		return status, b
	}
}

// E9a, E4: once a PDF went out sealed, preferred no longer sends the request in
// the clear; with nothing sent (a text file), it still does (E3b).
func TestToolLoopNoPlaintextAfterAFile(t *testing.T) {
	for _, tc := range []struct {
		data   string
		status int
	}{{pdfOf("x"), 503}, {"text", 200}} {
		plain := false
		body := fileBody("", filePart(endpoint.Chat.Path, "a", tc.data))
		gw, tp := loopGateway(t, loopOpts{on: allTools(), cleartext: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			plain = true
			if b, _ := io.ReadAll(r.Body); string(b) != body {
				t.Errorf("the clear got %s", b)
			}
		})})
		tp.rewrite = notSealableAfterPrecheck()
		resp, raw := post(t, gw, endpoint.Chat.Path, body, "X-0G-Encrypted-Transit", "preferred")
		if resp.StatusCode != tc.status || plain != (tc.status == 200) {
			t.Fatalf("%.8q: %d, in the clear %v: %s", tc.data, resp.StatusCode, plain, raw)
		}
		if tc.status == 503 {
			e := errorOf(t, raw)
			if msg, _ := e["message"].(string); e["code"] != "no_encrypted_provider" || !strings.Contains(msg, "part of this request was already sent sealed") ||
				resp.Header.Get("X-Should-Retry") != "false" || chargesOf(decode(t, raw)) != "model*0 file-parse*1" {
				t.Errorf("%v %s", resp.Header, raw)
			}
		}
	}
}

// A PDF whose text is kept is not sent again: the request sent nothing sealed,
// and for a caller's preferred may still go out in the clear (E3b).
func TestToolLoopPlaintextWithAKeptPDF(t *testing.T) {
	plain := 0
	gw, tp := loopGateway(t, loopOpts{on: allTools(), cleartext: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { plain++ })})
	body := fileBody("", filePart(endpoint.Chat.Path, "a.pdf", pdfOf(calls("x"))))
	if resp, raw := post(t, gw, endpoint.Chat.Path, body); resp.StatusCode != 200 || len(tp.to(runPath)) != 1 {
		t.Fatalf("%d %s", resp.StatusCode, raw)
	}
	tp.rewrite = notSealableAfterPrecheck()
	resp, raw := post(t, gw, endpoint.Chat.Path, body, "X-0G-Encrypted-Transit", "preferred")
	if resp.StatusCode != 200 || plain != 1 || len(tp.to(runPath)) != 1 {
		t.Errorf("%d %s, %d in the clear, %d parses", resp.StatusCode, raw, plain, len(tp.to(runPath)))
	}
}

// P3, SF3: a PDF past the gateway's own limit waits its turn, and is refused
// once the retries are spent; its request sent nothing.
func TestToolLoopPDFSlots(t *testing.T) {
	defer openaiproxy.SetFileParseLimitForTest(5 * time.Second)()
	gw, tp := loopGateway(t, loopOpts{on: allTools(), maxPDFs: 1})
	held := make(chan struct{})
	go func() {
		defer close(held)
		post(t, gw, endpoint.Chat.Path, fileBody("", filePart(endpoint.Chat.Path, "a.pdf", pdfOf("mock-slow"))))
	}()
	for i := 0; len(tp.to(runPath)) == 0; i++ {
		if i > 500 {
			t.Fatal("the first PDF was not sent")
		}
		time.Sleep(10 * time.Millisecond)
	}
	resp, raw := post(t, gw, endpoint.Chat.Path, fileBody("", filePart(endpoint.Chat.Path, "b.pdf", pdfOf("other"))))
	if resp.StatusCode != 429 || errorOf(t, raw)["code"] != "tool_busy" || resp.Header.Get("Retry-After") == "" || resp.Header.Get("X-Should-Retry") != "" ||
		chargesOf(decode(t, raw)) != "no trace" || len(tp.to(runPath)) != 1 {
		t.Errorf("%d %v %s", resp.StatusCode, resp.Header, raw)
	}
	<-held
	// Given back after a parse not answered, and after one that was: three
	// PDFs, one after another.
	if resp, raw := post(t, gw, endpoint.Chat.Path, fileBody("", filePart(endpoint.Chat.Path, "b.pdf", pdfOf("other")),
		filePart(endpoint.Chat.Path, "c.pdf", pdfOf("a third")), filePart(endpoint.Chat.Path, "d.pdf", pdfOf("a fourth")))); resp.StatusCode != 200 {
		t.Errorf("the slot was not given back: %d %s", resp.StatusCode, raw)
	}
}

// K8: the loop takes a file where the router finds one, a list with an element
// that is no object included; K19: a loop that cannot run refuses it, but not to a
// preferred caller, whose request goes on as with no loop.
func TestToolLoopFileTrigger(t *testing.T) {
	odd := `{"model":"mock-model","messages":[7,{"role":"user","content":[7,` + filePart(endpoint.Chat.Path, "a.txt", calls("from_text")) + `]}]}`
	gw, _ := loopGateway(t, loopOpts{on: allTools()})
	if resp, raw := post(t, gw, endpoint.Chat.Path, odd); resp.StatusCode != 200 || !bytes.Contains(raw, []byte(`"x_0g_trace"`)) {
		t.Errorf("%d %s", resp.StatusCode, raw)
	}
	gw, tp := loopGateway(t, loopOpts{on: allTools(), unavailable: "no -attest"})
	resp, raw := post(t, gw, endpoint.Chat.Path, fileBody("", filePart(endpoint.Chat.Path, "a.txt", "x")))
	if resp.StatusCode != 501 || errorOf(t, raw)["code"] != "tools_not_enabled" || resp.Header.Get("X-Should-Retry") != "false" || len(tp.all()) != 0 {
		t.Errorf("%d %s", resp.StatusCode, raw)
	}
	resp, raw = post(t, gw, endpoint.Chat.Path, fileBody("", filePart(endpoint.Chat.Path, "a.txt", "x")), "X-0G-Encrypted-Transit", "preferred")
	if resp.StatusCode != 200 || len(tp.to(endpoint.Chat.Path)) != 1 || chargesOf(decode(t, raw)) != "no trace" {
		t.Errorf("preferred: %d %s", resp.StatusCode, raw)
	}
}

// file_parse on, but alone unable to run: a request with a file is its 501, by
// name, whatever tool it lists, and one without is served. A file under `input`
// still never enters the loop.
func TestToolLoopFileParseCannotRun(t *testing.T) {
	broken := loopOpts{on: allTools(), cache: func(l *openaiproxy.ToolLoop) { delete(l.Tools, toolloop.ToolFileParse) }}
	for _, more := range []string{"", searchTool} {
		for name, part := range map[string]string{"text": filePart(endpoint.Chat.Path, "a.txt", "x"), "PDF": filePart(endpoint.Chat.Path, "a.pdf", pdfOf("x"))} {
			gw, tp := loopGateway(t, broken)
			resp, raw := post(t, gw, endpoint.Chat.Path, fileBody(more, part))
			msg, _ := errorOf(t, raw)["message"].(string)
			if resp.StatusCode != 501 || errorOf(t, raw)["code"] != "tools_not_enabled" || !strings.HasSuffix(msg, ": file_parse") || len(tp.all()) != 0 {
				t.Errorf("%s%s: %d %s", name, more, resp.StatusCode, raw)
			}
			resp, raw = post(t, gw, endpoint.Chat.Path, fileBody(more, part), "X-0G-Encrypted-Transit", "preferred")
			if resp.StatusCode != 200 || len(tp.to(endpoint.Chat.Path)) != 1 || len(tp.to(runPath)) != 0 {
				t.Errorf("%s%s, preferred: %d %s", name, more, resp.StatusCode, raw)
			}
		}
	}
	gw, tp := loopGateway(t, broken)
	if resp, raw := post(t, gw, endpoint.Chat.Path, chatBody(searchIn(1, "q"), searchTool)); resp.StatusCode != 200 || chargesOf(decode(t, raw)) != "model*2 web-search*1" {
		t.Errorf("no file: %d %s", resp.StatusCode, raw)
	}
	sent := len(tp.all())
	resp, raw := post(t, gw, endpoint.Chat.Path, chatBody(searchIn(1, "q"), searchTool+`,"input":[{"role":"user","content":[{"type":"input_file","filename":"a.txt","file_data":"eA=="}]}]`))
	if resp.StatusCode != 400 || errorOf(t, raw)["code"] != "sealed_request_file_part" || bytes.Contains(raw, []byte("Put the file in")) || len(tp.all()) != sent {
		t.Errorf("under input: %d %s", resp.StatusCode, raw)
	}
}

// A file under a top-level `input` is never the loop's: that member is not
// sealed, and the router would read the file in the clear. Refused before
// anything is sent, whatever else the request has, and told where the file can
// go; but for preferred, which is served as with no loop at all.
func TestToolLoopFileUnderInput(t *testing.T) {
	for _, path := range []string{endpoint.Chat.Path, endpoint.Anthropic.Path} {
		for _, data := range []string{fileMarker, pdfOf(fileMarker)} {
			part := `{"type":"input_file","filename":"` + fileMarker + `","file_data":"` + base64.StdEncoding.EncodeToString([]byte(data)) + `"}`
			for name, body := range map[string]string{
				"beside messages":                  `{"model":"mock-model","max_tokens":9,"messages":[{"role":"user","content":"hi"}],"input":[{"role":"user","content":[` + part + `]}]}`,
				"alone":                            `{"model":"mock-model","max_tokens":9,"input":[{"role":"user","content":[` + part + `]}]}`,
				"a tool's output":                  `{"model":"mock-model","max_tokens":9,"messages":[],"input":[{"type":"function_call_output","output":[` + part + `]}]}`,
				"after an entry that is no object": `{"model":"mock-model","max_tokens":9,"messages":[],"input":[7,{"role":"user","content":[` + part + `]}]}`,
				"with a file in messages":          fileBody(`,"input":[{"role":"user","content":[`+part+`]}]`, filePart(path, "a.txt", "x")),
				"with a tool":                      `{"model":"mock-model","max_tokens":9,"messages":[{"role":"user","content":"hi"}],"input":[{"role":"user","content":[` + part + `]}]` + searchTool + `}`,
			} {
				for _, transit := range []string{"", "required"} {
					gw, tp := loopGateway(t, loopOpts{on: allTools()})
					var hdr []string
					if transit != "" {
						hdr = []string{"X-0G-Encrypted-Transit", transit}
					}
					resp, raw := post(t, gw, path, body, hdr...)
					if resp.StatusCode != 400 || errorOf(t, raw)["code"] != "sealed_request_file_part" || len(tp.all()) != 0 {
						t.Errorf("%s %s %q: %d, %d requests, %s", path, name, transit, resp.StatusCode, len(tp.all()), raw)
					}
					if msg, _ := errorOf(t, raw)["message"].(string); !strings.Contains(msg, "Put the file in `messages`") || strings.Contains(msg, "off") {
						t.Errorf("%s %s: %s", path, name, msg)
					}
				}
				if name == "alone" || name == "a tool's output" {
					continue // no message for the model: not sealed as chat or messages at all
				}
				var got [2]string
				for i, o := range []loopOpts{{on: allTools()}, {noLoop: true}} {
					gw, tp := loopGateway(t, o)
					resp, raw := post(t, gw, path, body, "X-0G-Encrypted-Transit", "preferred")
					got[i] = fmt.Sprint(resp.StatusCode, len(tp.to(path)), len(tp.to(runPath)), chargesOf(decode(t, raw)))
				}
				if got[0] != got[1] || got[0] != "200 1 0no trace" {
					t.Errorf("%s %s, preferred: %v", path, name, got)
				}
			}
		}
	}
}

// K3, K19: a loop that cannot run changes nothing for a request that is not its
// own: one with a file under `input` is answered as with no loop at all.
func TestToolLoopUnavailableFileUnderInput(t *testing.T) {
	part := filePart(endpoint.Chat.Path, "a.txt", "x")
	for _, path := range []string{endpoint.Chat.Path, endpoint.Anthropic.Path} {
		for _, input := range []string{`[{"role":"user","content":[` + part + `]}]`, `[7,{"role":"user","content":[` + part + `]}]`} {
			body := `{"model":"mock-model","max_tokens":9,"messages":[{"role":"user","content":"hi"}],"input":` + input + `}`
			var got [2]string
			for i, o := range []loopOpts{{on: allTools(), unavailable: "no -attest"}, {noLoop: true}} {
				gw, tp := loopGateway(t, o)
				resp, raw := post(t, gw, path, body)
				msg, _ := decode(t, raw)["error"].(map[string]any)
				got[i] = fmt.Sprint(resp.StatusCode, msg, len(tp.to(path)))
			}
			if got[0] != got[1] || strings.Contains(got[0], "Put the file in") {
				t.Errorf("%s %.12s: %s, with no loop %s", path, input, got[0], got[1])
			}
			// With a tool, the loop that cannot run is what the caller is told.
			gw, tp := loopGateway(t, loopOpts{on: allTools(), unavailable: "no -attest"})
			if resp, raw := post(t, gw, path, strings.TrimSuffix(body, "}")+searchTool+"}"); resp.StatusCode != 501 || len(tp.all()) != 0 {
				t.Errorf("%s %.12s, with a tool: %d %s", path, input, resp.StatusCode, raw)
			}
		}
	}
}

// The messages surface as chat: a file that ends the request does so as a
// status, a stream's too (S10, E1), and what is known not to be sealable goes
// out in the clear before a PDF is parsed (E3a).
func TestToolLoopFileMessages(t *testing.T) {
	for data, want := range map[string]int{"mock-tool-error-400-file_parse_failed": 400, "mock-tool-error-402-insufficient_balance": 402, "mock-wrong-tool": 502} {
		gw, tp := loopGateway(t, loopOpts{on: allTools()})
		resp, raw := post(t, gw, endpoint.Anthropic.Path, fileBody(`,"stream":true`, filePart(endpoint.Anthropic.Path, "a.pdf", pdfOf(data))))
		if resp.StatusCode != want || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") || errorOf(t, raw) == nil || len(tp.to(endpoint.Anthropic.Path)) != 0 {
			t.Errorf("%s: %d %v %s", data, resp.StatusCode, resp.Header, raw)
		}
	}
	body := fileBody("", filePart(endpoint.Anthropic.Path, "a.pdf", pdfOf("x")))
	got := ""
	gw, tp := loopGateway(t, loopOpts{on: allTools(), cleartext: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = string(b)
	})})
	tp.rewrite = func(path string, status int, b []byte) (int, []byte) {
		if path != previewPath {
			return 500, []byte(`{}`) // no quote
		}
		return status, b
	}
	if resp, raw := post(t, gw, endpoint.Anthropic.Path, body, "X-0G-Encrypted-Transit", "preferred"); resp.StatusCode != 200 || got != body || len(tp.to(runPath)) != 0 {
		t.Errorf("E3a: %d %s, the clear got %d bytes, %d parses", resp.StatusCode, raw, len(got), len(tp.to(runPath)))
	}
}

// E9b after a PDF was parsed: the providers had an address at the precheck and
// have none at round 1.
func TestToolLoopNoAddressAfterAFile(t *testing.T) {
	gw, tp := loopGateway(t, loopOpts{on: allTools()})
	var mu sync.Mutex
	previews := 0
	tp.rewrite = func(path string, status int, b []byte) (int, []byte) {
		mu.Lock()
		defer mu.Unlock()
		if path == previewPath && bytes.Contains(b, []byte("mock-model")) {
			if previews++; previews > 1 {
				var m map[string]any
				_ = json.Unmarshal(b, &m)
				for _, p := range m["providers"].([]any) {
					p.(map[string]any)["address"] = ""
				}
				b, _ = json.Marshal(m)
			}
		}
		return status, b
	}
	resp, raw := post(t, gw, endpoint.Chat.Path, fileBody("", filePart(endpoint.Chat.Path, "a.pdf", pdfOf("x"))), "X-0G-Encrypted-Transit", "preferred")
	if resp.StatusCode != 503 || errorOf(t, raw)["code"] != "no_available_provider" || resp.Header.Get("X-Should-Retry") != "false" || chargesOf(decode(t, raw)) != "model*0 file-parse*1" {
		t.Errorf("%d %v %s", resp.StatusCode, resp.Header, raw)
	}
}

// K20: with either cache setting at 0, or past a short TTL, a PDF sent again is
// parsed again.
func TestToolLoopFileCacheSettings(t *testing.T) {
	for _, tc := range []struct {
		ttl  time.Duration
		size int64
		want int
	}{{time.Hour, 1 << 20, 1}, {0, 1 << 20, 2}, {time.Hour, 0, 2}, {time.Millisecond, 1 << 20, 2}} {
		gw, tp := loopGateway(t, loopOpts{on: allTools(), cache: func(l *openaiproxy.ToolLoop) { l.FileCacheTTL, l.FileCacheBytes = tc.ttl, tc.size }})
		for range 2 {
			post(t, gw, endpoint.Chat.Path, fileBody("", filePart(endpoint.Chat.Path, "a.pdf", pdfOf("x"))))
			time.Sleep(5 * time.Millisecond)
		}
		if n := len(tp.to(runPath)); n != tc.want {
			t.Errorf("%v, %d: %d parses, want %d", tc.ttl, tc.size, n, tc.want)
		}
	}
}

// One caller's PDFs do not take every slot: past its own cap it is refused as
// past the gateway's, and another caller's PDF is parsed; its slot is given
// back.
func TestToolLoopPDFPerCaller(t *testing.T) {
	defer openaiproxy.SetFileParseLimitForTest(5 * time.Second)()
	gw, tp := loopGateway(t, loopOpts{on: allTools(), maxPDFs: 2, maxPDFsPerCaller: 1})
	held := make(chan struct{})
	go func() {
		defer close(held)
		post(t, gw, endpoint.Chat.Path, fileBody("", filePart(endpoint.Chat.Path, "a.pdf", pdfOf("mock-slow"))))
	}()
	for i := 0; len(tp.to(runPath)) == 0; i++ {
		if i > 500 {
			t.Fatal("the first PDF was not sent")
		}
		time.Sleep(10 * time.Millisecond)
	}
	other := fileBody("", filePart(endpoint.Chat.Path, "b.pdf", pdfOf("other")))
	if resp, raw := post(t, gw, endpoint.Chat.Path, other, "Authorization", "Bearer sk-other"); resp.StatusCode != 200 {
		t.Errorf("another caller: %d %s", resp.StatusCode, raw)
	}
	if resp, raw := post(t, gw, endpoint.Chat.Path, other); resp.StatusCode != 429 || errorOf(t, raw)["code"] != "tool_busy" || resp.Header.Get("Retry-After") == "" || len(tp.to(runPath)) != 2 {
		t.Errorf("the same caller: %d %v %s", resp.StatusCode, resp.Header, raw)
	}
	<-held
	if resp, raw := post(t, gw, endpoint.Chat.Path, fileBody("", filePart(endpoint.Chat.Path, "b.pdf", pdfOf("other")), filePart(endpoint.Chat.Path, "c.pdf", pdfOf("third")))); resp.StatusCode != 200 {
		t.Errorf("the slot was not given back: %d %s", resp.StatusCode, raw)
	}
}

// E17: a caller that leaves while its PDF is parsed is counted as gone, and
// maybe charged; the slot is given back.
func TestToolLoopFileCallerGone(t *testing.T) {
	gw, tp := loopGateway(t, loopOpts{on: allTools(), maxPDFs: 1, maxPDFsPerCaller: 1})
	gone := `tool_loop_results_total{failure="E17",format="chat",result="client_gone",round="0",stream="false"}`
	maybe := `tool_loop_failed_charged_total{charge="maybe",failure="E17",format="chat",stream="false"}`
	before, maybeBefore := scrape(t, gone), scrape(t, maybe)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		postCtx(t, ctx, gw, endpoint.Chat.Path, fileBody("", filePart(endpoint.Chat.Path, "a.pdf", pdfOf("mock-slow"))))
	}()
	for i := 0; len(tp.to(runPath)) == 0; i++ {
		if i > 500 {
			t.Fatal("the PDF was not sent")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	for deadline := time.Now().Add(5 * time.Second); scrape(t, gone)-before != 1; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("client_gone not counted")
		}
	}
	if n := scrape(t, maybe) - maybeBefore; n != 1 {
		t.Errorf("counted %v as maybe charged", n)
	}
	if resp, raw := post(t, gw, endpoint.Chat.Path, fileBody("", filePart(endpoint.Chat.Path, "b.pdf", pdfOf("x")))); resp.StatusCode != 200 {
		t.Errorf("%d %s", resp.StatusCode, raw)
	}
}

// What a file already paid for costs when the request then fails is said: the
// calls listed, and not to be sent again.
func TestToolLoopFilePaidThenFailed(t *testing.T) {
	for _, path := range []string{endpoint.Chat.Path, endpoint.Anthropic.Path} {
		gw, tp := loopGateway(t, loopOpts{on: allTools()})
		format := map[string]string{endpoint.Chat.Path: "chat", endpoint.Anthropic.Path: "messages"}[path]
		charged := `tool_loop_failed_charged_total{charge="charged",failure="E8d",format="` + format + `",stream="false"}`
		parses := `tool_loop_failed_calls_total{charge="charged",kind="file-parse"}`
		chargedBefore, parsesBefore := scrape(t, charged), scrape(t, parses)
		resp, raw := post(t, gw, path, fileBody("", filePart(path, "a.pdf", pdfOf("good")), filePart(path, "b.pdf", pdfOf("mock-tool-error-400-file_parse_failed"))))
		e := errorOf(t, raw)
		if msg, _ := e["message"].(string); resp.StatusCode != 400 || e["code"] != "file_parse_failed" || !strings.Contains(msg, `file 2 ("b.pdf")`) ||
			resp.Header.Get("X-Should-Retry") != "false" || chargesOf(decode(t, raw)) != "model*0 file-parse*1" || len(tp.to(path)) != 0 {
			t.Errorf("%s: %d %v %s", path, resp.StatusCode, resp.Header, raw)
		}
		if a, b := scrape(t, charged)-chargedBefore, scrape(t, parses)-parsesBefore; a != 1 || b != 1 {
			t.Errorf("%s: counted %v charged requests, %v charged parses", path, a, b)
		}

		gw, tp = loopGateway(t, loopOpts{on: allTools()})
		tp.rewrite = func(p string, status int, b []byte) (int, []byte) {
			if p == path {
				return 400, []byte(`{"error":{"message":"too long","type":"invalid_request_error","code":"context_length_exceeded"}}`)
			}
			return status, b
		}
		resp, raw = post(t, gw, path, fileBody("", filePart(path, "a.pdf", pdfOf("good"))))
		if resp.StatusCode != 400 || resp.Header.Get("X-Should-Retry") != "false" || chargesOf(decode(t, raw)) != "model*0 file-parse*1" {
			t.Errorf("%s, round 1: %d %v %s", path, resp.StatusCode, resp.Header, raw)
		}
		// Streamed: a status on chat, whose stream has not begun; an error frame
		// on messages, whose stream has.
		resp, raw = post(t, gw, path, fileBody(`,"stream":true`, filePart(path, "a.pdf", pdfOf("another"))))
		if path == endpoint.Chat.Path {
			if resp.StatusCode != 400 || resp.Header.Get("X-Should-Retry") != "false" || chargesOf(decode(t, raw)) != "model*0 file-parse*1" {
				t.Errorf("chat, streamed: %d %v %s", resp.StatusCode, resp.Header, raw)
			}
		} else if resp.StatusCode != 200 || !bytes.Contains(raw, []byte("event: error")) || !bytes.Contains(raw, []byte("context_length_exceeded")) || bytes.Contains(raw, []byte("message_stop")) {
			t.Errorf("messages, streamed: %d %s", resp.StatusCode, raw)
		}
	}
}

// The router's status is logged where the answer does not have it: a preview
// refused after a PDF was sent (E9a), or for file-parse itself: refused for good, the
// router's answer is passed on (E8h), else there is no parser (E8g). No name
// or link of the request is.
func TestToolLoopFileLog(t *testing.T) {
	for _, tc := range []struct {
		service, failure string
		preview, status  int
		code             string
	}{{"tool", "E8h", 402, 402, "insufficient_balance"}, {"tool", "E8h", 403, 403, "insufficient_balance"}, {"tool", "E8g", 404, 503, "no_available_provider"}, {"mock-model", "E9a", 402, 503, "no_encrypted_provider"}} {
		var logs bytes.Buffer
		var mu sync.Mutex
		logger := slog.New(slog.NewJSONHandler(&lockedWriter{w: &logs, mu: &mu}, nil))
		gw, tp := loopGateway(t, loopOpts{on: allTools(), wrap: func(h http.Handler) http.Handler { return openaiproxy.LogRequests(logger, h) }})
		seen := 0
		tp.rewrite = func(path string, status int, b []byte) (int, []byte) {
			tool := bytes.Contains(b, []byte(`"service_type":"tool"`))
			if path != previewPath || tool != (tc.service == "tool") {
				return status, b
			}
			if seen++; !tool && seen == 1 { // the precheck's
				return status, b
			}
			return tc.preview, []byte(`{"error":{"message":"no","type":"t","code":"insufficient_balance"}}`)
		}
		resp, raw := post(t, gw, endpoint.Chat.Path, fileBody("", filePart(endpoint.Chat.Path, fileMarker+".pdf", pdfOf(fileMarker))))
		if resp.StatusCode != tc.status || errorOf(t, raw)["code"] != tc.code || len(tp.to(endpoint.Chat.Path)) != 0 {
			t.Errorf("%s: %d %s", tc.failure, resp.StatusCode, raw)
		}
		gw.Close()
		mu.Lock()
		line := logs.String()
		mu.Unlock()
		if !strings.Contains(line, `"tool_loop_failure":"`+tc.failure+`"`) || !strings.Contains(line, fmt.Sprintf(`"upstream_status":%d`, tc.preview)) || strings.Contains(line, fileMarker) {
			t.Errorf("%s: logged %s", tc.failure, line)
		}
	}
}

// E8f, unsent: file-parse has a provider, but the time ran out before the PDF
// could go; E3a, P1: the precheck comes before a slot, so it answers with none
// free.
func TestToolLoopFileBeforeSending(t *testing.T) {
	defer openaiproxy.SetFileParseLimitForTest(200 * time.Millisecond)()
	gw, tp := loopGateway(t, loopOpts{on: allTools()})
	tp.rewrite = func(path string, status int, b []byte) (int, []byte) {
		if path == previewPath && bytes.Contains(b, []byte(`"service_type":"tool"`)) {
			time.Sleep(500 * time.Millisecond)
		}
		return status, b
	}
	resp, raw := post(t, gw, endpoint.Chat.Path, fileBody("", filePart(endpoint.Chat.Path, "a.pdf", pdfOf("x"))))
	if resp.StatusCode != 504 || errorOf(t, raw)["code"] != "tool_loop_timeout" || resp.Header.Get("X-Should-Retry") != "" || len(tp.to(runPath)) != 0 {
		t.Errorf("E8f: %d %v %s", resp.StatusCode, resp.Header, raw)
	}

	defer openaiproxy.SetFileParseLimitForTest(2 * time.Second)()
	gw, tp = loopGateway(t, loopOpts{on: allTools(), maxInFlight: 1})
	var full atomic.Bool
	tp.rewrite = func(path string, status int, b []byte) (int, []byte) {
		if path == previewPath && full.Load() {
			return 401, []byte(`{"error":{"message":"no","type":"t","code":"invalid_api_key"}}`)
		}
		return status, b
	}
	held := make(chan struct{})
	go func() {
		defer close(held)
		post(t, gw, endpoint.Chat.Path, fileBody("", filePart(endpoint.Chat.Path, "a.pdf", pdfOf("mock-slow"))))
	}()
	for i := 0; len(tp.to(runPath)) == 0; i++ {
		if i > 500 {
			t.Fatal("the first PDF was not sent")
		}
		time.Sleep(10 * time.Millisecond)
	}
	full.Store(true)
	resp, raw = post(t, gw, endpoint.Chat.Path, fileBody("", filePart(endpoint.Chat.Path, "b.txt", "x")))
	if resp.StatusCode != 401 {
		t.Errorf("E3a with no slot free: %d %s", resp.StatusCode, raw)
	}
	<-held
}

// One tool on alone works alone: file_parse without a web tool, and web_fetch
// without file_parse, where a file is refused as on main.
func TestToolLoopOneToolOn(t *testing.T) {
	gw, _ := loopGateway(t, loopOpts{on: map[string]bool{toolloop.NameFileParse: true}})
	if resp, raw := post(t, gw, endpoint.Chat.Path, fileBody("", filePart(endpoint.Chat.Path, "a.pdf", pdfOf(calls("x"))))); resp.StatusCode != 200 || chargesOf(decode(t, raw)) != "model*1 file-parse*1" {
		t.Errorf("file_parse: %d %s", resp.StatusCode, raw)
	}
	if resp, raw := post(t, gw, endpoint.Chat.Path, userTurn("hi", fetchTool)); resp.StatusCode != 501 {
		t.Errorf("web_fetch off: %d %s", resp.StatusCode, raw)
	}
	// K6: refused before the file is looked at, let alone parsed.
	gw, tp := loopGateway(t, loopOpts{on: map[string]bool{toolloop.NameFileParse: true}})
	if resp, raw := post(t, gw, endpoint.Chat.Path, fileBody(fetchTool, filePart(endpoint.Chat.Path, "a.pdf", pdfOf("x")))); resp.StatusCode != 501 || len(tp.all()) != 0 {
		t.Errorf("web_fetch off, with a PDF: %d, %d requests, %s", resp.StatusCode, len(tp.all()), raw)
	}
	gw, _ = loopGateway(t, loopOpts{on: map[string]bool{toolloop.NameWebFetch: true}})
	if resp, raw := post(t, gw, endpoint.Chat.Path, userTurn("read "+fetchedPage+"\n"+fetchScript("1", fetchedPage), fetchTool)); resp.StatusCode != 200 || chargesOf(decode(t, raw)) != "model*2 web-fetch*1" {
		t.Errorf("web_fetch: %d %s", resp.StatusCode, raw)
	}
	if resp, raw := post(t, gw, endpoint.Chat.Path, fileBody(fetchTool, filePart(endpoint.Chat.Path, "a.txt", "x"))); resp.StatusCode != 400 || errorOf(t, raw)["code"] != "sealed_request_file_part" {
		t.Errorf("a file with file_parse off: %d %s", resp.StatusCode, raw)
	}
	// Nor is `input` read any more closely than on main, which takes a list with
	// an entry that is no object for one without files.
	odd := `{"model":"mock-model","messages":[{"role":"user","content":"hi"}],"input":[7,{"role":"user","content":[` + filePart(endpoint.Chat.Path, "a.txt", "x") + `]}]}`
	if resp, raw := post(t, gw, endpoint.Chat.Path, odd); resp.StatusCode != 200 {
		t.Errorf("an odd input with file_parse off: %d %s", resp.StatusCode, raw)
	}
}

// The caller's own "off" is kept with every tool on: its file, and the tools it
// lists, go to the router as sent, and nothing is parsed or sealed.
func TestToolLoopFileTransitOff(t *testing.T) {
	for _, path := range []string{endpoint.Chat.Path, endpoint.Anthropic.Path} {
		for _, more := range []string{"", searchTool, `,"stream":true`} {
			var clear []string
			gw, tp := loopGateway(t, loopOpts{on: allTools(), cleartext: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				clear = append(clear, string(b))
				_, _ = w.Write([]byte(`{}`))
			})})
			body := fileBody(more, filePart(path, "a.pdf", pdfOf("x")))
			resp, raw := post(t, gw, path, body, "X-0G-Encrypted-Transit", "off")
			if resp.StatusCode != 200 || len(clear) != 1 || clear[0] != body || len(tp.all()) != 0 {
				t.Errorf("%s%s: %d %s, %d in the clear, %d sealed", path, more, resp.StatusCode, raw, len(clear), len(tp.all()))
			}
		}
	}
}

// Each tool's calls, and its answers that could not be used, are counted under
// its own name.
func TestToolLoopFileMetrics(t *testing.T) {
	gw, _ := loopGateway(t, loopOpts{on: allTools()})
	parsed := `tool_loop_calls_total{outcome="success",round="0",tool="file-parse"}`
	fetched := `tool_loop_calls_total{outcome="success",round="1",tool="web-fetch"}`
	refused := `tool_response_refusals_total{reason="invalid_output",tool="file-parse"}`
	a, b, c := scrape(t, parsed), scrape(t, fetched), scrape(t, refused)
	post(t, gw, endpoint.Chat.Path, fileBody("", filePart(endpoint.Chat.Path, "a.pdf", pdfOf("x"))))
	post(t, gw, endpoint.Chat.Path, userTurn("read "+fetchedPage+"\n"+fetchScript("1", fetchedPage), fetchTool))
	post(t, gw, endpoint.Chat.Path, fileBody("", filePart(endpoint.Chat.Path, "a.pdf", pdfOf("mock-bad-output"))))
	if a, b, c = scrape(t, parsed)-a, scrape(t, fetched)-b, scrape(t, refused)-c; a != 1 || b != 1 || c != 1 {
		t.Errorf("counted %v parses, %v fetches, %v unusable parses; want 1 each", a, b, c)
	}
}

// P1, E8c, E8j: past the loop's own caps a PDF is not parsed: the request is
// refused before its files are read.
func TestToolLoopFileNoSlot(t *testing.T) {
	defer openaiproxy.SetToolCallLimitForTest(2 * time.Second)()
	for _, tc := range []struct {
		opts   loopOpts
		status int
		code   string
	}{
		{loopOpts{on: allTools(), maxInFlight: 1}, 503, "tool_loop_busy"},
		{loopOpts{on: allTools(), maxPerCaller: 1}, 429, "tool_loop_caller_limit"},
	} {
		gw, tp := loopGateway(t, tc.opts)
		held := make(chan struct{})
		go func() {
			defer close(held)
			post(t, gw, endpoint.Chat.Path, chatBody(searchIn(1, "mock-slow"), searchTool))
		}()
		for i := 0; len(tp.to(runPath)) == 0; i++ {
			if i > 500 {
				t.Fatal("the search was not sent")
			}
			time.Sleep(10 * time.Millisecond)
		}
		resp, raw := post(t, gw, endpoint.Chat.Path, fileBody("", filePart(endpoint.Chat.Path, "a.pdf", pdfOf("x"))))
		if resp.StatusCode != tc.status || errorOf(t, raw)["code"] != tc.code || len(tp.to(runPath)) != 1 {
			t.Errorf("%d %s, %d tool calls", resp.StatusCode, raw, len(tp.to(runPath)))
		}
		<-held
	}
}

// Two requests at once with the same PDF of one caller: parsed once, and each
// answered with its text; only the one that had it parsed pays.
func TestToolLoopSamePDFAtOnce(t *testing.T) {
	gw, tp := loopGateway(t, loopOpts{on: allTools(), inner: func(s *server) http.Handler {
		h := s.handler()
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == runPath {
				time.Sleep(500 * time.Millisecond)
			}
			h.ServeHTTP(w, r)
		})
	}})
	body := fileBody("", filePart(endpoint.Chat.Path, "a.pdf", pdfOf(calls("from_pdf"))))
	got := make(chan string, 2)
	for range 2 {
		go func() {
			resp, raw := post(t, gw, endpoint.Chat.Path, body)
			got <- fmt.Sprint(resp.StatusCode, " ", bytes.Contains(raw, []byte("from_pdf")), " ", chargesOf(decode(t, raw)))
		}()
	}
	all := []string{<-got, <-got}
	slices.Sort(all)
	if len(tp.to(runPath)) != 1 || !slices.Equal(all, []string{"200 true model*1", "200 true model*1 file-parse*1"}) {
		t.Errorf("%d parses, %q", len(tp.to(runPath)), all)
	}
}

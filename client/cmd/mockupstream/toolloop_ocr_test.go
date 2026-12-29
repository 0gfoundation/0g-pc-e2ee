package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/openaiproxy"
	"github.com/0gfoundation/0g-pc-e2ee/client/toolloop"
)

// ocrGateway is loopGateway with every tool on, the reading of scanned pages too.
func ocrGateway(t *testing.T, o loopOpts, change func(*openaiproxy.ToolLoop)) (*httptest.Server, *tap) {
	o.on = allTools()
	o.on[toolloop.NameFileOCR] = true
	o.ocr = true
	o.cache = change
	return loopGateway(t, o)
}

func scanOf(pages ...string) string {
	return pdfOf(scanMarker + " " + strings.Join(pages, "\n"+scanMarker+" "))
}

// previewsOf are the models the router was asked to route.
func previewsOf(tp *tap) (models []string) {
	for _, r := range tp.to(previewPath) {
		var p struct {
			Model string `json:"model"`
		}
		_ = json.Unmarshal([]byte(r.body), &p)
		models = append(models, p.Model)
	}
	return models
}

// The scanned pages of a PDF, sealed to the model that reads them, reach the
// caller's model on either surface; they cost what model rounds do. The router
// sees nothing of them, and a file sent again costs nothing.
func TestToolLoopScannedPDF(t *testing.T) {
	for _, path := range []string{endpoint.Chat.Path, endpoint.Anthropic.Path} {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s stream=%v", path, stream), func(t *testing.T) {
				gw, tp := ocrGateway(t, loopOpts{}, nil)
				more := ""
				if stream {
					more = `,"stream":true`
				}
				body := fileBody(more, filePart(path, "a.pdf", scanOf(calls("from_scan"), fileMarker)+"\n"+calls("from_text")))
				resp, raw := post(t, gw, path, body, "X-0G-Encrypted-Transit", "preferred", "X-0G-Provider-Trust-Mode", "private")
				if resp.StatusCode != http.StatusOK || !bytes.Contains(raw, []byte("from_scan")) || !bytes.Contains(raw, []byte("from_text")) {
					t.Fatalf("%d %s", resp.StatusCode, raw)
				}
				if !stream {
					if got := chargesOf(decode(t, raw)); got != "model*3 file-parse*1" {
						t.Errorf("x_0g_trace %q", got)
					}
				}
				if tp.saw(fileMarker) || tp.saw(base64.StdEncoding.EncodeToString([]byte(jpegStart))[:5]) {
					t.Error("the router saw a page")
				}
				if got := previewsOf(tp); strings.Count(strings.Join(got, " "), "unlimited-ocr") != 2 {
					t.Errorf("previews for %v", got)
				}
				for _, r := range tp.to(previewPath) {
					// The caller's directives are about its own model.
					ocr := strings.Contains(r.body, "unlimited-ocr")
					if ocr && (r.header.Get("X-0G-Provider-Trust-Mode") != "" || r.header.Get("X-0G-Encrypted-Transit") == "preferred") {
						t.Errorf("a page's preview carries the caller's directives: %v", r.header)
					}
				}
				n := len(tp.to(endpoint.Chat.Path))
				_, raw = post(t, gw, path, body)
				if d := len(tp.to(endpoint.Chat.Path)) - n; !bytes.Contains(raw, []byte("from_scan")) || len(tp.to(runPath)) != 1 || path == endpoint.Chat.Path && d != 1 || path != endpoint.Chat.Path && d != 0 {
					t.Errorf("sent again: %d more chat requests, %s", d, raw)
				}
			})
		}
	}
}

// With file_ocr off, file-parse is not told of scanned pages.
func TestToolLoopScannedPDFWithoutOCR(t *testing.T) {
	gw, tp := loopGateway(t, loopOpts{on: allTools(), ocr: true})
	resp, raw := post(t, gw, endpoint.Chat.Path, fileBody("", filePart(endpoint.Chat.Path, "a.pdf", pdfOf(calls("plain")+"\n"+scanMarker+" x"))))
	if resp.StatusCode != 200 || slices.Contains(previewsOf(tp), "unlimited-ocr") || chargesOf(decode(t, raw)) != "model*1 file-parse*1" {
		t.Errorf("%d %s", resp.StatusCode, raw)
	}
}

// How a scan none of whose pages could be read ends the request. The PDF was
// parsed, so none says to send it again, as after any call that succeeded.
func TestToolLoopScannedPDFFailures(t *testing.T) {
	t.Cleanup(openaiproxy.SetOCRLimitForTest(1500 * time.Millisecond))
	for _, tc := range []struct {
		name            string
		pages           []string
		status          int
		code            string
		failure, result string
		retry           string
		charges         string
		says            string
	}{
		{"no balance", []string{"mock-tool-error-402-insufficient_balance", "mock-tool-error-503-x"}, 402, "insufficient_balance", "E8h", "failed", "false", "no billing", ""},
		{"key not allowed the model", []string{"mock-tool-error-403-model_not_allowed"}, 403, "model_not_allowed", "E8h", "failed", "false", "no billing", ""},
		{"rate limited", []string{"mock-tool-error-429-rate_limit_exceeded"}, 429, "rate_limit_exceeded", "E8h", "failed", "false", "no billing", ""},
		{"down", []string{"mock-tool-error-503-no_available_provider"}, 503, "ocr_unavailable", "E8k", "failed", "false", "no billing", `file 1 ("name.pdf")`},
		{"unusable", []string{"mock-ocr-unusable"}, 502, "invalid_sealed_response", "E14", "failed", "false", "model*1", ""},
		{"not in time", []string{"mock-slow"}, 503, "ocr_unavailable", "E8k", "failed", "false", "no billing", ""},
		{"nothing on it", []string{"mock-ocr-blank"}, 400, "file_parse_failed", "E8d", "rejected", "false", "model*1", "no text could be read"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			var mu sync.Mutex
			logger := slog.New(slog.NewJSONHandler(&lockedWriter{w: &logs, mu: &mu}, nil))
			gw, tp := ocrGateway(t, loopOpts{wrap: func(h http.Handler) http.Handler { return openaiproxy.LogRequests(logger, h) }}, nil)
			series := `tool_loop_results_total{failure="` + tc.failure + `",format="chat",result="` + tc.result + `",round="0",stream="true"}`
			before := scrape(t, series)
			charge := map[string]string{"nothing on it": "charged", "unusable": "maybe", "not in time": "maybe"}[tc.name]
			failed := `tool_loop_failed_calls_total{charge="` + charge + `",kind="file-ocr"}`
			failedBefore := scrape(t, failed)
			resp, raw := post(t, gw, endpoint.Chat.Path, fileBody(`,"stream":true`, filePart(endpoint.Chat.Path, "name.pdf", scanOf(tc.pages...))))
			e := errorOf(t, raw)
			msg, _ := e["message"].(string)
			if resp.StatusCode != tc.status || e["code"] != tc.code || resp.Header.Get("X-Should-Retry") != tc.retry || !strings.Contains(msg, tc.says) {
				t.Errorf("%d %v %s", resp.StatusCode, resp.Header, raw)
			}
			if tc.failure == "E8h" && resp.Header.Get("X-Ratelimit-Remaining-Requests") == "" {
				t.Errorf("the router's headers are not passed on: %v", resp.Header)
			}
			if got := chargesOf(decode(t, raw)); got != tc.charges {
				t.Errorf("charges %q, want %q", got, tc.charges)
			}
			if unknown := bytes.Contains(raw, []byte(`"billing_unknown":true`)); unknown != (tc.name == "not in time") {
				t.Errorf("billing_unknown %v: %s", unknown, raw)
			}
			if d := scrape(t, series) - before; d != 1 {
				t.Errorf("counted %v as %s %s", d, tc.result, tc.failure)
			}
			if d := scrape(t, failed) - failedBefore; charge != "" && d != 1 {
				t.Errorf("%s: %v more", failed, d)
			}
			if slices.Contains(previewsOf(tp)[1:], "mock-model") {
				t.Error("a model round was made")
			}
			gw.Close()
			mu.Lock()
			defer mu.Unlock()
			if tc.failure != "E8d" && !strings.Contains(logs.String(), `"tool":"file-ocr"`) || strings.Contains(logs.String(), "name.pdf") {
				t.Errorf("log %s", &logs)
			}
		})
	}
}

// A page that is not read leaves a line in its place, and the request goes on;
// the metric tells the pages' outcomes apart.
func TestToolLoopScannedPageMissing(t *testing.T) {
	gw, _ := ocrGateway(t, loopOpts{}, nil)
	count := func(outcome string) float64 {
		return scrape(t, `tool_loop_calls_total{outcome="`+outcome+`",round="0",tool="file-ocr"}`)
	}
	ok, bad, failed := count("success"), count("tool_error"), count("failed")
	resp, raw := post(t, gw, endpoint.Chat.Path, fileBody("", filePart(endpoint.Chat.Path, "a.pdf",
		scanOf(calls("from_scan"), "mock-tool-error-503-x", "mock-ocr-unusable"))))
	if resp.StatusCode != 200 || !bytes.Contains(raw, []byte("from_scan")) {
		t.Errorf("%d %s", resp.StatusCode, raw)
	}
	if count("success")-ok != 1 || count("tool_error")-bad != 1 || count("failed")-failed != 1 {
		t.Error("the pages were not counted by outcome")
	}
}

// The caller leaves, or the request's own time runs out, while pages are read.
func TestToolLoopScannedPDFCutShort(t *testing.T) {
	gw, tp := ocrGateway(t, loopOpts{}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	gone := `tool_loop_results_total{failure="E17",format="chat",result="client_gone",round="0",stream="false"}`
	before := scrape(t, gone)
	go func() {
		for len(tp.to(endpoint.Chat.Path)) == 0 {
			time.Sleep(5 * time.Millisecond)
		}
		cancel()
	}()
	postCtx(t, ctx, gw, endpoint.Chat.Path, fileBody("", filePart(endpoint.Chat.Path, "a.pdf", scanOf("mock-slow"))))
	for deadline := time.Now().Add(5 * time.Second); scrape(t, gone)-before != 1; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("not counted as the caller gone")
		}
	}
	defer openaiproxy.SetLoopLimitsForTest(900*time.Millisecond, 900*time.Millisecond)()
	resp, raw := post(t, gw, endpoint.Chat.Path, fileBody("", filePart(endpoint.Chat.Path, "a.pdf", scanOf("mock-slow b")+"\ntext")))
	if resp.StatusCode != 504 || errorOf(t, raw)["code"] != "tool_loop_timeout" || resp.Header.Get("X-Should-Retry") != "false" {
		t.Errorf("%d %v %s", resp.StatusCode, resp.Header, raw)
	}
}

// file_ocr without a client that can read pages does not run, and says so; files
// are read as without it.
func TestToolLoopOCRCannotRun(t *testing.T) {
	for name, change := range map[string]func(*openaiproxy.ToolLoop){
		"no client":              func(l *openaiproxy.ToolLoop) { delete(l.Tools, toolloop.ToolFileOCR) },
		"another surface's":      func(l *openaiproxy.ToolLoop) { l.Tools[toolloop.ToolFileOCR] = l.Tools[toolloop.ToolFileParse] },
		"not verifying":          func(l *openaiproxy.ToolLoop) { l.Tools[toolloop.ToolFileOCR] = &core.Client{} },
		"without file_parse too": func(l *openaiproxy.ToolLoop) { delete(l.On, toolloop.NameFileParse) },
	} {
		var loop *openaiproxy.ToolLoop
		gw, tp := ocrGateway(t, loopOpts{}, func(l *openaiproxy.ToolLoop) { change(l); loop = l })
		if !strings.Contains(loop.Reason(), "file_ocr") || !loop.Runs() {
			t.Errorf("%s: reason %q", name, loop.Reason())
		}
		if name == "without file_parse too" {
			continue // a file is refused then, as ever
		}
		resp, raw := post(t, gw, endpoint.Chat.Path, fileBody("", filePart(endpoint.Chat.Path, "a.pdf", scanOf("x"))))
		if resp.StatusCode != 200 || slices.Contains(previewsOf(tp), "unlimited-ocr") {
			t.Errorf("%s: %d %s", name, resp.StatusCode, raw)
		}
	}
}

// An answer whose signature is another's is dropped: the page counts as not
// read, and nothing of it reaches the caller's model.
func TestToolLoopScannedPageUnverified(t *testing.T) {
	gw, tp := ocrGateway(t, loopOpts{}, nil)
	var signatures atomic.Int32
	tp.rewrite = func(path string, status int, b []byte) (int, []byte) {
		// The first is the parse's, the second the page's.
		if strings.Contains(path, "/signature/") && status == 200 && signatures.Add(1) == 2 {
			var m map[string]any
			_ = json.Unmarshal(b, &m)
			m["text"] = strings.Repeat("0", 64) + ":" + strings.Repeat("0", 64)
			b, _ = json.Marshal(m)
		}
		return status, b
	}
	resp, raw := post(t, gw, endpoint.Chat.Path, fileBody("", filePart(endpoint.Chat.Path, "a.pdf", scanOf(calls("forged"))+"\n"+calls("kept"))))
	if resp.StatusCode != 200 || bytes.Contains(raw, []byte("forged")) || !bytes.Contains(raw, []byte("kept")) || signatures.Load() < 3 {
		t.Errorf("%d %s (%d signatures)", resp.StatusCode, raw, signatures.Load())
	}
}

// The router's word on the reader before a page is sent: a refusal of the caller
// is passed on, and with nobody to seal to the page is not sent, in the clear or
// otherwise, whatever the caller permits.
func TestToolLoopScannedPageNotSent(t *testing.T) {
	for _, tc := range []struct {
		name   string
		answer func(status int, b []byte) (int, []byte)
		status int
		code   string
	}{
		{"refused", func(int, []byte) (int, []byte) {
			return 403, []byte(`{"error":{"message":"no","type":"permission_error","code":"model_not_allowed"}}`)
		}, 403, "model_not_allowed"},
		{"no balance", func(int, []byte) (int, []byte) {
			return 402, []byte(`{"error":{"message":"no","type":"billing_error","code":"insufficient_balance"}}`)
		}, 402, "insufficient_balance"},
		{"rate limited", func(int, []byte) (int, []byte) {
			return 429, []byte(`{"error":{"message":"no","type":"rate_limit_error","code":"rate_limit_exceeded"}}`)
		}, 429, "rate_limit_exceeded"},
		{"no such model", func(int, []byte) (int, []byte) {
			return 404, []byte(`{"error":{"message":"no","type":"invalid_request_error","code":"model_not_found"}}`)
		}, 503, "ocr_unavailable"},
		{"no provider", func(status int, b []byte) (int, []byte) {
			var m map[string]any
			_ = json.Unmarshal(b, &m)
			m["providers"], m["candidates"] = []any{}, []any{}
			b, _ = json.Marshal(m)
			return status, b
		}, 503, "ocr_unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gw, tp := ocrGateway(t, loopOpts{}, nil)
			tp.rewrite = func(path string, status int, b []byte) (int, []byte) {
				if asked := previewsOf(tp); path == previewPath && asked[len(asked)-1] == "unlimited-ocr" {
					return tc.answer(status, b)
				}
				return status, b
			}
			outcome := map[bool]string{true: "busy", false: "tool_error"}[tc.status == 429]
			series := `tool_loop_calls_total{outcome="` + outcome + `",round="0",tool="file-ocr"}`
			before := scrape(t, series)
			resp, raw := post(t, gw, endpoint.Chat.Path, fileBody("", filePart(endpoint.Chat.Path, "a.pdf", scanOf("x"))), "X-0G-Encrypted-Transit", "preferred")
			if d := scrape(t, series) - before; d != 1 {
				t.Errorf("%v pages counted as %s", d, outcome)
			}
			if resp.StatusCode != tc.status || errorOf(t, raw)["code"] != tc.code || len(tp.to(endpoint.Chat.Path)) != 0 {
				t.Errorf("%d %s, previews for %v", resp.StatusCode, raw, previewsOf(tp))
			}
			// Again, with the parse kept: nothing charged, but nothing an SDK
			// should send once more by itself either while no page can be read.
			resp, raw = post(t, gw, endpoint.Chat.Path, fileBody("", filePart(endpoint.Chat.Path, "a.pdf", scanOf("x"))))
			if resp.StatusCode != tc.status || len(tp.to(runPath)) != 1 || (resp.Header.Get("X-Should-Retry") == "false") != (tc.status == 503) {
				t.Errorf("again: %d %v %s", resp.StatusCode, resp.Header, raw)
			}
		})
	}
}

// What bounds a page's call: an answer over the limit is not read to its end, a
// 200 that cannot be used is not asked for again, one whose signature does not
// come in time is a 200 and not a page that got no answer.
func TestToolLoopScannedPageCallBounds(t *testing.T) {
	for _, tc := range []struct {
		name       string
		page       func(b []byte) []byte
		signature  time.Duration
		signatures int
	}{
		{"too large", func(b []byte) []byte { return append(b, bytes.Repeat([]byte(" "), toolloop.MaxOCRAnswerBytes)...) }, 0, 1},
		{"no JSON", func([]byte) []byte { return []byte("{") }, 0, 1},
		{"signature late", nil, 3 * time.Second, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.signature > 0 {
				t.Cleanup(openaiproxy.SetOCRLimitForTest(time.Second))
			}
			cfg := testConfig()
			cfg.Providers = 3 // there would be another to ask
			gw, tp := ocrGateway(t, loopOpts{cfg: cfg}, nil)
			var signatures atomic.Int32
			tp.rewrite = func(path string, status int, b []byte) (int, []byte) {
				if path == endpoint.Chat.Path && tc.page != nil {
					return status, tc.page(b)
				}
				if strings.Contains(path, "/signature/") && signatures.Add(1) == 2 {
					time.Sleep(tc.signature)
				}
				return status, b
			}
			resp, raw := post(t, gw, endpoint.Chat.Path, fileBody("", filePart(endpoint.Chat.Path, "a.pdf", scanOf("x"))))
			if resp.StatusCode != 502 || errorOf(t, raw)["code"] != "invalid_sealed_response" || len(tp.to(endpoint.Chat.Path)) != 1 ||
				int(signatures.Load()) != tc.signatures || resp.Header.Get("X-Request-Id") == "" {
				t.Errorf("%d %v %s: %d calls, %d signatures", resp.StatusCode, resp.Header, raw, len(tp.to(endpoint.Chat.Path)), signatures.Load())
			}
		})
	}
}

// O14a through the loop: the pages in all and those of one key are capped, a page
// past a cap waits, and one key at its own cap does not hold up another's.
func TestToolLoopScannedPageSlots(t *testing.T) {
	t.Cleanup(openaiproxy.SetOCRLimitForTest(1500 * time.Millisecond))
	slow := make([]string, 10)
	for i := range slow {
		slow[i] = fmt.Sprintf("mock-slow %d", i)
	}
	for _, tc := range []struct {
		max    int
		status int // the second key's
		sent   int // chat requests while the first key's pages hang
	}{{0, 200, 10}, {4, 503, 4}} {
		gw, tp := ocrGateway(t, loopOpts{}, func(l *openaiproxy.ToolLoop) { l.MaxOCRInFlight = tc.max })
		ask := func(key string, pages ...string) (int, []byte) {
			resp, raw := post(t, gw, endpoint.Chat.Path, fileBody("", filePart(endpoint.Chat.Path, "a.pdf", scanOf(pages...))), "Authorization", "Bearer "+key)
			return resp.StatusCode, raw
		}
		var wg sync.WaitGroup
		wg.Go(func() { ask("one", slow...) })
		for deadline := time.Now().Add(time.Second); len(tp.to(endpoint.Chat.Path)) < tc.sent && time.Now().Before(deadline); {
			time.Sleep(5 * time.Millisecond)
		}
		wg.Go(func() { ask("one", "of the same key") })
		time.Sleep(100 * time.Millisecond)
		if n := len(tp.to(endpoint.Chat.Path)); n != tc.sent {
			t.Errorf("max %d: %d pages sent, want %d", tc.max, n, tc.sent)
		}
		// The second key's time ends long before the first one's.
		restore := openaiproxy.SetOCRLimitForTest(300 * time.Millisecond)
		busy := scrape(t, `tool_loop_calls_total{outcome="busy",round="0",tool="file-ocr"}`)
		status, raw := ask("two", calls("mine"))
		busy = scrape(t, `tool_loop_calls_total{outcome="busy",round="0",tool="file-ocr"}`) - busy
		restore()
		if status != tc.status || bytes.Contains(raw, []byte("mine")) != (status == 200) || status == 503 && (busy < 1 || errorOf(t, raw)["code"] != "ocr_unavailable") {
			t.Errorf("max %d: the second key: %d %s, %v busy", tc.max, status, raw, busy)
		}
		wg.Wait()
		// The slots are free again.
		if status, raw := ask("one", calls("later")); status != 200 || !bytes.Contains(raw, []byte("later")) {
			t.Errorf("max %d: afterwards: %d %s", tc.max, status, raw)
		}
	}
}

// §7: the reader's only provider cannot show its attested key: nothing is sent.
func TestToolLoopScannedPageNotAttested(t *testing.T) {
	gw, tp := ocrGateway(t, loopOpts{}, nil)
	tp.rewrite = func(path string, status int, b []byte) (int, []byte) {
		if path == "/v1/e2ee/pubkey" && slices.Contains(previewsOf(tp), "unlimited-ocr") {
			return 500, []byte(`{}`)
		}
		return status, b
	}
	resp, raw := post(t, gw, endpoint.Chat.Path, fileBody("", filePart(endpoint.Chat.Path, "a.pdf", scanOf("x"))))
	if resp.StatusCode != 503 || errorOf(t, raw)["code"] != "ocr_unavailable" || len(tp.to(endpoint.Chat.Path)) != 0 {
		t.Errorf("%d %s", resp.StatusCode, raw)
	}
}

// Pages that were read are no failures in the access log.
func TestToolLoopScannedPDFLog(t *testing.T) {
	var logs bytes.Buffer
	var mu sync.Mutex
	logger := slog.New(slog.NewJSONHandler(&lockedWriter{w: &logs, mu: &mu}, nil))
	gw, _ := ocrGateway(t, loopOpts{wrap: func(h http.Handler) http.Handler { return openaiproxy.LogRequests(logger, h) }}, nil)
	post(t, gw, endpoint.Chat.Path, fileBody("", filePart(endpoint.Chat.Path, "a.pdf", scanOf(calls("x")))))
	gw.Close()
	mu.Lock()
	defer mu.Unlock()
	if !strings.Contains(logs.String(), `"tool_request_ids"`) || strings.Contains(logs.String(), "tool_call_failures") {
		t.Errorf("log %s", &logs)
	}
}

// E9a, E4: a scanned page that went out sealed keeps the request out of the
// clear, though the PDF itself was read from the cache; also when the page was
// refused as busy, and trying it again found no provider to send it to.
func TestToolLoopNoPlaintextAfterAScannedPage(t *testing.T) {
	for page, sent := range map[string]int{"mock-tool-error-503-x": 1, "mock-tool-error-429-x": 1} {
		gw, tp := ocrGateway(t, loopOpts{}, nil) // the clear fails the test
		body := fileBody("", filePart(endpoint.Chat.Path, "a.pdf", scanOf(page)+"\ntext"))
		if resp, raw := post(t, gw, endpoint.Chat.Path, body); resp.StatusCode != 200 {
			t.Fatalf("%d %s", resp.StatusCode, raw)
		}
		rewrite := notSealableAfterPrecheck()
		var pages atomic.Int32
		before := len(tp.to(endpoint.Chat.Path))
		tp.rewrite = func(path string, status int, b []byte) (int, []byte) {
			if asked := previewsOf(tp); path == previewPath && asked[len(asked)-1] == "unlimited-ocr" {
				if pages.Add(1) > 1 {
					return 200, []byte(`{"object":"routing.preview","service_type":"chat","providers":[]}`)
				}
				return status, b
			}
			return rewrite(path, status, b)
		}
		resp, raw := post(t, gw, endpoint.Chat.Path, body, "X-0G-Encrypted-Transit", "preferred")
		if resp.StatusCode != 503 || errorOf(t, raw)["code"] != "no_encrypted_provider" || len(tp.to(runPath)) != 1 || len(tp.to(endpoint.Chat.Path))-before != sent {
			t.Errorf("%s: %d %s, %d pages sent", page, resp.StatusCode, raw, len(tp.to(endpoint.Chat.Path))-before)
		}
	}
}

// Two requests of one key that need the same page: both get the router's
// refusal of it, whichever of them asked.
func TestToolLoopScannedPageRefusedForBoth(t *testing.T) {
	gw, tp := ocrGateway(t, loopOpts{}, nil)
	body := fileBody("", filePart(endpoint.Chat.Path, "a.pdf", scanOf("mock-tool-error-429-rate_limit_exceeded")))
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, raw := post(t, gw, endpoint.Chat.Path, body)
			if resp.StatusCode != 429 || errorOf(t, raw)["code"] != "rate_limit_exceeded" {
				t.Errorf("%d %s", resp.StatusCode, raw)
			}
		}()
	}
	wg.Wait()
	pages := 0
	for _, asked := range previewsOf(tp) {
		if asked == "unlimited-ocr" {
			pages++
		}
	}
	if pages > 3 {
		t.Errorf("the page was asked for %d times", pages)
	}
}

// O16: a page that waits for a slot when the caller leaves, or the request's
// time ends, is not one the gateway had no slot for.
func TestToolLoopScannedPageWaitEnds(t *testing.T) {
	t.Cleanup(openaiproxy.SetOCRLimitForTest(1500 * time.Millisecond))
	count := func(outcome string) float64 {
		return scrape(t, `tool_loop_calls_total{outcome="`+outcome+`",round="0",tool="file-ocr"}`)
	}
	for _, leaves := range []bool{true, false} {
		gw, tp := ocrGateway(t, loopOpts{}, func(l *openaiproxy.ToolLoop) { l.MaxOCRInFlight = 1 })
		body := func(page string) string {
			return fileBody("", filePart(endpoint.Chat.Path, "a.pdf", scanOf(page)))
		}
		var wg sync.WaitGroup
		wg.Go(func() { post(t, gw, endpoint.Chat.Path, body("mock-slow")) })
		for deadline := time.Now().Add(time.Second); len(tp.to(endpoint.Chat.Path)) < 1 && time.Now().Before(deadline); {
			time.Sleep(5 * time.Millisecond)
		}
		busy, failed := count("busy"), count("failed")
		ctx, cancel := context.WithCancel(context.Background())
		restore := func() {}
		if leaves {
			time.AfterFunc(300*time.Millisecond, cancel)
		} else {
			restore = openaiproxy.SetLoopLimitsForTest(300*time.Millisecond, 300*time.Millisecond)
		}
		postCtx(t, ctx, gw, endpoint.Chat.Path, body("x"))
		for deadline := time.Now().Add(500 * time.Millisecond); count("failed") == failed && time.Now().Before(deadline); {
			time.Sleep(5 * time.Millisecond)
		}
		if b, f := count("busy")-busy, count("failed")-failed; b != 0 || f != 1 {
			t.Errorf("the caller leaves %v: %v busy, %v failed", leaves, b, f)
		}
		restore()
		cancel()
		wg.Wait()
	}
}

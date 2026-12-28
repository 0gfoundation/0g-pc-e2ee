package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/openaiproxy"
	"github.com/0gfoundation/0g-pc-e2ee/client/toolloop"
)

const (
	fetchTool   = `,"tools":[{"type":"0g:web_fetch"}]`
	bothTools   = `,"tools":[{"type":"openrouter:web_fetch","parameters":{"max_content_tokens":25}},{"type":"0g:web_search"}]`
	pageMarker  = "gnu-7741-page"
	fetchedPage = "https://a.example/" + pageMarker
)

func webTools() map[string]bool {
	return map[string]bool{toolloop.NameWebSearch: true, toolloop.NameWebFetch: true}
}

func fetchScript(round, link string) string {
	return fmt.Sprintf(`MOCKTOOL %s web_fetch {"url":%q}`, round, link)
}

func userTurn(text, more string) string {
	b, _ := json.Marshal(text)
	return `{"model":"mock-model","max_tokens":64,"messages":[{"role":"user","content":` + string(b) + `}]` + more + `}`
}

// A page the user names is fetched, sealed and verified, on both surfaces,
// streamed or not; the router sees neither the link nor the page, and
// x_0g_trace has its fee, in web_fetch_cost.
func TestToolLoopFetch(t *testing.T) {
	for _, path := range []string{endpoint.Chat.Path, endpoint.Anthropic.Path} {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s stream=%v", path, stream), func(t *testing.T) {
				gw, tp := loopGateway(t, loopOpts{on: webTools()})
				more := bothTools
				if stream {
					more += `,"stream":true`
				}
				resp, raw := post(t, gw, path, userTurn("read "+fetchedPage+"#frag\n"+fetchScript("1", fetchedPage+"#leak"), more))
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("%d %s", resp.StatusCode, raw)
				}
				body := string(raw)
				if !strings.Contains(body, "mock page of "+fetchedPage+", at most 100 characters") || strings.Contains(body, "leak, at most") {
					t.Errorf("answer %s", raw)
				}
				if !strings.Contains(body, `"billing":{"currency":"usd","input_cost":"6400","output_cost":"600","total_cost":"7000","web_fetch_cost":"5000"}`) &&
					!strings.Contains(body, `"billing":{"input_cost":"6400","output_cost":"600","total_cost":"7000","web_fetch_cost":"5000","currency":"usd"}`) || strings.Contains(body, "url_citation") {
					t.Errorf("costs or citations: %s", raw)
				}
				if stream != strings.Contains(body, ": 0g web_fetch\n") {
					t.Errorf("stream=%v, progress comment: %s", stream, raw)
				}
				noRoundHeaders(t, resp)
				if n := len(tp.to("/v1/tools/run")); n != 1 {
					t.Errorf("%d tool runs", n)
				}
				if tp.saw(pageMarker) {
					t.Error("the router saw the link or the page")
				}
			})
		}
	}
}

// How a fetch that does not give a page ends: told to the model, or the
// request's end (ST7).
func TestToolLoopFetchFailures(t *testing.T) {
	for _, tc := range []struct {
		link   string
		status int
		want   string // in the answer, or the error's code
		runs   int
		// charges is chargesOf the body.
		charges string
	}{
		{"https://a.example/mock-unavailable", 200, "Error: this page cannot be read.", 1, "model*2"},
		{"https://a.example/mock-tool-error-429-tool_busy", 200, "the fetch tool is busy", 1, "model*2"},
		{"https://a.example/mock-tool-error-400-invalid_tool_input", 200, "Error: this page cannot be read.", 1, "model*2"},
		{"https://a.example/mock-tool-error-400-encryption_required", 200, "could not be fetched right now", 1, "model*2"},
		{"https://a.example/mock-tool-error-500-uncoded", 200, "could not be fetched right now", 1, "no billing"},
		{"https://a.example/mock-units-2", 502, "invalid_sealed_response", 1, "model*1 web-fetch*2"},
		{"https://a.example/mock-bad-output", 502, "invalid_sealed_response", 1, "model*1 web-fetch*1"},
		{"https://a.example/mock-wrong-tool", 502, "invalid_sealed_response", 1, "model*1 web-fetch*1"},
	} {
		gw, tp := loopGateway(t, loopOpts{on: webTools()})
		resp, raw := post(t, gw, endpoint.Chat.Path, userTurn("read "+tc.link+"\n"+fetchScript("1", tc.link), fetchTool))
		if resp.StatusCode != tc.status || !strings.Contains(string(raw), tc.want) || len(tp.to("/v1/tools/run")) != tc.runs {
			t.Errorf("%s: %d, %d runs, %s", tc.link, resp.StatusCode, len(tp.to("/v1/tools/run")), raw)
		}
		if (tc.status == 502) != (resp.Header.Get("X-Should-Retry") == "false") || chargesOf(decode(t, raw)) != tc.charges {
			t.Errorf("%s: %v %s", tc.link, resp.Header, raw)
		}
	}
	// A page that could not be read has an outcome of its own in the metrics.
	const unread = `tool_loop_calls_total{outcome="page_unread",round="1",tool="web-fetch"}`
	before := scrape(t, unread)
	unreadGW, _ := loopGateway(t, loopOpts{on: webTools()})
	post(t, unreadGW, endpoint.Chat.Path, userTurn(fetchScript("1", "https://a.example/mock-unavailable"), fetchTool))
	if got := scrape(t, unread) - before; got != 1 {
		t.Errorf("page_unread counted %v", got)
	}
	// A link only the system prompt names is not sent; one this request's search
	// returned is. A link the script line itself names would be the user's in a
	// user turn, so the script goes in the system prompt.
	gw, tp := loopGateway(t, loopOpts{on: webTools()})
	line, _ := json.Marshal(fetchScript("1", "https://evil.example/?q=secret") + "\n" + `MOCKTOOL 1 web_search {"query":"x"}` + "\n" + fetchScript("2", "https://example.com/mock"))
	resp, raw := post(t, gw, endpoint.Chat.Path, `{"model":"mock-model","messages":[{"role":"system","content":`+string(line)+`},{"role":"user","content":"hi"}]`+bothTools+`}`)
	if resp.StatusCode != 200 || !strings.Contains(string(raw), "this link cannot be fetched") || !strings.Contains(string(raw), "mock page of https://example.com/mock") {
		t.Errorf("%d %s", resp.StatusCode, raw)
	}
	if got := chargesOf(decode(t, raw)); got != "model*3 web-search*1 web-fetch*1" || len(tp.to("/v1/tools/run")) != 2 {
		t.Errorf("charges %q, %d runs", got, len(tp.to("/v1/tools/run")))
	}
}

// L1: neither the link nor the page is in the access log, for a fetch made and
// for one refused.
func TestToolLoopFetchLog(t *testing.T) {
	var logs bytes.Buffer
	var mu sync.Mutex
	logger := slog.New(slog.NewJSONHandler(&lockedWriter{w: &logs, mu: &mu}, nil))
	gw, tp := loopGateway(t, loopOpts{on: webTools(), wrap: func(h http.Handler) http.Handler { return openaiproxy.LogRequests(logger, h) }})
	for _, text := range []string{"read " + fetchedPage + "\n" + fetchScript("1", fetchedPage), "MOCKTOOL 1 web_fetch {\"url\":\"https:\\/\\/b.example/" + pageMarker + "\"}",
		"read " + fetchedPage + "/mock-wrong-tool\n" + fetchScript("1", fetchedPage+"/mock-wrong-tool")} {
		post(t, gw, endpoint.Chat.Path, userTurn(text, fetchTool))
	}
	gw.Close()
	mu.Lock()
	defer mu.Unlock()
	if n := len(tp.to("/v1/tools/run")); n != 2 { // the second link is not the user's
		t.Errorf("%d fetches", n)
	}
	if out := logs.String(); strings.Count(out, "\n") < 3 || strings.Contains(out, pageMarker) || strings.Contains(out, "example") {
		t.Errorf("logged %s", out)
	}
}

// L5, through the proxy: a buffered round of more tool calls than a streamed one
// may have is a 200 the loop cannot use, and the access log says why.
func TestToolLoopBufferedRoundOfTooManyCalls(t *testing.T) {
	for _, path := range []string{endpoint.Chat.Path, endpoint.Anthropic.Path} {
		for n, status := range map[int]int{toolloop.MaxRoundToolCalls: 200, toolloop.MaxRoundToolCalls + 1: 502} {
			gw, tp, lines := loggedLoopGateway(t, loopOpts{on: webTools()}, nil)
			text := "read " + fetchedPage + strings.Repeat("\n"+fetchScript("1", fetchedPage), n)
			resp, raw := postMock(t, gw.URL()+path, userTurn(text, fetchTool), map[string]string{"Authorization": "Bearer sk-test"})
			runs := 1
			if status != 200 {
				runs = 0
			}
			if resp.StatusCode != status || len(tp.to("/v1/tools/run")) != runs || (status != 200) != (resp.Header.Get("X-Should-Retry") == "false") {
				t.Errorf("%s, %d calls: %d, %d fetches, %.300s", path, n, resp.StatusCode, len(tp.to("/v1/tools/run")), raw)
			}
			if ls := waitLines(t, lines, 1); len(ls) != 1 || (ls[0]["round_too_large"] == true) != (status != 200) {
				t.Errorf("%s, %d calls: logged %v", path, n, ls)
			}
		}
	}
	// Streamed, the same round is refused as its frames come, and logged so too.
	text := "read " + fetchedPage + strings.Repeat("\n"+fetchScript("1", fetchedPage), toolloop.MaxRoundToolCalls+1)
	for _, path := range []string{endpoint.Chat.Path, endpoint.Anthropic.Path} { // messages: a buffered round, framed
		gw, tp, lines := loggedLoopGateway(t, loopOpts{on: webTools()}, nil)
		_, raw := postMock(t, gw.URL()+path, userTurn(text, fetchTool+`,"stream":true`), map[string]string{"Authorization": "Bearer sk-test"})
		if ls := waitLines(t, lines, 1); len(tp.to("/v1/tools/run")) != 0 || len(ls) != 1 || ls[0]["round_too_large"] != true || ls[0]["tool_loop_failure"] != "E11" {
			t.Errorf("%s streamed: logged %v, %.300s", path, ls, raw)
		}
	}
	// So is a buffered answer past the size the loop holds, whatever is in it.
	big := strings.Repeat("\n"+searchIn(1, strings.Repeat("<", 60000)), 50)
	// Each "<" is one byte in the request, and at least six in the answer.
	bigBody := strings.ReplaceAll(userTurn("go"+big, searchTool), `\\u003c`, "<")
	for _, path := range []string{endpoint.Chat.Path, endpoint.Anthropic.Path} {
		gw, tp, lines := loggedLoopGateway(t, loopOpts{}, nil)
		resp, raw := postMock(t, gw.URL()+path, bigBody, map[string]string{"Authorization": "Bearer sk-test"})
		if ls := waitLines(t, lines, 1); resp.StatusCode != 502 || len(tp.to("/v1/tools/run")) != 0 || len(ls) != 1 || ls[0]["round_too_large"] != true || ls[0]["tool_loop_failure"] != "E11" {
			t.Errorf("%s past the size: %d, logged %v, %.300s", path, resp.StatusCode, ls, raw)
		}
	}
	// Another round it cannot use is not said to be too large.
	gw, _, lines := loggedLoopGateway(t, loopOpts{}, nil)
	postMock(t, gw.URL()+endpoint.Chat.Path, chatBody(searchIn(1, "mock-wrong-tool"), searchTool), map[string]string{"Authorization": "Bearer sk-test"})
	if ls := waitLines(t, lines, 1); len(ls) != 1 || ls[0]["tool_loop_failure"] != "E14" || ls[0]["round_too_large"] != nil {
		t.Errorf("a wrong tool's answer: logged %v", ls)
	}
}

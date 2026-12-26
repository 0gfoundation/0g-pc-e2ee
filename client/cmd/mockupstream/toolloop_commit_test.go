package main

import (
	"bufio"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/openaiproxy"
)

// timedPost posts body and reports how long the response's head took, and
// its body.
func timedPost(t *testing.T, gw string, path, body string) (*http.Response, time.Duration, []byte) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, gw+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer sk-test")
	start := time.Now()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	head := time.Since(start)
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp, head, raw
}

// stallFirst stalls the first response to path by d, after its status and the
// first half of its body.
func stallFirst(path string, d time.Duration) func(string) time.Duration {
	var once sync.Once
	return func(p string) time.Duration {
		out := time.Duration(0)
		if p == path {
			once.Do(func() { out = d })
		}
		return out
	}
}

// commentsBeforeData are the SSE comments that came before the first data line.
func commentsBeforeData(raw []byte) []string {
	var out []string
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	for sc.Scan() {
		l := sc.Text()
		if strings.HasPrefix(l, "data: ") || strings.HasPrefix(l, "event: ") {
			break
		}
		if c, ok := strings.CutPrefix(l, ": "); ok {
			out = append(out, c)
		}
	}
	return out
}

// E1, D8, F6: a streaming messages caller is committed as round 1 is sent,
// not when it is answered: a slow round 1 has the 200 and its head at once,
// and pings while the caller waits for it.
func TestToolLoopMessagesCommitsAtRoundOneSend(t *testing.T) {
	defer openaiproxy.SetPingIntervalForTest(50 * time.Millisecond)()
	const stall = 4 * time.Second
	gw, tp := loopGateway(t, loopOpts{})
	tp.stall = stallFirst(endpoint.Anthropic.Path, stall)
	resp, head, raw := timedPost(t, gw.URL, endpoint.Anthropic.Path, anthropicBody(searchIn(1, "q"), searchTool+`,"stream":true`))
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "text/event-stream" || resp.Header.Get("X-Should-Retry") != "false" {
		t.Fatalf("%d %v %s", resp.StatusCode, resp.Header, raw)
	}
	if head >= stall/2 {
		t.Errorf("the head came after %v: round 1 was answered %v after it was sent", head, stall)
	}
	pings := 0
	for _, c := range commentsBeforeData(raw) {
		if c == "ping" {
			pings++
		}
	}
	// 4 s at a 50 ms interval: many; 5 leaves room for a loaded machine.
	if pings < 5 {
		t.Errorf("%d pings before round 1's answer: %s", pings, raw)
	}
	if _, events, _ := readSSE(t, raw); len(events) == 0 || events[len(events)-1] != "message_stop" {
		t.Errorf("events %v", events)
	}
}

// E1, E10: on messages a round 1 that fails is an error frame in a 200, the
// call listed, not a status code: the stream was committed as it was sent.
func TestToolLoopMessagesRoundOneFailureIsAnErrorFrame(t *testing.T) {
	routerErr := []byte(`{"error":{"message":"context too long","type":"invalid_request_error","code":"context_length_exceeded"}}`)
	for _, tc := range []struct {
		name    string
		rewrite func() (int, []byte)
		code    string
	}{
		{"4xx", func() (int, []byte) { return 400, routerErr }, "context_length_exceeded"},
		{"bare 502", func() (int, []byte) { return 502, []byte("<html>bad gateway</html>") }, ""},
	} {
		gw, tp := loopGateway(t, loopOpts{})
		tp.rewrite = func(path string, status int, body []byte) (int, []byte) {
			if path == endpoint.Anthropic.Path {
				return tc.rewrite()
			}
			return status, body
		}
		resp, raw := post(t, gw, endpoint.Anthropic.Path, anthropicBody(searchIn(1, "q"), searchTool+`,"stream":true`))
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "text/event-stream" || resp.Header.Get("X-Should-Retry") != "false" {
			t.Fatalf("%s: %d %v %s", tc.name, resp.StatusCode, resp.Header, raw)
		}
		_, events, data := readSSE(t, raw)
		if len(events) != 1 || events[0] != "error" {
			t.Fatalf("%s: events %v in %s", tc.name, events, raw)
		}
		m := decode(t, []byte(data[0]))
		e, _ := m["error"].(map[string]any)
		code, _ := e["code"].(string)
		if m["type"] != "error" || e == nil || code != tc.code || toolsOf(m) != "model/1" {
			t.Errorf("%s: error frame %s", tc.name, data[0])
		}
	}
}

// E1, F6: a streaming chat caller is committed at round 1's first frame, its
// head flushed then even when the frame has nothing for the caller (a tool
// call's fragment), and with no ping at commit: before then nothing is sent.
func TestToolLoopChatCommitsAtRoundOneFirstFrame(t *testing.T) {
	// No ping falls due within the test: what reaches the caller early is
	// the commit's own.
	defer openaiproxy.SetPingIntervalForTest(time.Minute)()
	const stall = 4 * time.Second
	gw, tp := loopGateway(t, loopOpts{})
	// A rewrite that changes nothing: the round is then answered in two
	// halves (tap.stall), its first frames before the stall.
	tp.rewrite = func(_ string, status int, body []byte) (int, []byte) { return status, body }
	tp.stall = stallFirst(endpoint.Chat.Path, stall)
	// MOCKNOROLE: round 1's frames are the tool call's fragments alone,
	// nothing the caller is sent.
	resp, head, raw := timedPost(t, gw.URL, endpoint.Chat.Path, chatBody(searchIn(1, "q")+"\n"+noRoleMarker, searchTool+`,"stream":true`))
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "text/event-stream" || resp.Header.Get("X-Should-Retry") != "false" {
		t.Fatalf("%d %v %s", resp.StatusCode, resp.Header, raw)
	}
	if head >= stall/2 {
		t.Errorf("the head came after %v: not flushed at round 1's first frame", head)
	}
	comments, _, data := readSSE(t, raw)
	if containsStr(comments, "ping") {
		t.Errorf("a ping on chat's commit: %q", comments)
	}
	if !strings.HasPrefix(string(raw), ": 0g web_search\n\n") {
		t.Errorf("the stream does not start with the search's progress: %.80q", raw)
	}
	if len(data) == 0 || data[len(data)-1] != "[DONE]" {
		t.Errorf("data %q", data)
	}
}

// P2a: each write to the caller gets the write timeout anew, so a healthy
// stream that goes on writing for longer than the timeout is not cut.
func TestToolLoopWriteTimeoutIsPerWrite(t *testing.T) {
	defer openaiproxy.SetWriteTimeoutForTest(300 * time.Millisecond)()
	defer openaiproxy.SetPingIntervalForTest(30 * time.Millisecond)()
	defer openaiproxy.SetToolCallLimitForTest(1200 * time.Millisecond)()
	for _, tc := range []struct{ path, body, last string }{
		{endpoint.Chat.Path, chatBody(searchIn(1, "mock-slow"), searchTool+`,"stream":true`), "[DONE]"},
		{endpoint.Anthropic.Path, anthropicBody(searchIn(1, "mock-slow"), searchTool+`,"stream":true`), `"message_stop"`},
	} {
		gw, _ := loopGateway(t, loopOpts{})
		resp, raw := post(t, gw, tc.path, tc.body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d %s", tc.path, resp.StatusCode, raw)
		}
		comments, _, data := readSSE(t, raw)
		pings := 0
		for _, c := range comments {
			if c == "ping" {
				pings++
			}
		}
		if len(data) == 0 || !strings.Contains(data[len(data)-1], tc.last) || pings < 5 {
			t.Errorf("%s: cut after %d pings: %s", tc.path, pings, raw)
		}
	}
}

// A buffered loop answer is JSON, and says so.
func TestToolLoopBufferedAnswerIsJSON(t *testing.T) {
	gw, _ := loopGateway(t, loopOpts{})
	for _, tc := range []struct{ path, body string }{
		{endpoint.Chat.Path, chatBody(searchIn(1, "q"), searchTool)},
		{endpoint.Anthropic.Path, anthropicBody(searchIn(1, "q"), searchTool)},
	} {
		resp, raw := post(t, gw, tc.path, tc.body)
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/json" {
			t.Errorf("%s: %d %q %s", tc.path, resp.StatusCode, resp.Header.Get("Content-Type"), raw)
		}
		if toolsOf(decode(t, raw)) != "model/1 web-search/1 model/2" {
			t.Errorf("%s: %s", tc.path, raw)
		}
	}
}

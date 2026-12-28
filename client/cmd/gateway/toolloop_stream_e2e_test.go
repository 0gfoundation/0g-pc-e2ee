package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/metrics"
	"github.com/0gfoundation/0g-pc-e2ee/client/openaiproxy"
	"github.com/0gfoundation/0g-pc-e2ee/client/route"
	"github.com/0gfoundation/0g-pc-e2ee/client/sig"
	"github.com/0gfoundation/0g-pc-e2ee/client/toolloop"
)

// gatewayMetric is the value of the metric whose name and labels end in
// series, 0 when it has none yet.
func gatewayMetric(t *testing.T, series string) float64 {
	t.Helper()
	rec := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	for _, line := range strings.Split(rec.Body.String(), "\n") {
		if name, value, ok := strings.Cut(line, " "); ok && strings.HasSuffix(name, series) {
			v, _ := strconv.ParseFloat(value, 64)
			return v
		}
	}
	return 0
}

// loopHandler is newHandler over the fixture with the tool loop on, every
// precondition met (TestHandlerRunsTheToolLoop), as a server.
func loopHandler(t *testing.T) string {
	t.Helper()
	hs := httptest.NewServer(loopGatewayHandler(t))
	t.Cleanup(hs.Close)
	return hs.URL
}

// loopGatewayHandler is newHandler over the fixture with the tool loop on, as
// loopHandler serves it.
func loopGatewayHandler(t *testing.T) http.Handler {
	t.Helper()
	up := startMockUpstream(t)
	verifying := func(ep endpoint.Endpoint) *core.Client {
		return core.NewWithResolver(route.New(up), core.WithEndpoint(ep),
			core.WithResponseVerification(route.NewSignatureFetcher(http.DefaultClient), sig.Recover))
	}
	clients := map[string]*core.Client{endpoint.Chat.Path: verifying(endpoint.Chat), endpoint.Anthropic.Path: verifying(endpoint.Anthropic)}
	on := sealModels{tools: map[string]bool{endpoint.WebSearch.Tool: true}}
	loop, why := toolLoopFor(on, true, true, true, map[string]*core.Client{endpoint.WebSearch.Tool: verifying(endpoint.WebSearch)},
		toolLoopLimits{requests: 2}, fileCacheConfig{})
	if loop == nil || why != "" {
		t.Fatalf("loop %+v %q", loop, why)
	}
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	return newHandler(clients, mustURL(t, up), testOrigins(), "", "", noInFlightCap, nil, nil, nil, logger, withToolLoop(loop))
}

// 4.1 and P2a through the gateway's own handler chain (newHandler: the
// credential gate, the access log, the surfaces' writers): a streamed loop
// request is answered as SSE to its [DONE], x_0g_trace in its last chunk;
// and a caller that stops reading has each write bounded, so the loop ends
// as for a caller gone (E17) and its slot is given back.
func TestHandlerStreamsTheToolLoop(t *testing.T) {
	srv := loopHandler(t)
	in, _ := json.Marshal(map[string]string{"query": "q"})
	user, _ := json.Marshal("MOCKTOOL 1 web_search " + string(in))
	req, _ := http.NewRequest(http.MethodPost, srv+endpoint.Chat.Path, strings.NewReader(
		`{"model":"mock-model","stream":true,"messages":[{"role":"user","content":`+string(user)+`}],"tools":[{"type":"0g:web_search"}]}`))
	req.Header.Set("Authorization", "Bearer sk-user-key")
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	var data []string
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	for sc.Scan() {
		if d, ok := strings.CutPrefix(sc.Text(), "data: "); ok {
			data = append(data, d)
		}
	}
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/event-stream" || len(data) < 2 || data[len(data)-1] != "[DONE]" ||
		!strings.Contains(data[len(data)-2], `"web_search_cost":"20000"`) || !strings.Contains(string(raw), ": 0g web_search") {
		t.Fatalf("%d %v %s", resp.StatusCode, resp.Header, raw)
	}

	// P2a: a caller that sends its request and reads nothing.
	defer openaiproxy.SetWriteTimeoutForTest(time.Second)()
	e17 := `tool_loop_results_total{failure="E17",format="chat",result="client_gone",round="1",stream="true"}`
	before := gatewayMetric(t, e17)
	conn, err := net.Dial("tcp", strings.TrimPrefix(srv, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.(*net.TCPConn).SetReadBuffer(4 << 10)
	big, _ := json.Marshal(fmt.Sprintf("MOCKBIGTEXT %d\nMOCKTOOL 9 web_search %s", toolloop.MaxRoundBytes, in))
	body := `{"model":"mock-model","stream":true,"messages":[{"role":"user","content":` + string(big) + `}],"tools":[{"type":"0g:web_search"}]}`
	fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: gateway\r\nAuthorization: Bearer sk-user-key\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		endpoint.Chat.Path, len(body), body)
	deadline := time.Now().Add(30 * time.Second)
	for gatewayMetric(t, e17)-before != 1 {
		if time.Now().After(deadline) {
			t.Fatal("a caller that reads nothing was not let go")
		}
		time.Sleep(20 * time.Millisecond)
	}
	for gatewayMetric(t, "zg_gateway_tool_loop_inflight") != 0 {
		if time.Now().After(deadline) {
			t.Fatal("the loop's request is still in flight")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

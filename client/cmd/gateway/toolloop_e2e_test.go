package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/route"
	"github.com/0gfoundation/0g-pc-e2ee/client/sig"
)

// startMockUpstream builds cmd/mockupstream and runs it on a free port: the
// router, its previews and signatures, and every sealed provider (the model
// and Web Search). It is stopped when the test ends.
func startMockUpstream(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("builds and runs cmd/mockupstream")
	}
	bin := filepath.Join(t.TempDir(), "mockupstream")
	build := exec.Command("go", "build", "-o", bin, "../mockupstream")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build ../mockupstream: %v\n%s", err, out)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	cmd := exec.Command(bin, "-listen", addr, "-ttft", "1ms", "-chunk-interval", "0", "-chunks", "3")
	for _, kv := range os.Environ() {
		if k, _, _ := strings.Cut(kv, "="); !strings.HasPrefix(k, "MOCK_") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-exited
	})
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); {
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			return "http://" + addr
		}
		select {
		case <-exited:
			t.Fatalf("mockupstream exited:\n%s", out.String())
		case <-time.After(20 * time.Millisecond):
		}
	}
	t.Fatalf("mockupstream did not listen:\n%s", out.String())
	return ""
}

// The production path, short of main's quote check (K19: the fixture has no
// quote, so main's own loop is always 501): toolLoopFor with every
// precondition met and verifying tool clients, mounted by newHandler with
// its access log. A loop request that completes has x_0g_trace; one that
// fails (a 200 of another tool) is the loop's 502, the gateway's X-Request-ID
// kept, and its log line lists the calls by id.
func TestHandlerRunsTheToolLoop(t *testing.T) {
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
	var logs bytes.Buffer
	var mu sync.Mutex
	logger := slog.New(slog.NewJSONHandler(lockedWriter{w: &logs, mu: &mu}, nil))
	gw := newHandler(clients, mustURL(t, up), testOrigins(), "", "", noInFlightCap, nil, nil, nil, logger, withToolLoop(loop))
	hs := httptest.NewServer(gw)
	t.Cleanup(hs.Close)
	srv := hs.URL

	post := func(query string) (*http.Response, map[string]any) {
		in, _ := json.Marshal(map[string]string{"query": query})
		user, _ := json.Marshal("MOCKTOOL 1 web_search " + string(in))
		req, _ := http.NewRequest(http.MethodPost, srv+endpoint.Chat.Path, strings.NewReader(
			`{"model":"mock-model","messages":[{"role":"user","content":`+string(user)+`}],"tools":[{"type":"0g:web_search"}]}`))
		req.Header.Set("Authorization", "Bearer sk-user-key")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Request-ID", "caller-1")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatalf("%d %s", resp.StatusCode, b)
		}
		return resp, m
	}
	total := func(m map[string]any) any {
		trace, _ := m["x_0g_trace"].(map[string]any)
		billing, _ := trace["billing"].(map[string]any)
		return billing["total_cost"]
	}

	resp, m := post("q")
	if resp.StatusCode != http.StatusOK || total(m) != "22000" {
		t.Errorf("completed: %d %v", resp.StatusCode, m)
	}
	resp, m = post("mock-wrong-tool")
	e, _ := m["error"].(map[string]any)
	if resp.StatusCode != http.StatusBadGateway || e["code"] != "invalid_sealed_response" || total(m) != "21000" ||
		resp.Header.Get("X-Should-Retry") != "false" {
		t.Errorf("failed: %d %v", resp.StatusCode, m)
	}
	// The fixture sends no X-Request-ID of the router's (the loop's tests add
	// one: TestToolLoopErrorKeepsTheGatewaysRequestID); the gateway's stays.
	if ids := resp.Header.Values("X-Request-Id"); len(ids) != 1 || ids[0] != "caller-1" {
		t.Errorf("failed: X-Request-Id %q, want the gateway's", ids)
	}
	mu.Lock()
	lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
	mu.Unlock()
	var last map[string]any
	_ = json.Unmarshal([]byte(lines[len(lines)-1]), &last)
	if ids, _ := last["tool_request_ids"].([]any); last["status"] != 502.0 || len(ids) != 2 {
		t.Errorf("failed: log line %v", last)
	}
}

// The same path with every tool on: a PDF is parsed and a page fetched, by the
// clients toolLoopFor was given, on both surfaces; and the PDF sent again is
// taken from the cache it was given.
func TestHandlerRunsEveryTool(t *testing.T) {
	up := startMockUpstream(t)
	verifying := func(ep endpoint.Endpoint) *core.Client {
		return core.NewWithResolver(route.New(up), core.WithEndpoint(ep),
			core.WithResponseVerification(route.NewSignatureFetcher(http.DefaultClient), sig.Recover))
	}
	tools := map[string]*core.Client{}
	on := sealModels{tools: map[string]bool{}}
	for _, ep := range []endpoint.Endpoint{endpoint.WebSearch, endpoint.WebFetch, endpoint.FileParse} {
		tools[ep.Tool], on.tools[ep.Tool] = verifying(ep), true
	}
	loop, why := toolLoopFor(on, true, true, true, tools, toolLoopLimits{requests: 2, pdfs: 1}, fileCacheConfig{ttl: time.Hour, bytes: 1 << 20})
	if loop == nil || why != "" {
		t.Fatalf("loop %+v %q", loop, why)
	}
	clients := map[string]*core.Client{endpoint.Chat.Path: verifying(endpoint.Chat), endpoint.Anthropic.Path: verifying(endpoint.Anthropic)}
	hs := httptest.NewServer(newHandler(clients, mustURL(t, up), testOrigins(), "", "", noInFlightCap, nil, nil, nil,
		slog.New(slog.DiscardHandler), withToolLoop(loop)))
	t.Cleanup(hs.Close)
	pdf := base64.StdEncoding.EncodeToString([]byte("%PDF-1.7\nMOCKTOOL 1 web_fetch {\"url\":\"https://a.example/x\"}"))
	wantParse := "1000"
	for _, path := range []string{endpoint.Chat.Path, endpoint.Anthropic.Path} {
		part := `{"type":"file","file":{"filename":"a.pdf","file_data":"` + pdf + `"}}`
		if path == endpoint.Anthropic.Path {
			part = `{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"` + pdf + `"}}`
		}
		req, _ := http.NewRequest(http.MethodPost, hs.URL+path, strings.NewReader(`{"model":"mock-model","max_tokens":64,"messages":[{"role":"user","content":[
			{"type":"text","text":"read https://a.example/x"},`+part+`]}],"tools":[{"type":"0g:web_fetch"}]}`))
		req.Header.Set("Authorization", "Bearer sk-user-key")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		var m struct {
			Trace struct {
				Billing map[string]string `json:"billing"`
			} `json:"x_0g_trace"`
		}
		_ = json.Unmarshal(b, &m)
		if got := m.Trace.Billing; resp.StatusCode != http.StatusOK || got["file_parse_cost"] != wantParse || got["web_fetch_cost"] == "" || !strings.Contains(string(b), "mock page of https://a.example/x") {
			t.Errorf("%s: %d, billing %q, %s", path, resp.StatusCode, got, b)
		}
		wantParse = "" // from the cache
	}
}

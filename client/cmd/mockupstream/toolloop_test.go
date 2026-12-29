package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/metrics"
	"github.com/0gfoundation/0g-pc-e2ee/client/openaiproxy"
	"github.com/0gfoundation/0g-pc-e2ee/client/route"
	"github.com/0gfoundation/0g-pc-e2ee/client/sig"
	"github.com/0gfoundation/0g-pc-e2ee/client/toolloop"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/proof"
)

// The gateway's tool loop end to end: the real client core sealing every round
// and tool call, the fixture opening them as an enclave would and answering as
// a scripted model (toolscript.go) and the web-search tool (tools.go), and
// every response's §8 signature verified. tap is the router's view.

// tapped is one request as the router saw it.
type tapped struct {
	method, path string
	header       http.Header
	body         string
	status       int
	resp         string
}

type tap struct {
	mu    sync.Mutex
	inner http.Handler
	reqs  []tapped
	// rewrite, when set, may change a response before the gateway gets it.
	rewrite func(path string, status int, body []byte) (int, []byte)
	// fail, when it returns true for a request, drops the connection without
	// an answer, after the request was read.
	fail func(path string, body []byte) bool
	// stall, when set, is how long a response to path waits after its status
	// and the first half of its body (0: not at all), or until the gateway
	// leaves.
	stall func(path string) time.Duration
}

func (t *tap) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	r.Body = io.NopCloser(bytes.NewReader(body))
	if t.fail != nil && t.fail(r.URL.Path, body) {
		t.mu.Lock()
		t.reqs = append(t.reqs, tapped{r.Method, r.URL.Path, r.Header.Clone(), string(body), 0, ""})
		t.mu.Unlock()
		if conn, _, err := http.NewResponseController(w).Hijack(); err == nil {
			_ = conn.Close()
		}
		return
	}
	if t.rewrite == nil && strings.HasSuffix(r.URL.Path, "/chat/completions") && bytes.Contains(body, []byte(`"stream":true`)) {
		// A stream is passed on as it comes, so a frame reaches the gateway
		// before the round ends.
		t.mu.Lock()
		t.reqs = append(t.reqs, tapped{r.Method, r.URL.Path, r.Header.Clone(), string(body), 200, "(stream)"})
		t.mu.Unlock()
		for _, k := range roundHeaders {
			w.Header().Set(k, "router-"+k)
		}
		t.inner.ServeHTTP(w, r)
		return
	}
	// Recorded as it arrives, so a test can see a call still in progress.
	t.mu.Lock()
	t.reqs = append(t.reqs, tapped{r.Method, r.URL.Path, r.Header.Clone(), string(body), 0, ""})
	i := len(t.reqs) - 1
	t.mu.Unlock()
	rec := httptest.NewRecorder()
	t.inner.ServeHTTP(rec, r)
	status, out := rec.Code, rec.Body.Bytes()
	if t.rewrite != nil {
		status, out = t.rewrite(r.URL.Path, status, out)
	}
	t.mu.Lock()
	t.reqs[i].status, t.reqs[i].resp = status, string(out)
	t.mu.Unlock()
	for k, v := range rec.Header() {
		w.Header()[k] = v
	}
	if r.URL.Path == "/v1/tools/run" {
		w.Header().Set("X-Request-ID", "router-tool-request")
		if status >= 400 {
			w.Header().Set("Retry-After", "3")
		}
	} else {
		// Headers the router passes on with one round's answer (noRoundHeaders).
		for _, k := range roundHeaders {
			w.Header().Set(k, "router-"+k)
		}
	}
	w.Header().Del("Content-Length")
	w.WriteHeader(status)
	if t.stall != nil && len(out) > 1 {
		if d := t.stall(r.URL.Path); d > 0 {
			_, _ = w.Write(out[:len(out)/2])
			w.(http.Flusher).Flush()
			select {
			case <-time.After(d):
			case <-r.Context().Done():
				return
			}
			out = out[len(out)/2:]
		}
	}
	_, _ = w.Write(out)
}

func (t *tap) all() []tapped {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]tapped(nil), t.reqs...)
}

func (t *tap) to(path string) []tapped {
	var out []tapped
	for _, r := range t.all() {
		if r.path == path {
			out = append(out, r)
		}
	}
	return out
}

// saw reports whether s crossed the router in either direction, headers
// included.
func (t *tap) saw(s string) bool {
	for _, r := range t.all() {
		var h bytes.Buffer
		_ = r.header.Write(&h)
		if strings.Contains(r.path+h.String()+r.body+r.resp, s) {
			return true
		}
	}
	return false
}

func verifying(up *httptest.Server, ep endpoint.Endpoint) *core.Client {
	return core.NewWithResolver(route.New(up.URL), core.WithEndpoint(ep),
		core.WithResponseVerification(route.NewSignatureFetcher(up.Client()), sig.Recover))
}

// roundHeaders are headers of one model round that the sealed path passes
// on; the mock sends ZG-Res-Key itself and the gateway originates X-Provider.
var roundHeaders = []string{"X-Request-ID", "X-RateLimit-Remaining-Requests", "X-0G-Params-Ignored"}

// noRoundHeaders fails unless resp, an answer of the loop, carries none of one
// round's provider headers (contract v2 §5.9, E6).
func noRoundHeaders(t *testing.T, resp *http.Response) {
	t.Helper()
	for _, k := range append([]string{"X-Provider", "ZG-Res-Key"}, roundHeaders...) {
		if v := resp.Header.Get(k); v != "" {
			t.Errorf("loop answer has %s: %q", k, v)
		}
	}
}

type loopOpts struct {
	cfg    config
	noLoop bool
	// on are the tools turned on (default web_search).
	on map[string]bool
	// unavailable is ToolLoop.Unavailable.
	unavailable string
	// cleartext, when set, is the cleartext path; otherwise taking it fails the
	// test.
	cleartext http.Handler
	// wrap, when set, wraps the gateway's handler.
	wrap func(http.Handler) http.Handler
	// ocr gives the loop a client for scanned pages (they are read with
	// file_ocr among on).
	ocr bool
	// maxPDFs is the limit of PDFs parsed at once (0: none).
	maxPDFs int
	// maxPDFsPerCaller is that limit for one caller (0: none).
	maxPDFsPerCaller int
	// cache, when set, changes the loop's settings before use.
	cache func(*openaiproxy.ToolLoop)
	// maxInFlight is the loop's limit (0: 4).
	maxInFlight int
	// maxPerCaller is the loop's limit for one caller (0: none).
	maxPerCaller int
	// inner, when set, is the fixture's handler behind the tap, in place of
	// s.handler().
	inner func(s *server) http.Handler
	// tool, when set, makes the web-search tool's client in place of
	// verifying's.
	tool func(up *httptest.Server) *core.Client
}

// loopGateway is the chat and messages surfaces, sealed, with the tool loop,
// over the fixture behind a tap.
func loopGateway(t *testing.T, o loopOpts) (*httptest.Server, *tap) {
	t.Helper()
	if o.cfg.Model == "" {
		o.cfg = testConfig()
	}
	s, err := newServer(o.cfg)
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	inner := s.handler()
	if o.inner != nil {
		inner = o.inner(s)
	}
	tp := &tap{inner: inner}
	up := httptest.NewServer(tp)
	t.Cleanup(up.Close)
	cleartext := o.cleartext
	if cleartext == nil {
		cleartext = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Error("a sealed request took the cleartext path")
			w.WriteHeader(http.StatusTeapot)
		})
	}
	if o.on == nil {
		o.on = map[string]bool{toolloop.NameWebSearch: true}
	}
	if o.maxInFlight == 0 {
		o.maxInFlight = 4
	}
	toolClient := verifying(up, endpoint.WebSearch)
	if o.tool != nil {
		toolClient = o.tool(up)
	}
	loop := &openaiproxy.ToolLoop{On: o.on, Tools: map[string]*core.Client{endpoint.WebSearch.Tool: toolClient,
		endpoint.WebFetch.Tool: verifying(up, endpoint.WebFetch), endpoint.FileParse.Tool: verifying(up, endpoint.FileParse)},
		FileCacheTTL: time.Hour, FileCacheBytes: 1 << 20, MaxPDFInFlight: o.maxPDFs, MaxPDFPerCaller: o.maxPDFsPerCaller,
		MaxInFlight: o.maxInFlight, MaxPerCaller: o.maxPerCaller, Unavailable: o.unavailable}
	if o.ocr {
		loop.Tools[toolloop.ToolFileOCR] = verifying(up, endpoint.Chat)
	}
	if o.cache != nil {
		o.cache(loop)
	}
	mux := http.NewServeMux()
	for _, ep := range []endpoint.Endpoint{endpoint.Chat, endpoint.Anthropic} {
		opts := []openaiproxy.Option{openaiproxy.WithSealedFilePartRefusal(), openaiproxy.WithCleartext(cleartext)}
		if !o.noLoop {
			opts = append(opts, openaiproxy.WithToolLoop(loop))
		}
		openaiproxy.Register(mux, ep, verifying(up, ep), opts...)
	}
	var h http.Handler = mux
	if o.wrap != nil {
		h = o.wrap(mux)
	}
	gw := httptest.NewServer(h)
	t.Cleanup(gw.Close)
	return gw, tp
}

func post(t *testing.T, gw *httptest.Server, path, body string, hdr ...string) (*http.Response, []byte) {
	t.Helper()
	return postCtx(t, context.Background(), gw, path, body, hdr...)
}

func postCtx(t *testing.T, ctx context.Context, gw *httptest.Server, path, body string, hdr ...string) (*http.Response, []byte) {
	t.Helper()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, gw.URL+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer sk-test")
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, nil
		}
		t.Fatalf("post: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp, raw
}

func decode(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("not a JSON object: %s", raw)
	}
	return m
}

func chatText(m map[string]any) string {
	choices, _ := m["choices"].([]any)
	if len(choices) == 0 {
		return ""
	}
	c, _ := choices[0].(map[string]any)
	msg, _ := c["message"].(map[string]any)
	s, _ := msg["content"].(string)
	return s
}

func anthropicText(m map[string]any) string {
	blocks, _ := m["content"].([]any)
	var sb strings.Builder
	for _, b := range blocks {
		bm, _ := b.(map[string]any)
		if s, ok := bm["text"].(string); ok {
			sb.WriteString(s)
		}
	}
	return sb.String()
}

// chargesOf is what a body's x_0g_trace says the request's calls cost, as how
// many model rounds, web searches, web fetches and PDF pages were charged
// ("model*2 web-search*1 web-fetch*1 file-parse*1"),
// which the fixture's fixed prices tell (mockTrace); "no billing" when the
// trace has none, "no trace" when there is no trace. Amounts that do not add
// up, or in another currency, are given as they are.
func chargesOf(body map[string]any) string {
	tr, ok := body["x_0g_trace"].(map[string]any)
	if !ok {
		return "no trace"
	}
	b, ok := tr["billing"].(map[string]any)
	if !ok {
		return "no billing"
	}
	amount := func(name string) int {
		s, _ := b[name].(string)
		n, _ := strconv.Atoi(s)
		return n
	}
	rounds, searches, fetches, pages := amount("output_cost")/mockRoundOutput, amount("web_search_cost")/mockSearchFee, amount("web_fetch_cost")/mockFetchFee, amount("file_parse_cost")/mockParseFee
	if b["currency"] != "usd" || amount("output_cost") != rounds*mockRoundOutput || amount("web_search_cost") != searches*mockSearchFee ||
		amount("web_fetch_cost") != fetches*mockFetchFee || amount("file_parse_cost") != pages*mockParseFee ||
		amount("input_cost") != rounds*mockRoundInput+searches*mockSearchFee+fetches*mockFetchFee+pages*mockParseFee || amount("total_cost") != amount("input_cost")+amount("output_cost") {
		return fmt.Sprint(b)
	}
	out := fmt.Sprintf("model*%d", rounds)
	if searches > 0 {
		out += fmt.Sprintf(" web-search*%d", searches)
	}
	if fetches > 0 {
		out += fmt.Sprintf(" web-fetch*%d", fetches)
	}
	if pages > 0 {
		out += fmt.Sprintf(" file-parse*%d", pages)
	}
	return out
}

// callIDs are the router request ids of the calls the router answered with a
// trace, in the order they reached it: a buffered round's or a search's, from
// what crossed the tap.
func callIDs(tp *tap) []string {
	var out []string
	for _, r := range tp.all() {
		var m struct {
			Trace struct {
				ID string `json:"request_id"`
			} `json:"x_0g_trace"`
		}
		if json.Unmarshal([]byte(r.resp), &m) == nil && m.Trace.ID != "" {
			out = append(out, m.Trace.ID)
		}
	}
	return out
}

// callOrder is the calls the router was sent, in order: "model" and
// "web-search".
func callOrder(tp *tap) string {
	var out []string
	for _, r := range tp.all() {
		switch r.path {
		case endpoint.Chat.Path, endpoint.Anthropic.Path:
			out = append(out, "model")
		case "/v1/tools/run":
			out = append(out, "web-search")
		}
	}
	return strings.Join(out, " ")
}

const queryMarker = "okapi-5521-query"

// searchIn is a MOCKTOOL line making the model search q in round n.
func searchIn(n int, q string) string {
	b, _ := json.Marshal(map[string]string{"query": q})
	return fmt.Sprintf("MOCKTOOL %d web_search %s", n, b)
}

func chatBody(user string, extra string) string {
	u, _ := json.Marshal(user)
	return `{"model":"mock-model","messages":[{"role":"user","content":` + string(u) + `}]` + extra + `}`
}

func anthropicBody(user string, extra string) string {
	u, _ := json.Marshal(user)
	return `{"model":"mock-model","max_tokens":64,"messages":[{"role":"user","content":[{"type":"text","text":` + string(u) + `}]}]` + extra + `}`
}

const searchTool = `,"tools":[{"type":"0g:web_search","max_uses":3}]`

// scrape is the value of the gateway metric whose name and labels end in
// series, 0 when it has none yet.
func scrape(t *testing.T, series string) float64 {
	t.Helper()
	rec := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	for _, line := range strings.Split(rec.Body.String(), "\n") {
		name, value, ok := strings.Cut(line, " ")
		if ok && strings.HasSuffix(name, series) {
			v, err := strconv.ParseFloat(value, 64)
			if err != nil {
				t.Fatalf("%s: %v", line, err)
			}
			return v
		}
	}
	return 0
}

// readSSE splits a stream into its comments, event names and data lines.
func readSSE(t *testing.T, raw []byte) (comments []string, events []string, data []string) {
	t.Helper()
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 1<<20), 8<<20)
	ev := ""
	for sc.Scan() {
		l := sc.Text()
		switch {
		case strings.HasPrefix(l, ": "):
			comments = append(comments, strings.TrimPrefix(l, ": "))
		case strings.HasPrefix(l, "event: "):
			ev = strings.TrimPrefix(l, "event: ")
		case strings.HasPrefix(l, "data: "):
			events = append(events, ev)
			data = append(data, strings.TrimPrefix(l, "data: "))
			ev = ""
		}
	}
	return comments, events, data
}

// A search, then the answer, in both formats: each step sealed, verified and
// its cost added up in x_0g_trace, which names the last round's request id and
// the rounds' provider; no per-call list; the answer cites the result
// (F13, F14); the router sees neither the query nor what came back; the
// answer carries no round's headers (E6).
func TestToolLoopSearchThenAnswer(t *testing.T) {
	for _, tc := range []struct {
		path string
		body string
		text func(map[string]any) string
	}{
		{endpoint.Chat.Path, chatBody(searchIn(1, queryMarker), searchTool), chatText},
		{endpoint.Anthropic.Path, anthropicBody(searchIn(1, queryMarker), searchTool), anthropicText},
	} {
		gw, tp := loopGateway(t, loopOpts{})
		resp, raw := post(t, gw, tc.path, tc.body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d %s", tc.path, resp.StatusCode, raw)
		}
		noRoundHeaders(t, resp)
		body := decode(t, raw)
		if got := chargesOf(body); got != "model*2 web-search*1" {
			t.Errorf("%s: x_0g_trace %q", tc.path, got)
		}
		if text := tc.text(body); !strings.Contains(text, "mock answer") || !strings.Contains(text, queryMarker) {
			t.Errorf("%s: answer %q does not show the search result", tc.path, text)
		}
		if got := callOrder(tp); got != "model web-search model" {
			t.Errorf("%s: calls %q", tc.path, got)
		}
		ids := callIDs(tp)
		// The provider is the one the round was pinned to, not the one the
		// router's trace names (mockTraceProvider).
		pinned := tp.to(tc.path)[0].header.Get("X-0G-Provider-Address")
		if pinned == "" || pinned == mockTraceProvider {
			t.Errorf("%s: pinned to %q", tc.path, pinned)
		}
		trace, _ := json.Marshal(body["x_0g_trace"])
		if want := `{"billing":{"currency":"usd","input_cost":"21400","output_cost":"600","total_cost":"22000","web_search_cost":"20000"},` +
			`"provider":"` + pinned + `","request_id":"` + ids[len(ids)-1] + `","request_ids":["` + strings.Join(ids, `","`) + `"]}`; len(ids) != 3 || string(trace) != want {
			t.Errorf("%s: trace\n%s\nwant\n%s", tc.path, trace, want)
		}
		if _, ok := body["x_0g_tools"]; ok {
			t.Errorf("%s: a list of the calls: %s", tc.path, raw)
		}
		cites := body["annotations"]
		if tc.path == endpoint.Chat.Path {
			cites = body["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)["annotations"]
		}
		if b, _ := json.Marshal(cites); !strings.Contains(string(b), `"url":"https://example.com/mock"`) {
			t.Errorf("%s: annotations %s", tc.path, b)
		}
		if tp.saw(queryMarker) {
			t.Errorf("%s: the router saw the query", tc.path)
		}
		if n := len(tp.to("/v1/tools/run")); n != 1 {
			t.Errorf("%s: %d tool runs", tc.path, n)
		}
		// Every round after the first is sent streamed or not as the caller
		// is answered (F8, F10): here, buffered.
		for _, r := range tp.to(tc.path) {
			if strings.Contains(r.body, `"stream":true`) {
				t.Errorf("%s: a buffered caller's round was streamed", tc.path)
			}
		}
	}
}

// 4.1: a streaming chat caller's rounds stream; the stream is committed at
// round 1's first frame with X-Should-Retry: false; tool-call fragments are
// held, the stream keeps round 1's id; then the citations, the usage (asked
// for) with x_0g_trace in the same chunk, and [DONE]. Pings and the progress comment carry no query.
func TestToolLoopStreamsChat(t *testing.T) {
	gw, tp := loopGateway(t, loopOpts{})
	resp, raw := post(t, gw, endpoint.Chat.Path, chatBody(searchIn(1, queryMarker), searchTool+`,"stream":true,"stream_options":{"include_usage":true}`))
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Should-Retry") != "false" {
		t.Fatalf("%d %v %s", resp.StatusCode, resp.Header, raw)
	}
	noRoundHeaders(t, resp)
	comments, _, data := readSSE(t, raw)
	for _, c := range comments {
		if strings.Contains(c, queryMarker) {
			t.Errorf("comment %q carries the query", c)
		}
	}
	if !containsStr(comments, "0g web_search") {
		t.Errorf("no progress comment: %q", comments)
	}
	if len(data) < 5 || data[len(data)-1] != "[DONE]" {
		t.Fatalf("data %q", data)
	}
	var ids []string
	var text strings.Builder
	sawAnnotations, sawUsage, sawTrace := -1, -1, -1
	for i, d := range data[:len(data)-1] {
		if strings.Contains(d, `"tool_calls"`) {
			t.Errorf("a loop tool call reached the caller: %s", d)
		}
		m := decode(t, []byte(d))
		ids = append(ids, fmt.Sprint(m["id"]))
		for _, c := range m["choices"].([]any) {
			delta := c.(map[string]any)["delta"].(map[string]any)
			if s, ok := delta["content"].(string); ok {
				text.WriteString(s)
			}
			if _, ok := delta["annotations"]; ok {
				sawAnnotations = i
			}
		}
		if _, ok := m["usage"]; ok {
			sawUsage = i
		}
		if _, ok := m["x_0g_trace"]; ok {
			if sawTrace >= 0 {
				t.Errorf("a second trace: %s", d)
			}
			sawTrace = i
			if got := chargesOf(m); got != "model*2 web-search*1" {
				t.Errorf("x_0g_trace %q", got)
			}
		}
	}
	for _, id := range ids {
		if id != ids[0] {
			t.Errorf("ids %v", ids)
			break
		}
	}
	if !strings.Contains(text.String(), "mock answer") {
		t.Errorf("text %q", text.String())
	}
	if !(sawAnnotations >= 0 && sawAnnotations < sawUsage && sawUsage == sawTrace && sawTrace == len(data)-2) {
		t.Errorf("order: annotations %d usage %d trace %d of %d", sawAnnotations, sawUsage, sawTrace, len(data))
	}
	for _, r := range tp.to(endpoint.Chat.Path) {
		if !strings.Contains(r.body, `"stream":true`) {
			t.Error("a streaming caller's round was not streamed")
		}
	}
	// Without include_usage the last chunk has the trace alone.
	_, raw = post(t, gw, endpoint.Chat.Path, chatBody(searchIn(1, "q"), searchTool+`,"stream":true`))
	m, done := lastFrame(t, raw)
	if choices, _ := m["choices"].([]any); !done || strings.Contains(string(raw), `"usage"`) || choices == nil || len(choices) != 0 ||
		chargesOf(m) != "model*2 web-search*1" {
		t.Errorf("no usage asked for: %s", raw)
	}
}

// F11: a streaming messages caller is committed as round 1 is sent, pinged,
// and gets the last round's message as SSE, x_0g_trace in its message_delta:
// no event of its own, which a strict client fails on.
func TestToolLoopStreamsMessages(t *testing.T) {
	gw, _ := loopGateway(t, loopOpts{})
	resp, raw := post(t, gw, endpoint.Anthropic.Path, anthropicBody(searchIn(1, queryMarker), searchTool+`,"stream":true`))
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Should-Retry") != "false" {
		t.Fatalf("%d %s", resp.StatusCode, raw)
	}
	comments, events, data := readSSE(t, raw)
	if len(comments) < 2 || comments[0] != "ping" || !containsStr(comments, "0g web_search") {
		t.Errorf("comments %q", comments)
	}
	want := "message_start content_block_start content_block_delta content_block_stop message_delta message_stop"
	if strings.Join(events, " ") != want {
		t.Errorf("events %v", events)
	}
	if got := chargesOf(decode(t, []byte(data[4]))); got != "model*2 web-search*1" {
		t.Errorf("x_0g_trace %q", got)
	}
	if !strings.Contains(data[4], `"annotations"`) {
		t.Errorf("message_delta %s", data[4])
	}
}

func containsStr(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// E16, K14: a tool's error answer (ST3, ST4), no provider (ST2), or no
// answer in time (ST8) goes to the model in a fixed sentence and the request
// goes on. A refusal costs nothing; one that may have been charged leaves the
// request's cost unknown, so its trace has no billing. The request completes, so it
// carries no X-Should-Retry (S2). Two providers of the tool, so a call that
// falls over (ST3) is told from one that does not (ST4, ST8).
func TestToolLoopToolErrorsGoToTheModel(t *testing.T) {
	defer openaiproxy.SetToolCallLimitForTest(2 * time.Second)()
	for _, tc := range []struct {
		query, result, tools string
		runs                 int
	}{
		// ST3: a 429, and a 5xx with the router's code, are tried on the
		// other provider (toolRowMayFallBack), and none is charged.
		{"mock-tool-error-429-tool_busy", "busy", "model*2", 2},
		{"mock-tool-error-400-invalid_tool_input", "could not be run", "model*2", 1},
		{"mock-tool-error-503-upstream_error", "could not be run", "model*2", 2},
		// ST4 (C6), and ST8: not tried on the other provider.
		{"mock-tool-error-500-uncoded", "could not be run", "no billing", 1},
		{"mock-tool-error-500-billing_error", "could not be run", "no billing", 1},
		{"mock-slow", "did not answer in time", "no billing", 1},
		{"no provider", "no provider of this tool", "model*2", 0},
	} {
		cfg := testConfig()
		cfg.Providers = 2
		gw, tp := loopGateway(t, loopOpts{cfg: cfg})
		if tc.runs == 0 {
			tp.rewrite = func(path string, status int, body []byte) (int, []byte) {
				if path == "/v1/routing/preview" && bytes.Contains(body, []byte(`"tool"`)) {
					var m map[string]any
					_ = json.Unmarshal(body, &m)
					m["providers"] = []any{}
					out, _ := json.Marshal(m)
					return status, out
				}
				return status, body
			}
		}
		resp, raw := post(t, gw, endpoint.Chat.Path, chatBody(searchIn(1, tc.query), searchTool))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d %s", tc.query, resp.StatusCode, raw)
		}
		body := decode(t, raw)
		if text := chatText(body); !strings.Contains(text, tc.result) || strings.Contains(text, "mock tool error") {
			t.Errorf("%s: answer %q", tc.query, text)
		}
		if got := chargesOf(body); got != tc.tools {
			t.Errorf("%s: x_0g_trace %q", tc.query, got)
		}
		if n := len(tp.to("/v1/tools/run")); n != tc.runs {
			t.Errorf("%s: %d tool runs, want %d", tc.query, n, tc.runs)
		}
		if v := resp.Header.Values("X-Should-Retry"); len(v) != 0 {
			t.Errorf("%s: a completed request says X-Should-Retry %q", tc.query, v)
		}
	}
}

// B4, L4: a request that completes logs each tool call that failed with its
// result going to the model: its state, the status it was answered with and
// its router request id, so an ST4 that may have been charged is traceable.
func TestToolLoopAccessLogOfAFailedToolCall(t *testing.T) {
	var buf bytes.Buffer
	var mu sync.Mutex
	logger := slog.New(slog.NewJSONHandler(&lockedWriter{w: &buf, mu: &mu}, nil))
	gw, tp := loopGateway(t, loopOpts{wrap: func(h http.Handler) http.Handler { return openaiproxy.LogRequests(logger, h) }})
	resp, raw := post(t, gw, endpoint.Chat.Path, chatBody(searchIn(1, "mock-tool-error-500-uncoded"), searchTool))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%d %s", resp.StatusCode, raw)
	}
	runs := tp.to("/v1/tools/run")
	if len(runs) != 1 {
		t.Fatalf("%d tool runs", len(runs))
	}
	mu.Lock()
	out := strings.TrimSpace(buf.String())
	mu.Unlock()
	line, _ := logLines(t, out)
	fails, _ := line["tool_call_failures"].([]any)
	if len(fails) != 1 {
		t.Fatalf("access line %s", out)
	}
	f, _ := fails[0].(map[string]any)
	if f["tool"] != "web-search" || f["round"] != 1.0 || f["state"] != "ST4" || f["status"] != 500.0 || f["request_id"] == nil || f["request_id"] == "" {
		t.Errorf("tool_call_failures %v", fails)
	}
	if line["tool_loop_failure"] != nil {
		t.Errorf("a completed request with tool_loop_failure %v", line["tool_loop_failure"])
	}
}

// E14, E15, L5a: a tool's 2xx that is another tool's, out of range, not
// shaped as web-search's, or too wide ends the request: 502
// invalid_sealed_response with the tool answer's X-Request-ID, listed, and
// X-Should-Retry: false.
func TestToolLoopUnusableToolAnswer(t *testing.T) {
	const repeatedMember = "repeated _e2ee member"
	for _, tc := range []struct{ query, code, refusal, charges string }{
		{"mock-wrong-tool", "E14", "wrong_tool", ""},
		{"mock-units-2", "E14", "invalid_output", "model*1 web-search*2"},
		{"mock-bad-output", "E15", "invalid_output", ""},
		// Refused before its trace is read: charged, how much is not known.
		{"mock-wide", "E15", "invalid_output", "no billing"},
		// F13: past a bound of a web-search output, by one.
		{"mock-results-6", "E14", "invalid_output", ""},
		{"mock-title-1001", "E14", "invalid_output", ""},
		{"mock-content-801", "E14", "invalid_output", ""},
		{"mock-url-2049", "E14", "invalid_output", ""},
		// An _e2ee that repeats a member: the protocol refuses it, before its
		// trace is read too.
		{repeatedMember, "E14", "unusable", "no billing"},
	} {
		before := scrape(t, `tool_response_refusals_total{reason="`+tc.refusal+`",tool="web-search"}`)
		failed := scrape(t, `tool_loop_results_total{failure="`+tc.code+`",format="chat",result="failed",round="1",stream="false"}`)
		charged := scrape(t, `tool_loop_failed_charged_total{charge="charged",failure="`+tc.code+`",format="chat",stream="false"}`)
		// Two providers of the tool: a 2xx it could not use is not tried on
		// the other (C3, C6; L5a's refusal too).
		cfg := testConfig()
		cfg.Providers = 2
		gw, tp := loopGateway(t, loopOpts{cfg: cfg})
		if tc.query == repeatedMember {
			tp.rewrite = func(path string, status int, b []byte) (int, []byte) {
				if path != "/v1/tools/run" {
					return status, b
				}
				out := bytes.Replace(b, []byte(`"_e2ee":{`), []byte(`"_e2ee":{"unbound_fields":[null],`), 1)
				if bytes.Equal(out, b) || bytes.Count(out, []byte(`"unbound_fields"`)) != 2 {
					t.Errorf("no member repeated in %s", b)
				}
				return status, out
			}
		}
		resp, raw := post(t, gw, endpoint.Chat.Path, chatBody(searchIn(1, tc.query), searchTool))
		if n := len(tp.to("/v1/tools/run")); n != 1 {
			t.Errorf("%s: %d tool runs, want 1", tc.query, n)
		}
		body := decode(t, raw)
		e, _ := body["error"].(map[string]any)
		if resp.StatusCode != http.StatusBadGateway || e["code"] != "invalid_sealed_response" || e["type"] != "api_error" {
			t.Errorf("%s: %d %s", tc.query, resp.StatusCode, raw)
		}
		// The tool answer's own X-Request-ID, and no other header of it.
		if resp.Header.Get("X-Should-Retry") != "false" || resp.Header.Get("X-Request-ID") != "router-tool-request" ||
			resp.Header.Get("Retry-After") != "" {
			t.Errorf("%s: headers %v", tc.query, resp.Header)
		}
		if _, ok := body["_0g"]; ok {
			t.Errorf("%s: a gateway error carries _0g", tc.query)
		}
		if tc.charges == "" {
			tc.charges = "model*1 web-search*1"
		}
		if got := chargesOf(body); got != tc.charges {
			t.Errorf("%s: x_0g_trace %q, want %q", tc.query, got, tc.charges)
		}
		if got := scrape(t, `tool_response_refusals_total{reason="`+tc.refusal+`",tool="web-search"}`) - before; got != 1 {
			t.Errorf("%s: refusal counted %v", tc.query, got)
		}
		if scrape(t, `tool_loop_results_total{failure="`+tc.code+`",format="chat",result="failed",round="1",stream="false"}`)-failed != 1 ||
			scrape(t, `tool_loop_failed_charged_total{charge="charged",failure="`+tc.code+`",format="chat",stream="false"}`)-charged != 1 {
			t.Errorf("%s: L7 not counted", tc.query)
		}
	}
}

// The requests refused before the loop runs (E8, E8a, E8i), and those it
// does not take (K6a, K7).
func TestToolLoopRefusals(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		o          loopOpts
		status     int
		code       string
		retry      string
		result     string
	}{
		{"K6 web_fetch", chatBody("hi", `,"tools":[{"type":"0g:web_search"},{"type":"0g:web_fetch"}]`), loopOpts{}, 501, "tools_not_enabled", "false", "rejected"},
		{"K6 openrouter web_fetch", chatBody("hi", `,"tools":[{"type":"openrouter:web_fetch"}]`), loopOpts{}, 501, "tools_not_enabled", "false", "rejected"},
		{"K6 datetime", chatBody("hi", `,"tools":[{"type":"0g:web_search"},{"type":"0g:datetime"}]`), loopOpts{}, 501, "tools_not_enabled", "false", "rejected"},
		{"K19 unavailable, datetime", chatBody("hi", datetimeTool), loopOpts{on: map[string]bool{toolloop.NameDatetime: true}, unavailable: "no -attest"}, 501, "tools_not_enabled", "false", "misconfigured"},
		{"K19 unavailable", chatBody("hi", searchTool), loopOpts{unavailable: "no -attest"}, 501, "tools_not_enabled", "false", "misconfigured"},
		{"K14b n", chatBody("hi", searchTool+`,"n":2`), loopOpts{}, 400, "invalid_n", "", "rejected"},
		{"K14b n stream", chatBody("hi", searchTool+`,"n":3,"stream":true`), loopOpts{}, 400, "invalid_n", "", "rejected"},
		{"E8a conflict", chatBody("hi", `,"tools":[{"type":"0g:web_search"},{"type":"function","function":{"name":"web_search"}}]`), loopOpts{}, 400, "tool_name_conflict", "", "rejected"},
	} {
		gw, tp := loopGateway(t, tc.o)
		streamLabel := strconv.FormatBool(strings.Contains(tc.body, `"stream":true`))
		before := scrape(t, `tool_loop_results_total{failure="`+map[int]string{501: "E8", 400: map[bool]string{true: "E8i", false: "E8a"}[tc.code == "invalid_n"]}[tc.status]+`",format="chat",result="`+tc.result+`",round="0",stream="`+streamLabel+`"}`)
		resp, raw := post(t, gw, endpoint.Chat.Path, tc.body)
		e, _ := decode(t, raw)["error"].(map[string]any)
		if resp.StatusCode != tc.status || e["code"] != tc.code || resp.Header.Get("X-Should-Retry") != tc.retry {
			t.Errorf("%s: %d %v %s", tc.name, resp.StatusCode, resp.Header, raw)
		}
		if n := len(tp.all()); n != 0 {
			t.Errorf("%s: %d router calls", tc.name, n)
		}
		if tc.code == "invalid_n" && (e["type"] != "invalid_request_error" || e["message"] != "n must be 1 when 0g tools are used") {
			t.Errorf("%s: %v", tc.name, e)
		}
		if got := scrape(t, `tool_loop_results_total{failure="`+map[int]string{501: "E8", 400: map[bool]string{true: "E8i", false: "E8a"}[tc.code == "invalid_n"]}[tc.status]+`",format="chat",result="`+tc.result+`",round="0",stream="`+streamLabel+`"}`) - before; got != 1 {
			t.Errorf("%s: counted %v", tc.name, got)
		}
	}
	// Only preferred is spared the 501s (TestToolLoopOnLeavesOtherRequestsAsOff):
	// required, or a header that cannot be read, is refused as none is.
	for _, transit := range []string{"required", "prefer"} {
		for _, o := range []loopOpts{{}, {unavailable: "no -attest"}} {
			gw, tp := loopGateway(t, o)
			tools := `,"tools":[{"type":"0g:web_fetch"}]`
			if o.unavailable != "" {
				tools = searchTool
			}
			resp, raw := post(t, gw, endpoint.Chat.Path, chatBody("hi", tools), "X-0G-Encrypted-Transit", transit)
			if e, _ := decode(t, raw)["error"].(map[string]any); resp.StatusCode != 501 || e["code"] != "tools_not_enabled" || len(tp.all()) != 0 {
				t.Errorf("%s, %q: %d %s", transit, o.unavailable, resp.StatusCode, raw)
			}
		}
	}
	// n: 1 runs the loop.
	gw, _ := loopGateway(t, loopOpts{})
	if resp, raw := post(t, gw, endpoint.Chat.Path, chatBody("hi", searchTool+`,"n":1`)); resp.StatusCode != 200 {
		t.Errorf("n 1: %d %s", resp.StatusCode, raw)
	}
	// K6a: no tool on, the request is sealed as sent, its 0g entry and all.
	gw, tp := loopGateway(t, loopOpts{noLoop: true})
	if resp, raw := post(t, gw, endpoint.Chat.Path, chatBody("hi", searchTool)); resp.StatusCode != 200 || strings.Contains(string(raw), "x_0g_trace") {
		t.Errorf("no loop: %d %s", resp.StatusCode, raw)
	}
	if n := len(tp.to("/v1/tools/run")); n != 0 {
		t.Errorf("no loop: %d tool runs", n)
	}
	// K7: a file part beside web_search is refused as without the loop, where
	// the loop cannot run too.
	gw, tp = loopGateway(t, loopOpts{unavailable: "no -attest"})
	file := `{"model":"mock-model","messages":[{"role":"user","content":[{"type":"file","file":{"filename":"a.pdf","file_data":"data:application/pdf;base64,AAAA"}}]}]` + searchTool + `}`
	resp, raw := post(t, gw, endpoint.Chat.Path, file)
	if e, _ := decode(t, raw)["error"].(map[string]any); resp.StatusCode != 400 || e["code"] != "sealed_request_file_part" || len(tp.all()) != 0 {
		t.Errorf("file part: %d %s", resp.StatusCode, raw)
	}
}

// S6, TestToolLoopPinsTheProviderIdentity (design v3 8.1): every round after
// the first goes to round 1's provider, address and provider_identity; a tool
// call carries no X-0G-Provider-Identity (the caller's or the model's) and no
// X-0G-Encrypted-Transit (its address is the one core pins to its own
// provider, not asserted here); and when the router no longer offers that provider, round 2 is not
// sent at all (E9).
func TestToolLoopPinsTheProviderIdentity(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change bool
	}{{"same upstream", false}, {"upstream changed", true}} {
		t.Run(tc.name, func(t *testing.T) {
			gw, tp := loopGateway(t, loopOpts{})
			var mu sync.Mutex
			n := 0
			tp.rewrite = func(path string, status int, body []byte) (int, []byte) {
				if path != "/v1/routing/preview" || !bytes.Contains(body, []byte("mock-model")) {
					return status, body
				}
				mu.Lock()
				n++
				id := "aliyun"
				if tc.change && n > 1 {
					id = "zhipu"
				}
				mu.Unlock()
				var m map[string]any
				_ = json.Unmarshal(body, &m)
				for _, p := range m["providers"].([]any) {
					p.(map[string]any)["provider_identity"] = id
				}
				out, _ := json.Marshal(m)
				return status, out
			}
			resp, raw := post(t, gw, endpoint.Chat.Path, chatBody(searchIn(1, "q"), searchTool),
				"X-0G-Provider-Identity", "caller-pin", "X-0G-Encrypted-Transit", "required")
			var previews []tapped
			for _, r := range tp.to("/v1/routing/preview") {
				if strings.Contains(r.body, "mock-model") {
					previews = append(previews, r)
				}
			}
			if len(previews) < 2 || previews[1].header.Get("X-0G-Provider-Identity") != "aliyun" ||
				!strings.EqualFold(previews[1].header.Get("X-0G-Provider-Address"), "0x1"+strings.Repeat("0", 38)+"1") {
				t.Fatalf("round 2 preview was not pinned to round 1's provider: %d previews", len(previews))
			}
			for _, r := range append(tp.to("/v1/tools/run"), toolPreviews(tp)...) {
				for k := range r.header {
					if strings.HasPrefix(strings.ToLower(k), "x-0g-provider-identity") || strings.EqualFold(k, "X-0G-Encrypted-Transit") {
						t.Errorf("a tool call carried %s", k)
					}
				}
				if r.header.Get("Authorization") != "Bearer sk-test" {
					t.Error("a tool call lost the caller's credential")
				}
			}
			if len(tp.to("/v1/tools/run")) != 1 {
				t.Fatal("no tool call was seen")
			}
			if chats := tp.to(endpoint.Chat.Path); !tc.change && (len(chats) < 2 || chats[1].header.Get("X-0G-Provider-Identity") != "aliyun") {
				t.Error("round 2 was not sent pinned to round 1's identity")
			}
			if !tc.change {
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("got %d %s", resp.StatusCode, raw)
				}
				if tr, _ := decode(t, raw)["x_0g_trace"].(map[string]any); tr["provider_identity"] != "aliyun" {
					t.Errorf("x_0g_trace %v, want the identity the rounds were pinned to", tr)
				}
				return
			}
			e, _ := decode(t, raw)["error"].(map[string]any)
			if resp.StatusCode != http.StatusServiceUnavailable || e["code"] != "pinned_provider_unavailable" || resp.Header.Get("X-Should-Retry") != "false" {
				t.Errorf("got %d %s", resp.StatusCode, raw)
			}
			if got := chargesOf(decode(t, raw)); got != "model*1 web-search*1" {
				t.Errorf("x_0g_trace %q", got)
			}
			if n := len(tp.to(endpoint.Chat.Path)); n != 1 {
				t.Errorf("%d model rounds sent", n)
			}
		})
	}
}

// S6: a router that names no provider_identity is asked for round 2 as it
// was for round 1: the caller's X-0G-Provider-Identity, which round 1's
// preview and request carried, is kept beside the pinned address.
func TestToolLoopPinWithoutIdentityKeepsTheCallers(t *testing.T) {
	gw, tp := loopGateway(t, loopOpts{})
	resp, raw := post(t, gw, endpoint.Chat.Path, chatBody(searchIn(1, "q"), searchTool),
		"X-0G-Provider-Identity", "caller-pin", "X-0G-Encrypted-Transit", "required")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%d %s", resp.StatusCode, raw)
	}
	var sent []tapped
	for _, r := range append(tp.to("/v1/routing/preview"), tp.to(endpoint.Chat.Path)...) {
		if strings.Contains(r.body, "mock-model") || r.path == endpoint.Chat.Path {
			sent = append(sent, r)
		}
	}
	if len(sent) != 4 {
		t.Fatalf("%d model previews and rounds, want 4", len(sent))
	}
	for i, r := range sent {
		if got := r.header.Values("X-0G-Provider-Identity"); len(got) != 1 || got[0] != "caller-pin" {
			t.Errorf("%s #%d: identity %q, want the caller's", r.path, i, got)
		}
	}
}

func toolPreviews(tp *tap) []tapped {
	var out []tapped
	for _, r := range tp.to("/v1/routing/preview") {
		if strings.Contains(r.body, `"tool"`) {
			out = append(out, r)
		}
	}
	return out
}

// §1.2 and §2.2 for model rounds: what each failure answers, its listing and
// X-Should-Retry, and that none is sent again.
func TestToolLoopModelRoundFailures(t *testing.T) {
	routerErr := []byte(`{"error":{"message":"context too long","type":"invalid_request_error","code":"context_length_exceeded"}}`)
	for _, tc := range []struct {
		name    string
		body    string
		round   int // the chat round that fails (1-based)
		rewrite func(body []byte) (int, []byte)
		drop    bool
		status  int
		code    string
		retry   string
		tools   string
	}{
		{"E10 round 1 4xx", chatBody(searchIn(1, "q"), searchTool), 1, func([]byte) (int, []byte) { return 400, routerErr }, false, 400, "context_length_exceeded", "", "no billing"},
		{"E10 SM3a html 502", chatBody(searchIn(1, "q"), searchTool), 1, func([]byte) (int, []byte) { return 502, []byte("<html>bad gateway</html>") }, false, 502, "", "false", "no billing"},
		{"E10 SM3a empty 500", chatBody(searchIn(1, "q"), searchTool), 1, func([]byte) (int, []byte) { return 500, nil }, false, 500, "", "false", "no billing"},
		{"E10 round 2", chatBody(searchIn(1, "q"), searchTool), 2, func([]byte) (int, []byte) { return 400, routerErr }, false, 400, "context_length_exceeded", "false", "model*1 web-search*1"},
		{"E11 SM7 unopenable", chatBody(searchIn(1, "q"), searchTool), 2, func([]byte) (int, []byte) { return 200, []byte(`{"object":"chat.completion"}`) }, false, 502, "invalid_sealed_response", "false", "no billing"},
		{"E12 SM6 dropped", chatBody(searchIn(1, "q"), searchTool), 2, nil, true, 502, "", "false", "no billing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Three providers: a round sent again would have where to go.
			cfg := testConfig()
			cfg.Providers = 3
			gw, tp := loopGateway(t, loopOpts{cfg: cfg})
			var mu sync.Mutex
			seen := 0
			hit := func(path string) bool {
				if path != endpoint.Chat.Path {
					return false
				}
				mu.Lock()
				defer mu.Unlock()
				seen++
				return seen == tc.round
			}
			if tc.drop {
				tp.fail = func(path string, _ []byte) bool { return hit(path) }
			} else {
				tp.rewrite = func(path string, status int, body []byte) (int, []byte) {
					if hit(path) {
						return tc.rewrite(body)
					}
					return status, body
				}
			}
			resp, raw := post(t, gw, endpoint.Chat.Path, tc.body)
			body := decode(t, raw)
			e, _ := body["error"].(map[string]any)
			code, _ := e["code"].(string)
			if resp.StatusCode != tc.status || code != tc.code || resp.Header.Get("X-Should-Retry") != tc.retry {
				t.Errorf("%d %q %v %s", resp.StatusCode, code, resp.Header, raw)
			}
			if got := chargesOf(body); got != tc.tools {
				t.Errorf("x_0g_trace %q, want %q", got, tc.tools)
			}
			// E11 names the round's answer by its X-Request-ID, and passes on
			// no other header of it.
			if tc.code == "invalid_sealed_response" && (resp.Header.Get("X-Request-ID") != "router-X-Request-ID" ||
				resp.Header.Get("X-RateLimit-Remaining-Requests") != "") {
				t.Errorf("E11 headers %v", resp.Header)
			}
			// E10, E6: the failing answer's passthrough headers, as the sealed
			// path passes them on.
			if strings.HasPrefix(tc.name, "E10") && (resp.Header.Get("X-Request-ID") != "router-X-Request-ID" ||
				resp.Header.Get("X-RateLimit-Remaining-Requests") != "router-X-RateLimit-Remaining-Requests") {
				t.Errorf("E10 headers %v", resp.Header)
			}
			if n := len(tp.to(endpoint.Chat.Path)); n != tc.round {
				t.Errorf("%d rounds sent, want %d: no round is sent again", n, tc.round)
			}
		})
	}
}

// A committed stream's failure is an error frame in the router's shape, with no
// x_0g_trace and no [DONE] (E2).
func TestToolLoopStreamErrorAfterCommit(t *testing.T) {
	for _, path := range []string{endpoint.Chat.Path, endpoint.Anthropic.Path} {
		gw, tp := loopGateway(t, loopOpts{})
		var mu sync.Mutex
		n := 0
		tp.rewrite = func(p string, status int, body []byte) (int, []byte) {
			if p == "/v1/tools/run" {
				mu.Lock()
				defer mu.Unlock()
				n++
			}
			return status, body
		}
		body := chatBody(searchIn(1, "mock-wrong-tool"), searchTool+`,"stream":true`)
		if path == endpoint.Anthropic.Path {
			body = anthropicBody(searchIn(1, "mock-wrong-tool"), searchTool+`,"stream":true`)
		}
		resp, raw := post(t, gw, path, body)
		if resp.StatusCode != 200 {
			t.Fatalf("%s: %d %s", path, resp.StatusCode, raw)
		}
		_, events, data := readSSE(t, raw)
		last := data[len(data)-1]
		m := decode(t, []byte(last))
		e, _ := m["error"].(map[string]any)
		if e["code"] != "invalid_sealed_response" || chargesOf(m) != "no trace" || strings.Contains(string(raw), "[DONE]") {
			t.Errorf("%s: last frame %s", path, last)
		}
		if path == endpoint.Anthropic.Path && (events[len(events)-1] != "error" || m["type"] != "error") {
			t.Errorf("messages error frame %v %s", events, last)
		}
		if _, ok := m["_0g"]; ok {
			t.Errorf("%s: the frame carries _0g", path)
		}
	}
}

// F0: after five rounds of searches the sixth is told to answer, and it is
// the answer, its calls dropped.
func TestToolLoopRoundLimit(t *testing.T) {
	gw, tp := loopGateway(t, loopOpts{})
	resp, raw := post(t, gw, endpoint.Chat.Path, chatBody(`MOCKTOOL * web_search {"query":"q"}`, `,"tools":[{"type":"0g:web_search","max_uses":5}]`))
	if resp.StatusCode != 200 {
		t.Fatalf("%d %s", resp.StatusCode, raw)
	}
	rounds := tp.to(endpoint.Chat.Path)
	if len(rounds) != 6 || !strings.Contains(rounds[5].body, "_e2ee") {
		t.Fatalf("%d rounds", len(rounds))
	}
	c0 := decode(t, raw)["choices"].([]any)[0].(map[string]any)
	msg := c0["message"].(map[string]any)
	if c0["finish_reason"] != "stop" || msg["content"] != "" || msg["tool_calls"] != nil {
		t.Errorf("final %v", c0)
	}
	if n := len(tp.to("/v1/tools/run")); n != 5 {
		t.Errorf("%d searches", n)
	}
}

// T1, T2, E13: the loop's own deadline ends the request with 504
// tool_loop_timeout, whatever call it fell in.
func TestToolLoopDeadline(t *testing.T) {
	defer openaiproxy.SetLoopLimitsForTest(300*time.Millisecond, 300*time.Millisecond)()
	gw, _ := loopGateway(t, loopOpts{})
	resp, raw := post(t, gw, endpoint.Chat.Path, chatBody(searchIn(1, "mock-slow"), searchTool))
	e, _ := decode(t, raw)["error"].(map[string]any)
	if resp.StatusCode != http.StatusGatewayTimeout || e["code"] != "tool_loop_timeout" || resp.Header.Get("X-Should-Retry") != "false" {
		t.Errorf("%d %v %s", resp.StatusCode, resp.Header, raw)
	}
	if got := chargesOf(decode(t, raw)); got != "no billing" {
		t.Errorf("x_0g_trace %q: the call cut short may have been charged", got)
	}
}

// E17, SM9/ST9: a caller that goes away gets nothing written, and is counted
// as client_gone.
func TestToolLoopCallerGone(t *testing.T) {
	var buf bytes.Buffer
	var mu sync.Mutex
	logger := slog.New(slog.NewJSONHandler(&lockedWriter{w: &buf, mu: &mu}, nil))
	gw, tp := loopGateway(t, loopOpts{wrap: func(h http.Handler) http.Handler { return openaiproxy.LogRequests(logger, h) }})
	before := scrape(t, `tool_loop_results_total{failure="E17",format="chat",result="client_gone",round="1",stream="false"}`)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		for len(tp.to("/v1/tools/run")) == 0 {
			time.Sleep(5 * time.Millisecond)
		}
		cancel()
	}()
	postCtx(t, ctx, gw, endpoint.Chat.Path, chatBody(searchIn(1, "mock-slow"), searchTool))
	deadline := time.Now().Add(5 * time.Second)
	for scrape(t, `tool_loop_results_total{failure="E17",format="chat",result="client_gone",round="1",stream="false"}`)-before != 1 {
		if time.Now().After(deadline) {
			t.Fatal("client_gone not counted")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// E17, L4: logged as 499, with the ids of the calls that may be charged.
	var line map[string]any
	for time.Now().Before(deadline) {
		mu.Lock()
		out := strings.TrimSpace(buf.String())
		mu.Unlock()
		if out != "" {
			line = decode(t, []byte(out))
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if ids, _ := line["tool_request_ids"].([]any); line["status"] != 499.0 || len(ids) != 1 || line["tool_calls_without_id"] != 1.0 {
		t.Errorf("log line %v", line)
	}
}

// P1, E8c: past the cap a request is shed with 503 tool_loop_busy and
// Retry-After. (E21, the slot free before the answer's end is written, is
// TestToolLoopSlotIsFreeBeforeTheEnd.)
func TestToolLoopSlots(t *testing.T) {
	gw, tp := loopGateway(t, loopOpts{maxInFlight: 1})
	done := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		defer close(done)
		postCtx(t, ctx, gw, endpoint.Chat.Path, chatBody(searchIn(1, "mock-slow"), searchTool))
	}()
	for len(tp.to("/v1/tools/run")) == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	resp, raw := post(t, gw, endpoint.Chat.Path, chatBody("hi", searchTool))
	e, _ := decode(t, raw)["error"].(map[string]any)
	if resp.StatusCode != 503 || e["code"] != "tool_loop_busy" || resp.Header.Get("Retry-After") == "" {
		t.Errorf("%d %s", resp.StatusCode, raw)
	}
	cancel()
	<-done
}

// P1, E8j: a caller at its own cap is refused with 429 tool_loop_caller_limit
// and Retry-After, while another caller is served; and served again once one
// of its requests has ended.
func TestToolLoopCallerSlots(t *testing.T) {
	gw, tp := loopGateway(t, loopOpts{maxInFlight: 4, maxPerCaller: 1})
	done := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		defer close(done)
		postCtx(t, ctx, gw, endpoint.Chat.Path, chatBody(searchIn(1, "mock-slow"), searchTool), "Authorization", "Bearer sk-a")
	}()
	for len(tp.to("/v1/tools/run")) == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	resp, raw := post(t, gw, endpoint.Chat.Path, chatBody("hi", searchTool), "Authorization", "Bearer sk-a")
	e, _ := decode(t, raw)["error"].(map[string]any)
	if resp.StatusCode != 429 || e["code"] != "tool_loop_caller_limit" || e["type"] != "rate_limit_error" || resp.Header.Get("Retry-After") == "" {
		t.Errorf("the caller at its cap: %d %s", resp.StatusCode, raw)
	}
	// The same key, its scheme written another way, is the same caller.
	if resp, raw := post(t, gw, endpoint.Chat.Path, chatBody("hi", searchTool), "Authorization", "bearer  sk-a"); resp.StatusCode != 429 {
		t.Errorf("the caller at its cap, by another spelling: %d %s", resp.StatusCode, raw)
	}
	if resp, raw := post(t, gw, endpoint.Chat.Path, chatBody("hi", searchTool), "Authorization", "Bearer sk-b"); resp.StatusCode != 200 {
		t.Errorf("another caller: %d %s", resp.StatusCode, raw)
	}
	cancel()
	<-done
	var last int
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		resp, _ := post(t, gw, endpoint.Chat.Path, chatBody("hi", searchTool), "Authorization", "Bearer sk-a")
		if last = resp.StatusCode; last == 200 {
			return
		}
	}
	t.Errorf("the caller's slot was not given back: %d", last)
}

// P1, P1a: a request the full gateway sheds (503) leaves its caller's own slot
// free: once there is room the caller is served, not told it is at its cap.
func TestToolLoopShedKeepsNoCallerSlot(t *testing.T) {
	gw, tp := loopGateway(t, loopOpts{maxInFlight: 1, maxPerCaller: 1})
	done := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		defer close(done)
		postCtx(t, ctx, gw, endpoint.Chat.Path, chatBody(searchIn(1, "mock-slow"), searchTool), "Authorization", "Bearer sk-a")
	}()
	for len(tp.to("/v1/tools/run")) == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	if resp, raw := post(t, gw, endpoint.Chat.Path, chatBody("hi", searchTool), "Authorization", "Bearer sk-b"); resp.StatusCode != 503 {
		t.Errorf("a full gateway: %d %s", resp.StatusCode, raw)
	}
	cancel()
	<-done
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		resp, raw := post(t, gw, endpoint.Chat.Path, chatBody("hi", searchTool), "Authorization", "Bearer sk-b")
		if resp.StatusCode == 200 {
			return
		}
		if resp.StatusCode != 503 || time.Now().After(deadline) {
			t.Fatalf("after a 503, with room again: %d %s", resp.StatusCode, raw)
		}
	}
}

// E21: the slot is given back when loop.Run returns, before the stream's end
// is written: a request waiting on that write does not hold it.
func TestToolLoopSlotIsFreeBeforeTheEnd(t *testing.T) {
	for _, tc := range []struct{ path, body, hold string }{
		{endpoint.Anthropic.Path, anthropicBody(searchIn(1, "q"), searchTool+`,"stream":true`), "message_start"},
		// A chat stream writes its body during Run: what is held is its end.
		{endpoint.Chat.Path, chatBody(searchIn(1, "q"), searchTool+`,"stream":true`), "x_0g_trace"},
	} {
		var held atomic.Bool
		release := make(chan struct{})
		wrap := func(h http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("X-Hold") != "" {
					w = &holdingWriter{ResponseWriter: w, hold: release, held: &held, on: []byte(tc.hold)}
				}
				h.ServeHTTP(w, r)
			})
		}
		gw, _ := loopGateway(t, loopOpts{maxInFlight: 1, wrap: wrap})
		done := make(chan struct{})
		go func() {
			defer close(done)
			post(t, gw, tc.path, tc.body, "X-Hold", "1")
		}()
		for !held.Load() {
			time.Sleep(5 * time.Millisecond)
		}
		resp, raw := post(t, gw, endpoint.Chat.Path, chatBody("hi", searchTool))
		close(release)
		<-done
		if resp.StatusCode != 200 {
			t.Errorf("%s: the slot was held while the answer was written: %d %s", tc.path, resp.StatusCode, raw)
		}
	}
}

// L7, B2: tool_loop_inflight goes down with the slot, not when the handler
// returns: a request whose answer is still being written holds no slot and
// is not counted, so with another request in its slot the gauge reads the
// limit, never above it.
func TestToolLoopInflightGaugeFollowsTheSlot(t *testing.T) {
	const gauge = "zg_gateway_tool_loop_inflight"
	var held atomic.Bool
	release := make(chan struct{})
	wrap := func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-Hold") != "" {
				w = &holdingWriter{ResponseWriter: w, hold: release, held: &held, on: []byte("message_start")}
			}
			h.ServeHTTP(w, r)
		})
	}
	gw, tp := loopGateway(t, loopOpts{maxInFlight: 1, wrap: wrap})
	base := scrape(t, gauge)
	done := make(chan struct{})
	go func() {
		defer close(done)
		post(t, gw, endpoint.Anthropic.Path, anthropicBody(searchIn(1, "q"), searchTool+`,"stream":true`), "X-Hold", "1")
	}()
	for !held.Load() {
		time.Sleep(5 * time.Millisecond)
	}
	if g := scrape(t, gauge) - base; g != 0 {
		t.Errorf("a request writing its answer, its slot given back: in flight %v, want 0", g)
	}
	ctx, cancel := context.WithCancel(context.Background())
	second := make(chan struct{})
	go func() {
		defer close(second)
		postCtx(t, ctx, gw, endpoint.Chat.Path, chatBody(searchIn(1, "mock-slow"), searchTool))
	}()
	for len(tp.to("/v1/tools/run")) < 2 {
		time.Sleep(5 * time.Millisecond)
	}
	if g := scrape(t, gauge) - base; g != 1 {
		t.Errorf("one request in the only slot, another writing its answer: in flight %v, want 1 (the limit)", g)
	}
	cancel()
	<-second
	close(release)
	<-done
	deadline := time.Now().Add(10 * time.Second)
	for scrape(t, gauge) != base {
		if time.Now().After(deadline) {
			t.Fatalf("in flight %v after both ended, want %v", scrape(t, gauge), base)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// holdingWriter blocks the write that contains on until hold is closed.
type holdingWriter struct {
	http.ResponseWriter
	hold chan struct{}
	held *atomic.Bool
	on   []byte
}

func (h *holdingWriter) Write(b []byte) (int, error) {
	if bytes.Contains(b, h.on) {
		h.held.Store(true)
		<-h.hold
	}
	return h.ResponseWriter.Write(b)
}

func (h *holdingWriter) Flush() { h.ResponseWriter.(http.Flusher).Flush() }

// E3, E4: with the caller's preferred, round 1 that can seal to nothing goes
// out in the clear (E3b); a round 1 whose candidates were all skipped for
// having no address does not (E9b); and a later round never does.
func TestToolLoopPlaintext(t *testing.T) {
	var cleared atomic.Int32
	cleartext := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cleared.Add(1)
		w.WriteHeader(http.StatusTeapot)
	})
	// E3b: the provider's key cannot be read.
	gw, tp := loopGateway(t, loopOpts{cleartext: cleartext})
	tp.rewrite = func(path string, status int, body []byte) (int, []byte) {
		if path == "/v1/e2ee/pubkey" {
			return 500, []byte(`{}`)
		}
		return status, body
	}
	before := scrape(t, `tool_loop_results_total{failure="E3b",format="chat",result="plaintext",round="1",stream="false"}`)
	resp, raw := post(t, gw, endpoint.Chat.Path, chatBody("hi", searchTool), "X-0G-Encrypted-Transit", "preferred")
	if resp.StatusCode != http.StatusTeapot || cleared.Load() != 1 {
		t.Errorf("E3b: %d %s", resp.StatusCode, raw)
	}
	if scrape(t, `tool_loop_results_total{failure="E3b",format="chat",result="plaintext",round="1",stream="false"}`)-before != 1 {
		t.Error("E3b not counted as plaintext")
	}
	// E9b: the preview's providers have no address.
	gw, tp = loopGateway(t, loopOpts{cleartext: cleartext})
	tp.rewrite = func(path string, status int, body []byte) (int, []byte) {
		if path == "/v1/routing/preview" {
			return status, bytes.ReplaceAll(body, []byte(`"address":"0x1`), []byte(`"x_address":"0x1`))
		}
		return status, body
	}
	resp, raw = post(t, gw, endpoint.Chat.Path, chatBody("hi", searchTool), "X-0G-Encrypted-Transit", "preferred")
	if e, _ := decode(t, raw)["error"].(map[string]any); resp.StatusCode != 503 || e["code"] != "no_available_provider" || cleared.Load() != 1 {
		t.Errorf("E9b: %d %s", resp.StatusCode, raw)
	}
	// E4: round 2 has no provider to be sealed to: not sent in the clear
	// either, though the caller permits it.
	gw, tp = loopGateway(t, loopOpts{cleartext: cleartext})
	tp.rewrite = func(path string, status int, body []byte) (int, []byte) {
		if path == "/v1/routing/preview" && bytes.Contains(body, []byte("mock-model")) && len(tp.to("/v1/tools/run")) > 0 {
			var m map[string]any
			_ = json.Unmarshal(body, &m)
			m["providers"] = []any{}
			out, _ := json.Marshal(m)
			return status, out
		}
		return status, body
	}
	resp, raw = post(t, gw, endpoint.Chat.Path, chatBody(searchIn(1, "q"), searchTool), "X-0G-Encrypted-Transit", "preferred")
	if e, _ := decode(t, raw)["error"].(map[string]any); resp.StatusCode != 503 || e["code"] != "pinned_provider_unavailable" ||
		cleared.Load() != 1 || len(tp.to(endpoint.Chat.Path)) != 1 {
		t.Errorf("E4: %d %s", resp.StatusCode, raw)
	}
}

// L1, L4, F17: the access log of a failed, charged request lists the router
// request ids of its calls, and never the query or what the tool sent.
func TestToolLoopAccessLog(t *testing.T) {
	var buf bytes.Buffer
	var mu sync.Mutex
	logger := slog.New(slog.NewJSONHandler(&lockedWriter{w: &buf, mu: &mu}, nil))
	gw, _ := loopGateway(t, loopOpts{wrap: func(h http.Handler) http.Handler { return openaiproxy.LogRequests(logger, h) }})
	post(t, gw, endpoint.Chat.Path, chatBody(searchIn(1, queryMarker+" mock-wrong-tool"), searchTool))
	post(t, gw, endpoint.Chat.Path, chatBody(searchIn(1, queryMarker), searchTool))
	mu.Lock()
	out := buf.String()
	mu.Unlock()
	if strings.Contains(out, queryMarker) {
		t.Errorf("the log carries the query: %s", out)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 2 {
		t.Fatalf("log %s", out)
	}
	first := decode(t, []byte(lines[0]))
	ids, _ := first["tool_request_ids"].([]any)
	if len(ids) != 2 || first["upstream_status"] != 200.0 || first["router_request_id"] == "" {
		t.Errorf("failed request's line: %s", lines[0])
	}
	if ids, _ := decode(t, []byte(lines[1]))["tool_request_ids"].([]any); len(ids) != 3 {
		t.Errorf("completed request's line: %s", lines[1])
	}
}

type lockedWriter struct {
	w  io.Writer
	mu *sync.Mutex
}

func (l *lockedWriter) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(b)
}

// L2, L7: a completed request and its calls are counted under fixed labels.
func TestToolLoopMetrics(t *testing.T) {
	completed := scrape(t, `tool_loop_results_total{failure="",format="messages",result="completed",round="2",stream="false"}`)
	calls := scrape(t, `tool_loop_calls_total{outcome="success",round="1",tool="web-search"}`)
	gw, _ := loopGateway(t, loopOpts{})
	if resp, raw := post(t, gw, endpoint.Anthropic.Path, anthropicBody(searchIn(1, "q"), searchTool)); resp.StatusCode != 200 {
		t.Fatalf("%d %s", resp.StatusCode, raw)
	}
	if scrape(t, `tool_loop_results_total{failure="",format="messages",result="completed",round="2",stream="false"}`)-completed != 1 {
		t.Error("completed not counted")
	}
	if scrape(t, `tool_loop_calls_total{outcome="success",round="1",tool="web-search"}`)-calls != 1 {
		t.Error("the call not counted")
	}
	if scrape(t, "tool_loop_inflight") != 0 {
		t.Error("inflight not back to 0")
	}
}

// completions sums main's completions counter over every label.
func completions(t *testing.T) float64 {
	t.Helper()
	rec := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	sum := 0.0
	for _, line := range strings.Split(rec.Body.String(), "\n") {
		name, value, ok := strings.Cut(line, " ")
		if ok && strings.HasPrefix(name, "zg_gateway_completions_total{") {
			v, _ := strconv.ParseFloat(value, 64)
			sum += v
		}
	}
	return sum
}

// 8.1: a loop request that ends well counts once in main's completions; one
// that fails, its core error in hand (E10 here), is not counted at all.
func TestToolLoopCompletionsMetric(t *testing.T) {
	gw, tp := loopGateway(t, loopOpts{})
	before := completions(t)
	if resp, raw := post(t, gw, endpoint.Chat.Path, chatBody(searchIn(1, "q"), searchTool)); resp.StatusCode != 200 {
		t.Fatalf("%d %s", resp.StatusCode, raw)
	}
	if got := completions(t) - before; got != 1 {
		t.Errorf("a completed loop request counted %v times", got)
	}
	tp.rewrite = func(path string, status int, body []byte) (int, []byte) {
		if path == endpoint.Chat.Path {
			return 400, []byte(`{"error":{"message":"context too long","type":"invalid_request_error","code":"context_length_exceeded"}}`)
		}
		return status, body
	}
	before = completions(t)
	if resp, _ := post(t, gw, endpoint.Chat.Path, chatBody(searchIn(1, "q"), searchTool)); resp.StatusCode != 400 {
		t.Fatalf("want the router's 400, got %d", resp.StatusCode)
	}
	if got := completions(t) - before; got != 0 {
		t.Errorf("a failed loop request counted %v times", got)
	}
}

// E4, for a later round that cannot be prepared for sealing while the router
// still offers round 1's provider (its key cannot be fetched): the caller's
// preferred does not send it in the clear; the request fails E9.
func TestToolLoopNoPlaintextAfterRound1(t *testing.T) {
	var cleared atomic.Int32
	cleartext := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cleared.Add(1)
		w.WriteHeader(http.StatusTeapot)
	})
	for _, stream := range []bool{false, true} {
		gw, tp := loopGateway(t, loopOpts{cleartext: cleartext})
		tp.rewrite = func(path string, status int, body []byte) (int, []byte) {
			if path == "/v1/routing/preview" && bytes.Contains(body, []byte("mock-model")) && len(tp.to("/v1/tools/run")) > 0 {
				var m map[string]any
				_ = json.Unmarshal(body, &m)
				for _, p := range m["providers"].([]any) {
					p.(map[string]any)["endpoint"] = "http://127.0.0.1:1"
				}
				out, _ := json.Marshal(m)
				return status, out
			}
			return status, body
		}
		extra := searchTool
		if stream {
			extra += `,"stream":true`
		}
		resp, raw := post(t, gw, endpoint.Anthropic.Path, anthropicBody(searchIn(1, "q"), extra), "X-0G-Encrypted-Transit", "preferred")
		if cleared.Load() != 0 || len(tp.to(endpoint.Anthropic.Path)) != 1 || !strings.Contains(string(raw), "pinned_provider_unavailable") {
			t.Errorf("stream=%v: %d %s; %d in the clear, %d rounds sealed", stream, resp.StatusCode, raw, cleared.Load(), len(tp.to(endpoint.Anthropic.Path)))
		}
	}
}

// E22: a loop request is not the auto retry's to send again, whatever it
// failed with: the record the auto retry reads says no body to retry on, even
// for a round's 400 the auto retry would take (context_length_exceeded).
func TestToolLoopIsNotAutoRetried(t *testing.T) {
	var mu sync.Mutex
	var recs []*openaiproxy.UpstreamError
	wrap := func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r, rec := openaiproxy.TrackUpstreamError(r)
			mu.Lock()
			recs = append(recs, rec)
			mu.Unlock()
			h.ServeHTTP(w, r)
		})
	}
	routerErr := []byte(`{"error":{"message":"context too long","type":"invalid_request_error","code":"context_length_exceeded"}}`)
	gw, tp := loopGateway(t, loopOpts{wrap: wrap})
	tp.rewrite = func(path string, status int, body []byte) (int, []byte) {
		if path == endpoint.Chat.Path {
			return 400, routerErr
		}
		return status, body
	}
	for _, body := range []string{chatBody("hi", searchTool), chatBody("hi", searchTool+`,"stream":true`)} {
		if resp, raw := post(t, gw, endpoint.Chat.Path, body); resp.StatusCode != 400 {
			t.Fatalf("%d %s", resp.StatusCode, raw)
		}
	}
	// Without the loop the same answer is the auto retry's to read.
	off, tpOff := loopGateway(t, loopOpts{wrap: wrap, noLoop: true})
	tpOff.rewrite = tp.rewrite
	post(t, off, endpoint.Chat.Path, chatBody("hi", searchTool))
	mu.Lock()
	defer mu.Unlock()
	if len(recs) != 3 {
		t.Fatalf("%d records", len(recs))
	}
	for i, rec := range recs[:2] {
		if b, ok := rec.Body(); !ok || b != "" {
			t.Errorf("loop request %d: the auto retry may retry it on %q (%v)", i, b, ok)
		}
	}
	if b, ok := recs[2].Body(); !ok || !strings.Contains(b, "context_length_exceeded") {
		t.Errorf("without the loop: %q %v", b, ok)
	}
}

// E1: a chat stream is committed at round 1's first frame even when that
// frame has nothing for the caller (no role, only a tool call's fragment):
// pinged and announced while the tools run, and a later failure is an error
// frame, not a status.
func TestToolLoopCommitsChatAtTheFirstFrame(t *testing.T) {
	gw, _ := loopGateway(t, loopOpts{})
	resp, raw := post(t, gw, endpoint.Chat.Path, chatBody(noRoleMarker+"\n"+searchIn(1, "mock-wrong-tool"), searchTool+`,"stream":true`))
	if resp.StatusCode != 200 || resp.Header.Get("X-Should-Retry") != "false" {
		t.Fatalf("%d %s", resp.StatusCode, raw)
	}
	comments, _, data := readSSE(t, raw)
	if !containsStr(comments, "0g web_search") {
		t.Errorf("no progress comment: %q", comments)
	}
	if len(data) == 0 || !strings.Contains(data[len(data)-1], "invalid_sealed_response") {
		t.Errorf("data %q", data)
	}
	// And a role-less stream that completes is answered as one that is not.
	resp, raw = post(t, gw, endpoint.Chat.Path, chatBody(noRoleMarker+"\n"+searchIn(1, "q"), searchTool+`,"stream":true`))
	if resp.StatusCode != 200 || !strings.Contains(string(raw), "mock answer") || !strings.HasSuffix(strings.TrimSpace(string(raw)), "[DONE]") {
		t.Errorf("%d %s", resp.StatusCode, raw)
	}
}

// S14: when one call ends the request, the round's others are cut short as
// siblings: not counted as failed calls of their own, not listed.
func TestToolLoopSiblingsOfAFailure(t *testing.T) {
	failed := scrape(t, `tool_loop_calls_total{outcome="failed",round="1",tool="web-search"}`)
	gw, tp := loopGateway(t, loopOpts{})
	// The failing call's answer is held until the slow one has reached the
	// router: were it to fail first, the slow one would never go out.
	tp.rewrite = func(path string, status int, body []byte) (int, []byte) {
		for deadline := time.Now().Add(10 * time.Second); path == "/v1/tools/run" && len(tp.to(path)) < 2 && time.Now().Before(deadline); {
			time.Sleep(5 * time.Millisecond)
		}
		return status, body
	}
	script := `MOCKTOOL 1 web_search {"query":"mock-slow"}` + "\n" + `MOCKTOOL 1 web_search {"query":"mock-wrong-tool"}`
	resp, raw := post(t, gw, endpoint.Chat.Path, chatBody(script, searchTool))
	if e, _ := decode(t, raw)["error"].(map[string]any); resp.StatusCode != 502 || e["code"] != "invalid_sealed_response" {
		t.Fatalf("%d %s", resp.StatusCode, raw)
	}
	if got := chargesOf(decode(t, raw)); got != "no billing" {
		t.Errorf("x_0g_trace %q", got)
	}
	if len(tp.to("/v1/tools/run")) != 2 {
		t.Errorf("%d tool runs", len(tp.to("/v1/tools/run")))
	}
	if got := scrape(t, `tool_loop_calls_total{outcome="failed",round="1",tool="web-search"}`) - failed; got != 1 {
		t.Errorf("%v failed calls counted, want the one that failed", got)
	}
}

// E3b, E18: a request handed to the clear is that path's: its abort (as
// httputil.ReverseProxy aborts a copy that fails) aborts the connection,
// counted as the plaintext it went to, not answered as the loop's E18.
func TestToolLoopPlaintextAbortIsNotTheLoops(t *testing.T) {
	cleartext := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("data: partial\n\n"))
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	})
	gw, tp := loopGateway(t, loopOpts{cleartext: cleartext})
	tp.rewrite = func(path string, status int, body []byte) (int, []byte) {
		if path == "/v1/e2ee/pubkey" {
			return 500, []byte(`{}`)
		}
		return status, body
	}
	e18 := `tool_loop_results_total{failure="E18",format="chat",result="failed",round="1",stream="false"}`
	e3b := `tool_loop_results_total{failure="E3b",format="chat",result="plaintext",round="1",stream="false"}`
	b18, b3 := scrape(t, e18), scrape(t, e3b)
	req, _ := http.NewRequest(http.MethodPost, gw.URL+endpoint.Chat.Path, strings.NewReader(chatBody("hi", searchTool)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer sk-test")
	req.Header.Set("X-0G-Encrypted-Transit", "preferred")
	if resp, err := http.DefaultClient.Do(req); err == nil {
		raw, rerr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if rerr == nil || bytes.Contains(raw, []byte("gateway_error")) {
			t.Errorf("the connection was answered, not aborted: %d %q", resp.StatusCode, raw)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for scrape(t, e3b)-b3 != 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if d18, d3 := scrape(t, e18)-b18, scrape(t, e3b)-b3; d18 != 0 || d3 != 1 {
		t.Errorf("E18 +%v E3b +%v, want +0 +1", d18, d3)
	}
}

// brokenWriter fails every write from the one that contains on: the
// caller's connection gone.
type brokenWriter struct {
	http.ResponseWriter
	on     []byte
	mu     sync.Mutex
	broken bool
	after  int
}

func (b *brokenWriter) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.broken || bytes.Contains(p, b.on) {
		b.broken = true
		b.after++
		return 0, errors.New("write: broken pipe")
	}
	return b.ResponseWriter.Write(p)
}

func (b *brokenWriter) Flush() { b.ResponseWriter.(http.Flusher).Flush() }

// E17: a completed stream whose last frames cannot be written (the caller's
// connection gone) is the caller gone, and nothing more is written to it.
func TestToolLoopTailWriteFailureIsClientGone(t *testing.T) {
	var bw *brokenWriter
	gw, _ := loopGateway(t, loopOpts{wrap: func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			bw = &brokenWriter{ResponseWriter: w, on: []byte("x_0g_trace")}
			h.ServeHTTP(bw, r)
		})
	}})
	e18 := `tool_loop_results_total{failure="E18",format="chat",result="failed",round="2",stream="true"}`
	e17 := `tool_loop_results_total{failure="E17",format="chat",result="client_gone",round="2",stream="true"}`
	b18, b17 := scrape(t, e18), scrape(t, e17)
	post(t, gw, endpoint.Chat.Path, chatBody(searchIn(1, "q"), searchTool+`,"stream":true`))
	if d18, d17 := scrape(t, e18)-b18, scrape(t, e17)-b17; d18 != 0 || d17 != 1 {
		t.Errorf("E18 +%v E17 +%v, want +0 +1", d18, d17)
	}
	bw.mu.Lock()
	defer bw.mu.Unlock()
	if bw.after != 1 {
		t.Errorf("%d writes after the failure, want only the failed one", bw.after)
	}
}

// F13: a web-search output at every bound (5 results; a title of 1000, a
// content of 800, a url of 2048 code points, of three bytes each) is used as
// it is: given to the model and cited, nothing cut.
func TestToolLoopSearchOutputAtItsBounds(t *testing.T) {
	gw, _ := loopGateway(t, loopOpts{})
	resp, raw := post(t, gw, endpoint.Chat.Path, chatBody(searchIn(1, "mock-results-5 mock-title-1000 mock-content-800 mock-url-2048"), searchTool))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%d %s", resp.StatusCode, raw)
	}
	body := decode(t, raw)
	if got := chargesOf(body); got != "model*2 web-search*1" {
		t.Errorf("x_0g_trace %q", got)
	}
	msg := body["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)
	cites, _ := msg["annotations"].([]any)
	if len(cites) != 5 {
		t.Fatalf("%d citations", len(cites))
	}
	c := cites[0].(map[string]any)["url_citation"].(map[string]any)
	if url, _ := c["url"].(string); url != "https://example.com/"+strings.Repeat("界", 2048-len("https://example.com/")) {
		t.Errorf("url %d bytes", len(url))
	}
	if title, _ := c["title"].(string); title != strings.Repeat("界", 1000) {
		t.Errorf("title %d bytes", len(title))
	}
	if content, _ := c["content"].(string); content != strings.Repeat("界", 800) {
		t.Errorf("content %d bytes", len(content))
	}
}

// T1, T2, E13: the loop's deadline running out while a model round waits for
// its answer is the request's time (504 tool_loop_timeout), not the round's
// own failure to answer (E12); the round, sent and unanswered, has no id
// and may have been charged, which the x_0g_trace says.
func TestToolLoopDeadlineInAModelRound(t *testing.T) {
	defer openaiproxy.SetLoopLimitsForTest(200*time.Millisecond, 200*time.Millisecond)()
	for _, tc := range []struct{ path, body string }{
		{endpoint.Chat.Path, chatBody("hi", searchTool)},
		{endpoint.Chat.Path, chatBody("hi", searchTool+`,"stream":true`)},
		{endpoint.Anthropic.Path, anthropicBody("hi", searchTool)},
	} {
		gw, tp := loopGateway(t, loopOpts{})
		tp.rewrite = func(path string, status int, body []byte) (int, []byte) {
			if path == tc.path {
				time.Sleep(600 * time.Millisecond)
			}
			return status, body
		}
		resp, raw := post(t, gw, tc.path, tc.body)
		body := decode(t, raw)
		e, _ := body["error"].(map[string]any)
		if resp.StatusCode != http.StatusGatewayTimeout || e["code"] != "tool_loop_timeout" || resp.Header.Get("X-Should-Retry") != "false" {
			t.Errorf("%s %s: %d %v %s", tc.path, tc.body, resp.StatusCode, resp.Header, raw)
		}
		if trace, _ := json.Marshal(body["x_0g_trace"]); string(trace) != `{"billing_unknown":true}` {
			t.Errorf("%s: %s", tc.path, raw)
		}
	}
}

// T2, ST8a: a tool call whose 60 s run out before it was sent (here, in its
// preview) did not answer in time, as one sent would have; it is not "no
// provider" (ST2), is counted failed, and goes to the model.
func TestToolLoopToolDeadlineBeforeSent(t *testing.T) {
	defer openaiproxy.SetToolCallLimitForTest(200 * time.Millisecond)()
	failed := scrape(t, `tool_loop_calls_total{outcome="failed",round="1",tool="web-search"}`)
	toolErr := scrape(t, `tool_loop_calls_total{outcome="tool_error",round="1",tool="web-search"}`)
	gw, tp := loopGateway(t, loopOpts{})
	tp.rewrite = func(path string, status int, body []byte) (int, []byte) {
		if path == "/v1/routing/preview" && bytes.Contains(body, []byte(`"service_type":"tool"`)) {
			time.Sleep(600 * time.Millisecond)
		}
		return status, body
	}
	resp, raw := post(t, gw, endpoint.Chat.Path, chatBody(searchIn(1, "q"), searchTool))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%d %s", resp.StatusCode, raw)
	}
	body := decode(t, raw)
	if text := chatText(body); !strings.Contains(text, "did not answer in time") {
		t.Errorf("answer %q", text)
	}
	if got := chargesOf(body); got != "model*2" {
		t.Errorf("x_0g_trace %q", got)
	}
	if n := len(tp.to("/v1/tools/run")); n != 0 {
		t.Errorf("%d tool runs", n)
	}
	if scrape(t, `tool_loop_calls_total{outcome="failed",round="1",tool="web-search"}`)-failed != 1 ||
		scrape(t, `tool_loop_calls_total{outcome="tool_error",round="1",tool="web-search"}`)-toolErr != 0 {
		t.Error("not counted as a failed call")
	}
}

// F6, F7: a committed stream with nothing to write is pinged every interval,
// on chat (committed at round 1's first frame) as on messages (as round 1 is
// sent), while a tool call runs.
func TestToolLoopPings(t *testing.T) {
	defer openaiproxy.SetPingIntervalForTest(20 * time.Millisecond)()
	defer openaiproxy.SetToolCallLimitForTest(time.Second)()
	for _, tc := range []struct{ path, body string }{
		{endpoint.Chat.Path, chatBody(searchIn(1, "mock-slow"), searchTool+`,"stream":true`)},
		{endpoint.Anthropic.Path, anthropicBody(searchIn(1, "mock-slow"), searchTool+`,"stream":true`)},
	} {
		gw, _ := loopGateway(t, loopOpts{})
		resp, raw := post(t, gw, tc.path, tc.body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d %s", tc.path, resp.StatusCode, raw)
		}
		comments, _, _ := readSSE(t, raw)
		pings := 0
		for _, c := range comments {
			if c == "ping" {
				pings++
			}
		}
		// 1 s of a tool call at a 20 ms interval: many, and at least 4.
		if pings < 4 {
			t.Errorf("%s: %d pings in %q", tc.path, pings, comments)
		}
	}
}

// panickingWriter panics on the first write that contains on, as a bug in
// writing the answer would.
type panickingWriter struct {
	http.ResponseWriter
	on       []byte
	panicked atomic.Bool
	// with is what it panics with ("writing the answer failed" when nil).
	with any
}

func (p *panickingWriter) Write(b []byte) (int, error) {
	if bytes.Contains(b, p.on) && p.panicked.CompareAndSwap(false, true) {
		if p.with != nil {
			panic(p.with)
		}
		panic("writing the answer failed")
	}
	return p.ResponseWriter.Write(b)
}

// E18, L4: a panic of serveLoop's own (here, writing a completed answer) is
// recovered there: 500 gateway_error, x_0g_trace and X-Should-Retry:
// false, counted as E18 in the round it was in, and logged with the ids of
// the calls that may have been charged.
func TestToolLoopRecoversItsOwnPanic(t *testing.T) {
	var buf bytes.Buffer
	var mu sync.Mutex
	logger := slog.New(slog.NewJSONHandler(&lockedWriter{w: &buf, mu: &mu}, nil))
	gw, _ := loopGateway(t, loopOpts{wrap: func(h http.Handler) http.Handler {
		return openaiproxy.LogRequests(logger, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h.ServeHTTP(&panickingWriter{ResponseWriter: w, on: []byte(`"x_0g_trace"`)}, r)
		}))
	}})
	series := `tool_loop_results_total{failure="E18",format="chat",result="failed",round="2",stream="false"}`
	before := scrape(t, series)
	resp, raw := post(t, gw, endpoint.Chat.Path, chatBody(searchIn(1, "q"), searchTool))
	body := decode(t, raw)
	e, _ := body["error"].(map[string]any)
	if resp.StatusCode != http.StatusInternalServerError || e["type"] != "gateway_error" || resp.Header.Get("X-Should-Retry") != "false" {
		t.Errorf("%d %v %s", resp.StatusCode, resp.Header, raw)
	}
	if got := chargesOf(body); got != "model*2 web-search*1" {
		t.Errorf("x_0g_trace %q", got)
	}
	if scrape(t, series)-before != 1 {
		t.Error("E18 not counted")
	}
	mu.Lock()
	out := strings.TrimSpace(buf.String())
	mu.Unlock()
	line, panicLine := logLines(t, out)
	if ids, _ := line["tool_request_ids"].([]any); len(ids) != 3 || line["status"] != 500.0 {
		t.Errorf("log line %s", out)
	}
	// B3: the panic is logged, its value and stack, on a line of its own.
	if panicLine["panic"] != "writing the answer failed" || !strings.Contains(fmt.Sprint(panicLine["stack"]), "serveLoop") ||
		panicLine["request_id"] != line["request_id"] {
		t.Errorf("panic line %v", panicLine)
	}
}

// logLines splits an access log of one request into its "request" line and
// its "tool loop panic" line (nil when there is none).
func logLines(t *testing.T, out string) (request, panicLine map[string]any) {
	t.Helper()
	for _, l := range strings.Split(out, "\n") {
		m := decode(t, []byte(l))
		switch m["msg"] {
		case "request":
			request = m
		case "tool loop panic":
			panicLine = m
		}
	}
	return request, panicLine
}

// writeThenPanic writes the first write that contains on, then panics, as a
// bug after a buffered answer went out would.
type writeThenPanic struct {
	http.ResponseWriter
	on       []byte
	panicked atomic.Bool
	with     any
}

func (p *writeThenPanic) Write(b []byte) (int, error) {
	n, err := p.ResponseWriter.Write(b)
	if bytes.Contains(b, p.on) && p.panicked.CompareAndSwap(false, true) {
		panic(p.with)
	}
	return n, err
}

func (p *writeThenPanic) Unwrap() http.ResponseWriter { return p.ResponseWriter }

// B3, E18: a panic after a buffered answer's 200 went out writes nothing
// more (an error body would be appended to the answer): the caller has the
// answer whole; the request is counted and logged as E18, with the panic and
// its stack.
func TestToolLoopPanicAfterTheBufferedAnswer(t *testing.T) {
	var buf bytes.Buffer
	var mu sync.Mutex
	logger := slog.New(slog.NewJSONHandler(&lockedWriter{w: &buf, mu: &mu}, nil))
	gw, _ := loopGateway(t, loopOpts{wrap: func(h http.Handler) http.Handler {
		return openaiproxy.LogRequests(logger, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h.ServeHTTP(&writeThenPanic{ResponseWriter: w, on: []byte(`"x_0g_trace"`), with: "after the answer"}, r)
		}))
	}})
	series := `tool_loop_results_total{failure="E18",format="chat",result="failed",round="2",stream="false"}`
	before := scrape(t, series)
	resp, raw := post(t, gw, endpoint.Chat.Path, chatBody(searchIn(1, "q"), searchTool))
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil || resp.StatusCode != http.StatusOK || body["error"] != nil ||
		chargesOf(body) != "model*2 web-search*1" {
		t.Fatalf("%d %s (%v)", resp.StatusCode, raw, err)
	}
	if scrape(t, series)-before != 1 {
		t.Error("E18 not counted")
	}
	mu.Lock()
	out := strings.TrimSpace(buf.String())
	mu.Unlock()
	line, panicLine := logLines(t, out)
	if line["tool_loop_failure"] != "E18" || line["status"] != 200.0 {
		t.Errorf("access line %v", line)
	}
	if panicLine["panic"] != "after the answer" || !strings.Contains(fmt.Sprint(panicLine["stack"]), "writeThenPanic") {
		t.Errorf("panic line %v", panicLine)
	}
}

// B3: a panic of http.ErrAbortHandler, wrapped or not, aborts the connection
// as net/http does: it is not the loop's E18, and no error is written.
func TestToolLoopAbortHandlerPanicIsNotE18(t *testing.T) {
	series := `tool_loop_results_total{failure="E18",format="chat",result="failed",round="2",stream="false"}`
	for _, with := range []any{http.ErrAbortHandler, fmt.Errorf("copy: %w", http.ErrAbortHandler)} {
		gw, _ := loopGateway(t, loopOpts{wrap: func(h http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				h.ServeHTTP(&panickingWriter{ResponseWriter: w, on: []byte(`"x_0g_trace"`), with: with}, r)
			})
		}})
		before := scrape(t, series)
		req, _ := http.NewRequest(http.MethodPost, gw.URL+endpoint.Chat.Path, strings.NewReader(chatBody(searchIn(1, "q"), searchTool)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer sk-test")
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			raw, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			t.Errorf("%v: answered %d %s, want the connection aborted", with, resp.StatusCode, raw)
		}
		if d := scrape(t, series) - before; d != 0 {
			t.Errorf("%v: E18 +%v, want +0", with, d)
		}
	}
}

// panickingFetcher panics as a response's signature is fetched: a bug in a
// tool call, on the tool call's own goroutine.
type panickingFetcher struct{}

func (panickingFetcher) FetchSignature(context.Context, core.Provider, string) (proof.ChatSignature, error) {
	panic("fetching the signature failed")
}

// B3, E18: a panic of a tool call, recovered by the loop on the call's own
// goroutine, is logged with its value and stack, as serveLoop's own is.
func TestToolLoopToolPanicIsLogged(t *testing.T) {
	var buf bytes.Buffer
	var mu sync.Mutex
	logger := slog.New(slog.NewJSONHandler(&lockedWriter{w: &buf, mu: &mu}, nil))
	gw, _ := loopGateway(t, loopOpts{
		wrap: func(h http.Handler) http.Handler { return openaiproxy.LogRequests(logger, h) },
		tool: func(up *httptest.Server) *core.Client {
			return core.NewWithResolver(route.New(up.URL), core.WithEndpoint(endpoint.WebSearch),
				core.WithResponseVerification(panickingFetcher{}, sig.Recover))
		},
	})
	resp, raw := post(t, gw, endpoint.Chat.Path, chatBody(searchIn(1, "q"), searchTool))
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("%d %s", resp.StatusCode, raw)
	}
	mu.Lock()
	out := strings.TrimSpace(buf.String())
	mu.Unlock()
	line, panicLine := logLines(t, out)
	if line["tool_loop_failure"] != "E18" || !strings.Contains(fmt.Sprint(panicLine["panic"]), "fetching the signature failed") ||
		!strings.Contains(fmt.Sprint(panicLine["stack"]), "panickingFetcher") {
		t.Errorf("access line %v\npanic line %v", line, panicLine)
	}
}

// L4: the access log names the call a failed request ended with, by its
// status (an unusable 2xx is a 200) and router request id; the ids of every
// listed call only when one may have been charged.
func TestToolLoopAccessLogOfAFailure(t *testing.T) {
	var buf bytes.Buffer
	var mu sync.Mutex
	logger := slog.New(slog.NewJSONHandler(&lockedWriter{w: &buf, mu: &mu}, nil))
	routerErr := []byte(`{"error":{"message":"context too long","type":"invalid_request_error","code":"context_length_exceeded"}}`)
	for _, tc := range []struct {
		name     string
		round    int
		rewrite  func() (int, []byte)
		upstream float64
		ids      int
	}{
		{"round 1 refused, nothing charged", 1, func() (int, []byte) { return 400, routerErr }, 400, 0},
		{"round 2 unusable 2xx", 2, func() (int, []byte) { return 200, []byte(`{"object":"chat.completion"}`) }, 200, 3},
	} {
		buf.Reset()
		gw, tp := loopGateway(t, loopOpts{wrap: func(h http.Handler) http.Handler { return openaiproxy.LogRequests(logger, h) }})
		var n atomic.Int32
		tp.rewrite = func(path string, status int, body []byte) (int, []byte) {
			if path == endpoint.Chat.Path && int(n.Add(1)) == tc.round {
				return tc.rewrite()
			}
			return status, body
		}
		post(t, gw, endpoint.Chat.Path, chatBody(searchIn(1, "q"), searchTool))
		mu.Lock()
		out := strings.TrimSpace(buf.String())
		mu.Unlock()
		line := decode(t, []byte(out))
		ids, _ := line["tool_request_ids"].([]any)
		if line["upstream_status"] != tc.upstream || len(ids) != tc.ids || line["router_request_id"] == nil {
			t.Errorf("%s: %s", tc.name, out)
		}
	}
}

// E3b, E9a: with the caller's preferred, a round 1 that sent nothing for a
// reason other than no provider it could seal to (here, the router's preview
// failing) is not sent in the clear; it is answered as the sealed path
// answers the same failure.
func TestToolLoopPreferredOnlyForNoEncryptedProvider(t *testing.T) {
	var cleared atomic.Int32
	cleartext := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cleared.Add(1)
		w.WriteHeader(http.StatusTeapot)
	})
	gw, tp := loopGateway(t, loopOpts{cleartext: cleartext})
	tp.rewrite = func(path string, status int, body []byte) (int, []byte) {
		if path == "/v1/routing/preview" {
			return 500, []byte(`{"error":{"message":"preview failed","type":"api_error"}}`)
		}
		return status, body
	}
	series := `tool_loop_results_total{failure="E9a",format="chat",result="failed",round="1",stream="false"}`
	before := scrape(t, series)
	resp, raw := post(t, gw, endpoint.Chat.Path, chatBody("hi", searchTool), "X-0G-Encrypted-Transit", "preferred")
	if cleared.Load() != 0 || resp.StatusCode < 500 || len(tp.to(endpoint.Chat.Path)) != 0 {
		t.Errorf("%d %s; %d in the clear", resp.StatusCode, raw, cleared.Load())
	}
	if scrape(t, series)-before != 1 {
		t.Error("E9a not counted")
	}
}

// L7, end to end: a failed request that may have been charged is counted
// maybe, its call of unknown cost as such; one that was charged is counted
// charged, each of its calls that may have cost by kind, the cost it was
// billed by currency, and a call whose trace has no billing as free, not
// unknown. A call not charged is not counted.
func TestToolLoopFailedRequestMetrics(t *testing.T) {
	routerErr := []byte(`{"error":{"message":"context too long","type":"invalid_request_error","code":"context_length_exceeded"}}`)
	series := map[string]string{
		"maybe":          `tool_loop_failed_charged_total{charge="maybe",failure="E10",format="chat",stream="false"}`,
		"charged":        `tool_loop_failed_charged_total{charge="charged",failure="E10",format="chat",stream="false"}`,
		"model maybe":    `tool_loop_failed_calls_total{charge="maybe",kind="model"}`,
		"model charged":  `tool_loop_failed_calls_total{charge="charged",kind="model"}`,
		"search charged": `tool_loop_failed_calls_total{charge="charged",kind="web-search"}`,
		"model usd":      `tool_loop_failed_cost_total{currency="usd",kind="model"}`,
		"model unknown":  `tool_loop_failed_cost_unknown_calls_total{kind="model"}`,
		"search unknown": `tool_loop_failed_cost_unknown_calls_total{kind="web-search"}`,
	}
	for _, tc := range []struct {
		name  string
		query string
		round int
		fail  func() (int, []byte)
		want  map[string]float64
	}{
		{"maybe: an empty 500 in round 1", "q", 1, func() (int, []byte) { return 500, nil },
			map[string]float64{"maybe": 1, "model maybe": 1, "model unknown": 1}},
		{"charged: round 2 refused after a free search", "mock-no-billing", 2, func() (int, []byte) { return 400, routerErr },
			map[string]float64{"charged": 1, "model charged": 1, "search charged": 1, "model usd": 1000}},
	} {
		before := map[string]float64{}
		for k, s := range series {
			before[k] = scrape(t, s)
		}
		gw, tp := loopGateway(t, loopOpts{})
		var n atomic.Int32
		tp.rewrite = func(path string, status int, body []byte) (int, []byte) {
			if path == endpoint.Chat.Path && int(n.Add(1)) == tc.round {
				return tc.fail()
			}
			return status, body
		}
		post(t, gw, endpoint.Chat.Path, chatBody(searchIn(1, tc.query), searchTool))
		for k, s := range series {
			if got := scrape(t, s) - before[k]; got != tc.want[k] {
				t.Errorf("%s: %s +%v, want +%v", tc.name, k, got, tc.want[k])
			}
		}
	}
}

// lastFrame is a stream's last data line, decoded, and whether it ended with
// [DONE].
func lastFrame(t *testing.T, raw []byte) (map[string]any, bool) {
	t.Helper()
	_, _, data := readSSE(t, raw)
	if len(data) == 0 {
		t.Fatalf("no data in %s", raw)
	}
	if data[len(data)-1] == "[DONE]" {
		return decode(t, []byte(data[len(data)-2])), true
	}
	return decode(t, []byte(data[len(data)-1])), false
}

// SM7, E11 (H1, W2): a streamed round that ends without its usage chunk, or
// with "usage": null in its place, may have been charged and cannot be
// accounted for: the committed stream ends with an invalid_sealed_response
// frame, the round listed, no [DONE].
func TestToolLoopStreamWithoutUsageChunk(t *testing.T) {
	for _, marker := range []string{noUsageMarker, nullUsageMarker} {
		gw, _ := loopGateway(t, loopOpts{})
		series := `tool_loop_results_total{failure="E11",format="chat",result="failed",round="1",stream="true"}`
		before := scrape(t, series)
		resp, raw := post(t, gw, endpoint.Chat.Path, chatBody(marker+"\n"+searchIn(9, "q"), searchTool+`,"stream":true`))
		if resp.StatusCode != 200 {
			t.Fatalf("%s: %d %s", marker, resp.StatusCode, raw)
		}
		m, done := lastFrame(t, raw)
		e, _ := m["error"].(map[string]any)
		if done || e["code"] != "invalid_sealed_response" || chargesOf(m) != "no trace" {
			t.Errorf("%s: last frame %v, [DONE] %v", marker, m, done)
		}
		if scrape(t, series)-before != 1 {
			t.Errorf("%s: E11 not counted", marker)
		}
	}
	// With its usage chunk, the same round answers.
	gw, _ := loopGateway(t, loopOpts{})
	_, raw := post(t, gw, endpoint.Chat.Path, chatBody(searchIn(9, "q"), searchTool+`,"stream":true`))
	if _, done := lastFrame(t, raw); !done {
		t.Errorf("with usage: %s", raw)
	}
}

// E6, E11, E14 through LogRequests (H2): an error naming the failing
// answer's X-Request-ID keeps the gateway's own beside it.
func TestToolLoopErrorKeepsTheGatewaysRequestID(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	for _, tc := range []struct {
		name, body string
		rewrite    func(path string, status int, body []byte) (int, []byte)
		router     string
	}{
		{"E14", chatBody(searchIn(1, "mock-wrong-tool"), searchTool), nil, "router-tool-request"},
		{"E11", chatBody(searchIn(9, "q"), searchTool), func(path string, status int, body []byte) (int, []byte) {
			if path == endpoint.Chat.Path {
				return 200, []byte(`{"object":"chat.completion"}`)
			}
			return status, body
		}, "router-X-Request-ID"},
	} {
		gw, tp := loopGateway(t, loopOpts{wrap: func(h http.Handler) http.Handler { return openaiproxy.LogRequests(logger, h) }})
		tp.rewrite = tc.rewrite
		resp, raw := post(t, gw, endpoint.Chat.Path, tc.body, "X-Request-ID", "caller-correlation-1")
		if resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("%s: %d %s", tc.name, resp.StatusCode, raw)
		}
		if got := resp.Header.Values("X-Request-Id"); len(got) != 2 || got[0] != "caller-correlation-1" || got[1] != tc.router {
			t.Errorf("%s: X-Request-Id %q, want the gateway's and the router's", tc.name, got)
		}
	}
}

// SM9, E17 (H4): a caller that goes away while a model round is in flight,
// buffered or streamed, gets nothing written, is counted client_gone and
// logged as 499; the round, sent and unanswered, makes it maybe charged.
func TestToolLoopCallerGoneInAModelRound(t *testing.T) {
	for _, stream := range []bool{false, true} {
		var buf bytes.Buffer
		var mu sync.Mutex
		logger := slog.New(slog.NewJSONHandler(&lockedWriter{w: &buf, mu: &mu}, nil))
		gw, tp := loopGateway(t, loopOpts{wrap: func(h http.Handler) http.Handler { return openaiproxy.LogRequests(logger, h) }})
		// The round is held unanswered until the caller has gone.
		held, inFlight := make(chan struct{}), make(chan struct{}, 1)
		tp.fail = func(path string, _ []byte) bool {
			if path == endpoint.Chat.Path {
				inFlight <- struct{}{}
				select {
				case <-held:
				case <-time.After(5 * time.Second):
				}
			}
			return false
		}
		label := strconv.FormatBool(stream)
		gone := `tool_loop_results_total{failure="E17",format="chat",result="client_gone",round="1",stream="` + label + `"}`
		maybe := `tool_loop_failed_charged_total{charge="maybe",failure="E17",format="chat",stream="` + label + `"}`
		bGone, bMaybe := scrape(t, gone), scrape(t, maybe)
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			<-inFlight
			time.Sleep(20 * time.Millisecond)
			cancel()
		}()
		extra := searchTool
		if stream {
			extra += `,"stream":true`
		}
		postCtx(t, ctx, gw, endpoint.Chat.Path, chatBody(searchIn(9, "q"), extra))
		deadline := time.Now().Add(5 * time.Second)
		defer close(held)
		for scrape(t, gone)-bGone != 1 {
			if time.Now().After(deadline) {
				t.Fatalf("stream %v: client_gone not counted", stream)
			}
			time.Sleep(10 * time.Millisecond)
		}
		if got := scrape(t, maybe) - bMaybe; got != 1 {
			t.Errorf("stream %v: maybe charged +%v", stream, got)
		}
		var line map[string]any
		for time.Now().Before(deadline) {
			mu.Lock()
			out := strings.TrimSpace(buf.String())
			mu.Unlock()
			if out != "" {
				line = decode(t, []byte(out))
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if line["status"] != 499.0 {
			t.Errorf("stream %v: log line %v", stream, line)
		}
	}
}

// SM9, E17 (M-a): a write to the caller that fails during a streamed round is
// the caller gone, not a round that went unanswered (E12): nothing more is
// written, and the round, answered and maybe charged, is counted so.
func TestToolLoopWriteFailureInAStreamedRound(t *testing.T) {
	var bw *brokenWriter
	gw, _ := loopGateway(t, loopOpts{wrap: func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			bw = &brokenWriter{ResponseWriter: w, on: []byte(`"content"`)}
			h.ServeHTTP(bw, r)
		})
	}})
	e17 := `tool_loop_results_total{failure="E17",format="chat",result="client_gone",round="1",stream="true"}`
	e12 := `tool_loop_results_total{failure="E12",format="chat",result="failed",round="1",stream="true"}`
	maybe := `tool_loop_failed_charged_total{charge="maybe",failure="E17",format="chat",stream="true"}`
	b17, b12, bm := scrape(t, e17), scrape(t, e12), scrape(t, maybe)
	post(t, gw, endpoint.Chat.Path, chatBody(searchIn(9, "q"), searchTool+`,"stream":true`))
	if d17, d12, dm := scrape(t, e17)-b17, scrape(t, e12)-b12, scrape(t, maybe)-bm; d17 != 1 || d12 != 0 || dm != 1 {
		t.Errorf("E17 +%v E12 +%v maybe +%v, want +1 +0 +1", d17, d12, dm)
	}
	bw.mu.Lock()
	defer bw.mu.Unlock()
	if bw.after != 1 {
		t.Errorf("%d writes after the failure, want only the failed one", bw.after)
	}
}

// stallingWriter is a caller that stops reading: from the write that contains
// on, a write waits out its deadline (http.ResponseController's) and fails,
// as a connection whose peer reads nothing does.
type stallingWriter struct {
	http.ResponseWriter
	on       []byte
	mu       sync.Mutex
	deadline time.Time
	stalled  bool
	release  chan struct{}
}

func (s *stallingWriter) SetWriteDeadline(d time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deadline = d
	return nil
}

func (s *stallingWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	if !s.stalled && !bytes.Contains(p, s.on) {
		s.mu.Unlock()
		return s.ResponseWriter.Write(p)
	}
	s.stalled = true
	d := s.deadline
	s.mu.Unlock()
	if d.IsZero() {
		<-s.release // no deadline: held until the test ends
		return 0, errors.New("write: never taken")
	}
	select {
	case <-time.After(time.Until(d)):
	case <-s.release:
	}
	return 0, os.ErrDeadlineExceeded
}

func (s *stallingWriter) Flush() {
	s.mu.Lock()
	stalled := s.stalled
	s.mu.Unlock()
	if !stalled {
		s.ResponseWriter.(http.Flusher).Flush()
	}
}

// P2a: a streaming caller that stops reading has each write bounded: once one
// has not gone out in the write timeout, the caller is gone (E17), the loop
// ends and its slot is free for the next request.
func TestToolLoopCallerThatStopsReading(t *testing.T) {
	defer openaiproxy.SetWriteTimeoutForTest(200 * time.Millisecond)()
	release := make(chan struct{})
	defer close(release)
	var stalled atomic.Bool
	gw, _ := loopGateway(t, loopOpts{maxInFlight: 1, wrap: func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-Stall") != "" {
				stalled.Store(true)
				w = &stallingWriter{ResponseWriter: w, on: []byte(": 0g web_search"), release: release}
			}
			h.ServeHTTP(w, r)
		})
	}})
	e17 := `tool_loop_results_total{failure="E17",format="chat",result="client_gone",round="1",stream="true"}`
	before := scrape(t, e17)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		postCtx(t, ctx, gw, endpoint.Chat.Path, chatBody(searchIn(1, "mock-slow"), searchTool+`,"stream":true`), "X-Stall", "1")
	}()
	deadline := time.Now().Add(5 * time.Second)
	for scrape(t, e17)-before != 1 {
		if time.Now().After(deadline) {
			t.Fatal("the stalled caller was not let go")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if resp, raw := post(t, gw, endpoint.Chat.Path, chatBody("hi", searchTool)); resp.StatusCode != 200 {
		t.Errorf("the next request: %d %s, want its slot", resp.StatusCode, raw)
	}
	if !stalled.Load() {
		t.Error("no request stalled")
	}
	<-done
}

// L5: a streamed round holds at most 16 MiB of the provider's (its opened
// content): exactly that is answered, a byte more ends the committed stream
// as E11. A buffered round's 200 is read to 16 MiB of its sealed body as it
// comes from the router: exactly that is answered, one byte past it is a 502
// invalid_sealed_response.
func TestToolLoopRoundBound(t *testing.T) {
	gw, _ := loopGateway(t, loopOpts{})
	for _, extra := range []int{0, 1} {
		body := chatBody(fmt.Sprintf("%s %d\n%s", bigTextMarker, toolloop.MaxRoundBytes+extra, searchIn(9, "q")), searchTool+`,"stream":true`)
		resp, raw := post(t, gw, endpoint.Chat.Path, body)
		if resp.StatusCode != 200 {
			t.Fatalf("+%d: %d", extra, resp.StatusCode)
		}
		m, done := lastFrame(t, raw)
		e, _ := m["error"].(map[string]any)
		if extra == 0 && (!done || e != nil) {
			t.Errorf("at the bound: %v", m)
		}
		if extra == 1 && (done || e["code"] != "invalid_sealed_response" || chargesOf(m) != "no trace") {
			t.Errorf("past the bound: %v, [DONE] %v", m, done)
		}
	}
	// The buffered round's sealed body, padded after its object to the
	// bound or a byte past it.
	gw, tp := loopGateway(t, loopOpts{})
	for _, extra := range []int{0, 1} {
		tp.rewrite = func(path string, status int, body []byte) (int, []byte) {
			if path == endpoint.Chat.Path && status == 200 && len(body) <= toolloop.MaxRoundBytes {
				body = append(body, bytes.Repeat([]byte(" "), toolloop.MaxRoundBytes+extra-len(body))...)
			}
			return status, body
		}
		resp, raw := post(t, gw, endpoint.Chat.Path, chatBody(fmt.Sprintf("%s %d\n%s", bigTextMarker, 8<<20, searchIn(9, "q")), searchTool))
		e, _ := decode(t, raw)["error"].(map[string]any)
		if extra == 0 && (resp.StatusCode != 200 || e != nil || len(chatText(decode(t, raw))) != 8<<20) {
			t.Errorf("buffered at 16 MiB: %d %.300s", resp.StatusCode, raw)
		}
		if extra == 1 && (resp.StatusCode != http.StatusBadGateway || e["code"] != "invalid_sealed_response" ||
			chargesOf(decode(t, raw)) != "no billing" || resp.Header.Get("X-Should-Retry") != "false") {
			t.Errorf("buffered a byte past 16 MiB: %d %.300s", resp.StatusCode, raw)
		}
	}
}

// F15a: a provider's own x_0g_tools and annotations do not reach the caller
// of the loop, buffered or streamed: only the gateway's.
func TestToolLoopStripsTheProvidersToolsAndAnnotations(t *testing.T) {
	gw, _ := loopGateway(t, loopOpts{})
	for _, extra := range []string{"", `,"stream":true`} {
		resp, raw := post(t, gw, endpoint.Chat.Path, chatBody(providerToolsMarker+"\n"+searchIn(1, "q"), searchTool+extra))
		if resp.StatusCode != 200 || bytes.Contains(raw, []byte("mock-provider")) || bytes.Contains(raw, []byte("x_0g_tools")) ||
			!bytes.Contains(raw, []byte("https://example.com/mock")) {
			t.Errorf("stream %q: %d %s", extra, resp.StatusCode, raw)
		}
	}
	// Without the loop the same answer passes through, as on main.
	gw, _ = loopGateway(t, loopOpts{noLoop: true})
	if _, raw := post(t, gw, endpoint.Chat.Path, chatBody(providerToolsMarker+"\n"+searchIn(1, "q"), "")); !bytes.Contains(raw, []byte("mock-provider")) {
		t.Errorf("no loop: %s", raw)
	}
}

// E9a (H5): a caller that did not say preferred, whose round 1 can be sealed
// to no provider, is answered as the sealed path answers the same request,
// never sent in the clear.
func TestToolLoopNoEncryptedProviderWithoutPreferred(t *testing.T) {
	var cleared atomic.Int32
	cleartext := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cleared.Add(1)
		w.WriteHeader(http.StatusTeapot)
	})
	gw, tp := loopGateway(t, loopOpts{cleartext: cleartext})
	tp.rewrite = func(path string, status int, body []byte) (int, []byte) {
		if path == "/v1/e2ee/pubkey" {
			return 500, []byte(`{}`)
		}
		return status, body
	}
	sealed, sraw := post(t, gw, endpoint.Chat.Path, chatBody("hi", ""))
	loop, lraw := post(t, gw, endpoint.Chat.Path, chatBody("hi", searchTool))
	se, _ := decode(t, sraw)["error"].(map[string]any)
	le, _ := decode(t, lraw)["error"].(map[string]any)
	if loop.StatusCode != sealed.StatusCode || le["code"] != se["code"] || cleared.Load() != 0 || len(tp.to(endpoint.Chat.Path)) != 0 {
		t.Errorf("loop %d %s, sealed path %d %s, %d in the clear", loop.StatusCode, lraw, sealed.StatusCode, sraw, cleared.Load())
	}
}

// The fixture's mock-url-<n> takes any n: below its prefix's length the url is
// the prefix.
func TestMockShortURLMarker(t *testing.T) {
	gw, _ := loopGateway(t, loopOpts{})
	if resp, raw := post(t, gw, endpoint.Chat.Path, chatBody(searchIn(1, "mock-url-5"), searchTool)); resp.StatusCode != 200 {
		t.Errorf("%d %s", resp.StatusCode, raw)
	}
}

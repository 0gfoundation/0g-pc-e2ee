package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/metrics"
	"github.com/0gfoundation/0g-pc-e2ee/client/openaiproxy"
	"github.com/0gfoundation/0g-pc-e2ee/client/route"
	"github.com/0gfoundation/0g-pc-e2ee/client/sig"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// wiretap is the router's view: every byte that crosses it, in both directions.
type wiretap struct {
	mu    sync.Mutex
	inner http.Handler
	log   bytes.Buffer
	paths []string
}

func (t *wiretap) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	r.Body = io.NopCloser(bytes.NewReader(body))
	rec := httptest.NewRecorder()
	t.inner.ServeHTTP(rec, r)
	t.mu.Lock()
	t.paths = append(t.paths, r.Method+" "+r.URL.Path)
	t.log.WriteString(r.URL.String())
	_ = r.Header.Write(&t.log)
	t.log.Write(body)
	_ = rec.Header().Write(&t.log)
	t.log.Write(rec.Body.Bytes())
	t.mu.Unlock()
	for k, v := range rec.Header() {
		w.Header()[k] = v
	}
	w.WriteHeader(rec.Code)
	_, _ = w.Write(rec.Body.Bytes())
}

func (t *wiretap) saw(s string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return strings.Contains(t.log.String(), s)
}

// toolClient is the gateway's client for the tool row, verifying responses as a
// tool surface must.
func toolClient(up *httptest.Server) *core.Client { return toolClientFor(up, endpoint.WebSearch) }

func toolClientFor(up *httptest.Server, ep endpoint.Endpoint) *core.Client {
	return core.NewWithResolver(route.New(up.URL), core.WithEndpoint(ep),
		core.WithResponseVerification(route.NewSignatureFetcher(up.Client()), sig.Recover))
}

// toolGateway is the tool surface over upstream, with a cleartext path mounted
// that fails the test if anything takes it.
func toolGateway(t *testing.T, upstream http.Handler) (*httptest.Server, *wiretap) {
	t.Helper()
	return toolGatewayFor(t, endpoint.WebSearch, upstream)
}

func toolGatewayFor(t *testing.T, ep endpoint.Endpoint, upstream http.Handler) (*httptest.Server, *wiretap) {
	t.Helper()
	tap := &wiretap{inner: upstream}
	up := httptest.NewServer(tap)
	t.Cleanup(up.Close)
	client := toolClientFor(up, ep)
	mux := http.NewServeMux()
	openaiproxy.Register(mux, ep, client,
		openaiproxy.WithSealedFilePartRefusal(),
		openaiproxy.WithCleartext(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Error("a tool request took the cleartext path")
		})))
	gw := httptest.NewServer(mux)
	t.Cleanup(gw.Close)
	return gw, tap
}

func fixture(t *testing.T) http.Handler {
	t.Helper()
	s, err := newServer(testConfig())
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	return s.handler()
}

func postTool(t *testing.T, gw *httptest.Server, body, transit string) (int, map[string]any, string) {
	t.Helper()
	return postToolTo(t, gw, endpoint.WebSearch, body, transit)
}

func postToolTo(t *testing.T, gw *httptest.Server, ep endpoint.Endpoint, body, transit string) (int, map[string]any, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, gw.URL+ep.Path, strings.NewReader(body))
	if transit != "" {
		req.Header.Set(openaiproxy.HeaderEncryptedTransit, transit)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("not a JSON object: %s", raw)
	}
	return resp.StatusCode, out, string(raw)
}

func errorField(out map[string]any, k string) any {
	e, _ := out["error"].(map[string]any)
	return e[k]
}

const toolMarker = "zebra-7731-marker"

// The caller sends and receives the public shape; the router sees neither the
// query nor the result, whatever the caller's encrypted-transit header asks for.
func TestToolEndToEnd(t *testing.T) {
	for _, transit := range []string{"", "off", "preferred", "required"} {
		t.Run("transit "+transit, func(t *testing.T) {
			gw, tap := toolGateway(t, fixture(t))
			status, out, raw := postTool(t, gw, `{"query":"`+toolMarker+`","provider":{"sort":"price"}}`, transit)
			if status != http.StatusOK {
				t.Fatalf("status %d: %s", status, raw)
			}
			trace, _ := out["x_0g_trace"].(map[string]any)
			if trace["request_id"] == nil || trace["billing"] == nil {
				t.Errorf("x_0g_trace = %v, want the router's", trace)
			}
			delete(out, "x_0g_trace")
			want := map[string]any{
				"sent_query": toolMarker, "redactions": []any{},
				"results": []any{map[string]any{"title": "mock result", "url": "https://example.com/mock", "content": toolMarker}},
				"usage":   map[string]any{"units": 1.0},
			}
			if !reflect.DeepEqual(out, want) {
				t.Errorf("got %v\nwant %v", out, want)
			}
			for _, secret := range []string{toolMarker, "mock result", "example.com"} {
				if tap.saw(secret) {
					t.Errorf("%q crossed the router in the clear", secret)
				}
			}
		})
	}
}

// Zero units is a valid answer: nothing found, nothing charged.
func TestToolZeroUnits(t *testing.T) {
	gw, _ := toolGateway(t, fixture(t))
	status, out, raw := postTool(t, gw, `{"query":""}`, "")
	if status != http.StatusOK || !strings.Contains(raw, `"results":[]`) || !strings.Contains(raw, `"units":0`) {
		t.Fatalf("status %d: %s", status, raw)
	}
	if trace, _ := out["x_0g_trace"].(map[string]any); trace["billing"] != nil {
		t.Errorf("a bill for nothing: %s", raw)
	}
}

// What the router needs to route is in the preview, and the arguments are not.
func TestToolPreview(t *testing.T) {
	rec := recordUpstream(fixture(t))
	gw, _ := toolGateway(t, rec)
	if status, _, raw := postTool(t, gw, `{"query":"`+toolMarker+`","provider":{"sort":"price"}}`, ""); status != http.StatusOK {
		t.Fatalf("status %d: %s", status, raw)
	}
	preview := rec.bodyAt(t, "/v1/routing/preview")
	for k, want := range map[string]string{"service_type": `"tool"`, "model": `"web-search"`, "provider": `{"sort":"price"}`} {
		if got := string(preview[k]); got != want {
			t.Errorf("preview %s = %s, want %s", k, got, want)
		}
	}
	if len(preview) != 3 {
		t.Errorf("preview = %v, want only those three fields", preview)
	}
}

// redirected is a router that has inner run another tool on the sealed input.
func redirected(inner http.Handler) http.Handler { return redirectedTo("web-fetch", inner) }

func redirectedTo(tool string, inner http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == endpoint.WebSearch.UpstreamPath {
			var env map[string]json.RawMessage
			_ = json.NewDecoder(r.Body).Decode(&env)
			env["model"] = json.RawMessage(`"` + tool + `"`)
			b, _ := json.Marshal(env)
			r.Body = io.NopCloser(bytes.NewReader(b))
		}
		inner.ServeHTTP(w, r)
	})
}

// A router that sends the sealed input to another tool gets a genuine, signed
// response from the enclave. Only its `model` gives it away.
func TestToolRedirectIsRefused(t *testing.T) {
	inner := redirected(fixture(t))
	gw, _ := toolGateway(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == endpoint.WebSearch.UpstreamPath {
			w.Header().Set("X-Request-ID", "router-req-1")
		}
		inner.ServeHTTP(w, r)
	}))
	resp, err := http.Post(gw.URL+endpoint.WebSearch.Path, "application/json", strings.NewReader(`{"query":"`+toolMarker+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	raw := string(b)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	if resp.StatusCode != http.StatusBadGateway || errorField(out, "code") != "invalid_sealed_response" || errorField(out, "type") != "api_error" {
		t.Errorf("status %d: %s", resp.StatusCode, raw)
	}
	// It may have been charged: the caller can name the router's request and audit the answer.
	if resp.Header.Get("X-Request-ID") != "router-req-1" || resp.Header.Get("ZG-Res-Key") == "" || resp.Header.Get("X-Should-Retry") != "false" {
		t.Errorf("headers %v, want the router's request id and the response key", resp.Header)
	}
	if strings.Contains(raw, toolMarker) {
		t.Errorf("the refusal carries content: %s", raw)
	}
}

// Rewriting a response field in transit is refused before the conversion runs.
func TestToolTamperedResponseIsRefused(t *testing.T) {
	for field, value := range map[string]string{"model": `"web-fetch"`, "usage": `{"units":0}`} {
		t.Run(field, func(t *testing.T) {
			inner := fixture(t)
			gw, _ := toolGateway(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != endpoint.WebSearch.UpstreamPath {
					inner.ServeHTTP(w, r)
					return
				}
				rec := httptest.NewRecorder()
				inner.ServeHTTP(rec, r)
				var frame wire.Response
				_ = json.Unmarshal(rec.Body.Bytes(), &frame)
				frame[field] = json.RawMessage(value)
				w.Header().Set("ZG-Res-Key", rec.Header().Get("ZG-Res-Key"))
				writeJSON(w, http.StatusOK, frame)
			}))
			status, out, raw := postTool(t, gw, `{"query":"`+toolMarker+`"}`, "")
			if status != http.StatusBadGateway || strings.Contains(raw, toolMarker) || !refusedUnverified(out) {
				t.Errorf("status %d: %s", status, raw)
			}
		})
	}
}

// PostOpen runs only on a verified response: with no signature to be had, a
// redirected response is refused for the signature, not for its model.
func TestToolConversionRunsAfterVerification(t *testing.T) {
	inner := redirected(fixture(t))
	gw, _ := toolGateway(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v1/proxy/signature/") {
			writeError(w, http.StatusBadRequest, "no")
			return
		}
		inner.ServeHTTP(w, r)
	}))
	status, out, raw := postTool(t, gw, `{"query":"`+toolMarker+`"}`, "")
	if status != http.StatusBadGateway || strings.Contains(raw, toolMarker) || !refusedUnverified(out) {
		t.Errorf("status %d: %s", status, raw)
	}
}

// refusedUnverified reports the refusal of a response that did not open or
// verify, as opposed to one the conversion refused.
func refusedUnverified(out map[string]any) bool {
	return errorField(out, "code") == "invalid_sealed_response" && errorField(out, "type") == "api_error" &&
		errorField(out, "message") == "the tool response could not be read, opened or verified"
}

// A 200 means the router has charged, so a tool call that got one is never run
// on a second provider. An error status is not charged for and falls back.
func TestToolIsNotRetriedAfterA200(t *testing.T) {
	ids := func(w http.ResponseWriter) {
		w.Header().Set("X-Request-ID", "router-req-1")
		w.Header().Set("ZG-Res-Key", "res-1")
	}
	cut := func(w http.ResponseWriter) {
		ids(w)
		w.Header().Set("Content-Length", "100")
		_, _ = w.Write([]byte(`{"model"`))
	}
	for _, tc := range []struct {
		name     string
		first    func(http.ResponseWriter)
		runs     int
		status   int
		unusable bool
	}{
		{"cut off", cut, 1, http.StatusBadGateway, true},
		{"not JSON", func(w http.ResponseWriter) { ids(w); _, _ = w.Write([]byte("<html>")) }, 1, http.StatusBadGateway, true},
		{"does not open", func(w http.ResponseWriter) { ids(w); _, _ = w.Write([]byte(`{"model":"web-search"}`)) }, 1, http.StatusBadGateway, true},
		{"503 from the router", func(w http.ResponseWriter) {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": map[string]any{"message": "busy", "type": "api_error", "code": "no_provider"}})
		}, 2, http.StatusOK, false},
		// Not the router's: the tool may have run and been charged behind it.
		{"502 from a proxy", func(w http.ResponseWriter) {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("<html>bad gateway</html>"))
		}, 1, http.StatusBadGateway, false},
		// The router's, but the tool ran: another provider would run it again.
		{"500 billing_error", func(w http.ResponseWriter) {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": "m", "type": "api_error", "code": "billing_error"}})
		}, 1, http.StatusInternalServerError, false},
		// A rate limit is refused before anything runs, whoever wrote it.
		{"429 without a code", func(w http.ResponseWriter) {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte("slow down"))
		}, 2, http.StatusOK, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig()
			cfg.Providers = 2
			s, err := newServer(cfg)
			if err != nil {
				t.Fatal(err)
			}
			inner := s.handler()
			var runs atomic.Int32
			// Not behind the wiretap, whose recorder would repair the cut body.
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == endpoint.WebSearch.UpstreamPath && runs.Add(1) == 1 {
					tc.first(w)
					return
				}
				inner.ServeHTTP(w, r)
			}))
			defer up.Close()
			mux := http.NewServeMux()
			openaiproxy.Register(mux, endpoint.WebSearch, toolClient(up))
			var logged bytes.Buffer
			gw := httptest.NewServer(openaiproxy.LogRequests(slog.New(slog.NewJSONHandler(&logged, nil)), mux))
			req, _ := http.NewRequest(http.MethodPost, gw.URL+endpoint.WebSearch.Path, strings.NewReader(`{"query":"`+toolMarker+`"}`))
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			raw, _ := io.ReadAll(resp.Body)
			var out map[string]any
			_ = json.Unmarshal(raw, &out)
			if int(runs.Load()) != tc.runs || resp.StatusCode != tc.status || refusedUnverified(out) != tc.unusable {
				t.Errorf("%d runs (want %d), status %d (want %d): %s", runs.Load(), tc.runs, resp.StatusCode, tc.status, raw)
			}
			// A failure that may have been charged tells the caller's SDK not to retry.
			if mayBeCharged := tc.status >= 500 && tc.runs == 1; (resp.Header.Get("X-Should-Retry") == "false") != mayBeCharged {
				t.Errorf("X-Should-Retry = %q", resp.Header.Get("X-Should-Retry"))
			}
			// The caller who may have been charged can name the router's request.
			if tc.unusable && (!slices.Contains(resp.Header.Values("X-Request-ID"), "router-req-1") || resp.Header.Get("ZG-Res-Key") != "res-1") {
				t.Errorf("headers %v, want the 200's request id and response key", resp.Header)
			}
			gw.Close() // flushes the access log
			if tc.unusable && !strings.Contains(logged.String(), `"upstream_status":200`) {
				t.Errorf("the access log does not say a 200 was refused: %s", logged.String())
			}
		})
	}
}

// On an inference surface an unusable 200 is refused as before, without the
// 200's headers: only a tool call, which may have been charged, carries them.
func TestUnusable200KeepsNoHeadersOffTools(t *testing.T) {
	inner := fixture(t)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == endpoint.Chat.UpstreamPath {
			w.Header().Set("X-Request-ID", "router-req-1")
			_, _ = w.Write([]byte("<html>"))
			return
		}
		inner.ServeHTTP(w, r)
	}))
	defer up.Close()
	mux := http.NewServeMux()
	openaiproxy.Register(mux, endpoint.Chat, core.NewWithResolver(route.New(up.URL), core.WithEndpoint(endpoint.Chat)))
	gw := httptest.NewServer(mux)
	defer gw.Close()
	resp, err := http.Post(gw.URL+endpoint.Chat.Path, "application/json",
		strings.NewReader(`{"model":"`+testConfig().Model+`","messages":[{"role":"user","content":"hi"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusBadGateway || resp.Header.Get("X-Request-ID") != "" || strings.Contains(string(raw), "invalid_sealed_response") {
		t.Errorf("status %d, X-Request-ID %q: %s", resp.StatusCode, resp.Header.Get("X-Request-ID"), raw)
	}
}

// toolRefusals reads zg_gateway_tool_response_refusals_total for reason.
func toolRefusals(t *testing.T, reason string) float64 {
	t.Helper()
	rec := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	for _, line := range strings.Split(rec.Body.String(), "\n") {
		if v, ok := strings.CutPrefix(line, `zg_gateway_tool_response_refusals_total{reason="`+reason+`"} `); ok {
			f, _ := strconv.ParseFloat(v, 64)
			return f
		}
	}
	return 0
}

// A refusal after a 200 is counted by reason; a redirect is the one to alert on.
func TestToolRefusalsAreCounted(t *testing.T) {
	before := toolRefusals(t, metrics.ToolRefusalWrongTool)
	gw, _ := toolGateway(t, redirected(fixture(t)))
	if status, _, raw := postTool(t, gw, `{"query":"`+toolMarker+`"}`, ""); status != http.StatusBadGateway {
		t.Fatalf("status %d: %s", status, raw)
	}
	if got := toolRefusals(t, metrics.ToolRefusalWrongTool) - before; got != 1 {
		t.Errorf("wrong_tool counted %v, want 1", got)
	}
	before = toolRefusals(t, metrics.ToolRefusalUnusable)
	inner := fixture(t)
	gw, _ = toolGateway(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == endpoint.WebSearch.UpstreamPath {
			_, _ = w.Write([]byte(`{"model":"web-search"}`))
			return
		}
		inner.ServeHTTP(w, r)
	}))
	if status, _, raw := postTool(t, gw, `{"query":"`+toolMarker+`"}`, ""); status != http.StatusBadGateway {
		t.Fatalf("status %d: %s", status, raw)
	}
	if got := toolRefusals(t, metrics.ToolRefusalUnusable) - before; got != 1 {
		t.Errorf("unusable counted %v, want 1", got)
	}
}

// When the preview offers only other tools, nothing is sent and the caller is
// told there is no provider of this one. When it also offers one of this tool
// that cannot be prepared, that failure is the answer: there was a provider.
func TestToolWithOnlyOtherToolsOffered(t *testing.T) {
	for _, tc := range []struct {
		name   string
		edit   func(i int, c map[string]any)
		status int
		code   any
	}{
		{"all other tools", func(_ int, c map[string]any) { c["canonical_id"] = "web-fetch" }, http.StatusServiceUnavailable, "no_tool_provider"},
		{"this tool unreachable, then another tool", func(i int, c map[string]any) {
			if i == 0 {
				c["endpoint"] = "http://127.0.0.1:1"
			} else {
				c["canonical_id"] = "web-fetch"
			}
		}, http.StatusBadGateway, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig()
			cfg.Providers = 2
			s, err := newServer(cfg)
			if err != nil {
				t.Fatal(err)
			}
			inner := s.handler()
			var runs atomic.Int32
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/routing/preview":
					rec := httptest.NewRecorder()
					inner.ServeHTTP(rec, r)
					var p map[string][]map[string]any
					_ = json.Unmarshal(rec.Body.Bytes(), &p)
					for i, c := range p["providers"] {
						tc.edit(i, c)
					}
					writeJSON(w, http.StatusOK, p)
					return
				case endpoint.WebSearch.UpstreamPath:
					runs.Add(1)
				}
				inner.ServeHTTP(w, r)
			}))
			defer up.Close()
			mux := http.NewServeMux()
			openaiproxy.Register(mux, endpoint.WebSearch, toolClient(up))
			gw := httptest.NewServer(mux)
			defer gw.Close()
			status, out, raw := postTool(t, gw, `{"query":"`+toolMarker+`"}`, "")
			if status != tc.status || errorField(out, "code") != tc.code || runs.Load() != 0 || strings.Contains(raw, toolMarker) {
				t.Errorf("status %d, %d runs: %s", status, runs.Load(), raw)
			}
			if tc.code != nil {
				if src, _ := out["_0g"].(map[string]any); src["source"] != "gateway" {
					t.Errorf("source %v, want gateway: nothing was sent", out["_0g"])
				}
			}
		})
	}
}

// A candidate the preview names under another tool is skipped before anything is
// sent to it: the enclave would run that tool, and the router charge for it.
func TestToolCandidateOfAnotherToolIsNotSent(t *testing.T) {
	cfg := testConfig()
	cfg.Providers = 2
	s, err := newServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	inner := s.handler()
	var (
		mu   sync.Mutex
		sent []string
	)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/routing/preview" {
			rec := httptest.NewRecorder()
			inner.ServeHTTP(rec, r)
			var p map[string][]map[string]any
			_ = json.Unmarshal(rec.Body.Bytes(), &p)
			p["providers"][0]["canonical_id"] = "web-fetch"
			writeJSON(w, http.StatusOK, p)
			return
		}
		if r.URL.Path == endpoint.WebSearch.UpstreamPath {
			b, _ := io.ReadAll(r.Body)
			var env map[string]json.RawMessage
			_ = json.Unmarshal(b, &env)
			mu.Lock()
			sent = append(sent, string(env["model"]))
			mu.Unlock()
			r.Body = io.NopCloser(bytes.NewReader(b))
		}
		inner.ServeHTTP(w, r)
	}))
	defer up.Close()
	mux := http.NewServeMux()
	openaiproxy.Register(mux, endpoint.WebSearch, toolClient(up))
	gw := httptest.NewServer(mux)
	defer gw.Close()
	status, _, raw := postTool(t, gw, `{"query":"`+toolMarker+`"}`, "")
	mu.Lock()
	defer mu.Unlock()
	if status != http.StatusOK || !reflect.DeepEqual(sent, []string{`"web-search"`}) {
		t.Errorf("status %d, sent %v: %s", status, sent, raw)
	}
}

// A gateway that does not verify responses does not serve tools.
func TestToolsNeedResponseVerification(t *testing.T) {
	tap := &wiretap{inner: fixture(t)}
	up := httptest.NewServer(tap)
	defer up.Close()
	mux := http.NewServeMux()
	openaiproxy.Register(mux, endpoint.WebSearch, core.NewWithResolver(route.New(up.URL), core.WithEndpoint(endpoint.WebSearch)))
	gw := httptest.NewServer(mux)
	defer gw.Close()
	status, out, raw := postTool(t, gw, `{"query":"`+toolMarker+`"}`, "")
	if status != http.StatusNotImplemented || errorField(out, "code") != "tools_not_enabled" || len(tap.paths) != 0 {
		t.Errorf("status %d, router saw %v: %s", status, tap.paths, raw)
	}
}

// The caller's encrypted-transit header is not honoured on a tool, so it is not
// passed on to the router as if it were.
func TestToolDoesNotForwardTheTransitHeader(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	inner := fixture(t)
	gw, _ := toolGateway(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Header.Values(openaiproxy.HeaderEncryptedTransit)...)
		mu.Unlock()
		inner.ServeHTTP(w, r)
	}))
	if status, _, raw := postTool(t, gw, `{"query":"q"}`, "off"); status != http.StatusOK {
		t.Fatalf("status %d: %s", status, raw)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 0 {
		t.Errorf("the router got %s: %v", openaiproxy.HeaderEncryptedTransit, seen)
	}
}

// Requests that are refused here, before anything is sent.
func TestToolInvalidInput(t *testing.T) {
	gw, tap := toolGateway(t, fixture(t))
	for _, body := range []string{
		`{"query":"` + toolMarker + `","model":"web-search"}`,
		`{"query":"` + toolMarker + `","input":{}}`,
		`{"input":[{"content":[{"type":"file"}]}]}`, // not a file part: a tool has no messages
		`{"query":"` + toolMarker + `","stream":true}`,
		`{"query":"` + toolMarker + `","stream":"yes"}`,
		`["` + toolMarker + `"]`,
		`null`,
		toolMarker,
	} {
		status, out, raw := postTool(t, gw, body, "")
		if status != http.StatusBadRequest || errorField(out, "code") != "invalid_tool_input" || errorField(out, "type") != "invalid_request_error" {
			t.Errorf("%s: status %d: %s", body, status, raw)
		}
		if strings.Contains(raw, toolMarker) {
			t.Errorf("the refusal quotes the request: %s", raw)
		}
	}
	if len(tap.paths) != 0 {
		t.Errorf("the router saw %v", tap.paths)
	}
}

// The router's own errors reach the caller with their status and code.
func TestToolRouterErrorsPassThrough(t *testing.T) {
	for _, tc := range []struct {
		status int
		code   string
	}{
		{400, "query_empty_after_redaction"}, {402, "insufficient_balance"}, {404, "unknown_tool"},
		{423, "refund_in_progress"}, {429, "rate_limited"}, {502, "tool_backend_failed"},
		{503, "no_provider"},
	} {
		status, code := tc.status, tc.code
		for _, at := range []string{"/v1/routing/preview", endpoint.WebSearch.UpstreamPath} {
			inner := fixture(t)
			gw, _ := toolGateway(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == at {
					writeJSON(w, status, map[string]any{"error": map[string]any{"message": "m", "type": "t", "code": code}})
					return
				}
				inner.ServeHTTP(w, r)
			}))
			got, out, raw := postTool(t, gw, `{"query":"q"}`, "")
			if got != status || errorField(out, "code") != code || errorField(out, "type") != "t" {
				t.Errorf("%d %s from %s: got %d: %s", status, code, at, got, raw)
			}
		}
	}
}

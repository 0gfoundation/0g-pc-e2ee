package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/metrics"
	"github.com/0gfoundation/0g-pc-e2ee/client/openaiproxy"
)

func fileBody(t *testing.T, name string, data []byte) string {
	t.Helper()
	b, err := json.Marshal(map[string]string{"filename": name, "file_data": base64.StdEncoding.EncodeToString(data)})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// web-fetch and file-parse in the public shape, and neither the arguments nor the
// result visible to the router. Zero units is an answer: a page that cannot be
// reached is a 200 that says so, with nothing charged.
func TestMoreToolsEndToEnd(t *testing.T) {
	const page = "https://example.com/" + toolMarker
	for _, tc := range []struct {
		name string
		ep   endpoint.Endpoint
		body string
		want map[string]any
		cost any // x_0g_trace.billing.total_cost, nil when nothing is charged
	}{
		{"web-fetch", endpoint.WebFetch, `{"url":"` + page + `"}`,
			map[string]any{"url": page, "title": "mock page", "text": "mock page at " + page, "truncated": false, "usage": map[string]any{"units": 1.0}}, "20000"},
		{"web-fetch max_chars", endpoint.WebFetch, `{"url":"` + page + `","max_chars":4}`,
			map[string]any{"url": page, "title": "mock page", "text": "mock", "truncated": true, "usage": map[string]any{"units": 1.0}}, "20000"},
		{"web-fetch unavailable", endpoint.WebFetch, `{"url":"https://` + toolMarker + `.invalid/"}`,
			map[string]any{"url": "https://" + toolMarker + ".invalid/", "title": "", "text": "", "truncated": false,
				"fetch_error": "page_unavailable", "usage": map[string]any{"units": 0.0}}, nil},
		{"file-parse", endpoint.FileParse, fileBody(t, toolMarker+".pdf", []byte("one\ftwo\f"+toolMarker)),
			map[string]any{"text": "one\ftwo\f" + toolMarker, "pages": 3.0, "truncated": false, "usage": map[string]any{"units": 3.0}}, "60000"},
		{"file-parse no units", endpoint.FileParse, fileBody(t, toolMarker+".pdf", nil),
			map[string]any{"text": "", "pages": 0.0, "truncated": false, "usage": map[string]any{"units": 0.0}}, nil},
	} {
		for _, transit := range []string{"", "off", "preferred"} {
			t.Run(tc.name+" transit "+transit, func(t *testing.T) {
				gw, tap := toolGatewayFor(t, tc.ep, fixture(t))
				var log bytes.Buffer
				gw = httptest.NewServer(openaiproxy.LogRequests(slog.New(slog.NewJSONHandler(&log, nil)), gw.Config.Handler))
				defer gw.Close()
				before := requestCounts(tc.ep)
				status, out, raw := postToolTo(t, gw, tc.ep, tc.body, transit)
				if status != http.StatusOK {
					t.Fatalf("status %d: %s", status, raw)
				}
				trace, _ := out["x_0g_trace"].(map[string]any)
				billing, _ := trace["billing"].(map[string]any)
				if billing["total_cost"] != tc.cost {
					t.Errorf("billing = %v, want cost %v", billing, tc.cost)
				}
				delete(out, "x_0g_trace")
				if !reflect.DeepEqual(out, tc.want) {
					t.Errorf("got %v\nwant %v", out, tc.want)
				}
				gw.Close() // flushes the log
				var args map[string]string
				_ = json.Unmarshal([]byte(tc.body), &args) // max_chars is no string: the rest is still read
				if !strings.Contains(log.String(), `"status":200`) || requestCounts(tc.ep) == before {
					t.Errorf("the request is not in the log and the metrics: %s", log.String())
				}
				secrets := []string{toolMarker, "mock page", "page_unavailable", "file_data", "max_chars"}
				if data := args["file_data"]; data != "" {
					secrets = append(secrets, data)
				}
				for _, secret := range secrets {
					if tap.saw(secret) {
						t.Errorf("%q crossed the router in the clear", secret)
					}
					if strings.Contains(log.String()+scrapeMetrics(), secret) {
						t.Errorf("%q is in the log or the metrics", secret)
					}
				}
			})
		}
	}
}

func scrapeMetrics() string {
	rec := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	return rec.Body.String()
}

// requestCounts is the request counter's lines for ep: they change with each request.
func requestCounts(ep endpoint.Endpoint) string {
	var lines []string
	for _, line := range strings.Split(scrapeMetrics(), "\n") {
		if strings.HasPrefix(line, "zg_gateway_http_requests_total{") && strings.Contains(line, `"`+ep.Path+`"`) {
			lines = append(lines, line)
		}
	}
	return strings.Join(lines, "\n")
}

// The fixture's file-parse units follow the contract's rules for a paged file: at most 200 pages are read,
// and a page none of whose text is returned is not charged for.
func TestFixtureFileParsePages(t *testing.T) {
	long := strings.Repeat("a", mockMaxTextBytes-1)
	for _, tc := range []struct {
		name, file   string
		pages, units int
		truncated    bool
	}{
		{"plain text", "a", 1, 1, false},
		{"blank page between", "a\f\fb", 3, 3, false},
		{"over the page limit", strings.Repeat("p\f", 200) + "p", 201, 200, true},
		{"text cut after a page", long + "\fb", 2, 1, true},
		{"text cut inside a character", long + "é", 1, 1, true},
	} {
		out, units, err := toolAnswer("file-parse", json.RawMessage(fileBody(t, "a", []byte(tc.file))))
		if err != nil || out["pages"] != tc.pages || units != tc.units || out["truncated"] != tc.truncated {
			t.Errorf("%s: pages %v, units %d, truncated %v, err %v", tc.name, out["pages"], units, out["truncated"], err)
		}
	}
}

// Each tool refuses a genuine, signed answer from either of the others.
func TestMoreToolsRedirectIsRefused(t *testing.T) {
	bodies := map[string]string{
		"web-fetch":  `{"url":"https://example.com/` + toolMarker + `"}`,
		"file-parse": fileBody(t, "a.txt", []byte(toolMarker)),
	}
	for _, ep := range []endpoint.Endpoint{endpoint.WebFetch, endpoint.FileParse} {
		for _, other := range []string{"web-search", "web-fetch", "file-parse"} {
			if other == ep.Tool {
				continue
			}
			t.Run(ep.Tool+" run as "+other, func(t *testing.T) {
				before := toolRefusals(t, metrics.ToolRefusalWrongTool)
				gw, _ := toolGatewayFor(t, ep, redirectedTo(other, fixture(t)))
				status, out, raw := postToolTo(t, gw, ep, bodies[ep.Tool], "")
				if status != http.StatusBadGateway || errorField(out, "code") != "invalid_sealed_response" || strings.Contains(raw, toolMarker) {
					t.Errorf("status %d: %s", status, raw)
				}
				if got := toolRefusals(t, metrics.ToolRefusalWrongTool) - before; got != 1 {
					t.Errorf("wrong_tool counted %v, want 1", got)
				}
			})
		}
	}
}

// The refusals these tools add reach the caller with their status and code. The
// router bounds the units (`invalid_sealed_response` for a page count over the
// cap); the gateway has no caps of its own and relays that refusal.
func TestMoreToolsErrorsPassThrough(t *testing.T) {
	for _, tc := range []struct {
		ep     endpoint.Endpoint
		status int
		code   string
	}{
		{endpoint.WebFetch, http.StatusBadGateway, "invalid_sealed_response"},
		{endpoint.WebFetch, http.StatusBadRequest, "invalid_tool_input"},
		{endpoint.FileParse, http.StatusBadGateway, "invalid_sealed_response"},
		{endpoint.FileParse, http.StatusBadRequest, "unsupported_file_type"},
		{endpoint.FileParse, http.StatusBadRequest, "file_parse_failed"},
		{endpoint.FileParse, http.StatusBadRequest, "encryption_required"},
	} {
		inner := fixture(t)
		gw, _ := toolGatewayFor(t, tc.ep, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == tc.ep.UpstreamPath {
				writeJSON(w, tc.status, map[string]any{"error": map[string]any{"message": "m", "type": "t", "code": tc.code}})
				return
			}
			inner.ServeHTTP(w, r)
		}))
		status, out, raw := postToolTo(t, gw, tc.ep, `{}`, "")
		if status != tc.status || errorField(out, "code") != tc.code || errorField(out, "type") != "t" {
			t.Errorf("%s %d %s: got %d: %s", tc.ep.Tool, tc.status, tc.code, status, raw)
		}
	}
}

// A busy tool server is a 429 that nothing ran for: the gateway tries the other
// candidates, then hands it on with its code and its Retry-After.
func TestFileParseBusyPassesThrough(t *testing.T) {
	for _, providers := range []int{1, 2} {
		t.Run(strconv.Itoa(providers)+" providers", func(t *testing.T) { fileParseBusy(t, providers) })
	}
}

func fileParseBusy(t *testing.T, providers int) {
	cfg := testConfig()
	cfg.Providers = providers
	s, err := newServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	inner := s.handler()
	var runs atomic.Int32
	gw, _ := toolGatewayFor(t, endpoint.FileParse, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == endpoint.FileParse.UpstreamPath {
			runs.Add(1)
			w.Header().Set("Retry-After", "5")
			writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": map[string]any{
				"message": "busy", "type": "rate_limit_error", "code": "tool_busy"}})
			return
		}
		inner.ServeHTTP(w, r)
	}))
	resp, err := http.Post(gw.URL+endpoint.FileParse.Path, "application/json", strings.NewReader(fileBody(t, "a.pdf", []byte(toolMarker))))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	if resp.StatusCode != http.StatusTooManyRequests || errorField(out, "code") != "tool_busy" || errorField(out, "type") != "rate_limit_error" {
		t.Errorf("status %d: %s", resp.StatusCode, b)
	}
	if resp.Header.Get("Retry-After") != "5" || resp.Header.Get("X-Should-Retry") == "false" {
		t.Errorf("headers %v: the caller may retry, after the router's delay", resp.Header)
	}
	if got := runs.Load(); got != int32(providers) {
		t.Errorf("the router got %d calls, want one for each of %d providers", got, providers)
	}
}

// envelopeMax is the body limit the router and the broker give a sealed tool
// request.
const envelopeMax = 16 << 20

// A 7 MB file goes through, and so does the largest body the gateway takes; both
// stay under the limit of the hops behind it.
func TestFileParseLargeBodies(t *testing.T) {
	file := []byte(strings.Repeat("0123456789abcde\n", 7_000_000/16))
	atCap := fileBody(t, "a.txt", nil)
	atCap = strings.Replace(atCap, `"a.txt"`, `"`+strings.Repeat("a", openaiproxy.MaxRequestBytes-len(atCap)+len("a.txt"))+`"`, 1)
	for _, tc := range []struct{ name, body string }{
		{"7 MB file", fileBody(t, "a.txt", file)}, {"body at the cap", atCap},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if len(tc.body) > openaiproxy.MaxRequestBytes {
				t.Fatalf("the body is %d bytes, over the cap", len(tc.body))
			}
			rec := &sizeRecorder{inner: fixture(t)}
			gw, _ := toolGatewayFor(t, endpoint.FileParse, rec)
			start := time.Now()
			status, out, raw := postToolTo(t, gw, endpoint.FileParse, tc.body, "")
			if status != http.StatusOK {
				t.Fatalf("status %d: %.200s", status, raw)
			}
			t.Logf("body %d bytes, sealed %d, %v, units %v", len(tc.body), rec.largest, time.Since(start), out["usage"])
			if rec.largest <= int64(len(tc.body)) || rec.largest > envelopeMax {
				t.Errorf("the sealed request is %d bytes, want at most %d", rec.largest, envelopeMax)
			}
		})
	}
}

// sizeRecorder notes the largest request body that crosses the router.
type sizeRecorder struct {
	inner   http.Handler
	largest int64
}

func (s *sizeRecorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.largest = max(s.largest, r.ContentLength)
	s.inner.ServeHTTP(w, r)
}

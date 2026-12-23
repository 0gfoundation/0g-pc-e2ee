package openaiproxy_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/openaiproxy"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/crypto"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// listResolver hands back a fixed candidate list, best first.
type listResolver []core.Provider

func (l listResolver) Resolve(context.Context, endpoint.Endpoint, wire.Request) (core.Candidates, error) {
	return listCands(l), nil
}

type listCands []core.Provider

func (l listCands) Len() int { return len(l) }
func (l listCands) Provider(_ context.Context, i int) (core.Provider, error) {
	return l[i], nil
}

// logOne serves one request through LogRequests over h and returns the single
// line it logged, decoded.
func logOne(t *testing.T, h http.Handler, req *http.Request) (map[string]any, *httptest.ResponseRecorder) {
	t.Helper()
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	rec := httptest.NewRecorder()
	openaiproxy.LogRequests(logger, h).ServeHTTP(rec, req)
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("want 1 log line, got %d:\n%s", len(lines), buf.String())
	}
	var line map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &line); err != nil {
		t.Fatalf("log line is not JSON: %v\n%s", err, lines[0])
	}
	return line, rec
}

func chatRequest(body string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer sk-test")
	return req
}

// A sealed request that the first candidate refuses with a 503 and the second
// serves: the line names the model, the provider that served it, the two
// attempts, and the router's status and request id — and none of the content.
func TestAccessLog_SealedFallbackFields(t *testing.T) {
	encPriv, encPub, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	signer := "0x" + strings.Repeat("a", 40)
	good := mockBroker(t, encPriv, signer)
	defer good.Close()
	routed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-0G-Provider-Address") == "0xbad" {
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("X-Request-ID", "rtr-ok-1")
		good.Config.Handler.ServeHTTP(w, r)
	}))
	defer routed.Close()

	c := core.NewWithResolver(listResolver{
		{URL: routed.URL, EncPubKey: encPub, SignerAddr: signer, Address: "0xbad"},
		{URL: routed.URL, EncPubKey: encPub, SignerAddr: signer, Address: "0xgood"},
	})
	line, rec := logOne(t, openaiproxy.Handler(c),
		chatRequest(`{"model":"glm-5","messages":[{"role":"user","content":"the secret prompt"}]}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	want := map[string]any{
		"model":             "glm-5",
		"provider":          "0xgood",
		"attempts":          float64(2),
		"upstream_status":   float64(200),
		"router_request_id": "rtr-ok-1",
	}
	for k, v := range want {
		if line[k] != v {
			t.Errorf("%s = %v, want %v", k, line[k], v)
		}
	}
	for _, k := range []string{"code", "error_source"} {
		if _, ok := line[k]; ok {
			t.Errorf("success line carries %s: %v", k, line[k])
		}
	}
	if raw, _ := json.Marshal(line); bytes.Contains(raw, []byte("secret prompt")) || bytes.Contains(raw, []byte("mock answer")) {
		t.Fatalf("log line carries content: %s", raw)
	}
}

// Every candidate refuses: the line still says how many attempts were made, the
// last provider tried, and the router's status and request id from its error.
func TestAccessLog_SealedFailureKeepsAttempts(t *testing.T) {
	_, encPub, _ := crypto.GenerateRecipientKey()
	signer := "0x" + strings.Repeat("a", 40)
	routed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Request-ID", "rtr-err-"+r.Header.Get("X-0G-Provider-Address"))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":{"message":"slow down","code":"rate_limited"}}`))
	}))
	defer routed.Close()

	c := core.NewWithResolver(listResolver{
		{URL: routed.URL, EncPubKey: encPub, SignerAddr: signer, Address: "0xone"},
		{URL: routed.URL, EncPubKey: encPub, SignerAddr: signer, Address: "0xtwo"},
	})
	line, rec := logOne(t, openaiproxy.Handler(c),
		chatRequest(`{"model":"glm-5","messages":[{"role":"user","content":"hi"}]}`))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	want := map[string]any{
		"model":             "glm-5",
		"provider":          "0xtwo",
		"attempts":          float64(2),
		"upstream_status":   float64(429),
		"router_request_id": "rtr-err-0xtwo",
		"code":              "rate_limited",
		"error_source":      "upstream",
	}
	for k, v := range want {
		if line[k] != v {
			t.Errorf("%s = %v, want %v", k, line[k], v)
		}
	}
}

// The case the fields exist for: the route preview offered no provider that can
// be sealed to. The line carries the model, the code the caller got, that the
// gateway answered it, and the caller's transit header — and no attempts, since
// nothing was sent.
func TestAccessLog_NoEncryptedProvider(t *testing.T) {
	c := core.NewWithResolver(listResolver{})
	req := chatRequest(`{"model":"glm-5.3-flash","messages":[{"role":"user","content":"hi"}]}`)
	req.Header.Set(openaiproxy.HeaderEncryptedTransit, "required")
	line, rec := logOne(t, openaiproxy.Handler(c), req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	want := map[string]any{
		"model":             "glm-5.3-flash",
		"code":              "no_encrypted_provider",
		"error_source":      "gateway",
		"transit_requested": "required",
	}
	for k, v := range want {
		if line[k] != v {
			t.Errorf("%s = %v, want %v", k, line[k], v)
		}
	}
	for _, k := range []string{"attempts", "provider", "upstream_status", "router_request_id"} {
		if _, ok := line[k]; ok {
			t.Errorf("nothing was sent, but the line carries %s: %v", k, line[k])
		}
	}
}

// A model name that is not short printable ASCII is left out rather than logged
// or truncated.
func TestAccessLog_UnsafeModelDropped(t *testing.T) {
	c := core.NewWithResolver(listResolver{})
	for _, model := range []string{strings.Repeat("m", 129), "glm\n5"} {
		body, _ := json.Marshal(map[string]any{"model": model, "messages": []any{}})
		line, _ := logOne(t, openaiproxy.Handler(c), chatRequest(string(body)))
		if v, ok := line["model"]; ok {
			t.Errorf("model %q logged as %v", model, v)
		}
	}
}

// A sealed endpoint marked by MarkE2EE logs the transit status it stamped.
func TestAccessLog_TransitStatus(t *testing.T) {
	c := core.NewWithResolver(listResolver{})
	h := openaiproxy.MarkE2EE(openaiproxy.E2EEValueSealed, openaiproxy.Handler(c))
	line, _ := logOne(t, h, chatRequest(`{"model":"glm-5","messages":[]}`))
	if line["transit"] != openaiproxy.TransitStatusEncrypted {
		t.Errorf("transit = %v, want %s", line["transit"], openaiproxy.TransitStatusEncrypted)
	}
}

// A refused request in the tools namespace is logged as main logs any request:
// its path as sent (a job path's key aside, RedactJobPath) and no route field.
// The line is the one a handler that only answered 404, as the router did for
// the path on main, would get, but for the refusal's own code and source.
func TestAccessLog_ToolsPathAsOnMain(t *testing.T) {
	refuse := http.HandlerFunc(openaiproxy.RefuseToolsPath)
	plain404 := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	for _, target := range []string{"/v1/tools/run", "/V1/Tools/x"} {
		got, rec := logOne(t, refuse, httptest.NewRequest(http.MethodPost, target, strings.NewReader(`{}`)))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s: status %d, want 404", target, rec.Code)
		}
		want, _ := logOne(t, plain404, httptest.NewRequest(http.MethodPost, target, strings.NewReader(`{}`)))
		if got["path"] != target {
			t.Errorf("%s: path %v, want it as sent", target, got["path"])
		}
		if _, ok := got["route"]; ok {
			t.Errorf("%s: the line has a route field: %v", target, got)
		}
		if got["code"] != "not_found" || got["error_source"] != "gateway" {
			t.Errorf("%s: code %v source %v, want not_found from the gateway", target, got["code"], got["error_source"])
		}
		delete(got, "code")
		delete(got, "error_source")
		for _, l := range []map[string]any{got, want} {
			for _, k := range []string{"time", "request_id", "duration_ms", "bytes_out"} {
				delete(l, k)
			}
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: line %v, want %v", target, got, want)
		}
	}
}

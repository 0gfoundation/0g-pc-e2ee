package openaiproxy

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/metrics"
)

func completionCount(result, source, stage string) float64 {
	rec := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	series := `zg_gateway_completions_total{result="` + result + `",source="` + source + `",stage="` + stage + `"} `
	for _, line := range strings.Split(rec.Body.String(), "\n") {
		if v, ok := strings.CutPrefix(line, series); ok {
			f, _ := strconv.ParseFloat(v, 64)
			return f
		}
	}
	return 0
}

// Under a hold the completion is kept, not counted, until Count — once.
func TestHoldCompletion(t *testing.T) {
	r, held := HoldCompletion(httptest.NewRequest(http.MethodPost, "/", nil))
	refused := &core.Error{Stage: core.StageUpstream, Status: http.StatusBadRequest, Header: http.Header{}}
	source := refused.Source()
	before := completionCount("error", source, core.StageUpstream)
	recordCompletion(r.Context(), refused)
	if d := completionCount("error", source, core.StageUpstream) - before; d != 0 {
		t.Fatalf("counted %v while held", d)
	}
	held.Count()
	held.Count()
	if d := completionCount("error", source, core.StageUpstream) - before; d != 1 {
		t.Errorf("counted %v after Count, want 1", d)
	}

	// Without a hold, counted at once; a hold that held nothing counts nothing.
	okBefore := completionCount("success", "none", "none")
	recordCompletion(httptest.NewRequest(http.MethodPost, "/", nil).Context(), nil)
	_, empty := HoldCompletion(httptest.NewRequest(http.MethodPost, "/", nil))
	empty.Count()
	var none *HeldCompletion
	none.Count()
	if d := completionCount("success", "none", "none") - okBefore; d != 1 {
		t.Errorf("success delta %v, want 1", d)
	}
}

// SaveRequestLog's restore puts back what the handlers noted before it, and
// NoteAutoRetry's value reaches the access-log line.
func TestSaveRequestLogAndAutoRetryField(t *testing.T) {
	var buf bytes.Buffer
	h := LogRequests(slog.New(slog.NewJSONHandler(&buf, nil)), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		NoteUpstreamResponse(r.Context(), http.StatusBadRequest, http.Header{"X-Request-Id": {"rid-first"}})
		restore := SaveRequestLog(r.Context())
		NoteUpstreamResponse(r.Context(), http.StatusServiceUnavailable, http.Header{"X-Request-Id": {"rid-second"}})
		restore()
		NoteAutoRetry(r.Context(), "context_length:failed")
		w.WriteHeader(http.StatusBadRequest)
	}))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil))
	var line map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &line); err != nil {
		t.Fatalf("log line: %v\n%s", err, buf.String())
	}
	if line["router_request_id"] != "rid-first" || line["upstream_status"] != float64(400) || line["auto_retry"] != "context_length:failed" {
		t.Errorf("line = %v", line)
	}

	// A value that is not printable ASCII is not logged.
	buf.Reset()
	h = LogRequests(slog.New(slog.NewJSONHandler(&buf, nil)), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		NoteAutoRetry(r.Context(), "context_length:failed\nforged=1")
	}))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil))
	if strings.Contains(buf.String(), "forged") {
		t.Errorf("auto_retry logged as is: %s", buf.String())
	}

	// Outside LogRequests both are no-ops.
	ctx := httptest.NewRequest(http.MethodPost, "/", nil).Context()
	SaveRequestLog(ctx)()
	NoteAutoRetry(ctx, "x")
}

// The sealed path relays the router's error object as it is, so the auto
// retry reads a refusal's metadata on a sealed request as on a cleartext one.
func TestErrorEnvelope_KeepsRefusalMetadata(t *testing.T) {
	body := `{"error":{"message":"The input (300000 tokens) is longer than the model's context length (262144 tokens).",` +
		`"code":"context_length_exceeded","metadata":{"refusal_reason":"context_length","requested_tokens":"300000"}}}`
	err := &core.Error{Stage: core.StageUpstream, Status: http.StatusBadRequest, Body: body, Header: http.Header{}}
	out, _ := json.Marshal(options{}.errorEnvelope(nil, err))
	var got struct {
		Error struct {
			Metadata map[string]string `json:"metadata"`
		} `json:"error"`
	}
	if json.Unmarshal(out, &got) != nil || got.Error.Metadata["refusal_reason"] != "context_length" || got.Error.Metadata["requested_tokens"] != "300000" {
		t.Errorf("envelope %s lost the refusal metadata", out)
	}
}

// TrackCleartext notes a pass through a cleartext-marked path, through a
// request derived from the tracked one, and nothing else.
func TestTrackCleartext(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	r, c := TrackCleartext(httptest.NewRequest(http.MethodPost, "/", nil))
	MarkE2EE(E2EEValueSealed, ok).ServeHTTP(httptest.NewRecorder(), r)
	if c.Sent() {
		t.Error("a sealed path counted as cleartext")
	}
	derived, _ := HoldCompletion(r)
	MarkE2EE(E2EEValueNone, ok).ServeHTTP(httptest.NewRecorder(), derived)
	if !c.Sent() {
		t.Error("a cleartext path not noted")
	}
}

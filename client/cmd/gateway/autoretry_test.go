package main

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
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
	"github.com/0gfoundation/0g-pc-e2ee/protocol/crypto"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// Refusals as the router relays them once it has recognised them (0g-router
// block 6a): error.metadata.refusal_reason, and for length the token counts.
const (
	refusedTooLong = `{"error":{"message":"The input (300000 tokens) is longer than the model's context length (262144 tokens).",` +
		`"type":"BadRequestError","code":"context_length_exceeded",` +
		`"metadata":{"refusal_reason":"context_length","requested_tokens":"300000","context_limit":"262144"}}}`
	refusedParam = `{"error":{"message":"tool_choice: type \"tool\" and \"any\" are not supported for this model",` +
		`"type":"invalid_request_error","code":"unsupported_parameter","metadata":{"refusal_reason":"unsupported_parameter"}}}`
	// refusedNumericCode is a length refusal whose code is the upstream's own
	// number, as the router keeps it, with metadata values that are not strings.
	refusedNumericCode = `{"error":{"message":"prompt is too long","code":400,` +
		`"metadata":{"refusal_reason":"context_length","requested_tokens":"300000","context_limit":262144,"raw":{"x":1}}}}`
	// anthropicRefused is a parameter refusal in the Messages API's error shape.
	anthropicRefused = `{"type":"error","error":{"type":"invalid_request_error","message":"tool_choice not supported",` +
		`"metadata":{"refusal_reason":"unsupported_parameter"}}}`
	// plainRefusal is a 400 the router did not recognise: no refusal_reason.
	plainRefusal = `{"error":{"message":"messages: field required","type":"invalid_request_error","code":"invalid_value"}}`
	// userQuotesRefusal is a 400 whose message quotes the caller's own words,
	// which happen to be a refusal's: not retried, the metadata says nothing.
	userQuotesRefusal = `{"error":{"message":"bad: refusal_reason context_length The input (9 tokens) is longer than the model's context length (1 tokens).","code":"invalid_value"}}`
)

// The models the tests route between. sealedModel and sealedToo are sealed
// (retryRig's -seal-models), the other two are not.
const (
	sealedToo  = "0gm-1.0"
	clearModel = "deepseek-v4-pro"
	clearToo   = "glm-5.3-flash"
)

// answer is what one model answers a chat request.
type answer struct {
	status int // 0 = 200
	body   string
	gzip   bool   // gzip the body (only when the request accepts it)
	enc    string // a Content-Encoding to claim, body sent as is
	stream bool   // answer 200 as an SSE stream
	early  bool   // send 103 Early Hints first
	// earlyTwice sends two 103s.
	earlyTwice bool
	// chunked sends the body in two flushed halves with no Content-Length.
	chunked bool
	// abort panics with http.ErrAbortHandler once the answer is written, as a
	// reverse proxy does when the caller leaves mid-stream.
	abort bool
	// silent writes nothing at all.
	silent bool
	// quiet, with abort, panics without flushing first, as a reverse proxy
	// does when the router breaks off a buffered body.
	quiet bool
	// panicWith, with abort, is what the abort panics with (default
	// http.ErrAbortHandler).
	panicWith any
	// block, when set, is closed by the test; the answer waits for it after
	// writing the status and body, or until the request is cancelled.
	block chan struct{}
	// onAnswered runs once the answer is written.
	onAnswered func()
}

// retryRouter is the router side of an auto retry: the route preview (the
// precheck, the model choice, the retry's), the classifier, and the chat
// requests that reach it — in the clear through the gateway's passthrough, or
// through retryRig's stand-in for the sealed path.
type retryRouter struct {
	mu sync.Mutex

	first        string // the model-choice preview's model
	firstTransit string
	// retry is the retry preview's model; "" answers 400 auto_no_eligible_model,
	// retryStatus another status.
	retry        string
	retryTransit string
	retryStatus  int
	retryCode    string // error.code under retryStatus, "internal" when empty
	answers      map[string]answer
	// sealedPreview answers the sealed path's own route preview (one with no
	// auto object) per model; a model not in it gets 503.
	sealedPreview map[string]answer

	selects, retries int
	// previewCalls counts every preview the rig's auto layer starts, whether
	// or not it reaches the router.
	previewCalls atomic.Int64
	selectAuto   map[string]any
	retryAuto    []map[string]any
	retryBody    map[string]any
	// retryCred is the Authorization header of the retry preview.
	retryCred string
	sent      []sentChat
}

type sentChat struct {
	path  string // "sealed" or "clear"
	model string
	body  string
}

func (rr *retryRouter) server(t *testing.T) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/routing/preview":
			rr.preview(w, r)
		case "/v1/decisions":
			_, _ = io.WriteString(w, `{"answers":{"task":{"choice":"software.debugging"}}}`)
		case endpoint.Chat.Path, endpoint.Anthropic.Path:
			rr.answer(w, r, "clear")
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func (rr *retryRouter) preview(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	var body map[string]any
	_ = json.Unmarshal(b, &body)
	auto, _ := body["auto"].(map[string]any)
	rr.mu.Lock()
	defer rr.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if _, ok := body["auto"]; !ok {
		model, _ := body["model"].(string)
		a, ok := rr.sealedPreview[model]
		if !ok {
			a = answer{status: http.StatusServiceUnavailable, body: `{"error":{"message":"no provider","code":"no_available_provider"}}`}
		}
		w.WriteHeader(a.status)
		_, _ = io.WriteString(w, a.body)
		return
	}
	if auto["precheck"] == true {
		_, _ = io.WriteString(w, `{"providers":[],"auto":{"enabled":true}}`)
		return
	}
	if _, ok := auto["retry_reason"]; !ok {
		rr.selects++
		rr.selectAuto = auto
		_, _ = fmt.Fprintf(w, `{"providers":[{"address":"0xp"}],"auto":{"model":%q},"encrypted_transit":%q}`, rr.first, rr.firstTransit)
		return
	}
	rr.retries++
	rr.retryAuto = append(rr.retryAuto, auto)
	rr.retryBody = body
	rr.retryCred = r.Header.Get("Authorization")
	switch {
	case rr.retryStatus != 0:
		// Names a model all the same: a failed preview's is not to be used.
		w.WriteHeader(rr.retryStatus)
		_, _ = fmt.Fprintf(w, `{"error":{"code":%q},"auto":{"model":%q}}`, cmp.Or(rr.retryCode, "internal"), rr.retry)
	case rr.retry == "":
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":{"code":"auto_no_eligible_model","message":"no model"}}`)
	default:
		_, _ = fmt.Fprintf(w, `{"providers":[{"address":"0xp"}],"auto":{"model":%q},"encrypted_transit":%q}`, rr.retry, rr.retryTransit)
	}
}

// answer writes the chat answer for the request's model, marked with the
// headers an attempt leaves: the router's request id, and on the sealed path
// the provider and the response key.
func (rr *retryRouter) answer(w http.ResponseWriter, r *http.Request, path string) {
	b, _ := io.ReadAll(r.Body)
	var probe struct {
		Model string `json:"model"`
	}
	_ = json.Unmarshal(b, &probe)
	rr.mu.Lock()
	rr.sent = append(rr.sent, sentChat{path: path, model: probe.Model, body: string(b)})
	a := rr.answers[probe.Model]
	rr.mu.Unlock()

	if a.silent {
		if a.onAnswered != nil {
			a.onAnswered()
		}
		if a.abort {
			if a.panicWith != nil {
				panic(a.panicWith)
			}
			panic(http.ErrAbortHandler)
		}
		return
	}
	if a.early {
		w.Header().Set("Link", "</hint>; rel=preload")
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Del("Link")
		if a.earlyTwice {
			w.Header().Set("Link", "</hint2>; rel=preload")
			w.WriteHeader(http.StatusEarlyHints)
			w.Header().Del("Link")
		}
	}
	w.Header().Set("X-Request-ID", "rid-"+probe.Model)
	if path == "sealed" {
		w.Header().Set("X-Provider", "0xprovider-"+probe.Model)
		w.Header().Set("ZG-Res-Key", "key-"+probe.Model)
	}
	if a.stream {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "data: {\"model\":\""+probe.Model+"\"}\n\n")
		w.(http.Flusher).Flush()
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
	} else {
		body := a.body
		if body == "" {
			body = `{"ok":true,"model":"` + probe.Model + `"}`
		}
		w.Header().Set("Content-Type", "application/json")
		out := []byte(body)
		switch {
		case a.gzip && strings.Contains(r.Header.Get("Accept-Encoding"), "gzip"):
			var zb bytes.Buffer
			zw := gzip.NewWriter(&zb)
			_, _ = zw.Write(out)
			_ = zw.Close()
			out = zb.Bytes()
			w.Header().Set("Content-Encoding", "gzip")
		case a.enc != "":
			w.Header().Set("Content-Encoding", a.enc)
		}
		status := a.status
		if status == 0 {
			status = http.StatusOK
		}
		if a.chunked {
			w.WriteHeader(status)
			_, _ = w.Write(out[:len(out)/2])
			w.(http.Flusher).Flush()
			_, _ = w.Write(out[len(out)/2:])
		} else {
			w.Header().Set("Content-Length", strconv.Itoa(len(out)))
			w.WriteHeader(status)
			_, _ = w.Write(out)
		}
	}
	if a.onAnswered != nil {
		a.onAnswered()
	}
	if a.abort {
		if !a.quiet {
			w.(http.Flusher).Flush()
		}
		if a.panicWith != nil {
			panic(a.panicWith)
		}
		panic(http.ErrAbortHandler)
	}
	if a.block != nil {
		select {
		case <-a.block:
		case <-r.Context().Done():
		}
	}
}

func (rr *retryRouter) sentChats() []sentChat {
	rr.mu.Lock()
	defer rr.mu.Unlock()
	return slices.Clone(rr.sent)
}

// retryRig is the gateway's auto layer in front of rr, with the sealed path
// replaced by a stand-in that answers as rr does (the sealed path proper needs
// provider enclaves): what is under test is what happens around the two paths.
// Wrapped as newHandler wraps it: the access log, and the sealed marker outside
// with the cleartext one inside.
func retryRig(t *testing.T, rr *retryRouter, retry bool, logger *slog.Logger) *httptest.Server {
	t.Helper()
	gw := httptest.NewServer(retryRigHandler(t, rr, retry, logger))
	t.Cleanup(gw.Close)
	return gw
}

// retryRigHandler is retryRig's handler, for a test that calls it directly.
func retryRigHandler(t *testing.T, rr *retryRouter, retry bool, logger *slog.Logger) http.Handler {
	t.Helper()
	router := rr.server(t)
	s := mustSealModels(t, sealedModel+","+sealedToo)
	auto := newAutoRouter(mustURL(t, router.URL), s, "", discardLogger())
	auto.retry = retry
	auto.client = &http.Client{Transport: roundTripCounter{&rr.previewCalls, http.DefaultTransport}}
	sealed := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == endpoint.Decisions.Path {
			_, _ = io.WriteString(w, `{"answers":{"task":{"choice":"software.debugging"}}}`)
			return
		}
		rr.answer(w, r, "sealed")
	})
	clear := openaiproxy.MarkE2EE(openaiproxy.E2EEValueNone, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == endpoint.Decisions.Path {
			_, _ = io.WriteString(w, `{"answers":{"task":{"choice":"software.debugging"}}}`)
			return
		}
		rr.answer(w, r, "clear")
	}))
	if logger == nil {
		logger = discardLogger()
	}
	return openaiproxy.LogRequests(logger, openaiproxy.MarkE2EE(openaiproxy.E2EEValueSealed, s.dispatchAuto(sealed, clear, auto)))
}

// retryGateway is the real gateway in front of rr: models other than the
// sealed ones go through its cleartext passthrough to rr.
func retryGateway(t *testing.T, rr *retryRouter, logger *slog.Logger) *httptest.Server {
	t.Helper()
	if logger == nil {
		logger = discardLogger()
	}
	gw := httptest.NewServer(newHandler(allSealedClients(), mustURL(t, rr.server(t).URL), testOrigins(), "", "",
		noInFlightCap, nil, nil, nil, logger,
		withEntryPolicy(entryPolicy{sealModels: mustSealModels(t, sealedModel+","+sealedToo), autoRetry: true})))
	t.Cleanup(gw.Close)
	return gw
}

const retryBody = `{"model":"0g/auto-eco","messages":[{"role":"user","content":"a very long conversation"}],"tool_choice":"required","max_tokens":100}`

// postRetry posts body to path with the headers given (and nothing that asks
// for a classification, unless the headers do).
func postRetry(t *testing.T, gwURL, path, body string, headers map[string]string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, gwURL+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer sk-user-key")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(got)
}

func modelOfSent(t *testing.T, body string) string {
	t.Helper()
	var m struct {
		Model string `json:"model"`
	}
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		t.Fatalf("sent body is not JSON: %v", err)
	}
	return m.Model
}

// A refusal for length or for a parameter is sent once more, to the model the
// retry preview names, through the path that model takes — sealed to sealed,
// sealed to clear, clear to clear, clear to sealed — on both surfaces, for a
// buffered and a streamed answer. The caller sees the second answer, with the
// second attempt's headers only and the classification's kept.
func TestAutoRetrySendsToAnotherModel(t *testing.T) {
	type hop struct{ name, from, to, wantE2EE string }
	hops := []hop{
		{"sealed to sealed", sealedModel, sealedToo, "sealed"},
		{"sealed to clear", sealedModel, clearModel, "none"},
		{"clear to clear", clearModel, clearToo, "none"},
		{"clear to sealed", clearModel, sealedModel, "none"},
	}
	refusals := []struct{ reason, body string }{
		{"context_length", refusedTooLong},
		{"unsupported_parameter", refusedParam},
	}
	for _, h := range hops {
		for _, ref := range refusals {
			for _, path := range []string{endpoint.Chat.Path, endpoint.Anthropic.Path} {
				for _, stream := range []bool{false, true} {
					name := fmt.Sprintf("%s/%s/%s/stream=%v", h.name, ref.reason, path, stream)
					t.Run(name, func(t *testing.T) {
						rr := &retryRouter{first: h.from, retry: h.to, answers: map[string]answer{
							h.from: {status: http.StatusBadRequest, body: ref.body},
							h.to:   {stream: stream},
						}}
						gw := retryRig(t, rr, true, nil)
						resp, body := postRetry(t, gw.URL, path, retryBody, nil)
						if resp.StatusCode != http.StatusOK {
							t.Fatalf("status = %d, body %s", resp.StatusCode, body)
						}
						if !strings.Contains(body, `"model":"`+h.to+`"`) {
							t.Errorf("body = %s, want the second model's answer", body)
						}
						if got := resp.Header.Get(openaiproxy.HeaderAutoModel); got != h.to {
							t.Errorf("%s = %q, want %q", openaiproxy.HeaderAutoModel, got, h.to)
						}
						if got := resp.Header.Get(openaiproxy.HeaderE2EE); got != h.wantE2EE {
							t.Errorf("%s = %q, want %q", openaiproxy.HeaderE2EE, got, h.wantE2EE)
						}
						if got := resp.Header.Values("X-Request-ID"); !slices.Equal(got, []string{"rid-" + h.to}) {
							t.Errorf("X-Request-ID = %q, want only the second attempt's", got)
						}
						if h.to != sealedModel && h.to != sealedToo && (resp.Header.Get("X-Provider") != "" || resp.Header.Get("ZG-Res-Key") != "") {
							t.Errorf("the first sealed attempt's provider headers carried over: %v", resp.Header)
						}
						if (h.to == sealedModel || h.to == sealedToo) && resp.Header.Get("X-Provider") != "0xprovider-"+h.to {
							t.Errorf("X-Provider = %q, want the second's", resp.Header.Get("X-Provider"))
						}
						if got := resp.Header.Get(openaiproxy.HeaderAutoTask); got != autoGeneral {
							t.Errorf("%s = %q, want it kept", openaiproxy.HeaderAutoTask, got)
						}
						sent := rr.sentChats()
						if len(sent) != 2 || modelOfSent(t, sent[0].body) != h.from || modelOfSent(t, sent[1].body) != h.to {
							t.Fatalf("sent %+v, want %s then %s", sent, h.from, h.to)
						}
						// The second body is the first with only the model changed.
						var a, b map[string]any
						_ = json.Unmarshal([]byte(sent[0].body), &a)
						_ = json.Unmarshal([]byte(sent[1].body), &b)
						delete(a, "model")
						delete(b, "model")
						if fmt.Sprint(a) != fmt.Sprint(b) {
							t.Errorf("second body differs beyond the model:\n%v\n%v", a, b)
						}
						// The retry asked for the same task and tier, without the
						// model that refused.
						if len(rr.retryAuto) != 1 {
							t.Fatalf("%d retry previews, want 1", len(rr.retryAuto))
						}
						ra := rr.retryAuto[0]
						if ra["retry_reason"] != ref.reason || fmt.Sprint(ra["exclude_models"]) != "["+h.from+"]" || ra["task"] != rr.selectAuto["task"] {
							t.Errorf("retry auto = %v", ra)
						}
						if _, ok := ra["precheck"]; ok {
							t.Error("the retry preview is not a precheck")
						}
						wantTokens := any(nil)
						if ref.reason == "context_length" {
							wantTokens = float64(300000)
						}
						if ra["min_context_tokens"] != wantTokens {
							t.Errorf("min_context_tokens = %v, want %v", ra["min_context_tokens"], wantTokens)
						}
						if rr.retryBody["model"] != "0g/auto-eco" {
							t.Errorf("retry preview model = %v, want the name the caller asked for", rr.retryBody["model"])
						}
					})
				}
			}
		}
	}
}

// retryCfg is a retryRouter's settings, for a table of cases.
type retryCfg struct {
	first, firstTransit, retry, retryTransit string
	retryStatus                              int
	answers                                  map[string]answer
}

// retryOutcome is what a caller can see of a response: status, body and the
// headers that are not per-response noise.
type retryOutcome struct {
	status int
	body   string
	header http.Header
}

func outcomeOf(resp *http.Response, body string) retryOutcome {
	h := resp.Header.Clone()
	h.Del("Date")
	// The access log's own request id is new on every request; the router's
	// (rid-<model>) is what tells the attempts apart.
	var ids []string
	for _, v := range h.Values("X-Request-ID") {
		if strings.HasPrefix(v, "rid-") {
			ids = append(ids, v)
		}
	}
	h.Del("X-Request-ID")
	if ids != nil {
		h["X-Request-Id"] = ids
	}
	return retryOutcome{resp.StatusCode, body, h}
}

func (o retryOutcome) String() string {
	return fmt.Sprintf("%d %s %v", o.status, o.body, o.header)
}

// sameOutcome compares two outcomes header by header.
func sameOutcome(a, b retryOutcome) bool {
	if a.status != b.status || a.body != b.body || len(a.header) != len(b.header) {
		return false
	}
	for k, v := range a.header {
		if !slices.Equal(v, b.header[k]) {
			return false
		}
	}
	return true
}

// When there is nothing to retry with, the retry fails too, or the request may
// not be retried at all, the caller gets exactly what it gets with the retry
// off: the first refusal, status, headers and body.
// giveBack is one case of TestAutoRetryGivesBackTheFirstRefusal.
type giveBack struct {
	name    string
	rr      retryCfg
	headers map[string]string
	body    string
	// sends is how many chat requests the retry makes; previews how many
	// retry previews.
	sends, previews int
	result          string // auto_retries_total result, "" = none counted
}

func TestAutoRetryGivesBackTheFirstRefusal(t *testing.T) {
	cases := []giveBack{
		{name: "no other model", rr: retryCfg{first: clearModel, retry: ""}, sends: 1, previews: 1, result: "no_alternative"},
		{name: "retry preview fails", rr: retryCfg{first: clearModel, retry: clearToo, retryStatus: http.StatusInternalServerError}, sends: 1, previews: 1, result: "no_alternative"},
		{name: "old router names the same model", rr: retryCfg{first: clearModel, retry: strings.ToUpper(clearModel)}, sends: 1, previews: 1, result: "no_alternative"},
		{name: "second refuses too", rr: retryCfg{first: clearModel, retry: clearToo, answers: map[string]answer{clearToo: {status: http.StatusBadRequest, body: refusedTooLong}}}, sends: 2, previews: 1, result: "failed"},
		{name: "second fails 503", rr: retryCfg{first: clearModel, retry: clearToo, answers: map[string]answer{clearToo: {status: http.StatusServiceUnavailable, body: `{"error":{"message":"down"}}`}}}, sends: 2, previews: 1, result: "failed"},
		{name: "second fails sealed", rr: retryCfg{first: clearModel, retry: sealedModel, answers: map[string]answer{sealedModel: {status: http.StatusTooManyRequests, body: `{"error":{"message":"slow down"}}`}}}, sends: 2, previews: 1, result: "failed"},
		{name: "required by caller, unsealed second", rr: retryCfg{first: sealedModel, retry: clearModel}, headers: map[string]string{openaiproxy.HeaderEncryptedTransit: "required"}, sends: 1, previews: 1, result: "no_alternative"},
		{name: "required by first preview, unsealed second", rr: retryCfg{first: sealedModel, firstTransit: "required", retry: clearModel}, sends: 1, previews: 1, result: "no_alternative"},
		{name: "required by retry preview, unsealed second", rr: retryCfg{first: sealedModel, retry: clearModel, retryTransit: "required"}, sends: 1, previews: 1, result: "no_alternative"},
		{name: "pinned provider header", rr: retryCfg{first: clearModel, retry: clearToo}, headers: map[string]string{"X-0G-Provider-Address": "0xabc"}, sends: 1},
		{name: "pinned provider body", rr: retryCfg{first: clearModel, retry: clearToo}, body: `{"model":"0g/auto","messages":[{"role":"user","content":"x"}],"provider":{"address":"0xabc"}}`, sends: 1},
		{name: "fallbacks off header", rr: retryCfg{first: clearModel, retry: clearToo}, headers: map[string]string{"X-0G-Provider-Allow-Fallbacks": " FALSE "}, sends: 1},
		{name: "fallbacks off body", rr: retryCfg{first: clearModel, retry: clearToo}, body: `{"model":"0g/auto","messages":[{"role":"user","content":"x"}],"provider":{"allow_fallbacks":false}}`, sends: 1},
	}
	for _, tc := range cases {
		for _, ref := range []struct{ reason, body string }{{"context_length", refusedTooLong}, {"unsupported_parameter", refusedParam}} {
			t.Run(tc.name+"/"+ref.reason, func(t *testing.T) {
				giveBackCase(t, tc, ref.reason, ref.body)
			})
		}
	}
}

func giveBackCase(t *testing.T, tc giveBack, reason, refusal string) {
	run := func(retry bool) (retryOutcome, *retryRouter) {
		c := tc.rr
		rr := &retryRouter{first: c.first, firstTransit: c.firstTransit, retry: c.retry, retryTransit: c.retryTransit, retryStatus: c.retryStatus,
			answers: map[string]answer{c.first: {status: http.StatusBadRequest, body: refusal}}}
		for m, a := range c.answers {
			rr.answers[m] = a
		}
		gw := retryRig(t, rr, retry, nil)
		body := tc.body
		if body == "" {
			body = retryBody
		}
		resp, got := postRetry(t, gw.URL, endpoint.Chat.Path, body, tc.headers)
		return outcomeOf(resp, got), rr
	}
	before := autoRetryCount(reason, tc.result)
	want, _ := run(false)
	got, rr := run(true)
	if !sameOutcome(got, want) {
		t.Errorf("with the retry:\n%v\nwithout:\n%v", got, want)
	}
	if got.status != http.StatusBadRequest || got.body != refusal {
		t.Errorf("caller got %v, want the first refusal", got)
	}
	if n := len(rr.sentChats()); n != tc.sends {
		t.Errorf("%d chat requests, want %d", n, tc.sends)
	}
	for _, s := range rr.sentChats()[1:] {
		if tc.headers[openaiproxy.HeaderEncryptedTransit] == "required" && s.path == "clear" {
			t.Errorf("under required, the request went out in the clear to %s", s.model)
		}
	}
	if rr.retries != tc.previews {
		t.Errorf("%d retry previews, want %d", rr.retries, tc.previews)
	}
	if tc.result != "" {
		if d := autoRetryCount(reason, tc.result) - before; d != 1 {
			t.Errorf("auto_retries_total{%s,%s} delta = %v, want 1", reason, tc.result, d)
		}
	}
}

// Only a 400 or 422 whose metadata names one of the two reasons is retried.
// Anything else — another status, a 400 without the field (even one quoting a
// refusal's words), a body past the hold, an encoding the gateway cannot read,
// a status after a 1xx already reached the caller — passes through as it
// would with the retry off.
func TestAutoRetryLeavesOtherAnswersAlone(t *testing.T) {
	cases := []struct {
		name  string
		first answer
		retry bool // whether a retry is expected
	}{
		{"422 refusal", answer{status: http.StatusUnprocessableEntity, body: refusedParam}, true},
		{"numeric code, metadata not all strings", answer{status: http.StatusBadRequest, body: refusedNumericCode}, true},
		{"messages-shaped refusal", answer{status: http.StatusBadRequest, body: anthropicRefused}, true},
		{"unknown reason", answer{status: http.StatusBadRequest, body: `{"error":{"message":"x","metadata":{"refusal_reason":"image_url"}}}`}, false},
		{"plain 400", answer{status: http.StatusBadRequest, body: plainRefusal}, false},
		{"400 quoting a refusal", answer{status: http.StatusBadRequest, body: userQuotesRefusal}, false},
		{"400 not JSON", answer{status: http.StatusBadRequest, body: "context_length"}, false},
		{"401 with the field", answer{status: http.StatusUnauthorized, body: refusedTooLong}, false},
		{"413 with the field", answer{status: http.StatusRequestEntityTooLarge, body: refusedTooLong}, false},
		{"500 with the field", answer{status: http.StatusInternalServerError, body: refusedTooLong}, false},
		{"200 with the field", answer{body: refusedTooLong}, false},
		{"refusal past the hold", answer{status: http.StatusBadRequest, body: refusalOfSize(maxRefusalBody + 1)}, false},
		{"refusal at the hold", answer{status: http.StatusBadRequest, body: refusalOfSize(maxRefusalBody)}, true},
		{"brotli refusal", answer{status: http.StatusBadRequest, body: refusedTooLong, enc: "br"}, false},
		{"identity refusal", answer{status: http.StatusBadRequest, body: refusedTooLong, enc: "identity"}, true},
		{"refusal after 103", answer{status: http.StatusBadRequest, body: refusedTooLong, early: true}, false},
		{"stream", answer{stream: true}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			run := func(retry bool) (retryOutcome, *retryRouter) {
				rr := &retryRouter{first: clearModel, retry: clearToo, answers: map[string]answer{clearModel: tc.first}}
				gw := retryRig(t, rr, retry, nil)
				resp, got := postRetry(t, gw.URL, endpoint.Chat.Path, retryBody, nil)
				return outcomeOf(resp, got), rr
			}
			got, rr := run(true)
			if tc.retry {
				if got.status != http.StatusOK || len(rr.sentChats()) != 2 {
					t.Errorf("got %v after %d sends, want the retry's answer", got, len(rr.sentChats()))
				}
				return
			}
			want, _ := run(false)
			if !sameOutcome(got, want) {
				t.Errorf("with the retry:\n%v\nwithout:\n%v", got, want)
			}
			if len(rr.sentChats()) != 1 || rr.retries != 0 {
				t.Errorf("%d sends, %d retry previews; want 1 and 0", len(rr.sentChats()), rr.retries)
			}
		})
	}
}

// The fields are read by their exact names at every level: the router removes
// only an upstream's lowercase ones, so any other spelling is the upstream's own.
func TestRefusalOfReadsExactKeys(t *testing.T) {
	for _, tc := range []struct {
		name, body, reason string
		tokens             int64
	}{
		// As staging answered on 2026-12-18 (trace and request ids dropped).
		{"aliyun too long", `{"error":{"code":"invalid_parameter_error","message":"Range of input length should be [1, 260096]","metadata":{"context_limit":"260096","refusal_reason":"context_length"},"param":"","type":"invalid_request_error"}}`, "context_length", 0},
		{"tencent too long", `{"error":{"code":"400001","message":"Input tokens exceed the model context limit 1048568. Please shorten the input.","metadata":{"context_limit":"1048568","refusal_reason":"context_length"},"param":"","type":"invalid_request_error"}}`, "context_length", 0},
		{"parameter, messages", `{"type":"error","error":{"type":"invalid_request_error","message":"no provider of this model supports tool_choice = required in this request; remove or change it","code":"unsupported_parameter","metadata":{"refusal_reason":"unsupported_parameter"}}}`, "unsupported_parameter", 0},

		{"Refusal_Reason", `{"error":{"metadata":{"Refusal_Reason":"context_length"}}}`, "", 0},
		{"Metadata", `{"error":{"Metadata":{"refusal_reason":"context_length"}}}`, "", 0},
		{"Error", `{"Error":{"metadata":{"refusal_reason":"context_length"}}}`, "", 0},
		{"Metadata after the router's", `{"error":{"metadata":{"refusal_reason":"context_length","requested_tokens":"300000"},"Metadata":{"refusal_reason":"unsupported_parameter","requested_tokens":"9"}}}`, "context_length", 300000},
		{"Error after the router's", `{"error":{"metadata":{"refusal_reason":"context_length"}},"Error":"x"}`, "context_length", 0},
		{"Requested_Tokens", `{"error":{"metadata":{"refusal_reason":"context_length","Requested_Tokens":"9"}}}`, "context_length", 0},
		{"another key past float64", `{"error":{"metadata":{"refusal_reason":"context_length","requested_tokens":"300000","x":1e999}}}`, "context_length", 300000},
		{"tokens past float64", `{"error":{"metadata":{"refusal_reason":"context_length","requested_tokens":1e999}}}`, "context_length", 0},
		{"reason not a string", `{"error":{"metadata":{"refusal_reason":["context_length"]}}}`, "", 0},
		{"error a string", `{"error":"context_length"}`, "", 0},
		{"error null", `{"error":null}`, "", 0},
		{"metadata a list", `{"error":{"metadata":["context_length"]}}`, "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if reason, tokens := refusalOf(http.Header{}, []byte(tc.body)); reason != tc.reason || tokens != tc.tokens {
				t.Errorf("refusalOf = %q, %d; want %q, %d", reason, tokens, tc.reason, tc.tokens)
			}
		})
	}
}

// The sealed path answers with an envelope rebuilt from the router's body, the
// cleartext path with the body itself: the retry reads the router's body on
// both, so a spelling that is not the router's is no refusal on either, and one
// beside the router's does not hide it.
func TestAutoRetryReadsTheRoutersBodyOnBothPaths(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		retry      bool
	}{
		{"refusal", refusedTooLong, true},
		{"Error beside error", `{"error":{"message":"bad","type":"t"},"Error":{"metadata":{"refusal_reason":"context_length"}}}`, false},
		{"Error alone", `{"Error":{"message":"bad","type":"t","metadata":{"refusal_reason":"context_length"}}}`, false},
		{"Metadata", `{"error":{"message":"bad","type":"t","Metadata":{"refusal_reason":"context_length"}}}`, false},
		{"Error a string beside the refusal", `{"error":{"message":"bad","type":"t","metadata":{"refusal_reason":"context_length"}},"Error":"x"}`, true},
		{"refusal just under the hold", refusalOfSize(maxRefusalBody - 200), true},
		{"refusal with a large extra field", `{"error":{"message":"bad","type":"t","metadata":{"refusal_reason":"context_length"}},"x":"` + strings.Repeat("x", maxRefusalBody) + `"}`, false},
		{"number past float64 beside the refusal", `{"error":{"message":"bad","type":"t","metadata":{"refusal_reason":"context_length","x":1e999}}}`, true},
	} {
		for _, first := range []string{sealedModel, clearModel} {
			t.Run(tc.name+"/"+first, func(t *testing.T) {
				refused := map[string]answer{first: {status: http.StatusBadRequest, body: tc.body}}
				// The sealed path meets the refusal at its own route preview.
				rr := &retryRouter{first: first, retry: clearToo, answers: refused, sealedPreview: refused}
				gw := retrySealedGateway(t, rr, nil)
				resp, got := postRetry(t, gw.URL, endpoint.Chat.Path, retryBody, nil)
				want := http.StatusBadRequest
				if tc.retry {
					want = http.StatusOK
				}
				if resp.StatusCode != want || (rr.retries > 0) != tc.retry {
					t.Errorf("status %d, %d retry previews, body %s; want status %d, retry %v", resp.StatusCode, rr.retries, got, want, tc.retry)
				}
			})
		}
	}
}

// A provider's key endpoint is asked directly, not through the router (as its
// quote endpoint is): a refusal it makes up is not the router's, and must not have
// a request that could not be sealed sent to another model in the clear.
func TestAutoRetryNotForAProvidersKeyEndpoint(t *testing.T) {
	var asked atomic.Int64
	prov := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, refusedTooLong)
	}))
	t.Cleanup(prov.Close)
	for _, stream := range []string{"", `"stream":true,`} {
		rr := &retryRouter{first: sealedModel, retry: clearToo, sealedPreview: map[string]answer{
			sealedModel: {status: http.StatusOK, body: fmt.Sprintf(`{"providers":[{"address":"0x%s","canonical_id":"m","endpoint":%q}]}`, strings.Repeat("ab", 20), prov.URL)}}}
		gw := retrySealedGateway(t, rr, nil)
		asked.Store(0)
		resp, got := postRetry(t, gw.URL, endpoint.Chat.Path, strings.Replace(retryBody, "{", "{"+stream, 1), nil)
		if resp.StatusCode != http.StatusBadRequest || rr.retries != 0 || len(rr.sentChats()) != 0 {
			t.Errorf("status %d, %d retry previews, %d sends, body %s; want the 400 and nothing sent", resp.StatusCode, rr.retries, len(rr.sentChats()), got)
		}
		if asked.Load() == 0 {
			t.Error("the provider's key endpoint was not asked: the test proves nothing")
		}
	}
}

// The same for a refusal the sealed POST itself is answered with.
func TestAutoRetrySealedPostReadsTheRoutersBody(t *testing.T) {
	_, encPub, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, body string
		retry      bool
	}{
		{"refusal", refusedTooLong, true},
		{"Error beside error", `{"error":{"message":"bad","type":"t"},"Error":{"metadata":{"refusal_reason":"context_length"}}}`, false},
	} {
		for _, stream := range []string{"", `"stream":true,`} {
			for _, status := range []int{http.StatusBadRequest, http.StatusUnprocessableEntity} {
				t.Run(fmt.Sprintf("%s/%d/%s", tc.name, status, stream), func(t *testing.T) {
					up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(status)
						_, _ = io.WriteString(w, tc.body)
					}))
					defer up.Close()
					c := core.New(core.Provider{URL: up.URL + endpoint.Chat.Path, Endpoint: up.URL, EncPubKey: encPub, SignerAddr: "0x" + strings.Repeat("ab", 20)})
					rr := &retryRouter{first: sealedModel, retry: clearToo}
					gw := httptest.NewServer(newHandler(map[string]*core.Client{endpoint.Chat.Path: c}, mustURL(t, rr.server(t).URL), testOrigins(), "", "",
						noInFlightCap, nil, nil, nil, discardLogger(),
						withEntryPolicy(entryPolicy{sealModels: mustSealModels(t, sealedModel+","+sealedToo), autoRetry: true})))
					defer gw.Close()
					resp, got := postRetry(t, gw.URL, endpoint.Chat.Path, strings.Replace(retryBody, "{", "{"+stream, 1), nil)
					want := status
					if tc.retry {
						want = http.StatusOK
					}
					if resp.StatusCode != want || (rr.retries > 0) != tc.retry {
						t.Errorf("status %d, %d retry previews, body %s; want %d", resp.StatusCode, rr.retries, got, want)
					}
				})
			}
		}
	}
}

// refusalOfSize is a length refusal padded to n bytes.
func refusalOfSize(n int) string {
	head := `{"error":{"metadata":{"refusal_reason":"context_length"},"message":"`
	tail := `"}}`
	return head + strings.Repeat("x", n-len(head)-len(tail)) + tail
}

// With the retry off the auto layer runs as before: one send, no retry
// preview, the refusal as the router gave it.
func TestAutoRetryOff(t *testing.T) {
	rr := &retryRouter{first: clearModel, retry: clearToo, answers: map[string]answer{clearModel: {status: http.StatusBadRequest, body: refusedTooLong}}}
	gw := retryRig(t, rr, false, nil)
	resp, body := postRetry(t, gw.URL, endpoint.Chat.Path, retryBody, nil)
	if resp.StatusCode != http.StatusBadRequest || body != refusedTooLong || len(rr.sentChats()) != 1 || rr.retries != 0 {
		t.Errorf("status %d body %s, %d sends, %d retry previews", resp.StatusCode, body, len(rr.sentChats()), rr.retries)
	}
}

// A token count that is not a whole number in range is not passed on; the
// retry still goes ahead without it.
func TestAutoRetryTokenHint(t *testing.T) {
	for raw, want := range map[string]any{
		`"300000"`:    float64(300000),
		`" 300000 "`:  float64(300000),
		`300000`:      float64(300000),
		`"0"`:         nil,
		`"-5"`:        nil,
		`"1.5"`:       nil,
		`1.5`:         nil,
		`"100000001"`: nil,
		`"100000000"`: float64(100000000),
		`"abc"`:       nil,
		`null`:        nil,
		`true`:        nil,
	} {
		t.Run(raw, func(t *testing.T) {
			refusal := `{"error":{"message":"too long","metadata":{"refusal_reason":"context_length","requested_tokens":` + raw + `}}}`
			rr := &retryRouter{first: clearModel, retry: clearToo, answers: map[string]answer{clearModel: {status: http.StatusBadRequest, body: refusal}}}
			gw := retryRig(t, rr, true, nil)
			if resp, _ := postRetry(t, gw.URL, endpoint.Chat.Path, retryBody, nil); resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d", resp.StatusCode)
			}
			if got := rr.retryAuto[0]["min_context_tokens"]; got != want {
				t.Errorf("min_context_tokens = %v, want %v", got, want)
			}
		})
	}
}

// A caller that has gone by the time the refusal is in is not retried for.
func TestAutoRetryNotForAGoneCaller(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rr := &retryRouter{first: clearModel, retry: clearToo}
	release := make(chan struct{})
	rr.answers = map[string]answer{clearModel: {status: http.StatusBadRequest, body: refusedTooLong, block: release,
		onAnswered: func() {
			cancel()
			// Give the gateway's server time to see the connection go.
			time.Sleep(200 * time.Millisecond)
			close(release)
		}}}
	gw := retryRig(t, rr, true, nil)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, gw.URL+endpoint.Chat.Path, strings.NewReader(retryBody))
	req.Header.Set("Authorization", "Bearer sk-user-key")
	if resp, err := http.DefaultClient.Do(req); err == nil {
		resp.Body.Close()
	}
	time.Sleep(300 * time.Millisecond)
	if n := len(rr.sentChats()); n != 1 {
		t.Errorf("%d sends, want 1", n)
	}
	rr.mu.Lock()
	defer rr.mu.Unlock()
	// Started: the model choice's preview only, none for a retry.
	if rr.retries != 0 || rr.previewCalls.Load() != 1 {
		t.Errorf("%d retry previews, %d previews started; want 0 and 1", rr.retries, rr.previewCalls.Load())
	}
}

// Through the real gateway: the cleartext passthrough, a gzip'd refusal (the
// caller accepts gzip, so the router may send one), and the access log, which
// describes the attempt whose answer the caller got.
func TestAutoRetryThroughTheGateway(t *testing.T) {
	t.Run("gzip refusal, retried", func(t *testing.T) {
		rr := &retryRouter{first: clearModel, retry: clearToo, answers: map[string]answer{
			clearModel: {status: http.StatusBadRequest, body: refusedTooLong, gzip: true},
		}}
		var logs bytes.Buffer
		gw := retryGateway(t, rr, slog.New(slog.NewJSONHandler(&logs, nil)))
		resp, body := postRetry(t, gw.URL, endpoint.Chat.Path, retryBody, map[string]string{"Accept-Encoding": "gzip"})
		if resp.StatusCode != http.StatusOK || !strings.Contains(body, clearToo) {
			t.Fatalf("status %d body %s", resp.StatusCode, body)
		}
		if resp.Header.Get(openaiproxy.HeaderE2EE) != openaiproxy.E2EEValueNone || resp.Header.Get(openaiproxy.HeaderAutoModel) != clearToo {
			t.Errorf("headers %v", resp.Header)
		}
		if got := outcomeOf(resp, "").header.Values("X-Request-ID"); !slices.Equal(got, []string{"rid-" + clearToo}) {
			t.Errorf("router X-Request-ID = %q, want the second attempt's only", got)
		}
		line := accessLine(t, logs.String())
		if line["router_request_id"] != "rid-"+clearToo || line["auto_retry"] != "context_length:success" || line["status"] != float64(200) {
			t.Errorf("access log %v", line)
		}
	})
	t.Run("second fails, first refusal and its log", func(t *testing.T) {
		rr := &retryRouter{first: clearModel, retry: clearToo, answers: map[string]answer{
			clearModel: {status: http.StatusBadRequest, body: refusedTooLong, gzip: true},
			clearToo:   {status: http.StatusBadRequest, body: refusedParam},
		}}
		var logs bytes.Buffer
		gw := retryGateway(t, rr, slog.New(slog.NewJSONHandler(&logs, nil)))
		req, _ := http.NewRequest(http.MethodPost, gw.URL+endpoint.Chat.Path, strings.NewReader(retryBody))
		req.Header.Set("Authorization", "Bearer sk-user-key")
		req.Header.Set("Accept-Encoding", "gzip")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest || resp.Header.Get("Content-Encoding") != "gzip" {
			t.Fatalf("status %d, encoding %q", resp.StatusCode, resp.Header.Get("Content-Encoding"))
		}
		zr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		plain, _ := io.ReadAll(zr)
		if string(plain) != refusedTooLong {
			t.Errorf("body %s, want the first refusal", plain)
		}
		if got := resp.Header.Get(openaiproxy.HeaderAutoModel); got != clearModel {
			t.Errorf("%s = %q, want the first model", openaiproxy.HeaderAutoModel, got)
		}
		// The gateway's own request id, and the first attempt's router id only.
		if got := outcomeOf(resp, "").header.Values("X-Request-ID"); !slices.Equal(got, []string{"rid-" + clearModel}) {
			t.Errorf("router X-Request-ID = %q, want the first attempt's", got)
		}
		line := accessLine(t, logs.String())
		if line["router_request_id"] != "rid-"+clearModel || line["upstream_status"] != float64(400) || line["auto_retry"] != "context_length:failed" {
			t.Errorf("access log %v", line)
		}
	})
}

// accessLine returns the access log's line for the chat request.
func accessLine(t *testing.T, logs string) map[string]any {
	t.Helper()
	for _, l := range strings.Split(strings.TrimSpace(logs), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(l), &m) == nil && m["path"] == endpoint.Chat.Path {
			return m
		}
	}
	t.Fatalf("no access-log line for the chat request in:\n%s", logs)
	return nil
}

// One request is counted once: auto_routed_total under the model whose answer
// the caller got, seal_decisions_total for that attempt only.
func TestAutoRetryCountsOnce(t *testing.T) {
	const from, to = "count-from-model", "count-to-model"
	rr := &retryRouter{first: from, retry: to, answers: map[string]answer{from: {status: http.StatusBadRequest, body: refusedTooLong}}}
	gw := retryRig(t, rr, true, nil)
	okBefore := autoRoutedCount(autoGeneral, "none", to, "ok")
	fromBefore := autoRoutedCount(autoGeneral, "none", from, "client_error")
	decisionsBefore := sealDecisionCount("other", "passthrough", "not_in_allowlist")
	retriesBefore := autoRetryCount("context_length", "success")
	if resp, _ := postRetry(t, gw.URL, endpoint.Chat.Path, retryBody, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if d := autoRoutedCount(autoGeneral, "none", to, "ok") - okBefore; d != 1 {
		t.Errorf("auto_routed_total for the second model: delta %v, want 1", d)
	}
	if d := autoRoutedCount(autoGeneral, "none", from, "client_error") - fromBefore; d != 0 {
		t.Errorf("auto_routed_total for the first model: delta %v, want 0", d)
	}
	if d := sealDecisionCount("other", "passthrough", "not_in_allowlist") - decisionsBefore; d != 1 {
		t.Errorf("seal_decisions_total delta %v, want 1", d)
	}
	if d := autoRetryCount("context_length", "success") - retriesBefore; d != 1 {
		t.Errorf("auto_retries_total{context_length,success} delta %v, want 1", d)
	}

	// Given up: counted under the first model, which answered.
	rr = &retryRouter{first: from, retry: "", answers: map[string]answer{from: {status: http.StatusBadRequest, body: refusedTooLong}}}
	gw = retryRig(t, rr, true, nil)
	fromBefore = autoRoutedCount(autoGeneral, "none", from, "client_error")
	if resp, _ := postRetry(t, gw.URL, endpoint.Chat.Path, retryBody, nil); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if d := autoRoutedCount(autoGeneral, "none", from, "client_error") - fromBefore; d != 1 {
		t.Errorf("auto_routed_total for the first model: delta %v, want 1", d)
	}
}

func scrapeCounter(series string) float64 {
	rec := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	for _, line := range strings.Split(rec.Body.String(), "\n") {
		if v, ok := strings.CutPrefix(line, series+" "); ok {
			f, _ := strconv.ParseFloat(v, 64)
			return f
		}
	}
	return 0
}

func autoRetryCount(reason, result string) float64 {
	return scrapeCounter(`zg_gateway_auto_retries_total{reason="` + reason + `",result="` + result + `"}`)
}

func sealDecisionCount(model, decision, reason string) float64 {
	return scrapeCounter(`zg_gateway_seal_decisions_total{decision="` + decision + `",model="` + model + `",reason="` + reason + `"}`)
}

// Randomised against the retry off: a request whose first answer is not a
// recognised refusal gets exactly the same response, and is sent once; one
// whose first answer is a refusal gets the second model's answer or exactly
// the first refusal, and is sent at most twice.
func TestAutoRetryRandomisedAgainstOff(t *testing.T) {
	rng := rand.New(rand.NewSource(20261217))
	models := []string{sealedModel, sealedToo, clearModel, clearToo}
	firsts := []answer{
		{}, {stream: true}, {status: http.StatusBadRequest, body: plainRefusal}, {status: http.StatusUnprocessableEntity, body: plainRefusal},
		{status: http.StatusTooManyRequests, body: refusedTooLong}, {status: http.StatusInternalServerError, body: plainRefusal},
		{status: http.StatusUnauthorized, body: plainRefusal}, {status: http.StatusBadRequest, body: refusedTooLong, enc: "br"},
		{status: http.StatusBadRequest, body: refusalOfSize(maxRefusalBody + 10)}, {status: http.StatusBadRequest, body: userQuotesRefusal},
		{status: http.StatusBadRequest, body: refusedTooLong}, {status: http.StatusUnprocessableEntity, body: refusedParam},
	}
	seconds := []answer{{}, {stream: true}, {status: http.StatusBadRequest, body: refusedTooLong}, {status: http.StatusServiceUnavailable, body: plainRefusal}}
	transits := []string{"", "", "required", "preferred", "off"}
	for i := 0; i < 300; i++ {
		from, to := models[rng.Intn(len(models))], models[rng.Intn(len(models))]
		first, second := firsts[rng.Intn(len(firsts))], seconds[rng.Intn(len(seconds))]
		transit := transits[rng.Intn(len(transits))]
		path := []string{endpoint.Chat.Path, endpoint.Anthropic.Path}[rng.Intn(2)]
		headers := map[string]string{}
		if transit != "" {
			headers[openaiproxy.HeaderEncryptedTransit] = transit
		}
		if rng.Intn(6) == 0 {
			headers["X-0G-Provider-Allow-Fallbacks"] = "false"
		}
		retryTo := to
		if rng.Intn(5) == 0 {
			retryTo = ""
		}
		name := fmt.Sprintf("%d/%s->%s/%d/%s", i, from, retryTo, first.status, transit)
		run := func(retry bool) (retryOutcome, *retryRouter) {
			rr := &retryRouter{first: from, retry: retryTo, answers: map[string]answer{from: first}}
			if to != from {
				rr.answers[to] = second
			}
			gw := retryRig(t, rr, retry, nil)
			resp, got := postRetry(t, gw.URL, path, retryBody, headers)
			return outcomeOf(resp, got), rr
		}
		got, rr := run(true)
		want, _ := run(false)
		sent := rr.sentChats()
		refusal := (first.status == http.StatusBadRequest || first.status == http.StatusUnprocessableEntity) &&
			(first.body == refusedTooLong || first.body == refusedParam) && first.enc == ""
		if !refusal {
			if !sameOutcome(got, want) || len(sent) > 1 {
				t.Errorf("%s: not a refusal, but\nwith the retry (%d sends): %v\nwithout: %v", name, len(sent), got, want)
			}
			continue
		}
		if len(sent) > 2 {
			t.Errorf("%s: %d sends", name, len(sent))
		}
		if transit == "required" {
			for _, s := range sent {
				if s.path == "clear" {
					t.Errorf("%s: sent in the clear to %s under required", name, s.model)
				}
			}
		}
		if len(sent) == 2 && got.status == http.StatusOK {
			if got.header.Get(openaiproxy.HeaderAutoModel) != to {
				t.Errorf("%s: answered by the retry, but %s = %q", name, openaiproxy.HeaderAutoModel, got.header.Get(openaiproxy.HeaderAutoModel))
			}
			continue
		}
		// The one difference: the markers tell of a second attempt in the clear.
		if slices.ContainsFunc(sent, func(s sentChat) bool { return s.path == "clear" }) {
			setPlaintext(want.header)
		}
		if !sameOutcome(got, want) {
			t.Errorf("%s: gave up, but\nwith the retry: %v\nwithout: %v", name, got, want)
		}
	}
}

type roundTripCounter struct {
	n  *atomic.Int64
	rt http.RoundTripper
}

func (c roundTripCounter) RoundTrip(r *http.Request) (*http.Response, error) {
	c.n.Add(1)
	return c.rt.RoundTrip(r)
}

// A 1xx from the second attempt does not commit the caller to it: when the
// second then fails, the caller still gets the first refusal, as with the retry
// off, and the retry counts as failed.
func TestAutoRetrySecondAttemptInformational(t *testing.T) {
	run := func(retry bool) (retryOutcome, *retryRouter) {
		rr := &retryRouter{first: clearModel, retry: clearToo, answers: map[string]answer{
			clearModel: {status: http.StatusBadRequest, body: refusedTooLong},
			clearToo:   {status: http.StatusServiceUnavailable, body: `{"error":{"message":"down"}}`, early: true},
		}}
		gw := retryRig(t, rr, retry, nil)
		resp, got := postRetry(t, gw.URL, endpoint.Chat.Path, retryBody, nil)
		return outcomeOf(resp, got), rr
	}
	before := autoRetryCount("context_length", "failed")
	got, rr := run(true)
	want, _ := run(false)
	if !sameOutcome(got, want) {
		t.Errorf("with the retry:\n%v\nwithout:\n%v", got, want)
	}
	if len(rr.sentChats()) != 2 {
		t.Errorf("%d sends, want 2", len(rr.sentChats()))
	}
	if d := autoRetryCount("context_length", "failed") - before; d != 1 {
		t.Errorf("auto_retries_total{context_length,failed} delta %v, want 1", d)
	}
}

// A refusal the router sends chunked — no Content-Length, flushed part by part,
// as the passthrough relays it — is still held whole and retried.
func TestAutoRetryChunkedRefusal(t *testing.T) {
	rr := &retryRouter{first: clearModel, retry: clearToo, answers: map[string]answer{
		clearModel: {status: http.StatusBadRequest, body: refusedTooLong, chunked: true},
	}}
	gw := retryGateway(t, rr, nil)
	resp, body := postRetry(t, gw.URL, endpoint.Chat.Path, retryBody, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, clearToo) || len(rr.sentChats()) != 2 {
		t.Errorf("status %d body %s after %d sends, want the retry's answer", resp.StatusCode, body, len(rr.sentChats()))
	}

	// Given back: nothing of it was flushed early, so the caller gets it whole,
	// with its own status.
	rr = &retryRouter{first: clearModel, retry: "", answers: map[string]answer{
		clearModel: {status: http.StatusBadRequest, body: refusedTooLong, chunked: true},
	}}
	gw = retryGateway(t, rr, nil)
	resp, body = postRetry(t, gw.URL, endpoint.Chat.Path, retryBody, nil)
	if resp.StatusCode != http.StatusBadRequest || body != refusedTooLong {
		t.Errorf("status %d body %s, want the first refusal", resp.StatusCode, body)
	}
}

// retrySealedGateway is the real gateway with sealed clients that reach rr, so
// a sealed model's request goes through the real sealed path: refused at its
// route preview by rr.sealedPreview, it fails there, before any provider.
func retrySealedGateway(t *testing.T, rr *retryRouter, logger *slog.Logger) *httptest.Server {
	t.Helper()
	router := rr.server(t)
	clients := map[string]*core.Client{}
	for _, ep := range endpoint.All {
		clients[ep.Path] = core.NewWithResolver(route.New(router.URL))
	}
	if logger == nil {
		logger = discardLogger()
	}
	gw := httptest.NewServer(newHandler(clients, mustURL(t, router.URL), testOrigins(), "", "",
		noInFlightCap, nil, nil, nil, logger,
		withEntryPolicy(entryPolicy{sealModels: mustSealModels(t, sealedModel+","+sealedToo), autoRetry: true})))
	t.Cleanup(gw.Close)
	return gw
}

// completionErrors sums completions_total over every failed outcome.
func completionErrors() float64 {
	rec := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	var n float64
	for _, line := range strings.Split(rec.Body.String(), "\n") {
		if strings.HasPrefix(line, `zg_gateway_completions_total{result="error"`) {
			f, _ := strconv.ParseFloat(line[strings.LastIndexByte(line, ' ')+1:], 64)
			n += f
		}
	}
	return n
}

// Through the real sealed path: the completion and the seal decision of an
// attempt whose answer the caller did not get are not counted; those of the
// one it got are, once. The access-log line of a retried success carries
// nothing of the refused attempt.
func TestAutoRetryCountsTheSealedPathOnce(t *testing.T) {
	cases := []struct {
		name                string
		refusal, retryTo    string
		wantStatus          int
		completions, sealed float64
		passthrough         float64
	}{
		{"retried to clear", refusedTooLong, clearModel, http.StatusOK, 0, 0, 1},
		// The clear second attempt fails: the first refusal goes back, and its
		// completion is the one counted (the clear path counts none of its own),
		// but the decision is the passthrough: the request did go in the clear.
		{"retried to clear, which fails", refusedTooLong, clearModel + "-down", http.StatusBadRequest, 1, 0, 1},
		{"no other model", refusedTooLong, "", http.StatusBadRequest, 1, 1, 0},
		{"not a refusal", plainRefusal, clearModel, http.StatusBadRequest, 1, 1, 0},
		// rr has no sealed-path answer for it: 503, which is not held at all.
		{"not held", "", clearModel, http.StatusServiceUnavailable, 1, 1, 0},
	}
	for _, tc := range cases {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/stream=%v", tc.name, stream), func(t *testing.T) {
				reqBody := retryBody
				if stream {
					reqBody = strings.Replace(reqBody, `"max_tokens":100`, `"max_tokens":100,"stream":true`, 1)
				}
				rr := &retryRouter{first: sealedModel, retry: tc.retryTo, sealedPreview: map[string]answer{},
					answers: map[string]answer{clearModel + "-down": {status: http.StatusServiceUnavailable, body: `{"error":{"message":"down"}}`}}}
				if tc.refusal != "" {
					rr.sealedPreview[sealedModel] = answer{status: http.StatusBadRequest, body: tc.refusal}
				}
				var logs bytes.Buffer
				gw := retrySealedGateway(t, rr, slog.New(slog.NewJSONHandler(&logs, nil)))
				errs := completionErrors()
				sealed := sealDecisionCount(sealedModel, "sealed", "in_allowlist")
				pass := sealDecisionCount("other", "passthrough", "not_in_allowlist")
				resp, body := postRetry(t, gw.URL, endpoint.Chat.Path, reqBody, nil)
				if resp.StatusCode != tc.wantStatus {
					t.Fatalf("status %d body %s, want %d", resp.StatusCode, body, tc.wantStatus)
				}
				if d := completionErrors() - errs; d != tc.completions {
					t.Errorf("failed completions delta %v, want %v", d, tc.completions)
				}
				if d := sealDecisionCount(sealedModel, "sealed", "in_allowlist") - sealed; d != tc.sealed {
					t.Errorf("sealed decisions delta %v, want %v", d, tc.sealed)
				}
				if d := sealDecisionCount("other", "passthrough", "not_in_allowlist") - pass; d != tc.passthrough {
					t.Errorf("passthrough decisions delta %v, want %v", d, tc.passthrough)
				}
				line := accessLine(t, logs.String())
				if tc.wantStatus == http.StatusOK {
					for _, k := range []string{"code", "error_source", "provider", "attempts"} {
						if v, ok := line[k]; ok {
							t.Errorf("access log %s = %v, from the refused attempt", k, v)
						}
					}
					if line["router_request_id"] != "rid-"+clearModel {
						t.Errorf("access log router_request_id = %v", line["router_request_id"])
					}
				} else if line["code"] == nil {
					t.Errorf("access log lost the refusal's code: %v", line)
				}
			})
		}
	}
}

// An answer that ends in a panic — a reverse proxy aborting a stream the caller
// left — still counts what the request is counted for: the seal decision of the
// attempt whose answer was going out, and the retry's success.
func TestAutoRetryCountsThroughAnAbort(t *testing.T) {
	t.Run("first attempt", func(t *testing.T) {
		rr := &retryRouter{first: clearModel, retry: clearToo, answers: map[string]answer{clearModel: {stream: true, abort: true}}}
		gw := retryRig(t, rr, true, nil)
		pass := sealDecisionCount("other", "passthrough", "not_in_allowlist")
		resp, err := http.Post(gw.URL+endpoint.Chat.Path, "application/json", strings.NewReader(retryBody))
		if err == nil {
			_, _ = io.ReadAll(resp.Body)
			resp.Body.Close()
		}
		if d := sealDecisionCount("other", "passthrough", "not_in_allowlist") - pass; d != 1 {
			t.Errorf("passthrough decisions delta %v, want 1", d)
		}
	})
	t.Run("second attempt", func(t *testing.T) {
		rr := &retryRouter{first: clearModel, retry: clearToo, answers: map[string]answer{
			clearModel: {status: http.StatusBadRequest, body: refusedTooLong},
			clearToo:   {stream: true, abort: true},
		}}
		gw := retryRig(t, rr, true, nil)
		pass := sealDecisionCount("other", "passthrough", "not_in_allowlist")
		ok := autoRetryCount("context_length", "success")
		resp, err := http.Post(gw.URL+endpoint.Chat.Path, "application/json", strings.NewReader(retryBody))
		if err == nil {
			_, _ = io.ReadAll(resp.Body)
			resp.Body.Close()
		}
		if d := sealDecisionCount("other", "passthrough", "not_in_allowlist") - pass; d != 1 {
			t.Errorf("passthrough decisions delta %v, want 1", d)
		}
		if d := autoRetryCount("context_length", "success") - ok; d != 1 {
			t.Errorf("auto_retries_total{context_length,success} delta %v, want 1", d)
		}
	})
}

// sealingProvider stands in for a provider enclave behind a static route: it
// refuses its first request with a length refusal, in the clear as a provider's
// error comes back, and seals a success to the caller's key for every later one.
type sealingProvider struct {
	mu sync.Mutex
	n  int
}

func (p *sealingProvider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	p.mu.Lock()
	p.n++
	n := p.n
	p.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if n == 1 {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, refusedTooLong)
		return
	}
	var env map[string]json.RawMessage
	_ = json.Unmarshal(b, &env)
	var e struct {
		ClientEphPub string `json:"client_eph_pub"`
	}
	_ = json.Unmarshal(env["_e2ee"], &e)
	raw, err := base64.RawURLEncoding.DecodeString(e.ClientEphPub)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	sealed, err := wire.SealResponse(crypto.PublicKey(raw), wire.Response{
		"model":   json.RawMessage(`"sealed-answer"`),
		"choices": json.RawMessage(`[{"index":0,"message":{"role":"assistant","content":"pong"}}]`),
	}, nil)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_ = json.NewEncoder(w).Encode(sealed)
}

// completionSuccesses reads completions_total for successes.
func completionSuccesses() float64 {
	return scrapeCounter(`zg_gateway_completions_total{result="success",source="none",stage="none"}`)
}

// Sealed to sealed, through the real sealed path both times: the refused
// attempt's completion is dropped, the second's success counted once, and the
// seal decision counted for the second model only.
func TestAutoRetrySealedToSealed(t *testing.T) {
	prov := httptest.NewServer(&sealingProvider{})
	t.Cleanup(prov.Close)
	_, encPub, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	c := core.New(core.Provider{URL: prov.URL + endpoint.Chat.Path, Endpoint: prov.URL, EncPubKey: encPub, SignerAddr: "0x" + strings.Repeat("ab", 20)})
	rr := &retryRouter{first: sealedModel, retry: sealedToo}
	router := rr.server(t)
	gw := httptest.NewServer(newHandler(map[string]*core.Client{endpoint.Chat.Path: c}, mustURL(t, router.URL), testOrigins(), "", "",
		noInFlightCap, nil, nil, nil, discardLogger(),
		withEntryPolicy(entryPolicy{sealModels: mustSealModels(t, sealedModel+","+sealedToo), autoRetry: true})))
	t.Cleanup(gw.Close)

	errs, oks := completionErrors(), completionSuccesses()
	firstDecisions := sealDecisionCount(sealedModel, "sealed", "in_allowlist")
	secondDecisions := sealDecisionCount(sealedToo, "sealed", "in_allowlist")
	resp, body := postRetry(t, gw.URL, endpoint.Chat.Path, retryBody, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "pong") {
		t.Fatalf("status %d body %s", resp.StatusCode, body)
	}
	if got := resp.Header.Get(openaiproxy.HeaderAutoModel); got != sealedToo {
		t.Errorf("%s = %q", openaiproxy.HeaderAutoModel, got)
	}
	if got := resp.Header.Get(openaiproxy.HeaderE2EE); got != openaiproxy.E2EEValueSealed {
		t.Errorf("%s = %q", openaiproxy.HeaderE2EE, got)
	}
	if d := completionErrors() - errs; d != 0 {
		t.Errorf("failed completions delta %v, want 0", d)
	}
	if d := completionSuccesses() - oks; d != 1 {
		t.Errorf("successful completions delta %v, want 1", d)
	}
	if d := sealDecisionCount(sealedModel, "sealed", "in_allowlist") - firstDecisions; d != 0 {
		t.Errorf("first model's seal decisions delta %v, want 0", d)
	}
	if d := sealDecisionCount(sealedToo, "sealed", "in_allowlist") - secondDecisions; d != 1 {
		t.Errorf("second model's seal decisions delta %v, want 1", d)
	}
}

// The seal decision is counted when the answer starts going to the caller, not
// when a long stream ends, as it is with no retry.
func TestAutoRetryCountsWhenTheAnswerStarts(t *testing.T) {
	release := make(chan struct{})
	rr := &retryRouter{first: clearModel, retry: clearToo, answers: map[string]answer{clearModel: {stream: true, block: release}}}
	gw := retryRig(t, rr, true, nil)
	pass := sealDecisionCount("other", "passthrough", "not_in_allowlist")
	resp, err := http.Post(gw.URL+endpoint.Chat.Path, "application/json", strings.NewReader(retryBody))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	d := sealDecisionCount("other", "passthrough", "not_in_allowlist") - pass
	close(release)
	if d != 1 {
		t.Errorf("passthrough decisions delta %v while the stream is open, want 1", d)
	}
}

// When the second attempt fails and the caller gets the first refusal, the
// seal decision counted is the first model's, not the second's.
func TestAutoRetryFailedCountsTheFirstAttempt(t *testing.T) {
	rr := &retryRouter{first: sealedModel, retry: sealedToo, answers: map[string]answer{
		sealedModel: {status: http.StatusBadRequest, body: refusedTooLong},
		sealedToo:   {status: http.StatusServiceUnavailable, body: `{"error":{"message":"down"}}`},
	}}
	gw := retryRig(t, rr, true, nil)
	first := sealDecisionCount(sealedModel, "sealed", "in_allowlist")
	second := sealDecisionCount(sealedToo, "sealed", "in_allowlist")
	if resp, _ := postRetry(t, gw.URL, endpoint.Chat.Path, retryBody, nil); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if d := sealDecisionCount(sealedModel, "sealed", "in_allowlist") - first; d != 1 {
		t.Errorf("first model's seal decisions delta %v, want 1", d)
	}
	if d := sealDecisionCount(sealedToo, "sealed", "in_allowlist") - second; d != 0 {
		t.Errorf("second model's seal decisions delta %v, want 0", d)
	}
}

// A second attempt that breaks off while its error is held — the router's
// connection dropping mid-body, which a reverse proxy turns into a panic —
// gives back the first refusal, whole, as a failed retry.
func TestAutoRetrySecondAbortsWhileHeld(t *testing.T) {
	for name, second := range map[string]answer{
		"after its error status": {status: http.StatusBadGateway, body: `{"error":{"message":"broken"}}`, abort: true},
		"before any status":      {silent: true, abort: true},
	} {
		t.Run(name, func(t *testing.T) { secondAbortsWhileHeld(t, second) })
	}
}

func secondAbortsWhileHeld(t *testing.T, second answer) {
	rr := &retryRouter{first: clearModel, retry: clearToo, answers: map[string]answer{
		clearModel: {status: http.StatusBadRequest, body: refusedTooLong},
		clearToo:   second,
	}}
	gw := retryRig(t, rr, true, nil)
	failed := autoRetryCount("context_length", "failed")
	resp, body := postRetry(t, gw.URL, endpoint.Chat.Path, retryBody, nil)
	if resp.StatusCode != http.StatusBadRequest || body != refusedTooLong {
		t.Errorf("status %d body %s, want the first refusal", resp.StatusCode, body)
	}
	if got := resp.Header.Get(openaiproxy.HeaderAutoModel); got != clearModel {
		t.Errorf("%s = %q, want the first model", openaiproxy.HeaderAutoModel, got)
	}
	if d := autoRetryCount("context_length", "failed") - failed; d != 1 {
		t.Errorf("auto_retries_total{context_length,failed} delta %v, want 1", d)
	}
}

// An attempt that answers nothing still has its seal decision counted.
func TestAutoRetryCountsASilentAnswer(t *testing.T) {
	rr := &retryRouter{first: clearModel, retry: clearToo, answers: map[string]answer{clearModel: {silent: true}}}
	gw := retryRig(t, rr, true, nil)
	pass := sealDecisionCount("other", "passthrough", "not_in_allowlist")
	if resp, _ := postRetry(t, gw.URL, endpoint.Chat.Path, retryBody, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if d := sealDecisionCount("other", "passthrough", "not_in_allowlist") - pass; d != 1 {
		t.Errorf("passthrough decisions delta %v, want 1", d)
	}
}

// With no retry — the flag off, or a request it does not apply to — the seal
// decision of the one attempt is still counted, once.
func TestAutoRetryNoRetryCountsTheDecision(t *testing.T) {
	cases := []struct {
		name    string
		retry   bool
		headers map[string]string
	}{
		{"flag off", false, nil},
		{"pinned provider", true, map[string]string{"X-0G-Provider-Address": "0xabc"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rr := &retryRouter{first: sealedModel, retry: sealedToo}
			gw := retryRig(t, rr, tc.retry, nil)
			before := sealDecisionCount(sealedModel, "sealed", "in_allowlist")
			if resp, _ := postRetry(t, gw.URL, endpoint.Chat.Path, retryBody, tc.headers); resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d", resp.StatusCode)
			}
			if d := sealDecisionCount(sealedModel, "sealed", "in_allowlist") - before; d != 1 {
				t.Errorf("seal decisions delta %v, want 1", d)
			}
		})
	}
}

// completionSeries reads every completions_total series and its value.
func completionSeries() map[string]float64 {
	rec := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	out := map[string]float64{}
	for _, line := range strings.Split(rec.Body.String(), "\n") {
		if strings.HasPrefix(line, "zg_gateway_completions_total{") {
			i := strings.LastIndexByte(line, ' ')
			f, _ := strconv.ParseFloat(line[i+1:], 64)
			out[line[:i]] = f
		}
	}
	return out
}

func seriesDelta(before, after map[string]float64) map[string]float64 {
	d := map[string]float64{}
	for k, v := range after {
		if v != before[k] {
			d[k] = v - before[k]
		}
	}
	return d
}

// Sealed to sealed through the real sealed path, the second attempt failing
// where the first did not — at a provider the gateway cannot use, counted under
// other labels than the refusal: the caller gets the first refusal, and
// completions_total counts exactly what the same refusal counts with the retry
// off, not the second attempt's failure.
func TestAutoRetrySealedSecondFails(t *testing.T) {
	run := func(retry bool) (*http.Response, string, map[string]float64) {
		rr := &retryRouter{first: sealedModel, retry: sealedToo, sealedPreview: map[string]answer{
			sealedModel: {status: http.StatusBadRequest, body: refusedTooLong},
			sealedToo:   {status: http.StatusOK, body: `{"providers":[{"address":"0xp"}]}`},
		}}
		router := rr.server(t)
		clients := map[string]*core.Client{}
		for _, ep := range endpoint.All {
			clients[ep.Path] = core.NewWithResolver(route.New(router.URL))
		}
		gw := httptest.NewServer(newHandler(clients, mustURL(t, router.URL), testOrigins(), "", "",
			noInFlightCap, nil, nil, nil, discardLogger(),
			withEntryPolicy(entryPolicy{sealModels: mustSealModels(t, sealedModel+","+sealedToo), autoRetry: retry})))
		t.Cleanup(gw.Close)
		before := completionSeries()
		resp, body := postRetry(t, gw.URL, endpoint.Chat.Path, retryBody, nil)
		return resp, body, seriesDelta(before, completionSeries())
	}
	_, offBody, off := run(false)
	resp, body, on := run(true)
	if resp.StatusCode != http.StatusBadRequest || body != offBody {
		t.Errorf("status %d body %s, want the first refusal %s", resp.StatusCode, body, offBody)
	}
	if fmt.Sprint(on) != fmt.Sprint(off) {
		t.Errorf("completions counted %v with the retry, %v without", on, off)
	}
}

// Through the real sealed path, on both surfaces, streamed or not, for both
// reasons: a refusal at the sealed path is retried to a cleartext model.
func TestAutoRetryRealSealedSurfaces(t *testing.T) {
	refusals := map[string]map[string]string{
		endpoint.Chat.Path:      {"context_length": refusedTooLong, "unsupported_parameter": refusedParam},
		endpoint.Anthropic.Path: {"context_length": refusedNumericCode, "unsupported_parameter": anthropicRefused},
	}
	for path, byReason := range refusals {
		for reason, refusal := range byReason {
			for _, stream := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/stream=%v", path, reason, stream), func(t *testing.T) {
					rr := &retryRouter{first: sealedModel, retry: clearModel,
						sealedPreview: map[string]answer{sealedModel: {status: http.StatusBadRequest, body: refusal}},
						answers:       map[string]answer{clearModel: {stream: stream}}}
					gw := retrySealedGateway(t, rr, nil)
					body := retryBody
					if stream {
						body = strings.Replace(body, `"max_tokens":100`, `"max_tokens":100,"stream":true`, 1)
					}
					ok := autoRetryCount(reason, "success")
					resp, got := postRetry(t, gw.URL, path, body, nil)
					if resp.StatusCode != http.StatusOK || !strings.Contains(got, clearModel) {
						t.Fatalf("status %d body %.200s", resp.StatusCode, got)
					}
					if g := resp.Header.Get(openaiproxy.HeaderAutoModel); g != clearModel {
						t.Errorf("%s = %q", openaiproxy.HeaderAutoModel, g)
					}
					if g := resp.Header.Get(openaiproxy.HeaderE2EE); g != openaiproxy.E2EEValueNone {
						t.Errorf("%s = %q, want the clear second attempt's", openaiproxy.HeaderE2EE, g)
					}
					if d := autoRetryCount(reason, "success") - ok; d != 1 {
						t.Errorf("auto_retries_total{%s,success} delta %v", reason, d)
					}
				})
			}
		}
	}
}

// Clear to sealed through the real sealed path, which fails at its preview:
// the caller gets the first refusal, as it was.
func TestAutoRetryClearToRealSealedFails(t *testing.T) {
	rr := &retryRouter{first: clearModel, retry: sealedModel, sealedPreview: map[string]answer{},
		answers: map[string]answer{clearModel: {status: http.StatusBadRequest, body: refusedParam}}}
	gw := retrySealedGateway(t, rr, nil)
	failed := autoRetryCount("unsupported_parameter", "failed")
	resp, body := postRetry(t, gw.URL, endpoint.Chat.Path, retryBody, nil)
	if resp.StatusCode != http.StatusBadRequest || body != refusedParam {
		t.Errorf("status %d body %s, want the first refusal", resp.StatusCode, body)
	}
	if g := resp.Header.Get(openaiproxy.HeaderAutoModel); g != clearModel {
		t.Errorf("%s = %q", openaiproxy.HeaderAutoModel, g)
	}
	if d := autoRetryCount("unsupported_parameter", "failed") - failed; d != 1 {
		t.Errorf("auto_retries_total{unsupported_parameter,failed} delta %v", d)
	}
}

// A first attempt whose held 400 breaks off mid-body gives the caller what it
// gets with the retry off: the status, and the auto metric counts it so.
func TestAutoRetryFirstAbortsWhileHeld(t *testing.T) {
	for _, retry := range []bool{false, true} {
		t.Run(fmt.Sprintf("retry=%v", retry), func(t *testing.T) {
			model := fmt.Sprintf("abort-first-%v", retry)
			rr := &retryRouter{first: model, retry: clearToo, answers: map[string]answer{
				model: {status: http.StatusBadRequest, body: plainRefusal, abort: true},
			}}
			gw := retryRig(t, rr, retry, nil)
			bad := autoRoutedCount(autoGeneral, "none", model, "client_error")
			req, _ := http.NewRequest(http.MethodPost, gw.URL+endpoint.Chat.Path, strings.NewReader(retryBody))
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("caller got no response: %v", err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Errorf("status = %d", resp.StatusCode)
			}
			if d := autoRoutedCount(autoGeneral, "none", model, "client_error") - bad; d != 1 {
				t.Errorf("auto_routed_total client_error delta %v, want 1", d)
			}
		})
	}
}

// A 1xx on the second attempt, from the real reverse proxy (which clears the
// headers after it), still leaves the gateway's headers on the final answer.
func TestAutoRetrySecondInformationalKeepsHeaders(t *testing.T) {
	rr := &retryRouter{first: clearModel, retry: clearToo, answers: map[string]answer{
		clearModel: {status: http.StatusBadRequest, body: refusedTooLong},
		clearToo:   {early: true},
	}}
	gw := retryGateway(t, rr, nil)
	resp, body := postRetry(t, gw.URL, endpoint.Chat.Path, retryBody, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, clearToo) {
		t.Fatalf("status %d body %s", resp.StatusCode, body)
	}
	if g := resp.Header.Get(openaiproxy.HeaderAutoModel); g != clearToo {
		t.Errorf("%s = %q", openaiproxy.HeaderAutoModel, g)
	}
	if g := resp.Header.Get(openaiproxy.HeaderE2EE); g != openaiproxy.E2EEValueNone {
		t.Errorf("%s = %q", openaiproxy.HeaderE2EE, g)
	}
}

// A gzip refusal is read up to the hold, decompressed: at it, retried; past
// it, passed through as it came.
func TestAutoRetryGzipRefusalLimit(t *testing.T) {
	for _, tc := range []struct {
		size  int
		retry bool
	}{{maxRefusalBody, true}, {maxRefusalBody + 1, false}} {
		t.Run(strconv.Itoa(tc.size), func(t *testing.T) {
			rr := &retryRouter{first: clearModel, retry: clearToo, answers: map[string]answer{
				clearModel: {status: http.StatusBadRequest, body: refusalOfSize(tc.size), gzip: true},
			}}
			gw := retryRig(t, rr, true, nil)
			resp, _ := postRetry(t, gw.URL, endpoint.Chat.Path, retryBody, nil)
			if got := resp.StatusCode == http.StatusOK; got != tc.retry {
				t.Errorf("status %d after %d sends, retry want %v", resp.StatusCode, len(rr.sentChats()), tc.retry)
			}
		})
	}
}

// A second attempt that fails in an encoding the gateway cannot read is still
// a failure: the caller gets the first refusal.
func TestAutoRetrySecondFailsUnreadable(t *testing.T) {
	rr := &retryRouter{first: clearModel, retry: clearToo, answers: map[string]answer{
		clearModel: {status: http.StatusBadRequest, body: refusedTooLong},
		clearToo:   {status: http.StatusServiceUnavailable, body: "\x00\x01", enc: "br"},
	}}
	gw := retryRig(t, rr, true, nil)
	resp, body := postRetry(t, gw.URL, endpoint.Chat.Path, retryBody, nil)
	if resp.StatusCode != http.StatusBadRequest || body != refusedTooLong {
		t.Errorf("status %d body %q, want the first refusal", resp.StatusCode, body)
	}
}

// The second attempt's seal decision and the retry's success are counted when
// its answer starts going out, not when a long stream ends; a second attempt
// that answers nothing is a success all the same.
func TestAutoRetrySecondCountsWhenItStarts(t *testing.T) {
	t.Run("stream open", func(t *testing.T) {
		release := make(chan struct{})
		rr := &retryRouter{first: sealedModel, retry: clearModel, answers: map[string]answer{
			sealedModel: {status: http.StatusBadRequest, body: refusedTooLong},
			clearModel:  {stream: true, block: release},
		}}
		gw := retryRig(t, rr, true, nil)
		pass := sealDecisionCount("other", "passthrough", "not_in_allowlist")
		ok := autoRetryCount("context_length", "success")
		resp, err := http.Post(gw.URL+endpoint.Chat.Path, "application/json", strings.NewReader(retryBody))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		d := sealDecisionCount("other", "passthrough", "not_in_allowlist") - pass
		s := autoRetryCount("context_length", "success") - ok
		close(release)
		if d != 1 || s != 1 {
			t.Errorf("while the stream is open: passthrough decisions delta %v, retry successes delta %v; want 1 and 1", d, s)
		}
	})
	t.Run("silent", func(t *testing.T) {
		rr := &retryRouter{first: sealedModel, retry: clearModel, answers: map[string]answer{
			sealedModel: {status: http.StatusBadRequest, body: refusedTooLong},
			clearModel:  {silent: true},
		}}
		gw := retryRig(t, rr, true, nil)
		pass := sealDecisionCount("other", "passthrough", "not_in_allowlist")
		ok := autoRetryCount("context_length", "success")
		resp, _ := postRetry(t, gw.URL, endpoint.Chat.Path, retryBody, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d", resp.StatusCode)
		}
		if d := sealDecisionCount("other", "passthrough", "not_in_allowlist") - pass; d != 1 {
			t.Errorf("passthrough decisions delta %v, want 1", d)
		}
		if d := autoRetryCount("context_length", "success") - ok; d != 1 {
			t.Errorf("retry successes delta %v, want 1", d)
		}
	})
}

// A second attempt that aborts after the caller has gone is not recovered:
// the panic goes on, and the first refusal is not counted as given back.
func TestAutoRetrySecondAbortsForAGoneCaller(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rr := &retryRouter{first: clearModel, retry: clearToo, answers: map[string]answer{
		clearModel: {status: http.StatusBadRequest, body: refusedTooLong},
		clearToo:   {silent: true, abort: true, onAnswered: cancel},
	}}
	h := retryRigHandler(t, rr, true, nil)
	failed := autoRetryCount("context_length", "failed")
	okBefore, badBefore := autoRoutedCount(autoGeneral, "none", clearModel, "ok"), autoRoutedCount(autoGeneral, "none", clearModel, "client_error")
	gone := autoRetryCount("context_length", "caller_gone")
	req := httptest.NewRequest(http.MethodPost, endpoint.Chat.Path, strings.NewReader(retryBody)).WithContext(ctx)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	var p any
	func() {
		defer func() { p = recover() }()
		h.ServeHTTP(rec, req)
	}()
	if p != http.ErrAbortHandler {
		t.Errorf("panic = %v, want http.ErrAbortHandler to go on", p)
	}
	if d := autoRetryCount("context_length", "failed") - failed; d != 0 {
		t.Errorf("auto_retries_total{context_length,failed} delta %v, want 0", d)
	}
	if d := autoRetryCount("context_length", "caller_gone") - gone; d != 1 {
		t.Errorf("auto_retries_total{context_length,caller_gone} delta %v, want 1", d)
	}
	// Nothing answered it: the refusal it had is the status recorded, not a 200.
	if ok, bad := autoRoutedCount(autoGeneral, "none", clearModel, "ok")-okBefore, autoRoutedCount(autoGeneral, "none", clearModel, "client_error")-badBefore; ok != 0 || bad != 1 {
		t.Errorf("auto_routed_total ok +%v client_error +%v, want 0 and 1", ok, bad)
	}
}

// headerCounter counts the statuses written to it.
type headerCounter struct {
	http.ResponseWriter
	statuses []int
}

func (h *headerCounter) WriteHeader(code int) {
	h.statuses = append(h.statuses, code)
	h.ResponseWriter.WriteHeader(code)
}

// While a response is held, a handler's further WriteHeader goes nowhere.
func TestRefusalCatcherHoldsLaterStatuses(t *testing.T) {
	w := &headerCounter{ResponseWriter: httptest.NewRecorder()}
	c := &refusalCatcher{ResponseWriter: w, catch: isRefusalStatus, keep: true}
	c.WriteHeader(http.StatusBadRequest)
	c.WriteHeader(http.StatusInternalServerError)
	if len(w.statuses) != 0 || !c.held || c.status != http.StatusBadRequest {
		t.Errorf("statuses written %v, held %v status %d", w.statuses, c.held, c.status)
	}
}

// A first attempt whose held 400 breaks off before the handler flushed it
// gives the caller what it gets with the retry off: a broken response, not a
// truncated 400; and the auto metric counts it alike.
func TestAutoRetryFirstAbortsUnflushed(t *testing.T) {
	type result struct {
		err    bool
		status int
		delta  float64
	}
	run := func(retry bool) result {
		model := fmt.Sprintf("abort-quiet-%v", retry)
		rr := &retryRouter{first: model, retry: clearToo, answers: map[string]answer{
			model: {status: http.StatusBadRequest, body: refusedTooLong, abort: true, quiet: true},
		}}
		gw := retryRig(t, rr, retry, nil)
		bad := autoRoutedCount(autoGeneral, "none", model, "client_error")
		var r result
		resp, err := http.Post(gw.URL+endpoint.Chat.Path, "application/json", strings.NewReader(retryBody))
		if err != nil {
			r.err = true
		} else {
			r.status = resp.StatusCode
			if _, err := io.ReadAll(resp.Body); err != nil {
				r.err = true
			}
			resp.Body.Close()
		}
		r.delta = autoRoutedCount(autoGeneral, "none", model, "client_error") - bad
		return r
	}
	off, on := run(false), run(true)
	if off != on {
		t.Errorf("with the retry %+v, without %+v", on, off)
	}
	if !on.err {
		t.Errorf("caller got a whole response %+v, want it broken off", on)
	}
}

// After a 1xx on the second attempt the gateway's own headers are put back on
// the final answer, and the 1xx's own (an early hint's Link) are not added.
func TestAutoRetrySecondInformationalOwnHeaders(t *testing.T) {
	rr := &retryRouter{first: clearModel, retry: clearToo, answers: map[string]answer{
		clearModel: {status: http.StatusBadRequest, body: refusedTooLong},
		clearToo:   {early: true},
	}}
	gw := retryGateway(t, rr, nil)
	resp, _ := postRetry(t, gw.URL, endpoint.Chat.Path, retryBody, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if g := resp.Header.Get("Link"); g != "" {
		t.Errorf("Link = %q, from the dropped 1xx", g)
	}
	if g := resp.Header.Get(openaiproxy.HeaderAutoModel); g != clearToo {
		t.Errorf("%s = %q", openaiproxy.HeaderAutoModel, g)
	}
}

// A wrapped abort in the second attempt is an abort, not a bug: logged as
// one, and the caller gets the first refusal.
func TestAutoRetrySecondWrappedAbort(t *testing.T) {
	var logs bytes.Buffer
	rr := &retryRouter{first: clearModel, retry: clearToo, answers: map[string]answer{
		clearModel: {status: http.StatusBadRequest, body: refusedTooLong},
		clearToo:   {silent: true, abort: true, panicWith: fmt.Errorf("copy: %w", http.ErrAbortHandler)},
	}}
	router := rr.server(t)
	s := mustSealModels(t, sealedModel+","+sealedToo)
	auto := newAutoRouter(mustURL(t, router.URL), s, "", slog.New(slog.NewJSONHandler(&logs, nil)))
	auto.retry = true
	clear := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { rr.answer(w, r, "clear") })
	gw := httptest.NewServer(s.dispatchAuto(clear, clear, auto))
	t.Cleanup(gw.Close)
	resp, body := postRetry(t, gw.URL, endpoint.Chat.Path, retryBody, nil)
	if resp.StatusCode != http.StatusBadRequest || body != refusedTooLong {
		t.Errorf("status %d body %s, want the first refusal", resp.StatusCode, body)
	}
	if strings.Contains(logs.String(), "panicked") {
		t.Errorf("a wrapped abort was logged as a bug: %s", logs.String())
	}
}

// Two 1xx on the second attempt: the gateway's headers, as they were before
// the first, are still put back.
func TestAutoRetrySecondTwoInformational(t *testing.T) {
	rr := &retryRouter{first: clearModel, retry: clearToo, answers: map[string]answer{
		clearModel: {status: http.StatusBadRequest, body: refusedTooLong},
		clearToo:   {early: true, earlyTwice: true},
	}}
	gw := retryGateway(t, rr, nil)
	resp, _ := postRetry(t, gw.URL, endpoint.Chat.Path, retryBody, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if g := resp.Header.Get(openaiproxy.HeaderAutoModel); g != clearToo {
		t.Errorf("%s = %q", openaiproxy.HeaderAutoModel, g)
	}
	if g := resp.Header.Get(openaiproxy.HeaderE2EE); g != openaiproxy.E2EEValueNone {
		t.Errorf("%s = %q", openaiproxy.HeaderE2EE, g)
	}
}

// A second attempt that fails with a body past the hold is still a failure:
// its body is dropped, never let out, and the caller gets the first refusal.
func TestAutoRetrySecondFailsLong(t *testing.T) {
	rr := &retryRouter{first: clearModel, retry: clearToo, answers: map[string]answer{
		clearModel: {status: http.StatusBadRequest, body: refusedTooLong},
		clearToo:   {status: http.StatusServiceUnavailable, body: `{"error":{"message":"` + strings.Repeat("x", maxRefusalBody+10) + `"}}`},
	}}
	gw := retryRig(t, rr, true, nil)
	resp, body := postRetry(t, gw.URL, endpoint.Chat.Path, retryBody, nil)
	if resp.StatusCode != http.StatusBadRequest || body != refusedTooLong {
		t.Errorf("status %d body %.80s, want the first refusal", resp.StatusCode, body)
	}
}

// A caller who leaves while the second attempt is out is not a second model
// that failed, however that attempt then ends.
func TestAutoRetryCallerLeavesDuringSecond(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rr := &retryRouter{first: clearModel, retry: clearToo, answers: map[string]answer{
		clearModel: {status: http.StatusBadRequest, body: refusedTooLong},
		clearToo:   {status: http.StatusBadGateway, body: `{"error":{"message":"gone"}}`, onAnswered: cancel},
	}}
	h := retryRigHandler(t, rr, true, nil)
	failed, gone := autoRetryCount("context_length", "failed"), autoRetryCount("context_length", "caller_gone")
	req := httptest.NewRequest(http.MethodPost, endpoint.Chat.Path, strings.NewReader(retryBody)).WithContext(ctx)
	req.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(httptest.NewRecorder(), req)
	if d := autoRetryCount("context_length", "failed") - failed; d != 0 {
		t.Errorf("failed delta %v, want 0", d)
	}
	if d := autoRetryCount("context_length", "caller_gone") - gone; d != 1 {
		t.Errorf("caller_gone delta %v, want 1", d)
	}
}

// The retry preview is made with the caller's own credential, and passes a
// token count on for a length refusal only.
func TestAutoRetryPreviewRequest(t *testing.T) {
	refusal := strings.Replace(refusedParam, `"metadata":{`, `"metadata":{"requested_tokens":"300000",`, 1)
	rr := &retryRouter{first: clearModel, retry: clearToo, answers: map[string]answer{clearModel: {status: http.StatusBadRequest, body: refusal}}}
	gw := retryRig(t, rr, true, nil)
	if resp, _ := postRetry(t, gw.URL, endpoint.Chat.Path, retryBody, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if rr.retryCred != "Bearer sk-user-key" {
		t.Errorf("retry preview's Authorization = %q, want the caller's", rr.retryCred)
	}
	if v, ok := rr.retryAuto[0]["min_context_tokens"]; ok {
		t.Errorf("min_context_tokens = %v for a parameter refusal", v)
	}
}

// Only a status of 400 or above from the second attempt is a failure.
func TestAutoRetrySecondRedirects(t *testing.T) {
	rr := &retryRouter{first: clearModel, retry: clearToo, answers: map[string]answer{
		clearModel: {status: http.StatusBadRequest, body: refusedTooLong},
		clearToo:   {status: http.StatusMultipleChoices, body: "choices"},
	}}
	gw := retryRig(t, rr, true, nil)
	if resp, body := postRetry(t, gw.URL, endpoint.Chat.Path, retryBody, nil); resp.StatusCode != http.StatusMultipleChoices || body != "choices" {
		t.Errorf("status %d body %s, want the second answer", resp.StatusCode, body)
	}
}

// A header put back after a dropped 1xx does not override the final answer's.
func TestRefusalCatcherKeepsFinalHeaders(t *testing.T) {
	rec := httptest.NewRecorder()
	c := &refusalCatcher{ResponseWriter: rec, catch: isFailureStatus, swallowInfo: true, infoKeys: []string{"X-A", "X-B"}}
	c.Header().Set("X-A", "early")
	c.Header().Set("X-B", "early")
	c.WriteHeader(http.StatusEarlyHints)
	clear(c.Header())
	c.Header().Set("X-A", "final")
	c.WriteHeader(http.StatusOK)
	if a, b := rec.Header().Get("X-A"), rec.Header().Get("X-B"); a != "final" || b != "early" {
		t.Errorf("X-A = %q, X-B = %q; want final and early", a, b)
	}
}

// What the caller and the access log are told about encryption is what
// happened: sealed only when every attempt that was sent went out sealed,
// whichever attempt is answered with and however the second one ends.
func TestAutoRetryMarkersTellWhatWasSent(t *testing.T) {
	ends := map[string]answer{
		"answers":     {},
		"streams":     {stream: true},
		"silent":      {silent: true},
		"after a 1xx": {early: true},
		"fails":       {status: http.StatusServiceUnavailable, body: `{"error":{"message":"down"}}`},
		"refuses":     {status: http.StatusBadRequest, body: refusedParam},
		"aborts":      {silent: true, abort: true},
	}
	for _, first := range []string{sealedModel, clearModel} {
		for _, second := range []string{sealedToo, clearToo, ""} {
			for end, a := range ends {
				t.Run(fmt.Sprintf("%s to %q, %s", first, second, end), func(t *testing.T) {
					var logs syncBuffer
					rr := &retryRouter{first: first, retry: second, answers: map[string]answer{
						first: {status: http.StatusBadRequest, body: refusedTooLong}, second: a,
					}}
					gw := retryRig(t, rr, true, slog.New(slog.NewJSONHandler(&logs, nil)))
					decisions := func() (sealed, pass float64) {
						return sealDecisionCount(sealedModel, "sealed", "in_allowlist") + sealDecisionCount(sealedToo, "sealed", "in_allowlist"),
							sealDecisionCount("other", "passthrough", "not_in_allowlist")
					}
					sealed0, pass0 := decisions()
					resp, _ := postRetry(t, gw.URL, endpoint.Chat.Path, retryBody, nil)
					gw.Close() // the access-log line is written by now
					e2ee, status := openaiproxy.E2EEValueSealed, openaiproxy.TransitStatusEncrypted
					for _, s := range rr.sentChats() {
						if s.path == "clear" {
							e2ee, status = openaiproxy.E2EEValueNone, openaiproxy.TransitStatusPlaintext
						}
					}
					if g := resp.Header.Values(openaiproxy.HeaderE2EE); len(g) != 1 || g[0] != e2ee {
						t.Errorf("%s = %q, want %q", openaiproxy.HeaderE2EE, g, e2ee)
					}
					if g := resp.Header.Values(openaiproxy.HeaderEncryptedTransitStatus); len(g) != 1 || g[0] != status {
						t.Errorf("%s = %q, want %q", openaiproxy.HeaderEncryptedTransitStatus, g, status)
					}
					wantSealed, wantPass := 1.0, 0.0
					if e2ee == openaiproxy.E2EEValueNone {
						wantSealed, wantPass = 0, 1
					}
					if s, p := decisions(); s-sealed0 != wantSealed || p-pass0 != wantPass {
						t.Errorf("seal decisions: sealed +%v passthrough +%v, want +%v +%v", s-sealed0, p-pass0, wantSealed, wantPass)
					}
					if g := accessLine(t, logs.String())["transit"]; g != status {
						t.Errorf("access log transit = %v, want %q", g, status)
					}
				})
			}
		}
	}
}

// The same through the real gateway and its real cleartext path, which fails:
// the first refusal's status and body, marked plaintext.
func TestAutoRetryRealClearSecondFailsMarked(t *testing.T) {
	rr := &retryRouter{first: sealedModel, retry: clearModel,
		sealedPreview: map[string]answer{sealedModel: {status: http.StatusBadRequest, body: refusedTooLong}},
		answers:       map[string]answer{clearModel: {status: http.StatusServiceUnavailable, body: `{"error":{"message":"down"}}`}}}
	gw := retrySealedGateway(t, rr, nil)
	resp, body := postRetry(t, gw.URL, endpoint.Chat.Path, retryBody, nil)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "context_length") {
		t.Errorf("status %d body %s, want the first refusal", resp.StatusCode, body)
	}
	if g := resp.Header.Get(openaiproxy.HeaderE2EE); g != openaiproxy.E2EEValueNone {
		t.Errorf("%s = %q after a cleartext send", openaiproxy.HeaderE2EE, g)
	}
}

// A downgrade's reason goes with the plaintext marker whichever attempt it was,
// through the real sealed path's preferred fallback.
func TestAutoRetryKeepsTheDowngradeReason(t *testing.T) {
	// A provider, but with no key to seal to.
	keyless := answer{status: http.StatusOK, body: `{"object":"routing.preview","providers":[{"address":"0xp","endpoint":"http://127.0.0.1:1","model_id":"m"}]}`}
	refused := answer{status: http.StatusBadRequest, body: refusedTooLong}
	down := answer{status: http.StatusServiceUnavailable, body: `{"error":{"message":"down"}}`}
	for name, tc := range map[string]struct {
		rr     *retryRouter
		status int
	}{
		"first downgraded, retry answers": {&retryRouter{first: sealedModel, retry: clearModel,
			sealedPreview: map[string]answer{sealedModel: keyless}, answers: map[string]answer{sealedModel: refused}}, http.StatusOK},
		"second downgraded, fails": {&retryRouter{first: sealedModel, retry: sealedToo,
			sealedPreview: map[string]answer{sealedModel: refused, sealedToo: keyless}, answers: map[string]answer{sealedToo: down}}, http.StatusBadRequest},
		"first downgraded, passthrough fails": {&retryRouter{first: sealedModel, retry: clearModel,
			sealedPreview: map[string]answer{sealedModel: keyless}, answers: map[string]answer{sealedModel: refused, clearModel: down}}, http.StatusBadRequest},
	} {
		t.Run(name, func(t *testing.T) {
			gw := retrySealedGateway(t, tc.rr, nil)
			pass0 := sealDecisionCount("other", "passthrough", "not_in_allowlist")
			resp, body := postRetry(t, gw.URL, endpoint.Chat.Path, retryBody, map[string]string{openaiproxy.HeaderEncryptedTransit: "preferred"})
			if resp.StatusCode != tc.status {
				t.Fatalf("status %d body %s, want %d", resp.StatusCode, body, tc.status)
			}
			if g := resp.Header.Get(openaiproxy.HeaderE2EE); g != openaiproxy.E2EEValueNone {
				t.Errorf("%s = %q", openaiproxy.HeaderE2EE, g)
			}
			if g := resp.Header.Get(openaiproxy.HeaderEncryptedTransitReason); g != "no_encrypted_provider" {
				t.Errorf("%s = %q, want no_encrypted_provider", openaiproxy.HeaderEncryptedTransitReason, g)
			}
			// The gate's passthrough is counted whichever attempt it was; a
			// downgrade is the sealed path's own and is counted elsewhere. One
			// more is the classification's, which preferred lets out.
			wantPass := 1.0
			if tc.rr.retry == clearModel {
				wantPass++
			}
			if g := sealDecisionCount("other", "passthrough", "not_in_allowlist") - pass0; g != wantPass {
				t.Errorf("passthrough decisions +%v, want +%v", g, wantPass)
			}
		})
	}
}

// The retry's log line has the request line's id, the model the request was sent
// to again, and the status and router request id it failed with; or how the
// preview that named no model was refused, with nothing unbounded the router said.
func TestAutoRetryLogsWhereItWent(t *testing.T) {
	var logs syncBuffer
	rr := &retryRouter{first: sealedModel, retry: clearModel,
		sealedPreview: map[string]answer{sealedModel: {status: http.StatusBadRequest, body: refusedTooLong}},
		answers:       map[string]answer{clearModel: {status: http.StatusServiceUnavailable, body: `{"error":{"message":"down"}}`}}}
	gw := retrySealedGateway(t, rr, slog.New(slog.NewJSONHandler(&logs, nil)))
	postRetry(t, gw.URL, endpoint.Chat.Path, retryBody, nil)
	if want := `"result":"failed","why":"second attempt failed","from_model":"` + sealedModel + `","to_model":"` + clearModel + `","to_status":503,"to_router_request_id":"rid-` + clearModel + `"`; !strings.Contains(logs.String(), want) {
		t.Errorf("no %s in\n%s", want, logs.String())
	}
	var ids []any
	for _, l := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		var line map[string]any
		if json.Unmarshal([]byte(l), &line) == nil && (line["msg"] == "auto retry" || line["msg"] == "request") {
			ids = append(ids, line["request_id"])
		}
	}
	if len(ids) != 2 || ids[0] == nil || ids[0] == "" || ids[0] != ids[1] {
		t.Errorf("request ids of the retry and the request line: %v, want the same one", ids)
	}

	// A preview that names nothing says why.
	var none syncBuffer
	rr = &retryRouter{first: clearModel, answers: map[string]answer{clearModel: {status: http.StatusBadRequest, body: refusedTooLong}}}
	postRetry(t, retrySealedGateway(t, rr, slog.New(slog.NewJSONHandler(&none, nil))).URL, endpoint.Chat.Path, retryBody, nil)
	if want := `"why":"preview refused: 400 auto_no_eligible_model"`; !strings.Contains(none.String(), want) {
		t.Errorf("no %s in\n%s", want, none.String())
	}
}

// The caller's body is kept to retry from only until the first attempt's answer
// starts: a long stream must not hold it.
func TestAutoRetryFreesTheBodyOnceAnswering(t *testing.T) {
	orig := []byte(retryBody)
	choice := &autoChoice{model: sealedModel, body: orig, orig: orig}
	r := httptest.NewRequest(http.MethodPost, endpoint.Chat.Path, bytes.NewReader(orig))
	rec := &autoOutcome{ResponseWriter: httptest.NewRecorder()}
	a := &autoRouter{logger: discardLogger()}
	a.serveWithRetry(rec, r, choice, func(w http.ResponseWriter, got *http.Request, _ string, _ []byte, decided func(sealDecision)) {
		decided(sealDecision{count: func() {}})
		if choice.orig == nil {
			t.Error("the body was gone before the first answer")
		}
		if r.Body != http.NoBody || got.Body != http.NoBody {
			t.Error("the inbound request still holds the body")
		}
		w.WriteHeader(http.StatusOK)
		if choice.orig != nil {
			t.Error("the body is still held while the answer goes out")
		}
	})
}

// Nor may a retried request's: while the answer streams, a request holds no
// more of a large body, by live heap, than it does with the retry off (which is
// one copy on this path, the one the proxy sent).
func TestAutoRetryFreesTheBodyOnceRetried(t *testing.T) {
	const size = 4 << 20
	off := heldWhileAnswering(t, size, false, false)
	for name, refuse := range map[string]bool{"not refused": false, "retried": true} {
		if on := heldWhileAnswering(t, size, true, refuse); on > off+size/2 {
			t.Errorf("%s: %d KiB held while the answer streams, %d KiB with the retry off", name, on>>10, off>>10)
		}
	}
}

// heldWhileAnswering is the live heap a cleartext auto request with a body of
// size bytes adds while its answer streams; refuse has the first model refuse it.
func heldWhileAnswering(t *testing.T, size int, retry, refuse bool) int64 {
	t.Helper()
	live := func() int64 {
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc)
	}
	streaming, done := make(chan struct{}), make(chan struct{})
	want := clearModel
	if refuse {
		want = clearToo
	}
	router := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/routing/preview" {
			b, _ := io.ReadAll(r.Body)
			model := clearModel
			if bytes.Contains(b, []byte(`"retry_reason"`)) {
				model = clearToo
			}
			_, _ = fmt.Fprintf(w, `{"providers":[{"address":"0xp"}],"auto":{"model":%q}}`, model)
			return
		}
		if r.URL.Path != endpoint.Chat.Path {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
		if refuse {
			refuse = false
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, refusedTooLong)
			return
		}
		_, _ = io.WriteString(w, "data: x\n\n")
		w.(http.Flusher).Flush()
		<-done
	}))
	defer router.Close()
	gw := httptest.NewServer(newHandler(allSealedClients(), mustURL(t, router.URL), testOrigins(), "", "",
		noInFlightCap, nil, nil, nil, discardLogger(),
		withEntryPolicy(entryPolicy{sealModels: mustSealModels(t, sealedModel), autoRetry: retry})))
	defer gw.Close()
	defer close(done)

	body := []byte(`{"model":"0g/auto","messages":[{"role":"user","content":"` + strings.Repeat("a", size) + `"}]}`)
	before := live()
	go func() {
		defer close(streaming)
		req, _ := http.NewRequest(http.MethodPost, gw.URL+endpoint.Chat.Path, bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer sk-user-key")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Error(err)
			return
		}
		t.Cleanup(func() { resp.Body.Close() })
		if m := resp.Header.Get(openaiproxy.HeaderAutoModel); resp.StatusCode != http.StatusOK || m != want {
			t.Errorf("status %d from %q, want 200 from %q", resp.StatusCode, m, want)
		}
	}()
	<-streaming
	held := live() - before
	runtime.KeepAlive(body)
	return held
}

// A router value this build does not know reads as required, as on the sealed
// path (route.normalizeTransit).
func TestAutoRetryUnknownTransitReadsAsRequired(t *testing.T) {
	for _, tc := range []struct {
		first, retry string
		sends        int
	}{{"strict", "", 1}, {"", "strict", 1}, {"", " Required ", 1}, {"off", "preferred", 2}, {"", "", 2}} {
		rr := &retryRouter{first: sealedModel, retry: clearModel, firstTransit: tc.first, retryTransit: tc.retry,
			answers: map[string]answer{sealedModel: {status: http.StatusBadRequest, body: refusedTooLong}}}
		gw := retryRig(t, rr, true, nil)
		postRetry(t, gw.URL, endpoint.Chat.Path, retryBody, nil)
		if n := len(rr.sentChats()); n != tc.sends {
			t.Errorf("transit %q then %q: %d sends, want %d", tc.first, tc.retry, n, tc.sends)
		}
	}
}

func TestAutoRetryLogsThePreviewRefusal(t *testing.T) {
	long := strings.Repeat("A", 100_000)
	for code, want := range map[string]string{
		"internal":          `"why":"preview refused: 500 internal"`,
		"a secret prompt\n": `"why":"preview refused: 500"`,
		long:                `"why":"preview refused: 500"`,
	} {
		var logs syncBuffer
		rr := &retryRouter{first: clearModel, retryStatus: http.StatusInternalServerError, retryCode: code,
			answers: map[string]answer{clearModel: {status: http.StatusBadRequest, body: refusedTooLong}}}
		postRetry(t, retrySealedGateway(t, rr, slog.New(slog.NewJSONHandler(&logs, nil))).URL, endpoint.Chat.Path, retryBody, nil)
		if !strings.Contains(logs.String(), want) || len(logs.String()) > 10_000 || strings.Contains(logs.String(), "secret prompt") {
			t.Errorf("code of %d bytes: log of %d bytes, want %s and nothing else of it:\n%.500s", len(code), len(logs.String()), want, logs.String())
		}
	}
}

func TestAutoRetryLogsBoundedModels(t *testing.T) {
	long := strings.Repeat("m", 100_000)
	refused := answer{status: http.StatusBadRequest, body: refusedTooLong}
	for name, tc := range map[string]struct {
		rr   *retryRouter
		line string
	}{
		"from": {&retryRouter{first: long, retry: clearModel, answers: map[string]answer{long: refused}}, `"msg":"auto retry"`},
		"to":   {&retryRouter{first: clearModel, retry: long, answers: map[string]answer{clearModel: refused}}, `"msg":"auto retry"`},
		"refused under required": {&retryRouter{first: sealedModel, retry: long, retryTransit: "required",
			sealedPreview: map[string]answer{sealedModel: refused}}, `"msg":"auto retry chose a model that is not sealed`},
	} {
		var logs syncBuffer
		postRetry(t, retrySealedGateway(t, tc.rr, slog.New(slog.NewJSONHandler(&logs, nil))).URL, endpoint.Chat.Path, retryBody, nil)
		found := false
		for _, l := range strings.Split(logs.String(), "\n") {
			if strings.Contains(l, tc.line) {
				found = true
				if len(l) > 2000 {
					t.Errorf("%s: line of %d bytes", name, len(l))
				}
			}
		}
		if !found {
			t.Errorf("%s: no line with %s", name, tc.line)
		}
	}
}

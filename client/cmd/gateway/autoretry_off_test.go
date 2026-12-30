package main

// With -auto-retry off (the default), the gateway must behave exactly as it
// did before the retry existed. This test runs one fixed set of requests
// through the whole gateway — plain and "0g/auto", sealed and in the clear,
// both surfaces, streamed or not, answered or refused with a 400 or 422 — and
// compares what the caller gets (status, headers, body), every zg_gateway_*
// counter that moved, and the log lines, with
// testdata/autoretry_off_golden.json.
//
// That file was written by this same test run at the commit before the
// retry's, which is why the test uses nothing the retry added. To write it
// again (only ever from a checkout of the commit to compare against; X-0G-Proof-Id
// and X-0G-Proof-Error were added to its exposed response headers by hand):
//
//	ZG_UPDATE_OFF_GOLDEN=1 go test ./cmd/gateway/ -run TestAutoRetryOffMatchesBefore

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/metrics"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/crypto"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

const offGoldenPath = "testdata/autoretry_off_golden.json"

const (
	offClearModel = "deepseek-v4-pro"
	offTooLong    = `{"error":{"message":"The input (300000 tokens) is longer than the model's context length (262144 tokens).",` +
		`"type":"BadRequestError","code":"context_length_exceeded",` +
		`"metadata":{"refusal_reason":"context_length","requested_tokens":"300000","context_limit":"262144"}}}`
	offParam = `{"error":{"message":"tool_choice not supported","type":"invalid_request_error","code":"unsupported_parameter",` +
		`"metadata":{"refusal_reason":"unsupported_parameter"}}}`
	offPlain = `{"error":{"message":"messages: field required","type":"invalid_request_error","code":"invalid_value"}}`
)

// offBehaviour is how the model a request reaches answers it.
type offBehaviour struct {
	status int    // 0 = answer
	body   string // the refusal
}

var offBehaviours = map[string]offBehaviour{
	"ok":        {},
	"400":       {status: http.StatusBadRequest, body: offTooLong},
	"422":       {status: http.StatusUnprocessableEntity, body: offParam},
	"400-plain": {status: http.StatusBadRequest, body: offPlain},
}

type offCase struct {
	Name    string
	path    string
	model   string // what the request names
	target  string // the model that answers ("0g/auto": the one the preview names)
	stream  bool
	answer  string // key of offBehaviours
	headers map[string]string
	body    string // the request's extra top-level fields, JSON, without braces
	content string // the user message's content, JSON; "" = a short text
	// seen collects what the router and the provider were sent.
	seen *[]string
}

func offCases() []offCase {
	var cs []offCase
	for _, path := range []string{endpoint.Chat.Path, endpoint.Anthropic.Path} {
		for _, auto := range []bool{false, true} {
			for _, target := range []string{sealedModel, offClearModel} {
				for _, stream := range []bool{false, true} {
					for _, ans := range []string{"ok", "400", "422", "400-plain"} {
						model := target
						if auto {
							model = "0g/auto"
						}
						cs = append(cs, offCase{
							Name: fmt.Sprintf("%s model=%s target=%s stream=%v answer=%s", path, model, target, stream, ans),
							path: path, model: model, target: target, stream: stream, answer: ans,
						})
					}
				}
			}
		}
	}
	// What would keep the retry from running, or bounds it, with the retry off.
	extra := []struct {
		name, target, answer string
		headers              map[string]string
		body                 string
	}{
		{"required, clear choice", offClearModel, "ok", map[string]string{"X-0G-Encrypted-Transit": "required"}, ""},
		{"required, sealed choice refused", sealedModel, "400", map[string]string{"X-0G-Encrypted-Transit": "required"}, ""},
		{"preferred, sealed choice refused", sealedModel, "422", map[string]string{"X-0G-Encrypted-Transit": "preferred"}, ""},
		{"off, sealed choice refused", sealedModel, "400", map[string]string{"X-0G-Encrypted-Transit": "off"}, ""},
		{"pinned provider header, refused", offClearModel, "400", map[string]string{"X-0G-Provider-Address": "0xabc"}, ""},
		{"fallbacks off header, refused", offClearModel, "422", map[string]string{"X-0G-Provider-Allow-Fallbacks": "false"}, ""},
		{"fallbacks off body, refused", offClearModel, "400", nil, `"provider":{"allow_fallbacks":false}`},
		{"eco tier, refused", offClearModel, "400", nil, ""},
		{"sealed choice, file part", sealedModel, "ok", nil, ""},
	}
	for _, e := range extra {
		model := "0g/auto"
		if e.name == "eco tier, refused" {
			model = "0g/auto-eco"
		}
		oc := offCase{Name: "auto " + e.name, path: endpoint.Chat.Path, model: model, target: e.target,
			answer: e.answer, headers: e.headers, body: e.body}
		if e.name == "sealed choice, file part" {
			oc.content = `[{"type":"text","text":"read this"},{"type":"file","file":{"filename":"a.pdf","file_data":"data:application/pdf;base64,JVBERi0="}}]`
		}
		cs = append(cs, oc)
	}
	// The same file part sent to the sealed model by name.
	cs = append(cs, offCase{Name: "sealed model by name, file part", path: endpoint.Chat.Path, model: sealedModel, target: sealedModel,
		answer: "ok", content: `[{"type":"text","text":"read this"},{"type":"file","file":{"filename":"a.pdf","file_data":"data:application/pdf;base64,JVBERi0="}}]`})
	return cs
}

// offRequest is the request body for c.
func offRequest(c offCase) string {
	content := c.content
	if content == "" {
		content = `"a very long conversation"`
	}
	b := `{"model":"` + c.model + `","max_tokens":100,"messages":[{"role":"user","content":` + content + `}]`
	if c.stream {
		b += `,"stream":true`
	}
	if c.body != "" {
		b += "," + c.body
	}
	return b + "}"
}

// offRouter answers the route preview (the auto layer's precheck and model
// choice) and, for a model sent in the clear, the request itself.
func offRouter(t *testing.T, c offCase) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		*c.seen = append(*c.seen, fmt.Sprintf("router %s %s content-length=%q %s", r.Method, r.URL.Path, r.Header.Get("Content-Length"), b))
		switch r.URL.Path {
		case "/v1/routing/preview":
			var body map[string]any
			_ = json.Unmarshal(b, &body)
			auto, _ := body["auto"].(map[string]any)
			w.Header().Set("Content-Type", "application/json")
			if auto["precheck"] == true {
				_, _ = io.WriteString(w, `{"providers":[],"auto":{"enabled":true}}`)
				return
			}
			_, _ = fmt.Fprintf(w, `{"providers":[{"address":"0xp"}],"auto":{"model":%q,"tier":"eco"}}`, c.target)
		case endpoint.Chat.Path, endpoint.Anthropic.Path:
			offAnswerClear(w, r.URL.Path, c)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func offAnswerClear(w http.ResponseWriter, path string, c offCase) {
	w.Header().Set("X-Request-ID", "rid-router")
	if a := offBehaviours[c.answer]; a.status != 0 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(a.status)
		_, _ = io.WriteString(w, a.body)
		return
	}
	if !c.stream {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"x","model":"`+c.target+`","choices":[{"index":0,"message":{"role":"assistant","content":"pong"}}]}`)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	if path == endpoint.Anthropic.Path {
		_, _ = io.WriteString(w, "event: message_start\ndata: {\"type\":\"message_start\"}\n\n")
		w.(http.Flusher).Flush()
		_, _ = io.WriteString(w, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
		return
	}
	_, _ = io.WriteString(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"po\"}}]}\n\n")
	w.(http.Flusher).Flush()
	_, _ = io.WriteString(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ng\"}}]}\n\ndata: [DONE]\n\n")
}

// offProvider stands in for the provider enclave on the sealed path: it opens
// the request and seals its answer to the caller, streamed or not, on either
// surface; a refusal comes back in the clear, as a provider's errors do.
func offProvider(t *testing.T, encPriv crypto.PrivateKey, c offCase) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if a := offBehaviours[c.answer]; a.status != 0 {
			*c.seen = append(*c.seen, fmt.Sprintf("provider %s %s (refused)", r.Method, r.URL.Path))
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(a.status)
			_, _ = io.WriteString(w, a.body)
			return
		}
		var env wire.Request
		if err := json.Unmarshal(body, &env); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		e2ee, err := env.E2EE()
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		opened, err := wire.OpenRequest(encPriv, env)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		delete(opened, "_e2ee")
		ob, _ := json.Marshal(opened)
		*c.seen = append(*c.seen, fmt.Sprintf("provider %s %s opened %s", r.Method, r.URL.Path, ob))
		ephPub, _ := base64.RawURLEncoding.DecodeString(e2ee.ClientEphPub)
		anthropic := strings.HasSuffix(r.URL.Path, endpoint.Anthropic.Path)
		profile := wire.ProfileChat
		if anthropic {
			profile = wire.ProfileAnthropic
		}
		if !c.stream {
			resp := wire.Response{
				"id":      json.RawMessage(`"x"`),
				"model":   json.RawMessage(`"` + c.target + `"`),
				"choices": json.RawMessage(`[{"index":0,"message":{"role":"assistant","content":"pong"},"finish_reason":"stop"}]`),
			}
			var fields []string
			if anthropic {
				resp = wire.Response{
					"id":          json.RawMessage(`"msg_1"`),
					"type":        json.RawMessage(`"message"`),
					"role":        json.RawMessage(`"assistant"`),
					"model":       json.RawMessage(`"` + c.target + `"`),
					"content":     json.RawMessage(`[{"type":"text","text":"pong"}]`),
					"stop_reason": json.RawMessage(`"end_turn"`),
				}
				fields, _ = wire.ResponseSealedFieldsForFrame(profile, resp)
			}
			sealed, err := wire.SealResponseFor(profile, crypto.PublicKey(ephPub), resp, fields)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(sealed)
			return
		}
		sealer, err := wire.NewResponseSealerFor(profile, crypto.PublicKey(ephPub))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		frames := []wire.Response{
			{"choices": json.RawMessage(`[{"index":0,"delta":{"content":"po"}}]`)},
			{"choices": json.RawMessage(`[{"index":0,"delta":{"content":"ng"}}]`)},
		}
		if anthropic {
			frames = []wire.Response{
				{"type": json.RawMessage(`"message_start"`), "message": json.RawMessage(`{"id":"msg_1","role":"assistant","content":[],"usage":{"input_tokens":1}}`)},
				{"type": json.RawMessage(`"content_block_start"`), "index": json.RawMessage(`0`), "content_block": json.RawMessage(`{"type":"text","text":""}`)},
				{"type": json.RawMessage(`"content_block_delta"`), "index": json.RawMessage(`0`), "delta": json.RawMessage(`{"type":"text_delta","text":"pong"}`)},
				{"type": json.RawMessage(`"content_block_stop"`), "index": json.RawMessage(`0`)},
				{"type": json.RawMessage(`"message_stop"`)},
			}
		}
		w.Header().Set("Content-Type", "text/event-stream")
		for i, f := range frames {
			var fields []string
			if anthropic {
				fields, _ = wire.ResponseSealedFieldsForFrame(profile, f)
			}
			sealed, err := sealer.SealFrame(f, fields, i == len(frames)-1)
			if err != nil {
				t.Errorf("seal frame: %v", err)
				return
			}
			b, _ := json.Marshal(sealed)
			_, _ = w.Write([]byte("data: "))
			_, _ = w.Write(b)
			_, _ = w.Write([]byte("\n\n"))
			w.(http.Flusher).Flush()
		}
		if !anthropic {
			_, _ = w.Write([]byte("data: [DONE]\n\n"))
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// offOutcome is what one request comes to.
type offOutcome struct {
	Name     string             `json:"name"`
	Status   int                `json:"status"`
	Header   map[string]string  `json:"header"`
	Body     string             `json:"body"`
	Counters map[string]float64 `json:"counters"`
	Log      []map[string]any   `json:"log"`
	Upstream []string           `json:"upstream"`
}

// offCounters reads every zg_gateway_* counter and histogram count.
func offCounters() map[string]float64 {
	rec := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	out := map[string]float64{}
	for _, line := range strings.Split(rec.Body.String(), "\n") {
		if !strings.HasPrefix(line, "zg_gateway_") || strings.Contains(line, "_bucket{") || strings.Contains(line, "_sum") {
			continue
		}
		i := strings.LastIndexByte(line, ' ')
		f, _ := strconv.ParseFloat(line[i+1:], 64)
		out[line[:i]] = f
	}
	return out
}

var offHostPort = regexp.MustCompile(`127\.0\.0\.1:\d+`)

func offRun(t *testing.T, c offCase) offOutcome {
	var seen []string
	c.seen = &seen
	encPriv, encPub, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	router := offRouter(t, c)
	prov := offProvider(t, encPriv, c)
	signer := "0x" + strings.Repeat("ab", 20)
	clients := map[string]*core.Client{}
	for _, ep := range []endpoint.Endpoint{endpoint.Chat, endpoint.Anthropic} {
		clients[ep.Path] = core.New(core.Provider{URL: prov.URL + ep.Path, Endpoint: prov.URL, EncPubKey: encPub, SignerAddr: signer}, core.WithEndpoint(ep))
	}
	var logs bytes.Buffer
	gw := httptest.NewServer(newHandler(clients, mustURL(t, router.URL), testOrigins(), "", "",
		noInFlightCap, nil, nil, nil, slog.New(slog.NewJSONHandler(&logs, nil)),
		withEntryPolicy(entryPolicy{sealModels: mustSealModels(t, sealedModel)})))
	t.Cleanup(gw.Close)

	before := offCounters()
	req, _ := http.NewRequest(http.MethodPost, gw.URL+c.path, strings.NewReader(offRequest(c)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer sk-user-key")
	req.Header.Set("Origin", testOrigins()[0])
	for k, v := range c.headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s: %v", c.Name, err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	gw.Close() // the access log line is written once the handler has returned
	after := offCounters()

	rid := resp.Header.Get("X-Request-ID")
	norm := func(s string) string {
		for _, id := range strings.Split(rid, ",") {
			if id = strings.TrimSpace(id); id != "" && id != "rid-router" {
				s = strings.ReplaceAll(s, id, "<gateway-request-id>")
			}
		}
		return offHostPort.ReplaceAllString(s, "<host>")
	}
	o := offOutcome{Name: c.Name, Status: resp.StatusCode, Header: map[string]string{}, Body: norm(string(body)), Counters: map[string]float64{}}
	for k, v := range resp.Header {
		if k == "Date" || k == "Content-Length" && c.stream {
			continue
		}
		o.Header[k] = norm(strings.Join(v, ", "))
	}
	for k, v := range after {
		if d := v - before[k]; d != 0 {
			o.Counters[k] = d
		}
	}
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(norm(line)), &m); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		delete(m, "time")
		delete(m, "duration_ms")
		o.Log = append(o.Log, m)
	}
	for _, s := range seen {
		o.Upstream = append(o.Upstream, norm(s))
	}
	return o
}

func TestAutoRetryOffMatchesBefore(t *testing.T) {
	var got []offOutcome
	for _, c := range offCases() {
		got = append(got, offRun(t, c))
	}
	sort.Slice(got, func(i, j int) bool { return got[i].Name < got[j].Name })
	if os.Getenv("ZG_UPDATE_OFF_GOLDEN") != "" {
		b, _ := json.MarshalIndent(got, "", "  ")
		if err := os.WriteFile(offGoldenPath, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("wrote %s (%d cases)", offGoldenPath, len(got))
		return
	}
	raw, err := os.ReadFile(offGoldenPath)
	if err != nil {
		t.Fatal(err)
	}
	var want []offOutcome
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Fatalf("%d cases, golden has %d", len(got), len(want))
	}
	for i := range got {
		// Through JSON both ways, so numbers and maps compare alike.
		g, _ := json.Marshal(got[i])
		w, _ := json.Marshal(want[i])
		if !bytes.Equal(g, w) {
			t.Errorf("%s:\n got  %s\n want %s", got[i].Name, g, w)
		}
	}
}

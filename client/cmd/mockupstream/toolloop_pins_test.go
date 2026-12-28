package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/crypto"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/proof"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// SM2, S6a: round 1's 429, or a 5xx the router wrote, is tried on another
// provider, and the attempt it replaced is not listed (S3); from round 2 on,
// the pinned provider's is not tried again, on it or another: the round is
// SM3, the request E10 with X-Should-Retry: false (round 1 was charged).
func TestToolLoopRetriedAttemptsAndThePin(t *testing.T) {
	routerErr := []byte(`{"error":{"message":"try later","type":"server_error","code":"upstream_busy"}}`)
	for _, tc := range []struct {
		name   string
		round  int
		status int
		// want: the caller's status, the chat requests the router saw, the
		// listing and X-Should-Retry.
		wantStatus int
		chats      int
		tools      string
		retry      string
	}{
		{"SM2 429", 1, 429, 200, 3, "model*2 web-search*1", ""},
		{"SM2 router 502", 1, 502, 200, 3, "model*2 web-search*1", ""},
		{"S6a 429", 2, 429, 429, 2, "model*1 web-search*1", "false"},
		{"S6a router 502", 2, 502, 502, 2, "model*1 web-search*1", "false"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Three providers: a round tried again has where to go.
			cfg := testConfig()
			cfg.Providers = 3
			gw, tp := loopGateway(t, loopOpts{cfg: cfg})
			var mu sync.Mutex
			seen := 0
			tp.rewrite = func(path string, status int, body []byte) (int, []byte) {
				if path != endpoint.Chat.Path {
					return status, body
				}
				mu.Lock()
				defer mu.Unlock()
				if seen++; seen == tc.round {
					return tc.status, routerErr
				}
				return status, body
			}
			resp, raw := post(t, gw, endpoint.Chat.Path, chatBody(searchIn(1, "q"), searchTool))
			body := decode(t, raw)
			if resp.StatusCode != tc.wantStatus || resp.Header.Get("X-Should-Retry") != tc.retry {
				t.Errorf("%d %v %s", resp.StatusCode, resp.Header, raw)
			}
			if got := chargesOf(body); got != tc.tools {
				t.Errorf("x_0g_trace %q, want %q", got, tc.tools)
			}
			if n := len(tp.to(endpoint.Chat.Path)); n != tc.chats {
				t.Errorf("%d chat requests, want %d", n, tc.chats)
			}
			if tc.round == 1 {
				// The replaced attempt costs nothing, and the trace names the
				// last round's id.
				ids := callIDs(tp)
				if tr, _ := body["x_0g_trace"].(map[string]any); len(ids) != 3 || tr["request_id"] != ids[2] {
					t.Errorf("trace %v, calls %q", tr, ids)
				}
			} else if e, _ := body["error"].(map[string]any); e["code"] != "upstream_busy" {
				t.Errorf("E10 passes the router's error on: %s", raw)
			}
			if tc.round == 2 {
				// Round 2 went to round 1's provider only.
				chats := tp.to(endpoint.Chat.Path)
				if pin := chats[1].header.Get("X-0G-Provider-Address"); pin == "" {
					t.Errorf("round 2 not pinned: %v", chats[1].header)
				}
			}
		})
	}
}

// SM5, E11 end to end: a streamed round whose usage chunk came and that then
// could not be used (here its §8 signature does not verify) was charged:
// the committed stream ends with invalid_sealed_response, the round listed,
// and the failure is counted as charged, not maybe charged (SM7).
func TestToolLoopSM5AfterTheUsageChunk(t *testing.T) {
	gw, tp := loopGateway(t, loopOpts{})
	tp.rewrite = func(path string, status int, body []byte) (int, []byte) {
		if strings.Contains(path, "/signature/") && status == 200 {
			var sig map[string]any
			if json.Unmarshal(body, &sig) == nil {
				// Another text signed: a signature of the wrong response.
				sig["text"] = "not this response"
				out, _ := json.Marshal(sig)
				return status, out
			}
		}
		return status, body
	}
	charged := `tool_loop_failed_charged_total{charge="charged",failure="E11",format="chat",stream="true"}`
	maybe := `tool_loop_failed_charged_total{charge="maybe",failure="E11",format="chat",stream="true"}`
	before, beforeMaybe := scrape(t, charged), scrape(t, maybe)
	resp, raw := post(t, gw, endpoint.Chat.Path, chatBody(searchIn(1, "q"), searchTool+`,"stream":true`))
	if resp.StatusCode != 200 {
		t.Fatalf("%d %s", resp.StatusCode, raw)
	}
	m, done := lastFrame(t, raw)
	e, _ := m["error"].(map[string]any)
	if done || e["code"] != "invalid_sealed_response" || chargesOf(m) != "no trace" {
		t.Errorf("last frame %v, [DONE] %v", m, done)
	}
	if scrape(t, charged)-before != 1 || scrape(t, maybe) != beforeMaybe {
		t.Errorf("SM5 not counted as charged: charged +%v, maybe +%v", scrape(t, charged)-before, scrape(t, maybe)-beforeMaybe)
	}
}

// usageThenTooManyCalls is the fixture with a streamed chat round of its
// own: a role chunk, then one final chunk that carries the usage and 65
// tool-call indexes, past what the loop holds of a round (L5).
func usageThenTooManyCalls(t *testing.T) func(s *server) http.Handler {
	var calls []map[string]any
	for i := range 65 {
		calls = append(calls, map[string]any{"index": i, "id": fmt.Sprintf("c%d", i), "type": "function",
			"function": map[string]any{"name": fmt.Sprintf("f%d", i), "arguments": "{}"}})
	}
	first, _ := json.Marshal([]any{map[string]any{"index": 0, "delta": map[string]any{"role": "assistant"}}})
	last, _ := json.Marshal([]any{map[string]any{"index": 0, "delta": map[string]any{"tool_calls": calls}, "finish_reason": "tool_calls"}})
	return chatRoundOf(t, wire.Response{"choices": first}, wire.Response{"choices": last})
}

// chatRoundOf is the fixture with every streamed chat round made of chunks,
// the last of them final and with the usage. Every other request is the
// fixture's.
func chatRoundOf(t *testing.T, chunks ...wire.Response) func(s *server) http.Handler {
	return func(s *server) http.Handler {
		next := s.handler()
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(body))
			if r.URL.Path != endpoint.Chat.Path || !bytes.Contains(body, []byte(`"stream":true`)) {
				next.ServeHTTP(w, r)
				return
			}
			var env wire.Request
			if err := json.Unmarshal(body, &env); err != nil {
				t.Errorf("request: %v", err)
				return
			}
			meta, err := env.E2EE()
			if err != nil {
				t.Errorf("request: %v", err)
				return
			}
			if _, err := s.open(wire.ProfileChat, env); err != nil {
				t.Errorf("open: %v", err)
				return
			}
			ephPub, _ := b64.DecodeString(meta.ClientEphPub)
			reqH, err := proof.FrameBindingHash(env)
			if err != nil {
				t.Errorf("bind: %v", err)
				return
			}
			chatKey, _ := newChatKey()
			sealer, err := wire.NewResponseSealerFor(wire.ProfileChat, crypto.PublicKey(ephPub), "x_0g_trace")
			if err != nil {
				t.Errorf("sealer: %v", err)
				return
			}
			binder := proof.NewStreamBinderFromReqHash(reqH)
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("ZG-Res-Key", chatKey)
			w.WriteHeader(http.StatusOK)
			for i, chunk := range chunks {
				final := i == len(chunks)-1
				frame := wire.Response{"id": json.RawMessage(`"chatcmpl-x"`), "object": json.RawMessage(`"chat.completion.chunk"`),
					"created": json.RawMessage(`1`), "model": s.modelRaw}
				for k, v := range chunk {
					frame[k] = v
				}
				if final {
					frame["usage"] = s.usageRaw
				}
				sealed, err := sealer.SealFrame(frame, nil, final)
				if err != nil {
					t.Errorf("seal: %v", err)
					return
				}
				if err := binder.AddFrame(sealed); err != nil {
					t.Errorf("bind frame: %v", err)
					return
				}
				if final {
					text, _ := binder.Text()
					s.sigs.put(chatKey, s.sign(text))
					sealed["x_0g_trace"] = mockTrace(chatKey)
				}
				b, _ := json.Marshal(sealed)
				fmt.Fprintf(w, "data: %s\n\n", b)
				w.(http.Flusher).Flush()
			}
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
		})
	}
}

// SM5, F4, L5: a frame the loop cannot take that comes with, or after, the
// round's usage chunk is a round that was charged and cannot be used: E11,
// counted as charged (SM5), not maybe charged (SM7).
func TestToolLoopFrameRefusedAfterTheUsageChunk(t *testing.T) {
	gw, _ := loopGateway(t, loopOpts{inner: usageThenTooManyCalls(t)})
	charged := `tool_loop_failed_charged_total{charge="charged",failure="E11",format="chat",stream="true"}`
	maybe := `tool_loop_failed_charged_total{charge="maybe",failure="E11",format="chat",stream="true"}`
	before, beforeMaybe := scrape(t, charged), scrape(t, maybe)
	resp, raw := post(t, gw, endpoint.Chat.Path, chatBody("hi", searchTool+`,"stream":true`))
	if resp.StatusCode != 200 {
		t.Fatalf("%d %s", resp.StatusCode, raw)
	}
	m, done := lastFrame(t, raw)
	e, _ := m["error"].(map[string]any)
	if done || e["code"] != "invalid_sealed_response" || chargesOf(m) != "no trace" {
		t.Errorf("last frame %v, [DONE] %v", m, done)
	}
	if scrape(t, charged)-before != 1 || scrape(t, maybe) != beforeMaybe {
		t.Errorf("not counted as charged: charged +%v, maybe +%v", scrape(t, charged)-before, scrape(t, maybe)-beforeMaybe)
	}
}

// L4: a completed request's access-log line names its last model round: its
// status and its router request id, as x_0g_trace names it; and the ids of all
// its calls, once each, as each is a charge at the router.
func TestToolLoopAccessLogOfACompletedRequest(t *testing.T) {
	gw, tp, lines := loggedLoopGateway(t, loopOpts{}, nil)
	req, _ := http.NewRequest(http.MethodPost, gw.URL()+endpoint.Chat.Path, strings.NewReader(chatBody(searchIn(1, "q"), searchTool)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer sk-test")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	body := decode(t, raw)
	ids := callIDs(tp) // round 1, the search, round 2
	tr, _ := body["x_0g_trace"].(map[string]any)
	if resp.StatusCode != 200 || len(ids) != 3 || ids[0] == ids[2] || tr["request_id"] != ids[2] {
		t.Fatalf("%d %s", resp.StatusCode, raw)
	}
	ls := waitLines(t, lines, 1)
	if len(ls) != 1 {
		t.Fatalf("lines %v", ls)
	}
	if l := ls[0]; l["upstream_status"] != 200.0 || l["router_request_id"] != ids[2] || !reflect.DeepEqual(l["tool_request_ids"], []any{ids[0], ids[1], ids[2]}) {
		t.Errorf("line %v, want round 2's id and all of %q", l, ids)
	}
}

// x_0g_trace's totals end to end, chat and messages, whole and streamed, over
// what the router may report: wei past an int64 is summed exactly; two
// currencies, or a model round with no billing, leave the total out; a search
// with no billing cost nothing.
func TestToolLoopTraceTotals(t *testing.T) {
	const wei = "123456789012345678901"
	model := map[string]string{"currency": "0g", "input_cost": wei, "output_cost": "1", "total_cost": "123456789012345678902"}
	search := map[string]string{"currency": "0g", "total_cost": wei}
	for _, tc := range []struct {
		name string
		// The billing of each model round's trace and of the search's; nil: none.
		model, search map[string]string
		want          string
	}{
		{"wei", model, search, `{"currency":"0g","input_cost":"370370367037037036703","output_cost":"2","total_cost":"370370367037037036705","web_search_cost":"` + wei + `"}`},
		{"two currencies", model, map[string]string{"currency": "usd", "total_cost": "1"}, "null"},
		{"no model billing", nil, search, "null"},
		{"no search billing", model, nil, `{"currency":"0g","input_cost":"246913578024691357802","output_cost":"2","total_cost":"246913578024691357804"}`},
	} {
		for _, path := range []string{endpoint.Chat.Path, endpoint.Anthropic.Path} {
			for _, stream := range []bool{false, true} {
				gw, tp := loopGateway(t, loopOpts{})
				tp.rewrite = func(p string, status int, body []byte) (int, []byte) {
					billing := tc.model
					if p == "/v1/tools/run" {
						billing = tc.search
					} else if p != path {
						return status, body
					}
					// A stream's trace is in its last frame.
					lines := strings.Split(string(body), "\n")
					for i, line := range lines {
						at := strings.Index(line, "{")
						var m map[string]json.RawMessage
						var trace map[string]any
						if at < 0 || json.Unmarshal([]byte(line[at:]), &m) != nil || json.Unmarshal(m["x_0g_trace"], &trace) != nil {
							continue
						}
						delete(trace, "billing")
						if billing != nil {
							trace["billing"] = billing
						}
						m["x_0g_trace"], _ = json.Marshal(trace)
						b, _ := json.Marshal(m)
						lines[i] = line[:at] + string(b)
					}
					return status, []byte(strings.Join(lines, "\n"))
				}
				extra := searchTool
				if stream {
					extra += `,"stream":true`
				}
				body := chatBody(searchIn(1, "q"), extra)
				if path == endpoint.Anthropic.Path {
					body = anthropicBody(searchIn(1, "q"), extra)
				}
				resp, raw := post(t, gw, path, body)
				if resp.StatusCode != http.StatusOK || strings.Count(string(raw), `"x_0g_trace"`) != 1 {
					t.Fatalf("%s %s stream %v: %d %s", tc.name, path, stream, resp.StatusCode, raw)
				}
				docs := []string{string(raw)}
				if stream {
					_, _, docs = readSSE(t, raw)
				}
				for _, d := range docs {
					if !strings.Contains(d, `"x_0g_trace"`) {
						continue
					}
					tr, _ := decode(t, []byte(d))["x_0g_trace"].(map[string]any)
					if got, _ := json.Marshal(tr["billing"]); string(got) != tc.want || tr["provider"] != tp.to(path)[0].header.Get("X-0G-Provider-Address") {
						t.Errorf("%s %s stream %v: trace %v, want billing %s", tc.name, path, stream, tr, tc.want)
					}
				}
			}
		}
	}
}

// The provider in a loop's x_0g_trace: its identity is the round's trace's when
// the preview named none and the trace is about the provider sealed to; and a
// request whose round 1 was refused names no provider, as nothing served it.
func TestToolLoopTraceProvider(t *testing.T) {
	const sealedTo = "0x1000000000000000000000000000000000000001"
	for _, path := range []string{endpoint.Chat.Path, endpoint.Anthropic.Path} {
		for _, stream := range []bool{false, true} {
			for _, refused := range []bool{false, true} {
				gw, tp := loopGateway(t, loopOpts{})
				tp.rewrite = func(p string, status int, body []byte) (int, []byte) {
					if p != path {
						return status, body
					}
					if refused {
						return http.StatusBadRequest, []byte(`{"error":{"message":"no","type":"invalid_request_error","code":"bad"}}`)
					}
					s := strings.ReplaceAll(string(body), mockTraceProvider, sealedTo)
					return status, []byte(strings.ReplaceAll(s, mockTraceIdentity, "0g"))
				}
				extra := searchTool
				if stream {
					extra += `,"stream":true`
				}
				body := chatBody(searchIn(1, "q"), extra)
				if path == endpoint.Anthropic.Path {
					body = anthropicBody(searchIn(1, "q"), extra)
				}
				_, raw := post(t, gw, path, body)
				if got := tp.to(path)[0].header.Get("X-0G-Provider-Address"); got != sealedTo {
					t.Fatalf("sealed to %s", got)
				}
				want := `"provider":"` + sealedTo + `","provider_identity":"0g"`
				_, trace, _ := strings.Cut(string(raw), `"x_0g_trace":`)
				if refused && stream && path == endpoint.Anthropic.Path {
					// Committed before round 1: an error frame, which has no trace.
					if trace != "" || !strings.Contains(string(raw), `"error"`) {
						t.Errorf("%s: %s", path, raw)
					}
					continue
				}
				if trace == "" || refused && strings.Contains(trace, `"provider`) || !refused && !strings.Contains(trace, want) {
					t.Errorf("%s stream %v refused %v: %s", path, stream, refused, raw)
				}
			}
		}
	}
}

// A provider that fails midway, in a chunk with no choices, and then sends its
// usage and ends the stream in order: the part that came is not passed off as
// the whole answer. An empty error on a chunk is none.
func TestToolLoopProviderErrorChunkEndsTheStream(t *testing.T) {
	part := wire.Response{"choices": json.RawMessage(`[{"index":0,"delta":{"role":"assistant","content":"half an ans"}}]`)}
	usage := wire.Response{"choices": json.RawMessage(`[]`)}
	for _, tc := range []struct {
		err    string
		failed bool
	}{{`{"message":"SECRET upstream failed"}`, true}, {`{}`, false}} {
		gw, _, lines := loggedLoopGateway(t, loopOpts{inner: chatRoundOf(t, part,
			wire.Response{"choices": json.RawMessage(`[]`), "error": json.RawMessage(tc.err)}, usage)}, nil)
		resp, raw := post(t, &httptest.Server{URL: gw.URL()}, endpoint.Chat.Path, chatBody("hi", searchTool+`,"stream":true`))
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), "half an ans") {
			t.Fatalf("%s: %d %s", tc.err, resp.StatusCode, raw)
		}
		m, done := lastFrame(t, raw)
		e, _ := m["error"].(map[string]any)
		if done == tc.failed || (e["code"] == "provider_error") != tc.failed || strings.Contains(string(raw), "SECRET") {
			t.Errorf("%s: %s", tc.err, raw)
		}
		if msg := e["message"]; tc.failed && msg != "the model's provider reported an error; the answer is not complete" {
			t.Errorf("%s: message %v", tc.err, msg)
		}
		if code := waitLines(t, lines, 1)[0]["code"]; (code == "provider_error") != tc.failed {
			t.Errorf("%s: logged code %v", tc.err, code)
		}
	}
}

// The same on messages, whose rounds are buffered: a 200 that is an error is
// not framed as an empty answer. A caller who asked for no stream gets it.
func TestToolLoopProviderErrorAnswerOnMessages(t *testing.T) {
	inner := func(s *server) http.Handler {
		next := s.handler()
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != endpoint.Anthropic.Path {
				next.ServeHTTP(w, r)
				return
			}
			var env wire.Request
			if err := json.NewDecoder(r.Body).Decode(&env); err != nil {
				t.Errorf("request: %v", err)
				return
			}
			meta, err := env.E2EE()
			if err != nil {
				t.Errorf("request: %v", err)
				return
			}
			ephPub, _ := b64.DecodeString(meta.ClientEphPub)
			reqH, _ := proof.FrameBindingHash(env)
			frame := wire.Response{"type": json.RawMessage(`"error"`), "error": json.RawMessage(`{"type":"api_error","message":"SECRET upstream failed"}`)}
			fields, err := wire.ResponseSealedFieldsForFrame(wire.ProfileAnthropic, frame)
			if err != nil {
				t.Errorf("fields: %v", err)
				return
			}
			sealed, err := wire.SealResponseFor(wire.ProfileAnthropic, crypto.PublicKey(ephPub), frame, fields)
			if err != nil {
				t.Errorf("seal: %v", err)
				return
			}
			respH, _ := proof.FrameBindingHash(sealed)
			chatKey, _ := newChatKey()
			s.sigs.put(chatKey, s.sign(proof.SignedTextE2EEFromHashes(reqH, respH)))
			w.Header().Set("ZG-Res-Key", chatKey)
			writeJSON(w, http.StatusOK, sealed)
		})
	}
	gw, _, lines := loggedLoopGateway(t, loopOpts{inner: inner}, nil)
	resp, raw := post(t, &httptest.Server{URL: gw.URL()}, endpoint.Anthropic.Path, anthropicBody("hi", searchTool+`,"stream":true`))
	m, _ := lastFrame(t, raw)
	e, _ := m["error"].(map[string]any)
	if resp.StatusCode != http.StatusOK || m["type"] != "error" || e["code"] != "provider_error" ||
		strings.Contains(string(raw), "message_start") || strings.Contains(string(raw), "SECRET") {
		t.Errorf("stream: %d %s", resp.StatusCode, raw)
	}
	if l := waitLines(t, lines, 1)[0]; l["tool_loop_failure"] != "E11" || l["code"] != "provider_error" {
		t.Errorf("log line %v", l)
	}
	resp, raw = post(t, &httptest.Server{URL: gw.URL()}, endpoint.Anthropic.Path, anthropicBody("hi", searchTool))
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), "SECRET upstream failed") {
		t.Errorf("no stream: %d %s", resp.StatusCode, raw)
	}
}

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/protocol/crypto"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// What a comparison run (cmd/gwcompare, scripts/compare-gateways.sh) needs of
// the fixture beyond its sealed happy path, on the inference surfaces (chat,
// messages, images, transcriptions, embeddings; not previews or decisions):
//
//   - With -plaintext, a request that is not sealed, on the router's paths (not
//     /v1/proxy/…, a provider's), gets a plaintext answer, as the router would
//     give, instead of the 400 a provider enclave gives. It echoes what the
//     fixture received (body and headers), so a gateway that forwards a request
//     differently answers differently.
//   - X-0G-Mock-Status: NNN answers NNN in the router's error format, sealed or
//     not. The gateway forwards X-0G-* headers upstream on both paths.
//   - X-0G-Mock-Key-Expired: <token>, on a sealed request, answers the first
//     request with that token 409 e2ee_key_mismatch and rotates the fixture's
//     key, as a broker upgrade does: the pubkey endpoint then serves a new key,
//     and a request sealed to any key the fixture has served still opens. A
//     gateway that re-reads the key and seals again succeeds.
//   - X-0G-Mock-Drop: <token> answers the first request with that token 200 and
//     the event-stream headers, then drops the connection before any frame, as
//     a provider that fails mid-answer does; the next request with it is served
//     as usual, so a gateway that falls back to another candidate succeeds.
//     "always" drops every request.
//   - X-0G-Mock-Answer: <kind> answers every request with a 200 a gateway
//     cannot use, sealed or not: "undecodable" (a JSON body cut short),
//     "unopenable" (a JSON object that is no sealed response) or "not-stream"
//     (a whole JSON body, not an event stream, to a request for one).
//     <kind>/<token> does so only for the first request with that token, as
//     X-0G-Mock-Drop does.
//   - X-0G-Mock-Trace: <trace> on any request records which of the above fired
//     for it (status, key-expired, drop, answer), and GET /v1/mock/fired?trace=
//     <trace> lists them: {"fired":[…]}. A gateway forwards the header on every
//     attempt, so a comparison can tell a case whose script never reached the
//     fixture (a request that went another way) from one that was answered
//     alike on both sides. Up to maxTraces traces are kept, the oldest dropped.
//   - With -plaintext, GET and HEAD /v1/tools (the router's tool catalog) and
//     GET /v1/models are answered 200 with an echo of the request (method,
//     path, query, headers) beside an empty list, and an X-0G-Mock-Echo header
//     naming the method and path, so a request a gateway forwards there shows
//     that it was forwarded, and how. Any other request whose path starts with
//     /v1/tools (the rest of the namespace, and /v1/toolsx and the like) is
//     answered 404 mock_no_route with the same echo.
//
// Every answer here carries the headers a router adds (mockRouterHeaders).

const (
	headerMockStatus     = "X-0G-Mock-Status"
	headerMockKeyExpired = "X-0G-Mock-Key-Expired"
	headerMockDrop       = "X-0G-Mock-Drop"
	headerMockAnswer     = "X-0G-Mock-Answer"
	headerMockTrace      = "X-0G-Mock-Trace"
	headerMockEcho       = "X-0G-Mock-Echo"
	// mockDropAlways drops every request that names it.
	mockDropAlways = "always"
	// maxTraces bounds the traces kept for /v1/mock/fired.
	maxTraces = 4096
)

// firedLog is what fired per X-0G-Mock-Trace, the oldest trace dropped past
// maxTraces.
type firedLog struct {
	mu    sync.Mutex
	by    map[string][]string
	order []string
}

func (f *firedLog) note(trace, what string) {
	if trace == "" {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.by == nil {
		f.by = map[string][]string{}
	}
	if _, ok := f.by[trace]; !ok {
		f.order = append(f.order, trace)
		if len(f.order) > maxTraces {
			delete(f.by, f.order[0])
			f.order = f.order[1:]
		}
	}
	f.by[trace] = append(f.by[trace], what)
}

func (f *firedLog) get(trace string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string{}, f.by[trace]...)
}

// mockRouterHeaders are set on every answer of scripted: headers the router
// adds, which a gateway passes on or not.
var mockRouterHeaders = map[string]string{
	"X-Request-ID":                   "mock-router-request-id",
	"X-RateLimit-Remaining-Requests": "99",
	"X-0G-Params-Ignored":            "mock_param",
	"ZG-Res-Key":                     "mock-plain-res-key",
}

// inferencePath reports whether path is one scripted handles.
func inferencePath(path string) bool {
	if strings.HasPrefix(path, "/v1/proxy/") {
		path = "/v1/" + strings.TrimPrefix(path, "/v1/proxy/")
	}
	switch path {
	case "/v1/chat/completions", "/v1/messages", "/v1/images/generations", "/v1/audio/transcriptions", "/v1/embeddings":
		return true
	}
	return false
}

func (s *server) scripted(next http.Handler) http.Handler {
	var mu sync.Mutex
	expired := map[string]bool{}
	dropped := map[string]bool{}
	answered := map[string]bool{}
	var fired firedLog
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/v1/mock/fired" {
			writeJSON(w, http.StatusOK, map[string]any{"fired": fired.get(r.URL.Query().Get("trace"))})
			return
		}
		if s.cfg.Plaintext && (strings.HasPrefix(r.URL.Path, "/v1/tools") || catalogPath(r)) && !sealedToolRun(r) {
			catalogEcho(w, r)
			return
		}
		if r.Method != http.MethodPost || !inferencePath(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		trace := r.Header.Get(headerMockTrace)
		body, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBytes))
		drain(r.Body)
		if err != nil {
			writeError(w, http.StatusBadRequest, "read request body")
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		sealed := isSealed(r, body)

		if v := r.Header.Get(headerMockStatus); v != "" {
			status, err := strconv.Atoi(v)
			if err != nil || status < 400 || status > 599 {
				writeError(w, http.StatusBadRequest, "bad "+headerMockStatus)
				return
			}
			fired.note(trace, "status")
			scriptedError(w, status, fmt.Sprintf("mock: scripted %d", status), fmt.Sprintf("mock_%d", status))
			return
		}
		if tok := r.Header.Get(headerMockKeyExpired); tok != "" && sealed {
			mu.Lock()
			first := !expired[tok]
			expired[tok] = true
			mu.Unlock()
			if first {
				if err := s.keys.rotate(); err != nil {
					writeError(w, http.StatusInternalServerError, err.Error())
					return
				}
				fired.note(trace, "key-expired")
				scriptedError(w, http.StatusConflict,
					"e2ee_key_mismatch: the request was sealed to a key that is no longer current", "e2ee_key_mismatch")
				return
			}
		}
		if tok := r.Header.Get(headerMockDrop); tok != "" {
			mu.Lock()
			drop := tok == mockDropAlways || !dropped[tok]
			dropped[tok] = true
			mu.Unlock()
			if drop {
				fired.note(trace, "drop")
				dropBeforeFirstFrame(w, r)
			}
		}
		if v := r.Header.Get(headerMockAnswer); v != "" {
			kind, tok, once := strings.Cut(v, "/")
			body, ok := unusableAnswers[kind]
			if !ok {
				writeError(w, http.StatusBadRequest, "bad "+headerMockAnswer)
				return
			}
			mu.Lock()
			answer := !once || !answered[tok]
			answered[tok] = true
			mu.Unlock()
			if answer {
				fired.note(trace, "answer")
				setMockRouterHeaders(w)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, body)
				return
			}
		}
		if !sealed && s.cfg.Plaintext && !strings.HasPrefix(r.URL.Path, "/v1/proxy/") {
			plainAnswer(w, r, body)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// sealedToolRun reports whether r is a sealed POST /v1/tools/run, a tool call
// of the gateway's loop (handleTools), which catalogEcho leaves alone. Sealed
// is read off the body, which is put back.
func sealedToolRun(r *http.Request) bool {
	if r.Method != http.MethodPost || r.URL.Path != "/v1/tools/run" {
		return false
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBytes))
	drain(r.Body)
	r.Body = io.NopCloser(bytes.NewReader(body))
	return err == nil && isSealed(r, body)
}

// catalogPath reports whether r is one catalogEcho answers: GET or HEAD
// /v1/tools, or GET /v1/models.
func catalogPath(r *http.Request) bool {
	switch r.URL.Path {
	case "/v1/tools":
		return r.Method == http.MethodGet || r.Method == http.MethodHead
	case "/v1/models":
		return r.Method == http.MethodGet
	}
	return false
}

// catalogEcho answers a catalog request (catalogPath) as a router would, with
// an empty list, and any other request under /v1/tools 404 mock_no_route;
// either echoes what came in (x_mock_received, and X-0G-Mock-Echo, the method
// and the path as sent, for a HEAD, which has no body to show it).
func catalogEcho(w http.ResponseWriter, r *http.Request) {
	setMockRouterHeaders(w)
	w.Header().Set(headerMockEcho, r.Method+" "+r.URL.EscapedPath())
	if !catalogPath(r) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": map[string]any{"message": "mock: no route for " + r.URL.Path,
			"type": "invalid_request_error", "code": "mock_no_route"}, "x_mock_received": received(r, nil)})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"object": "list", "data": []any{}, "x_mock_received": received(r, nil)})
}

// unusableAnswers are X-0G-Mock-Answer's bodies, each sent as a 200 of
// application/json.
var unusableAnswers = map[string]string{
	"undecodable": `{"object":"chat.completion","choices":[`,
	"unopenable":  `{"object":"chat.completion","mock":"not a sealed response"}`,
	"not-stream":  `{"object":"chat.completion","mock":"not an event stream"}`,
}

// dropBeforeFirstFrame answers 200 with the event-stream headers a router
// adds, flushes them, and aborts the connection: no frame, and no clean end of
// the body either. It waits dropDelay between the two, so that a gateway
// passing the stream on has had the head, and what it does with it does not
// depend on which of the two it saw first.
func dropBeforeFirstFrame(w http.ResponseWriter, r *http.Request) {
	setMockRouterHeaders(w)
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	sleep(r.Context(), dropDelay)
	panic(http.ErrAbortHandler)
}

// dropDelay is how long dropBeforeFirstFrame holds a stream open, headers
// sent, before dropping it.
const dropDelay = 200 * time.Millisecond

// isSealed reports whether body is a sealed envelope: a JSON object with an
// `_e2ee` member. A multipart body is never sealed.
func isSealed(r *http.Request, body []byte) bool {
	if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/") {
		return false
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(body, &m) != nil {
		return false
	}
	_, ok := m["_e2ee"]
	return ok
}

func setMockRouterHeaders(w http.ResponseWriter) {
	for k, v := range mockRouterHeaders {
		w.Header().Set(k, v)
	}
}

// scriptedError answers status in the router's error format.
func scriptedError(w http.ResponseWriter, status int, msg, code string) {
	setMockRouterHeaders(w)
	w.Header().Set("ZG-Failure-Source", "provider")
	if status == http.StatusTooManyRequests {
		w.Header().Set("Retry-After", "7")
	}
	typ := "upstream_error"
	switch {
	case status == http.StatusTooManyRequests:
		typ = "rate_limit_error"
	case status < 500:
		typ = "invalid_request_error"
	}
	writeJSON(w, status, map[string]any{"error": map[string]any{"message": msg, "type": typ, "code": code}})
}

// received is what the fixture got, echoed in a plaintext answer: the body
// (as JSON when it is JSON, else its hash) and every request header.
func received(r *http.Request, body []byte) map[string]any {
	out := map[string]any{"method": r.Method, "path": r.URL.Path, "query": r.URL.RawQuery}
	if json.Valid(body) {
		out["body"] = json.RawMessage(body)
	} else {
		sum := sha256.Sum256(body)
		out["body_sha256"] = hex.EncodeToString(sum[:])
		out["body_len"] = len(body)
	}
	names := make([]string, 0, len(r.Header))
	for k := range r.Header {
		names = append(names, k)
	}
	sort.Strings(names)
	h := map[string][]string{}
	for _, k := range names {
		h[k] = r.Header.Values(k)
	}
	out["headers"] = h
	return out
}

// plainAnswer is a router's answer to a request it forwards in the clear.
func plainAnswer(w http.ResponseWriter, r *http.Request, body []byte) {
	var req struct {
		Model  string `json:"model"`
		Stream bool   `json:"stream"`
	}
	_ = json.Unmarshal(body, &req)
	if req.Model == "" {
		req.Model = "mock-plain"
	}
	echo := received(r, body)
	setMockRouterHeaders(w)
	w.Header().Set("X-Provider", "0xmockrouterprovider")
	path := strings.TrimPrefix(r.URL.Path, "/v1/proxy")
	path = strings.TrimPrefix(path, "/v1")
	// A MOCKTOOL script is followed here as on the sealed path (toolscript.go),
	// for a model behind a broker that sees the conversation in the clear;
	// streamed rounds included, as the loop streams a chat caller's rounds.
	var opened map[string]json.RawMessage
	_ = json.Unmarshal(body, &opened)
	scriptKey, _ := newChatKey()
	switch path {
	case "/chat/completions":
		msg := map[string]any{"role": "assistant", "content": "plain answer"}
		usage := map[string]any{"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5}
		calls, results, scripted := script(opened, false)
		scripted = scripted && scriptKey != ""
		if req.Stream && scripted {
			var frames []string
			for _, ch := range scriptedChatChunks(scriptKey, calls, results, mods(opened)) {
				frames = append(frames, mustJSON(map[string]any{"id": "chatcmpl-plain", "object": "chat.completion.chunk",
					"model": req.Model, "choices": ch}))
			}
			frames = append(frames, mustJSON(map[string]any{"id": "chatcmpl-plain", "object": "chat.completion.chunk",
				"model": req.Model, "choices": []any{}, "usage": usage, "x_mock_received": echo}), "[DONE]")
			sse(w, frames)
			return
		}
		if req.Stream {
			sse(w, []string{
				mustJSON(map[string]any{"id": "chatcmpl-plain", "object": "chat.completion.chunk", "model": req.Model,
					"choices": []any{map[string]any{"index": 0, "delta": msg, "finish_reason": nil}}}),
				mustJSON(map[string]any{"id": "chatcmpl-plain", "object": "chat.completion.chunk", "model": req.Model,
					"choices": []any{map[string]any{"index": 0, "delta": map[string]any{}, "finish_reason": "stop"}},
					"usage":   usage, "x_mock_received": echo}),
				"[DONE]",
			})
			return
		}
		var choices any = []any{map[string]any{"index": 0, "message": msg, "finish_reason": "stop"}}
		if scripted {
			choices = scriptedChatChoices(scriptKey, calls, results, mods(opened))
		}
		writeJSON(w, http.StatusOK, map[string]any{"id": "chatcmpl-plain", "object": "chat.completion", "model": req.Model,
			"choices": choices, "usage": usage, "x_mock_received": echo})
	case "/messages":
		if req.Stream {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			for _, ev := range []struct{ name, data string }{
				{"message_start", mustJSON(map[string]any{"type": "message_start", "message": map[string]any{
					"id": "msg_plain", "type": "message", "role": "assistant", "model": req.Model, "content": []any{},
					"usage": map[string]any{"input_tokens": 3, "output_tokens": 0}}})},
				{"content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`},
				{"content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"plain answer"}}`},
				{"content_block_stop", `{"type":"content_block_stop","index":0}`},
				{"message_delta", mustJSON(map[string]any{"type": "message_delta", "delta": map[string]any{"stop_reason": "end_turn"},
					"usage": map[string]any{"output_tokens": 2}, "x_mock_received": echo})},
				{"message_stop", `{"type":"message_stop"}`},
			} {
				_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.name, ev.data)
			}
			return
		}
		var content any = []any{map[string]any{"type": "text", "text": "plain answer"}}
		stop := "end_turn"
		if calls, results, ok := script(opened, true); ok && scriptKey != "" {
			content, stop = scriptedAnthropicContent(scriptKey, calls, results)
		}
		writeJSON(w, http.StatusOK, map[string]any{"id": "msg_plain", "type": "message", "role": "assistant", "model": req.Model,
			"content": content, "stop_reason": stop,
			"usage": map[string]any{"input_tokens": 3, "output_tokens": 2}, "x_mock_received": echo})
	case "/embeddings":
		writeJSON(w, http.StatusOK, map[string]any{"object": "list", "model": req.Model,
			"data":  []any{map[string]any{"object": "embedding", "index": 0, "embedding": []float64{0.25, 0.5}}},
			"usage": map[string]any{"prompt_tokens": 2, "total_tokens": 2}, "x_mock_received": echo})
	case "/images/generations":
		writeJSON(w, http.StatusOK, map[string]any{"created": 0,
			"data": []any{map[string]any{"b64_json": "cGxhaW4="}}, "x_mock_received": echo})
	case "/audio/transcriptions":
		writeJSON(w, http.StatusOK, map[string]any{"text": "plain transcript", "x_mock_received": echo})
	default:
		writeError(w, http.StatusNotFound, "no plaintext answer for "+r.URL.Path)
	}
}

func sse(w http.ResponseWriter, frames []string) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	for _, f := range frames {
		_, _ = fmt.Fprintf(w, "data: %s\n\n", f)
	}
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// keyRing is the fixture's HPKE keys: the newest is the one served, and a
// request sealed to any of them opens.
type keyRing struct {
	mu     sync.RWMutex
	privs  []crypto.PrivateKey
	ids    []string // key_id of each of privs
	served []byte
	signer string
}

func (k *keyRing) add(priv crypto.PrivateKey, pub crypto.PublicKey, signer string) error {
	keyID := sha256.Sum256(pub)
	body, err := json.Marshal(map[string]any{
		"v":              wire.Version,
		"kem_id":         wire.KEMID,
		"enc_pub":        b64.EncodeToString(pub),
		"key_id":         b64.EncodeToString(keyID[:8]),
		"signer_address": signer,
	})
	if err != nil {
		return fmt.Errorf("encode pubkey body: %w", err)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.privs = append(k.privs, priv)
	k.ids = append(k.ids, b64.EncodeToString(keyID[:8]))
	k.served, k.signer = body, signer
	return nil
}

func (k *keyRing) rotate() error {
	priv, pub, err := crypto.GenerateRecipientKey()
	if err != nil {
		return fmt.Errorf("generate recipient key: %w", err)
	}
	k.mu.RLock()
	signer := k.signer
	k.mu.RUnlock()
	return k.add(priv, pub, signer)
}

func (k *keyRing) body() []byte {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.served
}

// open opens env with the newest key it opens with.
func (s *server) open(p wire.Profile, env wire.Request) (wire.Request, error) {
	s.keys.mu.RLock()
	privs := append([]crypto.PrivateKey(nil), s.keys.privs...)
	s.keys.mu.RUnlock()
	var first error
	for i := len(privs) - 1; i >= 0; i-- {
		opened, err := wire.OpenRequestFor(p, privs[i], env)
		if err == nil {
			return opened, nil
		}
		if first == nil {
			first = err
		}
	}
	return nil, first
}

type sealedEchoKey struct{}

// noteSealed keeps, under -plaintext, what a sealed request carried for the
// answer to echo (x_mock_received), as a plaintext answer echoes its request:
// the method, path, query and headers; the envelope's cleartext fields; the
// parts of _e2ee that do not change per request (not the keys, the
// encapsulation or the ciphertext); and the opened request. A comparison run
// sees by it what the gateway sent sealed, not only that it opened.
func (s *server) noteSealed(r *http.Request, env, opened wire.Request) *http.Request {
	if !s.cfg.Plaintext {
		return r
	}
	echo := received(r, nil)
	delete(echo, "body_sha256")
	delete(echo, "body_len")
	clear := map[string]json.RawMessage{}
	for k, v := range env {
		if k != "_e2ee" {
			clear[k] = v
		}
	}
	echo["cleartext"] = clear
	if meta, err := env.E2EE(); err == nil {
		// Which key, not its id: a rotated key is random, the same on no two
		// runs, and the comparison's gateways each rotate their own.
		s.keys.mu.RLock()
		key := "unknown"
		for i, id := range s.keys.ids {
			if id == meta.KeyID {
				key = "older"
				if i == len(s.keys.ids)-1 {
					key = "newest"
				}
			}
		}
		s.keys.mu.RUnlock()
		echo["e2ee"] = map[string]any{"v": meta.V, "kem_id": meta.KEMID, "key": key,
			"signer_addr": meta.SignerAddr, "sealed_fields": meta.SealedFields, "unbound_fields": meta.UnboundFields}
	}
	echo["opened"] = opened
	raw, err := json.Marshal(echo)
	if err != nil {
		return r
	}
	return r.WithContext(context.WithValue(r.Context(), sealedEchoKey{}, json.RawMessage(raw)))
}

// addSealedEcho puts noteSealed's echo on frame, when there is one.
func addSealedEcho(r *http.Request, frame wire.Response) {
	if raw, ok := r.Context().Value(sealedEchoKey{}).(json.RawMessage); ok {
		frame["x_mock_received"] = raw
	}
}

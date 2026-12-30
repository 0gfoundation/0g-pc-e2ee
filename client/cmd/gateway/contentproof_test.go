package main

// Content proofs (SPEC §8.3) through the whole gateway: the caller's bytes in, the
// caller's bytes out, and the check an outside party would make of them. Between the
// two stand proofRouter, which renames the model and reformats the JSON it passes on
// as the router does, and proofBroker, which signs as the broker does.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"golang.org/x/crypto/sha3"

	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/openaiproxy"
	"github.com/0gfoundation/0g-pc-e2ee/client/route"
	"github.com/0gfoundation/0g-pc-e2ee/client/sig"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/crypto"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/proof"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

const (
	proofProvider   = "0x00000000000000000000000000000000000000aa"
	canonicalModel  = "zai-org/GLM-5-FP8" // what the enclave is asked for
	proofSealedToo  = "glm-5.2"
	proofClearModel = "deepseek-v4-pro"
)

// proofBroker is one provider enclave that offers content proofs.
type proofBroker struct {
	priv crypto.PrivateKey
	pub  crypto.PublicKey
	key  *secp256k1.PrivateKey
	addr string

	noProof       bool   // a broker that signs the ciphertext only
	noProofReason string // and what it says about that

	mu      sync.Mutex
	sigs    map[string]proof.ChatSignature
	served  int
	refuse  int // refuse this many requests first, for their length
	srv     *httptest.Server
	lastReq wire.Request
}

func newProofBroker(t *testing.T) *proofBroker {
	t.Helper()
	priv, pub, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	key, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	h := sha3.NewLegacyKeccak256()
	h.Write(key.PubKey().SerializeUncompressed()[1:])
	b := &proofBroker{priv: priv, pub: pub, key: key, addr: "0x" + hex.EncodeToString(h.Sum(nil)[12:]), sigs: map[string]proof.ChatSignature{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/proxy/signature/{key}", func(w http.ResponseWriter, r *http.Request) {
		s, ok := b.signature(r.PathValue("key"))
		if !ok {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(s)
	})
	for _, ep := range []endpoint.Endpoint{endpoint.Chat, endpoint.Anthropic} {
		mux.HandleFunc("POST "+ep.Path, func(w http.ResponseWriter, r *http.Request) {
			if err := b.serve(w, r, ep.Profile); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
			}
		})
	}
	b.srv = httptest.NewServer(mux)
	t.Cleanup(b.srv.Close)
	return b
}

func (b *proofBroker) signature(key string) (proof.ChatSignature, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	s, ok := b.sigs[key]
	return s, ok
}

// sign is an EIP-191 personal_sign signature over text.
func (b *proofBroker) sign(text string) string {
	h := sha3.NewLegacyKeccak256()
	h.Write([]byte("\x19Ethereum Signed Message:\n" + strconv.Itoa(len(text)) + text))
	c := ecdsa.SignCompact(b.key, h.Sum(nil), false) // V ‖ R ‖ S
	return "0x" + hex.EncodeToString(append(c[1:], c[0]))
}

// proofFrames is what the model answers: one response, or a stream that has a ping
// and ends, on the chat surface, with the frame the broker adds.
func proofFrames(profile wire.Profile, stream bool) []wire.Response {
	raw := func(s string) wire.Response {
		var r wire.Response
		if err := json.Unmarshal([]byte(s), &r); err != nil {
			panic(err)
		}
		return r
	}
	switch {
	case profile == wire.ProfileChat && !stream:
		return []wire.Response{raw(`{"id":"c1","object":"chat.completion","created":1785,"model":"up","system_fingerprint":"fp",
			"choices":[{"index":0,"message":{"role":"assistant","content":"<1 & 2> é \u2028 😀"},"finish_reason":"stop"}],
			"usage":{"prompt_tokens":3,"completion_tokens":5,"total_tokens":8,"cost":1.50}}`)}
	case profile == wire.ProfileChat:
		return []wire.Response{
			raw(`{"id":"c1","object":"chat.completion.chunk","created":1785,"model":"up","choices":[{"index":0,"delta":{"role":"assistant","content":"<1 & 2>"}}]}`),
			raw(`{"id":"c1","object":"chat.completion.chunk","created":1785,"model":"up","choices":[{"index":0,"delta":{"content":" é 😀"},"finish_reason":"stop"}]}`),
			raw(`{"id":"c1","object":"chat.completion.chunk","created":1785,"model":"up","choices":[],"usage":{"prompt_tokens":3,"completion_tokens":5,"total_tokens":8}}`),
			raw(`{"choices":[]}`),
		}
	case !stream:
		return []wire.Response{raw(`{"id":"msg_1","type":"message","role":"assistant","model":"up","content":[{"type":"text","text":"<1 & 2> é 😀"}],
			"stop_reason":"end_turn","stop_sequence":null,"usage":{"input_tokens":3,"output_tokens":5}}`)}
	}
	return []wire.Response{
		raw(`{"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","model":"up","content":[],"usage":{"input_tokens":3}}}`),
		raw(`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`),
		raw(`{"type":"ping"}`),
		raw(`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"<1 & 2> é 😀"}}`),
		raw(`{"type":"content_block_stop","index":0}`),
		raw(`{"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":5}}`),
		raw(`{"type":"message_stop"}`),
	}
}

func (b *proofBroker) serve(w http.ResponseWriter, r *http.Request, profile wire.Profile) error {
	b.mu.Lock()
	b.served++
	key, refused := fmt.Sprintf("chat-%d", b.served), b.served <= b.refuse
	b.mu.Unlock()
	if refused {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, refusedTooLong)
		return nil
	}
	var env wire.Request
	if err := json.NewDecoder(r.Body).Decode(&env); err != nil {
		return err
	}
	meta, err := env.E2EE()
	if err != nil {
		return err
	}
	eph, err := base64.RawURLEncoding.DecodeString(meta.ClientEphPub)
	if err != nil {
		return err
	}
	opened, err := wire.OpenRequestFor(profile, b.priv, env)
	if err != nil {
		return err
	}
	salt, req, err := wire.TakeContentProof(profile, opened)
	if err != nil {
		return err
	}
	b.mu.Lock()
	b.lastReq = req
	b.mu.Unlock()

	stream := string(env["stream"]) == "true"
	sealer, err := wire.NewResponseSealerFor(profile, crypto.PublicKey(eph), "model", "x_0g_trace")
	if err != nil {
		return err
	}
	var sealed, plain []map[string]json.RawMessage
	frames := proofFrames(profile, stream)
	for i, f := range frames {
		fields, err := wire.ResponseSealedFieldsForFrame(profile, f)
		if err != nil {
			return err
		}
		s, err := sealer.SealFrame(f, fields, i == len(frames)-1)
		if err != nil {
			return err
		}
		sealed, plain = append(sealed, s), append(plain, f)
	}
	var text string
	if stream {
		text, err = proof.SignedTextE2EEStream(env, sealed)
	} else {
		text, err = proof.SignedTextE2EE(env, sealed[0])
	}
	if err != nil {
		return err
	}
	s := proof.ChatSignature{Text: text, Signature: b.sign(text), SigningAddress: b.addr, SigningAlgo: "ecdsa"}
	if salt != "" && !b.noProof {
		reqH, err := proof.ContentRequestHash(salt, req)
		if err != nil {
			return err
		}
		respH, err := proof.ContentResponseHash(salt, plain)
		if err != nil {
			return err
		}
		text := proof.SignedTextContent(reqH, respH)
		s.ContentProof = &proof.ContentProof{Text: text, Signature: b.sign(text)}
	}
	if salt != "" && b.noProof {
		s.ContentProofError = b.noProofReason
	}
	b.mu.Lock()
	b.sigs[key] = s
	b.mu.Unlock()

	w.Header().Set("ZG-Res-Key", key)
	if !stream {
		w.Header().Set("Content-Type", "application/json")
		return json.NewEncoder(w).Encode(sealed[0])
	}
	w.Header().Set("Content-Type", "text/event-stream")
	for _, f := range sealed {
		j, _ := json.Marshal(f)
		fmt.Fprintf(w, "data: %s\n\n", j)
	}
	if profile == wire.ProfileChat {
		fmt.Fprint(w, "data: [DONE]\n\n")
	}
	return nil
}

// proofRouter stands between the gateway and the broker. It records everything it is
// sent, answers the "0g/auto" previews, and passes a chat request on with the JSON
// reformatted, the answer's model renamed to the caller's and a trace added.
type proofRouter struct {
	broker *proofBroker
	auto   string // the "0g/auto" choice
	retry  string // and the retry's

	mu   sync.Mutex
	seen []string // method, path, headers and body of every request
	srv  *httptest.Server
}

func (p *proofRouter) start(t *testing.T) {
	t.Helper()
	p.srv = httptest.NewServer(p)
	t.Cleanup(p.srv.Close)
}

func (p *proofRouter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	p.mu.Lock()
	p.seen = append(p.seen, fmt.Sprintf("%s %s %v %s", r.Method, r.URL.Path, r.Header, body))
	p.mu.Unlock()
	var fields map[string]any
	_ = json.Unmarshal(body, &fields)
	if r.URL.Path == "/v1/routing/preview" {
		w.Header().Set("Content-Type", "application/json")
		auto, _ := fields["auto"].(map[string]any)
		model := p.auto
		if _, ok := auto["retry_reason"]; ok {
			model = p.retry
		}
		if auto["precheck"] == true {
			_, _ = io.WriteString(w, `{"providers":[],"auto":{"enabled":true}}`)
			return
		}
		_, _ = fmt.Fprintf(w, `{"providers":[{"address":"0xp"}],"auto":{"model":%q,"tier":"eco"}}`, model)
		return
	}
	if _, sealed := fields["_e2ee"]; !sealed {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"clear":true}`)
		return
	}
	reformatted, _ := json.MarshalIndent(fields, " ", "   ")
	up, err := http.Post(p.broker.srv.URL+r.URL.Path, "application/json", bytes.NewReader(reformatted))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer up.Body.Close()
	answer, _ := io.ReadAll(up.Body)
	rewrite := func(b []byte) []byte {
		var f map[string]any
		if json.Unmarshal(b, &f) != nil || f["_e2ee"] == nil {
			return b
		}
		if _, ok := f["model"]; ok {
			f["model"] = "the-name-the-caller-used"
		}
		f["x_0g_trace"] = map[string]any{"billing": map[string]any{"total_cost": "7"}}
		out, _ := json.Marshal(f)
		return out
	}
	for _, k := range []string{"ZG-Res-Key", "Content-Type"} {
		w.Header().Set(k, up.Header.Get(k))
	}
	w.WriteHeader(up.StatusCode)
	if !strings.HasPrefix(up.Header.Get("Content-Type"), "text/event-stream") {
		_, _ = w.Write(rewrite(answer))
		return
	}
	for _, line := range strings.Split(string(answer), "\n") {
		if data, ok := strings.CutPrefix(line, "data: "); ok {
			line = "data: " + string(rewrite([]byte(data)))
		}
		_, _ = io.WriteString(w, line+"\n")
	}
}

func (p *proofRouter) requests() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.seen)
}

// proofRoute resolves every request to one provider, reached through the router.
type proofRoute struct{ p core.Provider }

func (r proofRoute) Resolve(_ context.Context, ep endpoint.Endpoint, _ wire.Request) (core.Candidates, error) {
	p := r.p
	p.URL += ep.Path
	return proofCandidate{p}, nil
}

type proofCandidate struct{ p core.Provider }

func (proofCandidate) Len() int                                               { return 1 }
func (c proofCandidate) Provider(context.Context, int) (core.Provider, error) { return c.p, nil }

type proofRig struct {
	broker *proofBroker
	router *proofRouter
	gw     *httptest.Server
	logs   *bytes.Buffer
	logMu  *sync.Mutex
}

type proofOptions struct {
	off      bool   // the gateway's switch
	oldQuote bool   // the provider does not offer proofs
	seal     string // the sealed models; "" = the default two
}

func newProofRig(t *testing.T, o proofOptions) *proofRig {
	t.Helper()
	rig := &proofRig{broker: newProofBroker(t), logs: new(bytes.Buffer), logMu: new(sync.Mutex)}
	rig.router = &proofRouter{broker: rig.broker, auto: sealedModel, retry: proofSealedToo}
	rig.router.start(t)
	clients := map[string]*core.Client{}
	for _, ep := range endpoint.All {
		clients[ep.Path] = core.NewWithResolver(proofRoute{core.Provider{
			URL: rig.router.srv.URL, Endpoint: rig.broker.srv.URL, EncPubKey: rig.broker.pub, SignerAddr: rig.broker.addr,
			Address: proofProvider, Model: canonicalModel, ContentProof: !o.oldQuote,
		}}, core.WithEndpoint(ep), core.WithResponseVerification(route.NewSignatureFetcher(http.DefaultClient), sig.Recover))
	}
	if o.seal == "" {
		o.seal = sealedModel + "," + proofSealedToo
	}
	rig.gw = httptest.NewServer(newHandler(clients, mustURL(t, rig.router.srv.URL), testOrigins(), "", "", noInFlightCap, nil, nil, nil,
		slog.New(slog.NewJSONHandler(lockedWriter{w: rig.logs, mu: rig.logMu}, nil)),
		withEntryPolicy(entryPolicy{sealModels: mustSealModels(t, o.seal), autoRetry: true}), withContentProofs(!o.off)))
	t.Cleanup(rig.gw.Close)
	return rig
}

// proofBody is a request as a person might write it: spaced, unsorted, with escapes,
// and with the three fields the signature leaves out.
func proofBody(model string, stream bool) string {
	return fmt.Sprintf(`{
  "stream": %v,   "stream_options": {"include_usage": true}, "verify_tee": false,
  "model": %q, "max_tokens": 100,
  "temperature": 0.70,
  "messages": [ {"role": "user", "content": "caf\u00e9 <b> \u2028 😀 \/ 1.0"} ],
  "metadata": {"z": null, "a": [1, 2.50, 1e3]}
}`, stream, model)
}

func (rig *proofRig) post(t *testing.T, path, body string, headers map[string]string) (*http.Response, string) {
	t.Helper()
	h := map[string]string{openaiproxy.HeaderProof: openaiproxy.ProofContent}
	for k, v := range headers {
		if h[k] = v; v == "" {
			delete(h, k)
		}
	}
	return postRetry(t, rig.gw.URL, path, body, h)
}

// check is what an outside party does with the ID, the request and the response.
func (rig *proofRig) check(t *testing.T, idText, request, response string) error {
	t.Helper()
	id, err := proof.ParseContentProofID(idText)
	if err != nil {
		t.Fatal(err)
	}
	if id.Provider != proofProvider {
		t.Fatalf("the ID names provider %s", id.Provider)
	}
	s, ok := rig.broker.signature(id.ChatKey)
	if !ok || s.ContentProof == nil {
		t.Fatalf("the provider has no content proof under %s", id.ChatKey)
	}
	return rig.checkWith(t, id.Salt, request, response, rig.broker.addr, *s.ContentProof)
}

func (rig *proofRig) checkWith(t *testing.T, salt, request, response, signer string, p proof.ContentProof) error {
	t.Helper()
	req, err := proof.ParseContentRequest([]byte(request))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := proof.ParseContentResponse([]byte(response))
	if err != nil {
		t.Fatal(err)
	}
	return p.Verify(salt, req, resp, signer, sig.Recover)
}

// Every combination verifies from the bytes the caller sent and got, whatever name
// the model was asked for under.
func TestContentProof_ThroughTheGateway(t *testing.T) {
	for _, path := range []string{endpoint.Chat.Path, endpoint.Anthropic.Path} {
		for _, stream := range []bool{false, true} {
			for _, model := range []string{sealedModel, "0g/auto"} {
				t.Run(fmt.Sprintf("%s stream=%v model=%s", path, stream, model), func(t *testing.T) {
					rig := newProofRig(t, proofOptions{})
					body := proofBody(model, stream)
					resp, got := rig.post(t, path, body, nil)
					id := resp.Header.Get(openaiproxy.HeaderProofID)
					if resp.StatusCode != http.StatusOK || id == "" {
						t.Fatalf("%d, ID %q: %s", resp.StatusCode, id, got)
					}
					if resp.Header.Get(openaiproxy.HeaderE2EE) != openaiproxy.E2EEValueSealed {
						t.Errorf("%s = %q", openaiproxy.HeaderE2EE, resp.Header.Get(openaiproxy.HeaderE2EE))
					}
					if err := rig.check(t, id, body, got); err != nil {
						t.Fatalf("%v\nrequest %s\nresponse %s", err, body, got)
					}

					// What the check is worth: any change to any part fails it.
					parsed, _ := proof.ParseContentProofID(id)
					s, _ := rig.broker.signature(parsed.ChatKey)
					p := *s.ContentProof
					salt := strings.Repeat("0", len(parsed.Salt))
					for name, err := range map[string]error{
						"request":  rig.checkWith(t, parsed.Salt, strings.Replace(body, "caf", "cag", 1), got, rig.broker.addr, p),
						"setting":  rig.checkWith(t, parsed.Salt, strings.Replace(body, "0.70", "0.71", 1), got, rig.broker.addr, p),
						"response": rig.checkWith(t, parsed.Salt, body, strings.Replace(got, "1 ", "2 ", 1), rig.broker.addr, p),
						"salt":     rig.checkWith(t, salt, body, got, rig.broker.addr, p),
						"signer":   rig.checkWith(t, parsed.Salt, body, got, proofProvider, p),
					} {
						if err == nil {
							t.Errorf("still verifies with another %s", name)
						}
					}

					// Neither the salt nor the header is anyone's but the caller's and
					// the enclave's.
					for _, r := range rig.router.requests() {
						if strings.Contains(r, parsed.Salt) || strings.Contains(r, http.CanonicalHeaderKey(openaiproxy.HeaderProof)) {
							t.Errorf("the router was sent %s", r)
						}
					}
					rig.logMu.Lock()
					defer rig.logMu.Unlock()
					if strings.Contains(rig.logs.String(), parsed.Salt) {
						t.Error("the salt is in the log")
					}
				})
			}
		}
	}
}

// Without the header nothing changes: no ID, and nothing asks the enclave for one.
func TestContentProof_NotAskedFor(t *testing.T) {
	rig := newProofRig(t, proofOptions{})
	resp, body := rig.post(t, endpoint.Chat.Path, proofBody(sealedModel, false), map[string]string{openaiproxy.HeaderProof: ""})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	if _, ok := resp.Header[http.CanonicalHeaderKey(openaiproxy.HeaderProofID)]; ok {
		t.Error("an answer nobody asked a proof of has an ID")
	}
	if s, _ := rig.broker.signature("chat-1"); s.ContentProof != nil {
		t.Error("the enclave was asked for a content proof")
	}
}

// proofErrorCode is the error code of a gateway answer.
func proofErrorCode(t *testing.T, body string) string {
	t.Helper()
	var b struct {
		Error struct{ Code string }
	}
	if err := json.Unmarshal([]byte(body), &b); err != nil {
		t.Fatalf("%s: %v", body, err)
	}
	return b.Error.Code
}

// Every request that asks for a proof and cannot have one is refused, with nothing
// sent on: not to a provider, and not to the router in the clear.
func TestContentProof_RefusedBeforeAnythingIsSent(t *testing.T) {
	chat, messages := endpoint.Chat.Path, endpoint.Anthropic.Path
	for _, tc := range []struct {
		name    string
		opts    proofOptions
		path    string
		body    string
		headers map[string]string
		status  int
		code    string
	}{
		{name: "switched off", opts: proofOptions{off: true}, path: chat, body: proofBody(sealedModel, false), status: 501, code: openaiproxy.ErrCodeProofNotEnabled},
		{name: "switched off, unsealed model", opts: proofOptions{off: true}, path: chat, body: proofBody(proofClearModel, false), status: 501, code: openaiproxy.ErrCodeProofNotEnabled},
		{name: "unknown kind", path: chat, body: proofBody(sealedModel, false), headers: map[string]string{openaiproxy.HeaderProof: "content, receipt"}, status: 400, code: openaiproxy.ErrCodeUnsupportedProof},
		{name: "unsealed model", path: chat, body: proofBody(proofClearModel, false), status: 400, code: openaiproxy.ErrCodeProofUnavailable},
		{name: "unsealed model, messages", path: messages, body: proofBody(proofClearModel, true), status: 400, code: openaiproxy.ErrCodeProofUnavailable},
		{name: "unsealed model, trailing slash", path: chat + "/", body: proofBody(proofClearModel, false), status: 400, code: openaiproxy.ErrCodeProofUnavailable},
		{name: "plaintext preferred", path: chat, body: proofBody(proofClearModel, false), headers: map[string]string{openaiproxy.HeaderEncryptedTransit: "preferred"}, status: 400, code: openaiproxy.ErrCodeProofUnavailable},
		{name: "plaintext asked for", path: chat, body: proofBody(sealedModel, false), headers: map[string]string{openaiproxy.HeaderEncryptedTransit: "off"}, status: 400, code: openaiproxy.ErrCodeProofUnavailable},
		{name: "a server tool", path: chat, body: `{"model":"` + sealedModel + `","messages":[],"tools":[{"type":"0g:web_search"}]}`, status: 400, code: openaiproxy.ErrCodeProofUnavailable},
		{name: "a tool added mid-conversation", path: messages, body: `{"model":"` + sealedModel + `","max_tokens":9,"messages":[{"role":"user","content":[{"type":"text","text":"x"},{"type":"tool_addition","tool":{"type":"tool_definition","definition":{"name":"Foo","input_schema":{"type":"object"}}}}]}]}`, status: 400, code: openaiproxy.ErrCodeProofUnavailable},
		{name: "another endpoint", path: "/v1/embeddings", body: `{"model":"` + sealedModel + `","input":"x"}`, status: 400, code: openaiproxy.ErrCodeProofUnavailable},
		{name: "an endpoint of the router's", path: "/v1/responses", body: `{"model":"` + sealedModel + `","input":"x"}`, status: 400, code: openaiproxy.ErrCodeProofUnavailable},
		{name: "no provider offers one", opts: proofOptions{oldQuote: true}, path: chat, body: proofBody(sealedModel, false), status: 503, code: openaiproxy.ErrCodeProofUnavailable},
		{name: "no provider offers one, stream", opts: proofOptions{oldQuote: true}, path: messages, body: proofBody(sealedModel, true), status: 503, code: openaiproxy.ErrCodeProofUnavailable},
		{name: "no provider offers one, plaintext preferred", opts: proofOptions{oldQuote: true}, path: chat, body: proofBody(sealedModel, false), headers: map[string]string{openaiproxy.HeaderEncryptedTransit: "preferred"}, status: 503, code: openaiproxy.ErrCodeProofUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rig := newProofRig(t, tc.opts)
			resp, body := rig.post(t, tc.path, tc.body, tc.headers)
			if resp.StatusCode != tc.status || proofErrorCode(t, body) != tc.code {
				t.Fatalf("%d %s, want %d %s", resp.StatusCode, body, tc.status, tc.code)
			}
			if id := resp.Header.Get(openaiproxy.HeaderProofID); id != "" {
				t.Errorf("a refused request has the ID %q", id)
			}
			if seen := rig.router.requests(); len(seen) != 0 {
				t.Errorf("the router was sent %q", seen)
			}
		})
	}
}

// A path spelled another way is not a way around the refusal.
func TestContentProof_OtherSpellingsReachNothing(t *testing.T) {
	for _, path := range []string{"//v1/chat/completions", "/v1//chat/completions", "/V1/Chat/Completions", "/v1/chat/completions%2F", "/v1/x/../chat/completions"} {
		rig := newProofRig(t, proofOptions{})
		for _, model := range []string{proofClearModel, sealedModel} {
			resp, body := rig.post(t, path, proofBody(model, false), nil)
			if resp.StatusCode == http.StatusOK && resp.Header.Get(openaiproxy.HeaderProofID) == "" {
				t.Errorf("%s %s: answered without a proof: %s", path, model, body)
			}
		}
		for _, r := range rig.router.requests() {
			if !strings.Contains(r, `"_e2ee"`) {
				t.Errorf("%s: the router was sent %s", path, r)
			}
		}
	}
}

// A broker that made no content signature: the caller gets the whole answer, and the
// reason where it can still be said. The access log has it either way.
func TestContentProof_TheProviderMadeNone(t *testing.T) {
	const reason = proof.ContentProofNotCanonical
	for _, path := range []string{endpoint.Chat.Path, endpoint.Anthropic.Path} {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s stream=%v", path, stream), func(t *testing.T) {
				rig := newProofRig(t, proofOptions{})
				body := proofBody(sealedModel, stream)
				_, whole := rig.post(t, path, body, nil)
				rig.broker.noProof, rig.broker.noProofReason = true, reason
				resp, got := rig.post(t, path, body, nil)
				if resp.StatusCode != http.StatusOK || got != whole {
					t.Fatalf("%d %s\nwant the answer a request with a proof gets: %s", resp.StatusCode, got, whole)
				}
				id, why := resp.Header.Get(openaiproxy.HeaderProofID), resp.Header.Get(openaiproxy.HeaderProofError)
				if stream {
					// Sent before the enclave could know: looking the ID up gives the reason.
					parsed, err := proof.ParseContentProofID(id)
					if err != nil || why != "" {
						t.Fatalf("ID %q (%v), reason %q", id, err, why)
					}
					if s, _ := rig.broker.signature(parsed.ChatKey); s.NoContentProofReason() != reason {
						t.Errorf("the ID leads to the reason %q", s.NoContentProofReason())
					}
				} else if id != "" || why != reason {
					t.Errorf("ID %q, reason %q, want only the reason %q", id, why, reason)
				}
				rig.logMu.Lock()
				defer rig.logMu.Unlock()
				if logs := rig.logs.String(); strings.Count(logs, reason) != 1 {
					t.Errorf("the log has the reason %d times, want once:\n%s", strings.Count(logs, reason), logs)
				}
			})
		}
	}
}

// "0g/auto" keeps the promise: the model it chooses has to be sealed, and so does the
// one it tries after a refusal.
func TestContentProof_Auto(t *testing.T) {
	body := proofBody("0g/auto", false)
	t.Run("an unsealed choice is refused", func(t *testing.T) {
		rig := newProofRig(t, proofOptions{})
		rig.router.auto = proofClearModel
		resp, got := rig.post(t, endpoint.Chat.Path, body, nil)
		if resp.StatusCode == http.StatusOK || resp.Header.Get(openaiproxy.HeaderProofID) != "" {
			t.Fatalf("%d %s", resp.StatusCode, got)
		}
		onlyPreviews(t, rig)
	})
	t.Run("the retry has a proof of its own", func(t *testing.T) {
		rig := newProofRig(t, proofOptions{})
		rig.broker.refuse = 1
		resp, got := rig.post(t, endpoint.Chat.Path, body, nil)
		id := resp.Header.Get(openaiproxy.HeaderProofID)
		if resp.StatusCode != http.StatusOK || resp.Header.Get(openaiproxy.HeaderAutoModel) != proofSealedToo {
			t.Fatalf("%d, model %q: %s", resp.StatusCode, resp.Header.Get(openaiproxy.HeaderAutoModel), got)
		}
		if err := rig.check(t, id, body, got); err != nil {
			t.Fatal(err)
		}
		if n := len(resp.Header.Values(openaiproxy.HeaderProofID)); n != 1 {
			t.Errorf("%d IDs", n)
		}
	})
	t.Run("a retry that names an unsealed model is not made", func(t *testing.T) {
		rig := newProofRig(t, proofOptions{})
		rig.broker.refuse = 1
		rig.router.retry = proofClearModel
		resp, got := rig.post(t, endpoint.Chat.Path, body, nil)
		if resp.StatusCode != http.StatusBadRequest || resp.Header.Get(openaiproxy.HeaderProofID) != "" {
			t.Fatalf("%d %s, want the first refusal", resp.StatusCode, got)
		}
		onlyPreviews(t, rig)
	})
}

// What the auto layer does before the sealed handler sees the request: it previews it,
// and writes its body anew.
func TestContentProof_AutoBody(t *testing.T) {
	t.Run("a caller's salt does not reach the router", func(t *testing.T) {
		salt := strings.Repeat("ab", 32)
		for _, model := range []string{"0g/auto", sealedModel} {
			rig := newProofRig(t, proofOptions{})
			body := strings.Replace(proofBody(model, false), "{", `{"_proof":"`+salt+`",`, 1)
			if resp, got := rig.post(t, endpoint.Chat.Path, body, nil); resp.StatusCode != http.StatusBadRequest {
				t.Errorf("%s: %d %s", model, resp.StatusCode, got)
			}
			for _, r := range rig.router.requests() {
				if strings.Contains(r, salt) {
					t.Errorf("%s: the router was sent %s", model, r)
				}
			}
		}
	})
	t.Run("a repeated field is refused", func(t *testing.T) {
		for _, model := range []string{"0g/auto", sealedModel} {
			rig := newProofRig(t, proofOptions{})
			body := strings.Replace(proofBody(model, false), "{", `{"messages":[],`, 1)
			resp, got := rig.post(t, endpoint.Chat.Path, body, nil)
			if resp.StatusCode != http.StatusBadRequest || proofErrorCode(t, got) != openaiproxy.ErrCodeProofUnavailable {
				t.Errorf("%s: %d %s", model, resp.StatusCode, got)
			}
			if seen := rig.router.requests(); len(seen) != 0 {
				t.Errorf("%s: the router was sent %s", model, seen)
			}
		}
	})
}

// onlyPreviews fails when the router was sent the conversation in the clear.
func onlyPreviews(t *testing.T, rig *proofRig) {
	t.Helper()
	for _, r := range rig.router.requests() {
		if strings.HasPrefix(r, "POST /v1/routing/preview ") {
			continue
		}
		if !strings.Contains(r, `"_e2ee"`) {
			t.Errorf("the router was sent %s", r)
		}
	}
}

// The classification is this gateway's own request, so the caller's proof is not
// asked of it.
func TestContentProof_ClassificationAsksForNone(t *testing.T) {
	var calls []*http.Request
	h := sealedAutoHandler(t, &fakeAutoRouter{transit: "required", chosen: sealedModel}, &calls)
	req := httptest.NewRequest(http.MethodPost, endpoint.Chat.Path, strings.NewReader(autoBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer sk-user-key")
	req.Header.Set(openaiproxy.HeaderProof, openaiproxy.ProofContent)
	h.ServeHTTP(httptest.NewRecorder(), req)
	if len(calls) != 2 || calls[0].URL.Path != endpoint.Decisions.Path {
		t.Fatalf("%d sealed calls, want the classification and the request", len(calls))
	}
	if _, ok := calls[0].Header[http.CanonicalHeaderKey(openaiproxy.HeaderProof)]; ok {
		t.Error("the classification asks for a proof")
	}
	if calls[1].Header.Get(openaiproxy.HeaderProof) != openaiproxy.ProofContent {
		t.Error("the request lost its header")
	}
}

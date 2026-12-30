package openaiproxy

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/sig"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/proof"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// proofRefusal checks that rec is an error with this status and code, and that it
// carries no proof ID.
func proofRefusal(t *testing.T, rec *httptest.ResponseRecorder, status int, code string) string {
	t.Helper()
	var body struct {
		Error struct{ Message, Code string }
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("%d %s: %v", rec.Code, rec.Body, err)
	}
	if rec.Code != status || body.Error.Code != code {
		t.Fatalf("answered %d %s, want %d %s", rec.Code, rec.Body, status, code)
	}
	if id := rec.Header().Get(HeaderProofID); id != "" {
		t.Fatalf("a refused request got the proof ID %q", id)
	}
	return body.Error.Message
}

func TestProofRequested(t *testing.T) {
	for _, tc := range []struct {
		values []string
		want   bool
		bad    bool
	}{
		{values: nil},
		{values: []string{"content"}, want: true},
		{values: []string{" Content "}, want: true},
		{values: []string{"content, content"}, want: true},
		{values: []string{"content", "content"}, want: true},
		{values: []string{",content,"}, want: true},
		{values: []string{""}, bad: true},
		{values: []string{" , "}, bad: true},
		{values: []string{"receipt"}, bad: true},
		{values: []string{"content,receipt"}, bad: true},
		{values: []string{"content", "receipt"}, bad: true},
		{values: []string{"true"}, bad: true},
	} {
		h := http.Header{}
		for _, v := range tc.values {
			h.Add("x-0g-proof", v)
		}
		got, err := proofRequested(h)
		if got != tc.want || (err != nil) != tc.bad {
			t.Errorf("%q: %v %v, want %v, error %v", tc.values, got, err, tc.want, tc.bad)
		}
	}
}

func TestProofGuard(t *testing.T) {
	for _, tc := range []struct {
		name           string
		disabled       bool
		method, path   string
		proof, transit string
		status         int
		code           string // "" = let through
		wantTransit    string // what next then sees
	}{
		{name: "chat", method: "POST", path: "/v1/chat/completions", proof: "content", wantTransit: "required"},
		{name: "messages", method: "POST", path: "/v1/messages", proof: "content", wantTransit: "required"},
		{name: "trailing slash", method: "POST", path: "/v1/messages/", proof: "content", wantTransit: "required"},
		{name: "preferred becomes required", method: "POST", path: "/v1/messages", proof: "content", transit: "preferred", wantTransit: "required"},
		{name: "an unknown transit is the router's to refuse", method: "POST", path: "/v1/messages", proof: "content", transit: "maybe", wantTransit: "maybe"},
		{name: "no proof asked for", method: "POST", path: "/v1/images/generations", transit: "preferred", wantTransit: "preferred"},
		{name: "no proof asked for, off", disabled: true, method: "GET", path: "/v1/models"},

		{name: "off", disabled: true, method: "POST", path: "/v1/chat/completions", proof: "content", status: 501, code: ErrCodeProofNotEnabled},
		{name: "unknown kind", method: "POST", path: "/v1/chat/completions", proof: "receipt", status: 400, code: ErrCodeUnsupportedProof},
		{name: "unknown kind, off", disabled: true, method: "POST", path: "/v1/chat/completions", proof: "receipt", status: 400, code: ErrCodeUnsupportedProof},
		{name: "plaintext asked for as well", method: "POST", path: "/v1/chat/completions", proof: "content", transit: " Off", status: 400, code: ErrCodeProofUnavailable},
		{name: "images", method: "POST", path: "/v1/images/generations", proof: "content", status: 400, code: ErrCodeProofUnavailable},
		{name: "speech", method: "POST", path: "/v1/audio/transcriptions", proof: "content", status: 400, code: ErrCodeProofUnavailable},
		{name: "embeddings", method: "POST", path: "/v1/embeddings", proof: "content", status: 400, code: ErrCodeProofUnavailable},
		{name: "a tool run", method: "POST", path: "/v1/tools/run", proof: "content", status: 400, code: ErrCodeProofUnavailable},
		{name: "count_tokens", method: "POST", path: "/v1/messages/count_tokens", proof: "content", status: 400, code: ErrCodeProofUnavailable},
		{name: "responses", method: "POST", path: "/v1/responses", proof: "content", status: 400, code: ErrCodeProofUnavailable},
		{name: "a GET", method: "GET", path: "/v1/chat/completions", proof: "content", status: 400, code: ErrCodeProofUnavailable},
		{name: "models", method: "GET", path: "/v1/models", proof: "content", status: 400, code: ErrCodeProofUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var next *http.Request
			h := ProofGuard(!tc.disabled, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { next = r }))
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(`{}`))
			if tc.proof != "" {
				req.Header.Set(HeaderProof, tc.proof)
			}
			if tc.transit != "" {
				req.Header.Set(HeaderEncryptedTransit, tc.transit)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if tc.code != "" {
				proofRefusal(t, rec, tc.status, tc.code)
				if next != nil {
					t.Fatal("refused and passed on")
				}
				return
			}
			if next == nil {
				t.Fatalf("not passed on: %d %s", rec.Code, rec.Body)
			}
			if got := next.Header.Get(HeaderEncryptedTransit); got != tc.wantTransit {
				t.Fatalf("passed on with transit %q, want %q", got, tc.wantTransit)
			}
		})
	}
}

// serveProof sends body to ep's sealed handler under ProofGuard, with a cleartext
// path that must stay unused.
func serveProof(t *testing.T, ep endpoint.Endpoint, proof, body string) (*httptest.ResponseRecorder, *transitResolver) {
	t.Helper()
	mux := http.NewServeMux()
	res, ct := &transitResolver{}, &cleartextRecorder{}
	Register(mux, ep, core.NewWithResolver(res, core.WithEndpoint(ep)), WithCleartext(RefuseProofInClear(ct)))
	req := httptest.NewRequest(http.MethodPost, ep.Path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer sk-test")
	req.Header.Set("Content-Type", "application/json")
	if proof != "" {
		req.Header.Set(HeaderProof, proof)
	}
	rec := httptest.NewRecorder()
	ProofGuard(true, mux).ServeHTTP(rec, req)
	if ct.hit {
		t.Fatalf("sent in the clear: %s", ct.body)
	}
	return rec, res
}

// Requests whose proof could never verify, or whose proof would not cover the turn,
// are refused before anything is resolved.
func TestProof_RequestsThatCannotHaveOne(t *testing.T) {
	const toolAddition = `{"model":"m","max_tokens":9,"messages":[{"role":"user","content":[{"type":"text","text":"x"},` +
		`{"type":"tool_addition","tool":{"type":"tool_definition","definition":{"name":"Foo","input_schema":{"type":"object"}}}}]}]}`
	for _, tc := range []struct {
		name string
		ep   endpoint.Endpoint
		body string
	}{
		{"0G tool", endpoint.Chat, `{"model":"m","messages":[],"tools":[{"type":"0g:web_search"}]}`},
		{"0G tool beside a function", endpoint.Chat, `{"model":"m","messages":[],"tools":[{"type":"function","function":{"name":"f"}},{"type":"0g:web_search"}]}`},
		{"0G tool, messages", endpoint.Anthropic, `{"model":"m","max_tokens":9,"messages":[],"tools":[{"type":"0g:web_search"}]}`},
		{"tool_addition", endpoint.Anthropic, toolAddition},
		{"a repeated field", endpoint.Chat, `{"model":"m","messages":[],"messages":[]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec, res := serveProof(t, tc.ep, ProofContent, tc.body)
			proofRefusal(t, rec, http.StatusBadRequest, ErrCodeProofUnavailable)
			if res.resolved {
				t.Fatal("providers were resolved for it")
			}
			// The same request without the header is not refused for a proof.
			if rec, _ := serveProof(t, tc.ep, "", tc.body); strings.Contains(rec.Body.String(), ErrCodeProofUnavailable) {
				t.Fatalf("refused without the header: %s", rec.Body)
			}
		})
	}
}

// `_proof` is this proxy's field. In a caller's body it is refused, asked for a proof
// or not, before the route preview could carry it to the router.
func TestProof_ReservedFieldInTheBody(t *testing.T) {
	salt := strings.Repeat("a", 64)
	for _, header := range []string{"", ProofContent} {
		rec, res := serveProof(t, endpoint.Chat, header, `{"model":"m","messages":[],"_proof":"`+salt+`"}`)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "_proof") {
			t.Errorf("header %q: %d %s", header, rec.Code, rec.Body)
		}
		if strings.Contains(rec.Body.String(), salt) {
			t.Errorf("header %q: the answer repeats the value", header)
		}
		if res.resolved {
			t.Errorf("header %q: providers were resolved", header)
		}
	}
}

// The sealed handler checks the header itself, for a mux without the guard.
func TestProof_UnknownKindWithoutTheGuard(t *testing.T) {
	mux := http.NewServeMux()
	Register(mux, endpoint.Chat, core.NewWithResolver(&transitResolver{}))
	req := httptest.NewRequest(http.MethodPost, endpoint.Chat.Path, strings.NewReader(transitChat))
	req.Header.Set("Authorization", "Bearer sk-test")
	req.Header.Set(HeaderProof, "receipt")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	proofRefusal(t, rec, http.StatusBadRequest, ErrCodeUnsupportedProof)
}

func TestRefuseProofInClear(t *testing.T) {
	for _, value := range []string{"content", "receipt", ""} {
		ct := &cleartextRecorder{}
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(transitChat))
		req.Header.Set(HeaderProof, value)
		rec := httptest.NewRecorder()
		RefuseProofInClear(ct).ServeHTTP(rec, req)
		proofRefusal(t, rec, http.StatusBadRequest, ErrCodeProofUnavailable)
		if ct.hit {
			t.Fatalf("%q: sent in the clear", value)
		}
	}
	ct := &cleartextRecorder{}
	rec := httptest.NewRecorder()
	RefuseProofInClear(ct).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(transitChat)))
	if !ct.hit || ct.body != transitChat {
		t.Fatalf("a request that asks for no proof was not passed on as sent: %v %q", ct.hit, ct.body)
	}
}

// The header is for this proxy; the router never sees it.
func TestProof_HeaderIsNotForwarded(t *testing.T) {
	in := http.Header{}
	in.Set(HeaderProof, ProofContent)
	in.Set("X-0G-Provider-Sort", "price")
	out := routingHeaders(in)
	if _, ok := out[http.CanonicalHeaderKey(HeaderProof)]; ok {
		t.Fatal("X-0G-Proof is forwarded")
	}
	if out.Get("X-0G-Provider-Sort") != "price" {
		t.Fatal("precondition: routing headers are forwarded")
	}
}

func TestChangedBySealing(t *testing.T) {
	req := func(s string) wire.Request {
		var r wire.Request
		if err := json.Unmarshal([]byte(s), &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	for _, tc := range []struct{ sent, sealed, want string }{
		{`{"a":1,"b":[2]}`, `{"b":[2],"a":1}`, ""},
		{`{"a":1}`, `{"a":2}`, "a"},
		{`{"a":1}`, `{"a":1,"tools":[]}`, "tools"},
		{`{"a":1,"b":2}`, `{"a":1}`, "b"},
	} {
		if got := changedBySealing(req(tc.sent), req(tc.sealed)); got != tc.want {
			t.Errorf("%s -> %s: %q, want %q", tc.sent, tc.sealed, got, tc.want)
		}
	}
}

// A browser can send the header and read the ID.
func TestProof_CORS(t *testing.T) {
	h := CORS(ParseOrigins("*"), false, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }))
	pre := httptest.NewRequest(http.MethodOptions, "/v1/chat/completions", nil)
	pre.Header.Set("Origin", "https://example.com")
	pre.Header.Set("Access-Control-Request-Method", "POST")
	pre.Header.Set("Access-Control-Request-Headers", "x-0g-proof")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, pre)
	if got := strings.ToLower(rec.Header().Get("Access-Control-Allow-Headers")); !strings.Contains(got, "x-0g-proof") {
		t.Errorf("Allow-Headers %q", got)
	}
	get := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	get.Header.Set("Origin", "https://example.com")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, get)
	// The second tells an SDK, in a browser too, not to send again a request that ran.
	for _, name := range []string{HeaderProofID, headerShouldRetry} {
		if got := rec.Header().Get("Access-Control-Expose-Headers"); !strings.Contains(got, name) {
			t.Errorf("Expose-Headers %q lacks %s", got, name)
		}
	}
}

// The sealed handler keeps a request for a proof out of the clear by itself, for a mux
// whose guard or cleartext handler does not.
func TestProof_NotInTheClearWithoutTheGuard(t *testing.T) {
	const urlImage = `{"model":"m","prompt":"a cat","response_format":"url"}`
	for _, tc := range []struct {
		name, transit string
		ep            endpoint.Endpoint
		body          string
	}{
		{"off", "off", endpoint.Chat, transitChat},
		{"no provider to seal to", "preferred", endpoint.Chat, transitChat},
		{"an image asked for as a URL", "preferred", endpoint.Image, urlImage},
	} {
		ct := &cleartextRecorder{}
		mux := http.NewServeMux()
		Register(mux, tc.ep, core.NewWithResolver(&transitResolver{}, core.WithEndpoint(tc.ep), core.WithResponseVerification(noSignatures{}, sig.Recover)), WithCleartext(ct))
		send := func(proof string) *httptest.ResponseRecorder {
			req := httptest.NewRequest(http.MethodPost, tc.ep.Path, strings.NewReader(tc.body))
			req.Header.Set("Authorization", "Bearer sk-test")
			req.Header.Set(HeaderEncryptedTransit, tc.transit)
			if proof != "" {
				req.Header.Set(HeaderProof, proof)
			}
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			return rec
		}
		if rec := send(ProofContent); ct.hit || rec.Code < 400 {
			t.Errorf("%s: %d, sent in the clear %v", tc.name, rec.Code, ct.hit)
		}
		if send(""); !ct.hit {
			t.Errorf("%s: the same request without the header did not go out in the clear", tc.name)
		}
	}
}

type noSignatures struct{}

func (noSignatures) FetchSignature(context.Context, core.Provider, string) (proof.ChatSignature, error) {
	return proof.ChatSignature{}, errors.New("unused")
}

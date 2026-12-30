package core_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/sig"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/crypto"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/proof"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// contentEnclave is a provider that offers content proofs (SPEC §8.3): it opens the
// request, takes the salt out, and signs the plaintext of the turn beside the
// ciphertext.
type contentEnclave struct {
	encPriv crypto.PrivateKey
	encPub  crypto.PublicKey
	signer  e2eSigner

	// Ways to misbehave.
	noProof       bool   // makes no content signature
	noProofReason string // and what it says about that
	noKey         bool   // names no chat key
	status        int    // refuses with this status

	mu     sync.Mutex
	calls  int
	salts  []string
	opened wire.Request // the last request, without the salt
	raw    []byte       // and as it arrived
	sigs   map[string]proof.ChatSignature
	srv    *httptest.Server
}

func newContentEnclave(t *testing.T) *contentEnclave {
	t.Helper()
	priv, pub, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	e := &contentEnclave{encPriv: priv, encPub: pub, signer: newE2ESigner(t), sigs: map[string]proof.ChatSignature{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/proxy/signature/{key}", func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		s, ok := e.sigs[r.PathValue("key")]
		e.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(s)
	})
	mux.HandleFunc("POST /v1/chat/completions", e.complete)
	e.srv = httptest.NewServer(mux)
	t.Cleanup(e.srv.Close)
	return e
}

const contentProvider = "0x00000000000000000000000000000000000000aa"

func (e *contentEnclave) provider() core.Provider {
	return core.Provider{
		URL: e.srv.URL + "/v1/chat/completions", Endpoint: e.srv.URL, EncPubKey: e.encPub,
		SignerAddr: e.signer.addr, Address: contentProvider, Model: "vendor/gpt-4o", ContentProof: true,
	}
}

func (e *contentEnclave) complete(w http.ResponseWriter, r *http.Request) {
	fail := func(err error) { http.Error(w, err.Error(), http.StatusBadRequest) }
	body, _ := io.ReadAll(r.Body)
	e.mu.Lock()
	e.calls++
	key := fmt.Sprintf("key-%d", e.calls)
	e.raw = body
	e.mu.Unlock()
	if e.status != 0 {
		http.Error(w, "refused", e.status)
		return
	}
	var env wire.Request
	if err := json.Unmarshal(body, &env); err != nil {
		fail(err)
		return
	}
	ephPub, err := clientEphPub(env)
	if err != nil {
		fail(err)
		return
	}
	opened, err := wire.OpenRequestFor(wire.ProfileChat, e.encPriv, env)
	if err != nil {
		fail(err)
		return
	}
	salt, req, err := wire.TakeContentProof(wire.ProfileChat, opened)
	if err != nil {
		fail(err)
		return
	}
	e.mu.Lock()
	e.opened = req
	if salt != "" {
		e.salts = append(e.salts, salt)
	}
	e.mu.Unlock()

	stream := string(env["stream"]) == "true"
	frames := []wire.Response{{
		"model":   json.RawMessage(`"vendor/gpt-4o"`),
		"choices": json.RawMessage(`[{"index":0,"message":{"role":"assistant","content":"pong"}}]`),
	}}
	if stream {
		frames = []wire.Response{
			{"model": json.RawMessage(`"vendor/gpt-4o"`), "choices": json.RawMessage(`[{"index":0,"delta":{"content":"po"}}]`)},
			{"model": json.RawMessage(`"vendor/gpt-4o"`), "choices": json.RawMessage(`[{"index":0,"delta":{"content":"ng"}}]`)},
		}
	}
	sealer, err := wire.NewResponseSealerFor(wire.ProfileChat, ephPub)
	if err != nil {
		fail(err)
		return
	}
	var sealed, plain []map[string]json.RawMessage
	for i, f := range frames {
		s, err := sealer.SealFrame(f, nil, i == len(frames)-1)
		if err != nil {
			fail(err)
			return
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
		fail(err)
		return
	}
	sig := e.signer.sign(text)
	if salt != "" && !e.noProof {
		reqH, err := proof.ContentRequestHash(salt, req)
		if err != nil {
			fail(err)
			return
		}
		respH, err := proof.ContentResponseHash(salt, plain)
		if err != nil {
			fail(err)
			return
		}
		c := e.signer.sign(proof.SignedTextContent(reqH, respH))
		sig.ContentProof = &proof.ContentProof{Text: c.Text, Signature: c.Signature}
	}
	if salt != "" && e.noProof {
		sig.ContentProofError = e.noProofReason
	}
	e.mu.Lock()
	e.sigs[key] = sig
	e.mu.Unlock()

	if !e.noKey {
		w.Header().Set("ZG-Res-Key", key)
	}
	if !stream {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(sealed[0])
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	for _, f := range sealed {
		b, _ := json.Marshal(f)
		fmt.Fprintf(w, "data: %s\n\n", b)
	}
	fmt.Fprint(w, "data: [DONE]\n\n")
}

func (e *contentEnclave) received() (calls int, raw []byte, opened wire.Request, salts []string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.calls, e.raw, e.opened, slices.Clone(e.salts)
}

func proofClient(provs ...core.Provider) *core.Client {
	return core.NewWithResolver(listResolver(provs), core.WithResponseVerification(httpFetcher{hc: http.DefaultClient}, sig.Recover))
}

func newSalt(t *testing.T) string {
	t.Helper()
	salt, err := wire.NewContentSalt()
	if err != nil {
		t.Fatal(err)
	}
	return salt
}

// call runs one turn that asks for a proof and returns the frames the caller got.
func call(t *testing.T, c *core.Client, ctx context.Context, req wire.Request) ([]map[string]json.RawMessage, *core.ResponseMeta, error) {
	t.Helper()
	meta := new(core.ResponseMeta)
	ctx = core.WithResponseMeta(ctx, meta)
	var got []map[string]json.RawMessage
	if string(req["stream"]) == "true" {
		err := c.CompleteStream(ctx, req, func(f wire.Response) error { got = append(got, f); return nil })
		return got, meta, err
	}
	resp, err := c.Complete(ctx, req)
	if resp != nil {
		got = append(got, resp)
	}
	return got, meta, err
}

// The proof verifies against the request the caller sent and the frames it got,
// though the provider was sent another model name.
func TestContentProof_VerifiesFromTheCallersSide(t *testing.T) {
	for _, stream := range []bool{false, true} {
		t.Run(fmt.Sprintf("stream=%v", stream), func(t *testing.T) {
			e := newContentEnclave(t)
			salt := newSalt(t)
			req := chatReq(stream)
			got, meta, err := call(t, proofClient(e.provider()), core.WithContentProof(context.Background(), salt), req)
			if err != nil {
				t.Fatal(err)
			}
			id, err := proof.ParseContentProofID(meta.ContentProofID)
			if err != nil {
				t.Fatal(err)
			}
			if want := (proof.ContentProofID{ChatKey: "key-1", Provider: contentProvider, Salt: salt}); id != want {
				t.Fatalf("ID %+v, want %+v", id, want)
			}
			_, raw, opened, _ := e.received()
			if bytes.Contains(raw, []byte(salt)) {
				t.Fatal("the salt was sent in the clear")
			}
			if string(opened["model"]) == string(req["model"]) {
				t.Fatal("precondition: the provider should be sent its own model name")
			}
			s := e.sigs[id.ChatKey]
			if err := s.ContentProof.Verify(id.Salt, req, got, e.signer.addr, sig.Recover); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// The enclave signs the request it receives and the caller hashes the one it sent,
// so what this client changes on the way must be only what the signature leaves out.
func TestContentProof_GatewayChangesNothingElse(t *testing.T) {
	excluded := []string{"model", "stream_options", "verify_tee"}
	req := wire.Request{
		"model":           json.RawMessage(`"gpt-4o"`),
		"messages":        json.RawMessage(`[{"role":"user","content":"a <b> \u2028 é 😀 1e3"}]`),
		"stream":          json.RawMessage(`true`),
		"stream_options":  json.RawMessage(`{"include_usage":false}`),
		"verify_tee":      json.RawMessage(`true`),
		"temperature":     json.RawMessage(`0.70`),
		"tools":           json.RawMessage(`[{"type":"function","function":{"name":"f","parameters":{"b":1,"a":2}}}]`),
		"response_format": json.RawMessage(`{"type":"text"}`),
		"user":            json.RawMessage(`null`),
		"x_unknown":       json.RawMessage(`{"z":[1, 2 ,3]}`),
	}
	e := newContentEnclave(t)
	if _, _, err := call(t, proofClient(e.provider()), core.WithContentProof(context.Background(), newSalt(t)), req); err != nil {
		t.Fatal(err)
	}
	_, _, opened, _ := e.received()
	canonical := func(raw json.RawMessage) string {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		var v any
		if err := dec.Decode(&v); err != nil {
			t.Fatal(err)
		}
		out, _ := json.Marshal(v)
		return string(out)
	}
	for k, v := range req {
		if slices.Contains(excluded, k) {
			continue
		}
		got, ok := opened[k]
		if !ok {
			t.Errorf("%s did not reach the provider", k)
		} else if canonical(got) != canonical(v) {
			t.Errorf("%s reached the provider as %s, sent as %s", k, got, v)
		}
	}
	for k := range opened {
		if _, ok := req[k]; !ok && !slices.Contains(excluded, k) {
			t.Errorf("the provider got %s, which the caller did not send", k)
		}
	}
}

// Nothing is sent to a provider that does not offer proofs, and a proof request is
// never answered as if it had not asked.
func TestContentProof_OnlyProvidersThatOfferOne(t *testing.T) {
	old, offers := newContentEnclave(t), newContentEnclave(t)
	without := old.provider()
	without.ContentProof = false

	for _, stream := range []bool{false, true} {
		ctx := core.WithContentProof(context.Background(), newSalt(t))
		_, meta, err := call(t, proofClient(without, offers.provider()), ctx, chatReq(stream))
		if err != nil || meta.ContentProofID == "" {
			t.Fatalf("stream=%v: %v, ID %q", stream, err, meta.ContentProofID)
		}
		_, meta, err = call(t, proofClient(without), ctx, chatReq(stream))
		var ce *core.Error
		if !errors.Is(err, core.ErrNoContentProofProvider) || !errors.As(err, &ce) || ce.Status != http.StatusServiceUnavailable {
			t.Fatalf("stream=%v: %v, want ErrNoContentProofProvider with 503", stream, err)
		}
		if meta.ContentProofID != "" {
			t.Fatal("a call that failed has a proof ID")
		}
	}
	if n, _, _, _ := old.received(); n != 0 {
		t.Fatalf("a provider that offers no proof was sent %d requests", n)
	}

	// The same provider serves a request that asks for none.
	if _, meta, err := call(t, proofClient(without), context.Background(), chatReq(false)); err != nil || meta.ContentProofID != "" {
		t.Fatalf("without a proof: %v, ID %q", err, meta.ContentProofID)
	}
	if _, _, _, salts := old.received(); len(salts) != 0 {
		t.Fatal("a request that asked for no proof carried a salt")
	}
}

// When the ones that offer a proof fail, their failure is what is reported, not that
// none offers one.
func TestContentProof_FailureOfAnOfferingProviderIsReported(t *testing.T) {
	down, old := newContentEnclave(t), newContentEnclave(t)
	down.status = http.StatusServiceUnavailable
	without := old.provider()
	without.ContentProof = false
	for _, stream := range []bool{false, true} {
		_, _, err := call(t, proofClient(down.provider(), without), core.WithContentProof(context.Background(), newSalt(t)), chatReq(stream))
		if err == nil || errors.Is(err, core.ErrNoContentProofProvider) {
			t.Fatalf("stream=%v: %v, want the provider's failure", stream, err)
		}
	}
	if n, _, _, _ := old.received(); n != 0 {
		t.Fatal("fell back to a provider that offers no proof")
	}
}

// Sealable resolves the same candidates without sending, and gives the same answer.
func TestContentProof_Sealable(t *testing.T) {
	e := newContentEnclave(t)
	without := e.provider()
	without.ContentProof = false
	ctx := core.WithContentProof(context.Background(), newSalt(t))
	if err := proofClient(without).Sealable(ctx, chatReq(false)); !errors.Is(err, core.ErrNoContentProofProvider) {
		t.Fatalf("%v, want ErrNoContentProofProvider", err)
	}
	if err := proofClient(without, e.provider()).Sealable(ctx, chatReq(false)); err != nil {
		t.Fatal(err)
	}
}

// verifyFailures records the reasons of the response-verification failures.
type verifyFailures struct {
	core.MetricsHook
	reasons []string
}

func (*verifyFailures) UpstreamAttempt(string, string, time.Duration) {}
func (*verifyFailures) StreamFirstFrame(time.Duration)                {}

func (v *verifyFailures) ResponseVerificationFailure(reason string) {
	v.reasons = append(v.reasons, reason)
}

// An answer without the proof is delivered like any other, and the caller learns why.
func TestContentProof_AnswerWithoutAProofIsDelivered(t *testing.T) {
	for given, want := range map[string]string{
		proof.ContentProofNotCanonical: proof.ContentProofNotCanonical,
		proof.ContentProofIncomplete:   proof.ContentProofIncomplete,
		proof.ContentProofSignFailed:   proof.ContentProofSignFailed,
		"":                             proof.ContentProofMissing,
		"the text \r\nX-Evil: 1":       proof.ContentProofMissing, // only known words are passed on
	} {
		for _, stream := range []bool{false, true} {
			hook := new(verifyFailures)
			e := newContentEnclave(t)
			e.noProof, e.noProofReason = true, given
			c := core.NewWithResolver(listResolver{e.provider()},
				core.WithResponseVerification(httpFetcher{hc: http.DefaultClient}, sig.Recover), core.WithMetrics(hook))
			got, meta, err := call(t, c, core.WithContentProof(context.Background(), newSalt(t)), chatReq(stream))
			if err != nil || len(got) == 0 {
				t.Fatalf("%q stream=%v: err %v, %d frames, want the answer", given, stream, err, len(got))
			}
			if meta.ContentProofError != want || meta.ContentProofID == "" {
				t.Errorf("%q stream=%v: reason %q, ID %q, want reason %q and an ID", given, stream, meta.ContentProofError, meta.ContentProofID, want)
			}
			if want := []string{"content_proof"}; !slices.Equal(hook.reasons, want) {
				t.Errorf("%q stream=%v: metric reasons %v, want %v", given, stream, hook.reasons, want)
			}
		}
	}
}

// No reason is reported when there is a proof, or when none was asked for.
func TestContentProof_NoErrorWithoutCause(t *testing.T) {
	for _, stream := range []bool{false, true} {
		e := newContentEnclave(t)
		if _, meta, err := call(t, proofClient(e.provider()), core.WithContentProof(context.Background(), newSalt(t)), chatReq(stream)); err != nil || meta.ContentProofError != "" {
			t.Errorf("stream=%v, with a proof: err %v, reason %q", stream, err, meta.ContentProofError)
		}
		if _, meta, err := call(t, proofClient(e.provider()), context.Background(), chatReq(stream)); err != nil || meta.ContentProofError != "" {
			t.Errorf("stream=%v, not asked for: err %v, reason %q", stream, err, meta.ContentProofError)
		}
	}
}

// A signature that does not verify still fails the answer, whatever is said about the
// content proof.
func TestContentProof_TheCiphertextSignatureStillDecides(t *testing.T) {
	for _, stream := range []bool{false, true} {
		e := newContentEnclave(t)
		e.noProof, e.noProofReason = true, proof.ContentProofSignFailed
		p := e.provider()
		p.SignerAddr = contentProvider
		got, _, err := call(t, proofClient(p), core.WithContentProof(context.Background(), newSalt(t)), chatReq(stream))
		if err == nil || (!stream && len(got) != 0) {
			t.Errorf("stream=%v: err %v, %d frames, want a failure", stream, err, len(got))
		}
	}
}

// A proof nobody can look up is reported as none, on a stream before its first frame.
func TestContentProof_NoIDToGive(t *testing.T) {
	for _, stream := range []bool{false, true} {
		e := newContentEnclave(t)
		p := e.provider()
		p.Address = ""
		meta := new(core.ResponseMeta)
		ctx := core.WithResponseMeta(core.WithContentProof(context.Background(), newSalt(t)), meta)
		var err error
		if stream {
			err = proofClient(p).CompleteStream(ctx, chatReq(true), func(wire.Response) error {
				if meta.ContentProofError != proof.ContentProofMissing {
					t.Errorf("at a frame the reason is %q", meta.ContentProofError)
				}
				return nil
			})
		} else {
			_, err = proofClient(p).Complete(ctx, chatReq(false))
		}
		if err != nil || meta.ContentProofID != "" || meta.ContentProofError != proof.ContentProofMissing {
			t.Errorf("stream=%v: err %v, ID %q, reason %q", stream, err, meta.ContentProofID, meta.ContentProofError)
		}
	}
}

// Without a chat key the ciphertext signature cannot be fetched either, so the answer
// fails as it does for any request. The provider has run it, and may have charged for
// it, so no other one is asked to run it again.
func TestContentProof_NoChatKeyNoSecondRun(t *testing.T) {
	for _, stream := range []bool{false, true} {
		first, second := newContentEnclave(t), newContentEnclave(t)
		first.noKey = true
		c := proofClient(first.provider(), second.provider())
		if _, _, err := call(t, c, core.WithContentProof(context.Background(), newSalt(t)), chatReq(stream)); err == nil {
			t.Errorf("stream=%v: an answer that cannot be verified succeeded", stream)
		}
		a, _, _, _ := first.received()
		b, _, _, _ := second.received()
		if a != 1 || b != 0 {
			t.Errorf("stream=%v: sent to the first %d times and to the second %d times, want 1 and 0", stream, a, b)
		}
	}
}

// noResolver fails the test when a request gets as far as its providers.
type noResolver struct{ t *testing.T }

func (n noResolver) Resolve(context.Context, endpoint.Endpoint, wire.Request) (core.Candidates, error) {
	n.t.Error("providers were resolved")
	return nil, errors.New("unused")
}

// A client that cannot deliver a proof refuses before anything is resolved or sent.
func TestContentProof_RefusedByAClientThatCannot(t *testing.T) {
	unverified := core.NewWithResolver(noResolver{t})
	images := core.NewWithResolver(noResolver{t}, core.WithEndpoint(endpoint.Image),
		core.WithResponseVerification(httpFetcher{hc: http.DefaultClient}, sig.Recover))
	for _, stream := range []bool{false, true} {
		if _, _, err := call(t, unverified, core.WithContentProof(context.Background(), newSalt(t)), chatReq(stream)); err == nil {
			t.Fatalf("stream=%v: accepted without response verification", stream)
		}
	}
	req := wire.Request{"model": json.RawMessage(`"gpt-4o"`), "prompt": json.RawMessage(`"a cat"`)}
	if _, _, err := call(t, images, core.WithContentProof(context.Background(), newSalt(t)), req); err == nil || !strings.Contains(err.Error(), "content proof") {
		t.Fatalf("images: %v", err)
	}
}

// A call that asks for a proof is never handed back as one that may go out in the
// clear, whatever its front end permitted.
func TestContentProof_NoLeaveForPlaintext(t *testing.T) {
	c := core.NewWithResolver(noCandidates{}, core.WithResponseVerification(httpFetcher{hc: http.DefaultClient}, sig.Recover))
	permitted := core.WithPlaintextPermitted(context.Background())
	for _, stream := range []bool{false, true} {
		if _, _, err := call(t, c, permitted, chatReq(stream)); !errors.Is(err, core.ErrNoEncryptedProvider) {
			t.Fatalf("stream=%v: %v without a proof, want ErrNoEncryptedProvider", stream, err)
		}
		ctx := core.WithContentProof(permitted, newSalt(t))
		if _, _, err := call(t, c, ctx, chatReq(stream)); err == nil || errors.Is(err, core.ErrNoEncryptedProvider) {
			t.Errorf("stream=%v: %v", stream, err)
		}
		if err := c.Sealable(ctx, chatReq(stream)); err == nil || errors.Is(err, core.ErrNoEncryptedProvider) {
			t.Errorf("stream=%v: Sealable: %v", stream, err)
		}
	}
}

type noCandidates struct{}

func (noCandidates) Resolve(context.Context, endpoint.Endpoint, wire.Request) (core.Candidates, error) {
	return noCandidates{}, nil
}
func (noCandidates) Len() int { return 0 }
func (noCandidates) Provider(context.Context, int) (core.Provider, error) {
	return core.Provider{}, errors.New("unused")
}

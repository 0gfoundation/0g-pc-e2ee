package core

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/crypto"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// transitCands is a candidate list carrying the router's encrypted_transit.
// With p unset every candidate fails to materialize (nothing is ever sent); with
// block set each one waits for its context instead; with p set every candidate
// is p. With refuse set, candidate 1 fails as the route resolver's verification
// refusal does instead: a message of its own that errors.Is matches to
// ErrProviderRefused.
type transitCands struct {
	transit string
	n       int
	p       *Provider
	block   bool
	refuse  bool
}

func (t transitCands) Len() int                 { return t.n }
func (t transitCands) EncryptedTransit() string { return t.transit }
func (t transitCands) Provider(ctx context.Context, i int) (Provider, error) {
	switch {
	case t.p != nil:
		return *t.p, nil
	case t.block:
		<-ctx.Done()
		return Provider{}, ctx.Err()
	case t.refuse && i == 1:
		return Provider{}, &Error{Stage: StageUpstream, Err: refusedForTest{errors.New("provider quote: attest: quote verification: bad signature")}}
	}
	return Provider{}, errors.New("no key to seal to")
}

// refusedForTest wraps an error the way route.refusal does.
type refusedForTest struct{ err error }

func (e refusedForTest) Error() string        { return e.err.Error() }
func (e refusedForTest) Unwrap() error        { return e.err }
func (e refusedForTest) Is(target error) bool { return target == ErrProviderRefused }

func transitChatReq() wire.Request {
	return wire.Request{
		"model":    json.RawMessage(`"glm-5"`),
		"messages": json.RawMessage(`[{"role":"user","content":"hi"}]`),
	}
}

// The caller permitted plaintext and nothing was sent: hand the request back to
// go out in the clear, on all three walks, whatever the router said short of
// required — the router can veto, never grant.
func TestNoEncryptedProvider_CallerPermitsAndNothingSent(t *testing.T) {
	ctx := WithPlaintextPermitted(context.Background())
	for _, routerSays := range []string{TransitPreferred, "", TransitOff} {
		cands := transitCands{transit: routerSays, n: 3}
		c := NewWithResolver(fixedResolver{cands})
		if _, err := c.Complete(ctx, transitChatReq()); !errors.Is(err, ErrNoEncryptedProvider) {
			t.Errorf("router %q: Complete err = %v, want ErrNoEncryptedProvider", routerSays, err)
		}
		stream := transitChatReq()
		stream["stream"] = json.RawMessage(`true`)
		if err := c.CompleteStream(ctx, stream, func(wire.Response) error { return nil }); !errors.Is(err, ErrNoEncryptedProvider) {
			t.Errorf("router %q: CompleteStream err = %v, want ErrNoEncryptedProvider", routerSays, err)
		}
		async := NewWithResolver(fixedResolver{cands}, WithEndpoint(endpoint.AsyncImage))
		if _, _, err := async.SubmitAsync(ctx, wire.Request{"model": json.RawMessage(`"z-image"`), "prompt": json.RawMessage(`"p"`)}); !errors.Is(err, ErrNoEncryptedProvider) {
			t.Errorf("router %q: SubmitAsync err = %v, want ErrNoEncryptedProvider", routerSays, err)
		}
	}
}

// The router alone can never make the request go out in the clear: without the
// caller's permission its preferred (or off) keeps the walk's own error. With
// the permission, its required vetoes; so does a caller that went away.
func TestNoEncryptedProvider_RouterCannotGrant(t *testing.T) {
	for name, tc := range map[string]struct {
		ctx     context.Context
		transit string
	}{
		"router preferred, no permission": {context.Background(), TransitPreferred},
		"router off, no permission":       {context.Background(), TransitOff},
		"permission, router required":     {WithPlaintextPermitted(context.Background()), TransitRequired},
	} {
		c := NewWithResolver(fixedResolver{transitCands{transit: tc.transit, n: 2}})
		if _, err := c.Complete(tc.ctx, transitChatReq()); err == nil || errors.Is(err, ErrNoEncryptedProvider) {
			t.Errorf("%s: err = %v, want the walk's own error", name, err)
		}
	}
	ctx, cancel := context.WithCancel(WithPlaintextPermitted(context.Background()))
	cancel()
	c := NewWithResolver(fixedResolver{transitCands{transit: TransitPreferred, n: 2}})
	if _, err := c.Complete(ctx, transitChatReq()); errors.Is(err, ErrNoEncryptedProvider) {
		t.Error("a caller that went away must not be downgraded")
	}
}

// A walk the budget cut short is not downgraded: the caller has already waited
// all of it.
func TestNoEncryptedProvider_NotAfterTheBudget(t *testing.T) {
	c := NewWithResolver(fixedResolver{transitCands{transit: TransitPreferred, n: 3, block: true}})
	c.resolveBudgetTO = 50 * time.Millisecond
	if _, err := c.Complete(WithPlaintextPermitted(context.Background()), transitChatReq()); err == nil || errors.Is(err, ErrNoEncryptedProvider) {
		t.Errorf("err = %v, want the budget error", err)
	}
}

// A walk that SENT a sealed request is never downgraded: a provider may already
// be serving it, and sending it again in the clear would run it twice.
func TestNoEncryptedProvider_NotAfterASend(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "busy", http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	_, encPub, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	p := &Provider{URL: srv.URL, EncPubKey: encPub, Address: "0xC0FFEE0000000000000000000000000000000001",
		SignerAddr: "0xd45b4301940B297F76d6e622c1CeA2AE660617d4"}
	c := NewWithResolver(fixedResolver{transitCands{transit: TransitPreferred, n: 2, p: p}})
	_, err = c.Complete(WithPlaintextPermitted(context.Background()), transitChatReq())
	var e *Error
	if errors.Is(err, ErrNoEncryptedProvider) || !errors.As(err, &e) || e.Status != http.StatusServiceUnavailable {
		t.Errorf("err = %v, want the provider's 503", err)
	}
}

// A walk in which this client's own verification refused a candidate is never
// downgraded, on any of the three walks, even with the caller's permission and the
// other candidates merely keyless: a refused attestation or on-chain signer is the
// sign of an attack, and the answer to it is an error, not the prompt in the clear.
func TestNoEncryptedProvider_NotAfterARefusal(t *testing.T) {
	ctx := WithPlaintextPermitted(context.Background())
	cands := transitCands{transit: TransitPreferred, n: 3, refuse: true}
	c := NewWithResolver(fixedResolver{cands})
	if _, err := c.Complete(ctx, transitChatReq()); err == nil || errors.Is(err, ErrNoEncryptedProvider) {
		t.Errorf("Complete err = %v, want the walk's own error", err)
	}
	stream := transitChatReq()
	stream["stream"] = json.RawMessage(`true`)
	if err := c.CompleteStream(ctx, stream, func(wire.Response) error { return nil }); err == nil || errors.Is(err, ErrNoEncryptedProvider) {
		t.Errorf("CompleteStream err = %v, want the walk's own error", err)
	}
	async := NewWithResolver(fixedResolver{cands}, WithEndpoint(endpoint.AsyncImage))
	if _, _, err := async.SubmitAsync(ctx, wire.Request{"model": json.RawMessage(`"z-image"`), "prompt": json.RawMessage(`"p"`)}); err == nil || errors.Is(err, ErrNoEncryptedProvider) {
		t.Errorf("SubmitAsync err = %v, want the walk's own error", err)
	}
}

// No candidate to try and plaintext not permitted: a 503 ErrNoSealableProvider
// on all three walks, with a message of its own. RouterRequiresEncryption tells
// the router's required apart, which a front end must not answer by suggesting
// preferred.
func TestNoSealableProvider_EmptyListAndNoPermission(t *testing.T) {
	for name, tc := range map[string]struct {
		ctx            context.Context
		transit        string
		routerRequired bool
	}{
		"no permission":                {context.Background(), TransitPreferred, false},
		"no permission, router silent": {context.Background(), "", false},
		"permission, router required":  {WithPlaintextPermitted(context.Background()), TransitRequired, true},
	} {
		cands := transitCands{transit: tc.transit, n: 0}
		check := func(walk string, err error) {
			t.Helper()
			var e *Error
			if !errors.Is(err, ErrNoSealableProvider) || !errors.As(err, &e) || e.Status != http.StatusServiceUnavailable {
				t.Errorf("%s / %s: err = %v, want a 503 ErrNoSealableProvider", name, walk, err)
				return
			}
			if err.Error() != ErrNoSealableProvider.Error() {
				t.Errorf("%s / %s: message = %q, want %q", name, walk, err.Error(), ErrNoSealableProvider.Error())
			}
			if got := RouterRequiresEncryption(err); got != tc.routerRequired {
				t.Errorf("%s / %s: RouterRequiresEncryption = %v, want %v", name, walk, got, tc.routerRequired)
			}
		}
		c := NewWithResolver(fixedResolver{cands})
		_, err := c.Complete(tc.ctx, transitChatReq())
		check("Complete", err)
		stream := transitChatReq()
		stream["stream"] = json.RawMessage(`true`)
		check("CompleteStream", c.CompleteStream(tc.ctx, stream, func(wire.Response) error { return nil }))
		async := NewWithResolver(fixedResolver{cands}, WithEndpoint(endpoint.AsyncImage))
		_, _, err = async.SubmitAsync(tc.ctx, wire.Request{"model": json.RawMessage(`"z-image"`), "prompt": json.RawMessage(`"p"`)})
		check("SubmitAsync", err)
	}
}

// A walk that tried candidates and could not prepare any keeps the last one's
// own failure — its status and body — rather than the generic 503: the caller
// should see a quote endpoint's 429 or a malformed candidate for what it is.
func TestNoSealableProvider_NotWhenACandidateWasTried(t *testing.T) {
	c := NewWithResolver(fixedResolver{quoteBusyCands{}})
	_, err := c.Complete(context.Background(), transitChatReq())
	var e *Error
	if errors.Is(err, ErrNoSealableProvider) || !errors.As(err, &e) || e.Status != http.StatusTooManyRequests || e.Body != `{"error":{"message":"quote busy"}}` {
		t.Errorf("err = %#v, want the candidate's own 429 with its body", err)
	}
}

// quoteBusyCands is two candidates whose quote endpoint answers 429.
type quoteBusyCands struct{}

func (quoteBusyCands) Len() int { return 2 }
func (quoteBusyCands) Provider(context.Context, int) (Provider, error) {
	return Provider{}, &Error{Stage: StageUpstream, Status: http.StatusTooManyRequests,
		Body: `{"error":{"message":"quote busy"}}`, Err: errors.New("provider quote returned 429")}
}

// ErrNoSealableProvider is only for a walk that sent nothing and had nothing
// else to say: a refusal by this client's own verification, a walk the budget
// cut short, a caller that went away and a provider that answered all keep the
// walk's own error.
func TestNoSealableProvider_NotForOtherEnds(t *testing.T) {
	c := NewWithResolver(fixedResolver{transitCands{transit: TransitPreferred, n: 3, refuse: true}})
	if _, err := c.Complete(context.Background(), transitChatReq()); err == nil || errors.Is(err, ErrNoSealableProvider) {
		t.Errorf("refusal: err = %v, want the walk's own error", err)
	}

	c = NewWithResolver(fixedResolver{transitCands{transit: TransitPreferred, n: 3, block: true}})
	c.resolveBudgetTO = 50 * time.Millisecond
	if _, err := c.Complete(context.Background(), transitChatReq()); err == nil || errors.Is(err, ErrNoSealableProvider) {
		t.Errorf("budget: err = %v, want the budget error", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c = NewWithResolver(fixedResolver{transitCands{transit: TransitPreferred, n: 2}})
	if _, err := c.Complete(ctx, transitChatReq()); errors.Is(err, ErrNoSealableProvider) {
		t.Errorf("caller gone: err = %v, want the walk's own error", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "busy", http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	_, encPub, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	p := &Provider{URL: srv.URL, EncPubKey: encPub, Address: "0xC0FFEE0000000000000000000000000000000001",
		SignerAddr: "0xd45b4301940B297F76d6e622c1CeA2AE660617d4"}
	c = NewWithResolver(fixedResolver{transitCands{transit: TransitPreferred, n: 2, p: p}})
	if _, err := c.Complete(context.Background(), transitChatReq()); errors.Is(err, ErrNoSealableProvider) {
		t.Errorf("after a send: err = %v, want the provider's 503", err)
	}
}

// Sealable answers as Complete would end without sending, and sends nothing:
// nil when a candidate can be sealed to, ErrNoEncryptedProvider only when the
// caller permits plaintext and the router does not require, and otherwise the
// walk's own error. A tool row's candidates of another tool do not count.
func TestSealable(t *testing.T) {
	permitted := WithPlaintextPermitted(context.Background())
	sealable := &Provider{Address: "0xabc", Model: "glm-5"}
	for name, tc := range map[string]struct {
		ctx      context.Context
		cands    transitCands
		ep       endpoint.Endpoint
		wantNil  bool
		wantNoEP bool
		wantTool bool
	}{
		"a candidate seals":            {permitted, transitCands{transit: TransitPreferred, n: 2, p: sealable}, endpoint.Chat, true, false, false},
		"none, permitted":              {permitted, transitCands{transit: TransitPreferred, n: 2}, endpoint.Chat, false, true, false},
		"none, not permitted":          {context.Background(), transitCands{transit: TransitPreferred, n: 2}, endpoint.Chat, false, false, false},
		"none, router requires":        {permitted, transitCands{transit: TransitRequired, n: 2}, endpoint.Chat, false, false, false},
		"verification refused one":     {permitted, transitCands{transit: TransitPreferred, n: 2, refuse: true}, endpoint.Chat, false, false, false},
		"only another tool's provider": {permitted, transitCands{transit: TransitPreferred, n: 1, p: sealable}, endpoint.Tools[0], false, false, true},
	} {
		c := NewWithResolver(fixedResolver{tc.cands}, WithEndpoint(tc.ep))
		err := c.Sealable(tc.ctx, transitChatReq())
		if tc.wantNil != (err == nil) || tc.wantNoEP != errors.Is(err, ErrNoEncryptedProvider) || tc.wantTool != errors.Is(err, ErrNoToolProvider) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

// listCands are candidates given one by one: a provider, or the error
// materializing it gives.
type listCands struct {
	transit string
	items   []any         // Provider or error
	calls   *atomic.Int32 // counts materializations, when set
}

func (l listCands) Len() int                 { return len(l.items) }
func (l listCands) EncryptedTransit() string { return l.transit }
func (l listCands) Provider(ctx context.Context, i int) (Provider, error) {
	if l.calls != nil {
		l.calls.Add(1)
	}
	if l.items[i] == nil { // blocks until the walk gives up on it
		<-ctx.Done()
		return Provider{}, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return Provider{}, err
	}
	if p, ok := l.items[i].(Provider); ok {
		return p, nil
	}
	return Provider{}, l.items[i].(error)
}

type errResolver struct{ err error }

func (e errResolver) Resolve(context.Context, endpoint.Endpoint, wire.Request) (Candidates, error) {
	return nil, e.err
}

// Sealable's walk, branch by branch: what ends it, what it skips, and what it
// says when nothing could be prepared.
func TestSealableWalk(t *testing.T) {
	permitted := WithPlaintextPermitted(context.Background())
	tool := endpoint.Tools[0]
	this := Provider{Address: "0x1", Model: tool.Tool}
	unnamed := Provider{Address: "0x2"} // a preview that names no model
	other := Provider{Address: "0x3", Model: "another-tool"}
	refused := &Error{Stage: StageUpstream, Err: refusedForTest{errors.New("bad quote")}}
	gone, cancel := context.WithCancel(permitted)
	cancel()

	// The preview failing ends it with that failure.
	c := NewWithResolver(errResolver{errors.New("preview down")})
	if err := c.Sealable(permitted, transitChatReq()); err == nil || errors.Is(err, ErrNoEncryptedProvider) {
		t.Errorf("preview failing: %v", err)
	}
	for name, tc := range map[string]struct {
		ctx   context.Context
		ep    endpoint.Endpoint
		items []any
		want  func(error) bool
	}{
		// One that cannot be prepared is skipped for the next.
		"skips to the next": {permitted, endpoint.Chat, []any{refused, Provider{Address: "0x4"}}, func(e error) bool { return e == nil }},
		// What could not be prepared says why, when the caller does not permit
		// plaintext.
		"why none could": {context.Background(), endpoint.Chat, []any{refused, refused}, func(e error) bool { return errors.Is(e, ErrProviderRefused) }},
		// A caller gone ends it, and it is not a request to send in the clear.
		"caller gone": {gone, endpoint.Chat, []any{refused, Provider{Address: "0x4"}}, func(e error) bool {
			return e != nil && !errors.Is(e, ErrNoEncryptedProvider)
		}},
		// A tool row's candidate naming no model is not the tool's (a tool's
		// provider is listed under its tool's name).
		"tool, unnamed":  {permitted, tool, []any{unnamed}, func(e error) bool { return errors.Is(e, ErrNoToolProvider) }},
		"tool, this one": {permitted, tool, []any{other, this}, func(e error) bool { return e == nil }},
		// Only when every candidate is another tool's is it ErrNoToolProvider.
		"tool, others only": {permitted, tool, []any{other, other}, func(e error) bool { return errors.Is(e, ErrNoToolProvider) }},
		"tool, another and a failure": {context.Background(), tool, []any{other, refused}, func(e error) bool {
			return e != nil && !errors.Is(e, ErrNoToolProvider)
		}},
		"tool, none at all": {context.Background(), tool, []any{}, func(e error) bool {
			return e != nil && !errors.Is(e, ErrNoToolProvider)
		}},
	} {
		c := NewWithResolver(fixedResolver{listCands{transit: TransitPreferred, items: tc.items}}, WithEndpoint(tc.ep))
		if err := c.Sealable(tc.ctx, transitChatReq()); !tc.want(err) {
			t.Errorf("%s: err = %v", name, err)
		}
	}

	// A caller gone stops the walk where it is: the candidates after it are
	// not materialized (a fetch each, on the route resolver).
	var calls atomic.Int32
	c = NewWithResolver(fixedResolver{listCands{transit: TransitPreferred, items: []any{refused, refused, refused}, calls: &calls}})
	if err := c.Sealable(gone, transitChatReq()); err == nil || calls.Load() != 1 {
		t.Errorf("caller gone: err = %v after %d materializations, want 1", err, calls.Load())
	}

	// The walk's budget running out ends it with the budget's error, and no
	// candidate after it is tried.
	calls.Store(0)
	c = NewWithResolver(fixedResolver{listCands{transit: TransitPreferred, items: []any{nil, nil, nil}, calls: &calls}})
	c.resolveBudgetTO = 30 * time.Millisecond
	err := c.Sealable(permitted, transitChatReq())
	if err == nil || errors.Is(err, ErrNoEncryptedProvider) || !strings.Contains(err.Error(), "budget") || !strings.Contains(err.Error(), "exhausted") || calls.Load() != 1 {
		t.Errorf("budget: err = %v after %d materializations, want the budget's error after 1", err, calls.Load())
	}
}

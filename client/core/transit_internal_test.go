package core

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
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

// Nothing could be prepared for sealing, nothing was sent, and plaintext is not
// permitted: a 503 ErrNoSealableProvider on all three walks, whose message is its
// own and never the last candidate's failure (which names an endpoint the router
// chose). The candidate's failure is still reachable for a front end that logs it.
// An empty list is the same answer.
func TestNoSealableProvider_NothingSentAndNoPermission(t *testing.T) {
	for name, cands := range map[string]transitCands{
		"every candidate keyless": {transit: TransitPreferred, n: 3},
		"router required":         {transit: TransitRequired, n: 2},
		"empty list":              {transit: TransitPreferred, n: 0},
	} {
		check := func(walk string, err error) {
			t.Helper()
			var e *Error
			if !errors.Is(err, ErrNoSealableProvider) || !errors.As(err, &e) || e.Status != http.StatusServiceUnavailable {
				t.Errorf("%s / %s: err = %v, want a 503 ErrNoSealableProvider", name, walk, err)
				return
			}
			if err.Error() != ErrNoSealableProvider.Error() {
				t.Errorf("%s / %s: message = %q, want only %q", name, walk, err.Error(), ErrNoSealableProvider.Error())
			}
			if errors.Is(err, ErrNoEncryptedProvider) {
				t.Errorf("%s / %s: must not be handed back to go out in the clear", name, walk)
			}
		}
		c := NewWithResolver(fixedResolver{cands})
		_, err := c.Complete(context.Background(), transitChatReq())
		check("Complete", err)
		if cands.n > 0 {
			var cause *Error
			// The outer *Error is found first; the candidate's own failure sits behind it.
			if u, ok := err.(*Error); !ok || !errors.As(u.Err, &cause) {
				t.Errorf("%s: the candidate's failure is not reachable behind the 503: %v", name, err)
			}
		}
		stream := transitChatReq()
		stream["stream"] = json.RawMessage(`true`)
		check("CompleteStream", c.CompleteStream(context.Background(), stream, func(wire.Response) error { return nil }))
		async := NewWithResolver(fixedResolver{cands}, WithEndpoint(endpoint.AsyncImage))
		_, _, err = async.SubmitAsync(context.Background(), wire.Request{"model": json.RawMessage(`"z-image"`), "prompt": json.RawMessage(`"p"`)})
		check("SubmitAsync", err)
	}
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

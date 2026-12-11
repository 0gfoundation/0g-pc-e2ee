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

// A walk that SENT a sealed request a provider may have run is never downgraded:
// sending it again in the clear would run it twice. A 500 is such an answer (a
// 429 or 503 is not: TestEncryptedProvidersBusy_*).
func TestNoEncryptedProvider_NotAfterASend(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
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
	if errors.Is(err, ErrNoEncryptedProvider) || !errors.As(err, &e) || e.Status != http.StatusInternalServerError {
		t.Errorf("err = %v, want the provider's 500", err)
	}
}

// statusProvider returns a provider whose sealed endpoint answers each attempt
// with the next of statuses (the last one repeating), counting the attempts.
func statusProvider(t *testing.T, statuses ...int) (*Provider, *int) {
	t.Helper()
	return bodyProvider(t, providerBody("upstream says no", ""), statuses...)
}

// providerBody is an error body as the router relays a provider's answer: the
// provider's error object plus x_0g_trace naming the provider it went to.
func providerBody(message, code string) string {
	return `{"error":{"message":"` + message + `","code":"` + code + `"},"x_0g_trace":{"request_id":"r1","provider":"0xC0FFEE0000000000000000000000000000000001"}}`
}

// routerBody is an error body the router answers itself, before dispatching.
func routerBody(code string) string {
	return `{"error":{"message":"refused","type":"rate_limit_error","code":"` + code + `"},"request_id":"r1"}`
}

// bodyProvider is statusProvider answering with body.
func bodyProvider(t *testing.T, body string, statuses ...int) (*Provider, *int) {
	t.Helper()
	var n int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := min(n, len(statuses)-1)
		n++
		w.Header().Set("Retry-After", "7")
		http.Error(w, body, statuses[i])
	}))
	t.Cleanup(srv.Close)
	_, encPub, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	return &Provider{URL: srv.URL, EncPubKey: encPub, Address: "0xC0FFEE0000000000000000000000000000000001",
		SignerAddr: "0xd45b4301940B297F76d6e622c1CeA2AE660617d4"}, &n
}

// Every sealed attempt declined with a 429 or 503 — no provider ran the
// request — and the caller permits plaintext: hand it back to go out in the
// clear, as ErrEncryptedProvidersBusy (which is also ErrNoEncryptedProvider), on
// all three walks, after trying every candidate. The async case is the core's
// rule given a traced answer; the router does not trace an async submit's error
// today, so in production it does not overflow yet
// (TestEncryptedProvidersBusy_AsyncAsTheRouterAnswersToday).
func TestEncryptedProvidersBusy_Overflow(t *testing.T) {
	for _, statuses := range [][]int{{429}, {503}, {429, 503}} {
		p, n := statusProvider(t, statuses...)
		cands := transitCands{transit: TransitPreferred, n: 2, p: p}
		ctx := WithPlaintextPermitted(context.Background())
		c := NewWithResolver(fixedResolver{cands})
		_, err := c.Complete(ctx, transitChatReq())
		if !errors.Is(err, ErrEncryptedProvidersBusy) || !errors.Is(err, ErrNoEncryptedProvider) {
			t.Errorf("%v: Complete err = %v, want ErrEncryptedProvidersBusy", statuses, err)
		}
		if *n != 2 {
			t.Errorf("%v: %d sealed attempts, want both candidates tried first", statuses, *n)
		}
		stream := transitChatReq()
		stream["stream"] = json.RawMessage(`true`)
		if err := c.CompleteStream(ctx, stream, func(wire.Response) error { return nil }); !errors.Is(err, ErrEncryptedProvidersBusy) {
			t.Errorf("%v: CompleteStream err = %v, want ErrEncryptedProvidersBusy", statuses, err)
		}
		async := NewWithResolver(fixedResolver{cands}, WithEndpoint(endpoint.AsyncImage))
		if _, _, err := async.SubmitAsync(ctx, wire.Request{"model": json.RawMessage(`"z-image"`), "prompt": json.RawMessage(`"p"`),
			"response_format": json.RawMessage(`"b64_json"`)}); !errors.Is(err, ErrEncryptedProvidersBusy) {
			t.Errorf("%v: SubmitAsync err = %v, want ErrEncryptedProvidersBusy", statuses, err)
		}
	}
}

// The overflow is only for a walk in which no provider can have run the request,
// with the same permission and veto as any downgrade: one attempt answered
// otherwise (a 429 then a 500), no caller permission, or the router's required
// keep the walk's own error.
func TestEncryptedProvidersBusy_NotOtherwise(t *testing.T) {
	permitted := WithPlaintextPermitted(context.Background())
	for name, tc := range map[string]struct {
		ctx      context.Context
		transit  string
		statuses []int
	}{
		"429 then 500":                {permitted, TransitPreferred, []int{429, 500}},
		"no permission":               {context.Background(), TransitPreferred, []int{429}},
		"permission, router required": {permitted, TransitRequired, []int{503}},
	} {
		p, _ := statusProvider(t, tc.statuses...)
		c := NewWithResolver(fixedResolver{transitCands{transit: tc.transit, n: 2, p: p}})
		_, err := c.Complete(tc.ctx, transitChatReq())
		var e *Error
		if errors.Is(err, ErrNoEncryptedProvider) || !errors.As(err, &e) || e.Status == 0 {
			t.Errorf("%s: err = %v, want the provider's own status", name, err)
		}
	}
}

// An async submit's provider error as the router relays it today: the
// provider's body verbatim, with no x_0g_trace (0g-router SubmitAsyncJob). Its
// origin cannot be told, so a sealed image submit that every broker declines
// does not overflow: the caller gets the broker's 429 / 503.
func TestEncryptedProvidersBusy_AsyncAsTheRouterAnswersToday(t *testing.T) {
	for _, status := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		p, _ := bodyProvider(t, `{"error":"engine busy"}`, status)
		async := NewWithResolver(fixedResolver{transitCands{transit: TransitPreferred, n: 2, p: p}}, WithEndpoint(endpoint.AsyncImage))
		_, _, err := async.SubmitAsync(WithPlaintextPermitted(context.Background()), wire.Request{"model": json.RawMessage(`"z-image"`),
			"prompt": json.RawMessage(`"p"`), "response_format": json.RawMessage(`"b64_json"`)})
		var e *Error
		if errors.Is(err, ErrNoEncryptedProvider) || !errors.As(err, &e) || e.Status != status {
			t.Errorf("%d: err = %v, want the broker's %d", status, err, status)
		}
	}
}

// A 429 / 503 the ROUTER answered itself, before dispatching — its rate limit,
// the key's credit limit, the self-hosted pool's fair-share cap, encryption it
// requires, an API key lookup that failed — is not a provider declining the
// request: no x_0g_trace names a provider. It does not overflow, even with the
// caller's permission, and the caller gets the router's own answer with its
// Retry-After. On all three walks.
func TestEncryptedProvidersBusy_NotForRouterRefusals(t *testing.T) {
	permitted := WithPlaintextPermitted(context.Background())
	for _, tc := range []struct {
		status int
		code   string
	}{
		{http.StatusTooManyRequests, "rate_limit_exceeded"},
		{http.StatusTooManyRequests, "credit_limit_exceeded"},
		{http.StatusTooManyRequests, "fair_share_exceeded"},
		{http.StatusTooManyRequests, "auth_failure_rate_limited"},
		{http.StatusServiceUnavailable, "no_provider_for_encrypted_transit"},
		{http.StatusServiceUnavailable, "no_provider_for_trust_mode"},
		{http.StatusServiceUnavailable, "lookup_unavailable"},
		{http.StatusServiceUnavailable, "routing_policy_unavailable"},
		{http.StatusServiceUnavailable, "some_code_the_router_adds_later"},
	} {
		p, n := bodyProvider(t, routerBody(tc.code), tc.status)
		cands := transitCands{transit: TransitPreferred, n: 2, p: p}
		c := NewWithResolver(fixedResolver{cands})
		check := func(walk string, err error) {
			t.Helper()
			var e *Error
			if errors.Is(err, ErrNoEncryptedProvider) || !errors.As(err, &e) || e.Status != tc.status ||
				UpstreamErrorCode([]byte(e.Body)) != tc.code || e.Header.Get("Retry-After") != "7" {
				t.Errorf("%s / %s: err = %v, want the router's %d with its body and Retry-After", tc.code, walk, err, tc.status)
			}
		}
		_, err := c.Complete(permitted, transitChatReq())
		check("Complete", err)
		if *n == 0 {
			t.Errorf("%s: no sealed attempt was made", tc.code)
		}
		stream := transitChatReq()
		stream["stream"] = json.RawMessage(`true`)
		check("CompleteStream", c.CompleteStream(permitted, stream, func(wire.Response) error { return nil }))
		async := NewWithResolver(fixedResolver{cands}, WithEndpoint(endpoint.AsyncImage))
		_, _, err = async.SubmitAsync(permitted, wire.Request{"model": json.RawMessage(`"z-image"`), "prompt": json.RawMessage(`"p"`),
			"response_format": json.RawMessage(`"b64_json"`)})
		check("SubmitAsync", err)
	}
}

// What does overflow, and what does not, by the mark on the answer: a provider's
// own 429 / 503 (traced), whatever its code, and the router's
// no_available_provider for the pinned provider do; an untraced 503 — origin
// unknown — does not.
func TestEncryptedProvidersBusy_ByOrigin(t *testing.T) {
	permitted := WithPlaintextPermitted(context.Background())
	for name, tc := range map[string]struct {
		status   int
		body     string
		overflow bool
	}{
		"provider 503":                    {http.StatusServiceUnavailable, providerBody("engine full", "provider_unavailable"), true},
		"provider 429, rate_limit code":   {http.StatusTooManyRequests, providerBody("slow down", "rate_limit_exceeded"), true},
		"router no_available_provider":    {http.StatusServiceUnavailable, routerBody("no_available_provider"), true},
		"untraced 503, not JSON":          {http.StatusServiceUnavailable, "upstream connect error", false},
		"untraced 429 with provider code": {http.StatusTooManyRequests, routerBody("provider_unavailable"), false},
	} {
		p, _ := bodyProvider(t, tc.body, tc.status)
		c := NewWithResolver(fixedResolver{transitCands{transit: TransitPreferred, n: 2, p: p}})
		_, err := c.Complete(permitted, transitChatReq())
		if got := errors.Is(err, ErrEncryptedProvidersBusy); got != tc.overflow {
			t.Errorf("%s: overflow = %v (err %v), want %v", name, got, err, tc.overflow)
		}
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

// No candidate to try and plaintext not permitted (no caller permission, or the
// router's required vetoing it): a 503 ErrNoSealableProvider on all three walks,
// with a message of its own.
func TestNoSealableProvider_EmptyListAndNoPermission(t *testing.T) {
	for name, tc := range map[string]struct {
		ctx     context.Context
		transit string
	}{
		"no permission":                {context.Background(), TransitPreferred},
		"no permission, router silent": {context.Background(), ""},
		"permission, router required":  {WithPlaintextPermitted(context.Background()), TransitRequired},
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

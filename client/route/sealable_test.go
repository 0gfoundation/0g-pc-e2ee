package route

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/chain"
	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// slRouter answers route previews as the 0G Router does: the best 4 of ranked that
// X-0G-Provider-Block does not name, and a 403 when that leaves nobody.
type slRouter struct {
	vendorAddress string
	ranked        []string
	quotes        string // where every provider's quote is, when one is wanted
	transit       string
	// again answers every preview after the first, when set.
	again http.HandlerFunc
	// blocks is the block list of each preview.
	blocks []string
}

func (s *slRouter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	block := strings.Join(r.Header.Values(ProviderBlockHeader), ",")
	s.blocks = append(s.blocks, block)
	if len(s.blocks) > 1 && s.again != nil {
		s.again(w, r)
		return
	}
	resp := previewResponse{Object: "routing.preview", ServiceType: "chatbot", EncryptedTransit: s.transit}
	for _, a := range s.ranked {
		if len(resp.Providers) < 4 && !slices.Contains(strings.Split(block, ","), a) {
			p := previewProvider{Address: a, CanonicalID: "m", Endpoint: s.quotes, ModelID: "m"}
			if s.vendorAddress != "" && a == s.vendorAddress {
				id := "alpha"
				p.ProviderIdentity = &id
			}
			resp.Providers = append(resp.Providers, p)
		}
	}
	if len(resp.Providers) == 0 {
		slError(http.StatusForbidden, "provider_not_allowed")(w, r)
		return
	}
	_ = json.NewEncoder(w).Encode(resp)
}

func slError(status int, code string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = fmt.Fprintf(w, `{"error":{"code":%q}}`, code)
	}
}

// slChain is the registry by address: SPML for one starting 0x5, TeeML for the others, with
// another signer than its quote's for one starting 0x6.
type slChain struct{}

func (slChain) AcknowledgedSigner(_ context.Context, a string) (chain.Signer, error) {
	s := chain.Signer{Address: qvSignerStr, Acknowledged: true, Verifiability: "TeeML"}
	if strings.HasPrefix(a, "0x5") {
		s.Verifiability = chain.VerifiabilitySPML
	}
	if strings.HasPrefix(a, "0x6") {
		s.Address = ocOther
	}
	return s, nil
}

func (c slChain) RefreshSigner(ctx context.Context, a string) (chain.Signer, error) {
	return c.AcknowledgedSigner(ctx, a)
}

func slAddr(prefix string, i int) string { return fmt.Sprintf("0x%s%0*d", prefix, 40-len(prefix), i) }

func slAddrs(prefix string, n int) (out []string) {
	for i := range n {
		out = append(out, slAddr(prefix, i))
	}
	return out
}

func slNew(t *testing.T, s *slRouter) *Router {
	t.Helper()
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	return New(srv.URL, WithQuoteVerification(qvVerifier(t), discardLogger()),
		WithOnChainVerification(slChain{}, true, discardLogger()))
}

// The router offers its best 4 without telling SPML providers apart. A TEE provider ranked
// behind them is still found, and the ranking of those that can be sealed to kept.
func TestSealable_PastSPML(t *testing.T) {
	tee, line := slAddrs("7", 2), slAddrs("00000000", 4)
	for name, tc := range map[string]struct {
		ranked   []string
		want     []string
		previews int
	}{
		"no SPML":                        {tee, tee, 1},
		"among others":                   {[]string{tee[0], slAddr("5", 0), tee[1]}, tee, 2},
		"ahead of all but one":           {append(slAddrs("5", 3), tee...), tee, 2},
		"the first 4":                    {append(slAddrs("5", 4), tee...), tee, 2},
		"the first 9":                    {append(slAddrs("5", 9), tee...), tee, 4},
		"then supply lines":              {slices.Concat(slAddrs("5", 4), line, tee), tee, 3},
		"nobody else":                    {slAddrs("5", 2), nil, 2},
		"supply lines alone":             {line, nil, 2},
		"supply lines first":             {append(line, tee...), tee, 2},
		"a supply line among others":     {[]string{line[0], tee[0], tee[1]}, tee, 1},
		"a supply line and an SPML only": {[]string{line[0], slAddr("5", 0)}, nil, 2},
	} {
		t.Run(name, func(t *testing.T) {
			s := &slRouter{ranked: tc.ranked}
			cands, err := slNew(t, s).Resolve(context.Background(), endpoint.Chat, wire.Request{})
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, p := range cands.(*routeCandidates).providers {
				got = append(got, p.Address)
			}
			if !slices.Equal(got, tc.want) || len(s.blocks) != tc.previews {
				t.Errorf("candidates %v after %d previews, want %v after %d", got, len(s.blocks), tc.want, tc.previews)
			}
		})
	}
}

// More SPML providers than one request gets past do not make it a request nobody can be
// sealed to for: it fails, and the next one starts past the ones it found.
func TestSealable_MoreSPMLThanItGoesPast(t *testing.T) {
	r := slNew(t, &slRouter{ranked: append(slAddrs("5", 16), slAddr("7", 0))})
	ctx := core.WithPlaintextPermitted(context.Background())
	if cands, err := r.Resolve(ctx, endpoint.Chat, wire.Request{}); err == nil {
		t.Errorf("Resolve = %d candidates, want an error", cands.Len())
	}
	if cands, err := r.Resolve(ctx, endpoint.Chat, wire.Request{}); err != nil || cands.Len() != 1 {
		t.Errorf("the next Resolve = %v, %v; want the TEE provider", cands, err)
	}
}

// SPML providers already known are left out of the first preview, so they neither take a
// candidate's place nor cost another preview. A model only they serve still counts as one
// nobody can be sealed to for, and an error the request itself causes stays that error.
func TestSealable_KnownSPML(t *testing.T) {
	tee, spml := slAddrs("7", 5), slAddrs("5", 3)
	s := &slRouter{ranked: append(slices.Clone(spml), tee...)}
	r := slNew(t, s)
	for _, a := range spml {
		r.warmProvider(context.Background(), a, chain.ServiceInfo{URL: "https://x.example", Verifiability: chain.VerifiabilitySPML}, true)
	}
	resolve := func(want, previews int) {
		t.Helper()
		s.blocks = nil
		cands, err := r.Resolve(context.Background(), endpoint.Chat, wire.Request{})
		if err != nil || cands.Len() != want || len(s.blocks) != previews {
			t.Fatalf("Resolve = %v, %v after %d previews; want %d candidates after %d", cands, err, len(s.blocks), want, previews)
		}
	}
	resolve(4, 1)
	if s.blocks[0] != strings.Join(spml, ",") {
		t.Errorf("block list %q, want %v", s.blocks[0], spml)
	}
	s.ranked = spml
	resolve(0, 2)

	s.ranked = nil
	var ce *core.Error
	if _, err := r.Resolve(context.Background(), endpoint.Chat, wire.Request{}); !errors.As(err, &ce) || ce.Status != http.StatusForbidden {
		t.Errorf("err = %v, want the router's 403", err)
	}

	// Not for good: one that moved its GPU into a TEE must come back.
	for key := range r.spml.at {
		r.spml.at[key] = time.Now().Add(-spmlTTL)
	}
	s.ranked = tee
	resolve(4, 1)
	if s.blocks[0] != "" {
		t.Errorf("block list %q after spmlTTL, want none", s.blocks[0])
	}
}

// A second preview that fails does not lose what the first one offered.
func TestSealable_KeepsTheFirstAnswer(t *testing.T) {
	s := &slRouter{ranked: []string{slAddr("5", 0), slAddr("7", 0)}, again: slError(429, "rate_limit_exceeded")}
	cands, err := slNew(t, s).Resolve(context.Background(), endpoint.Chat, wire.Request{})
	if err != nil || cands.Len() != 1 {
		t.Errorf("Resolve = %v, %v; want the TEE provider", cands, err)
	}
}

// Supply lines alone in the first answer are already an answer: nobody to seal to, so the
// request goes the way its caller chose. Asking for a provider ranked behind them must not
// turn that into a failure, nor hold it up when the router hangs.
func TestSealable_SupplyLinesStandWhenAskingAgainFails(t *testing.T) {
	for name, again := range map[string]http.HandlerFunc{
		"rate limited": slError(429, "rate_limit_exceeded"),
		"5xx":          slError(500, "internal_error"),
		"policy":       slError(503, "routing_policy_unavailable"),
		"hangs": func(_ http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body) // or the server does not notice the client leaving
			<-r.Context().Done()
		},
	} {
		for permits, want := range map[bool]error{true: core.ErrNoEncryptedProvider, false: core.ErrNoSealableProvider} {
			t.Run(fmt.Sprintf("%s, plaintext permitted %v", name, permits), func(t *testing.T) {
				t.Parallel()
				s := &slRouter{ranked: slAddrs("00000000", 2), again: again}
				ctx, cancel := context.WithTimeout(context.Background(), 3*morePreviewTimeout)
				defer cancel()
				if permits {
					ctx = core.WithPlaintextPermitted(ctx)
				}
				_, err := core.NewWithResolver(slNew(t, s)).Complete(ctx, wire.Request{
					"model": json.RawMessage(`"m"`), "messages": json.RawMessage(`[{"role":"user","content":"hi"}]`),
				})
				if !errors.Is(err, want) {
					t.Errorf("err = %v, want %v", err, want)
				}
			})
		}
	}
}

// Nothing can be sealed to a supply line or an SPML provider; a provider the chain could not
// be read for may be one that can.
func TestNoneSealable(t *testing.T) {
	line, spml, tee := slAddr("00000000", 1), slAddr("5", 1), slAddr("7", 1)
	disabled := testLine(t).Address
	r := slNew(t, &slRouter{})
	unread := newOnChainRouter(&stubRegistry{err: errors.New("rpc down")}, true)
	for _, tc := range []struct {
		r         *Router
		addresses []string
		want      bool
	}{
		{r, []string{spml}, true},
		{r, []string{line, spml}, true},
		{r, []string{disabled}, true},
		{r, []string{disabled, line, spml}, true},
		{r, []string{disabled, tee}, false},
		{r, []string{"0x00000001bad"}, false},
		{r, []string{spml, tee}, false},
		{r, []string{"0xp"}, false},
		{r, nil, false},
		{unread, []string{spml}, false},
		{unread, []string{line}, true},
	} {
		if got := tc.r.NoneSealable(context.Background(), tc.addresses); got != tc.want {
			t.Errorf("NoneSealable(%v) = %v, want %v", tc.addresses, got, tc.want)
		}
	}
}

// What the caller excluded stays excluded when the router is asked again.
func TestSealable_KeepsTheCallersBlockList(t *testing.T) {
	tee, spml := slAddrs("7", 2), slAddr("5", 0)
	s := &slRouter{ranked: []string{spml, tee[0], tee[1]}}
	h := http.Header{}
	h.Set(ProviderBlockHeader, tee[0]+","+tee[1])
	ctx := core.WithForwardedHeaders(context.Background(), h)
	cands, err := slNew(t, s).Resolve(ctx, endpoint.Chat, wire.Request{})
	if err != nil || cands.Len() != 0 {
		t.Errorf("%d candidates, %v; want none", cands.Len(), err)
	}
	if want := []string{tee[0] + "," + tee[1], spml + "," + tee[0] + "," + tee[1]}; !slices.Equal(s.blocks, want) {
		t.Errorf("block lists %q, want %q", s.blocks, want)
	}
}

// What the router answers without the SPML providers decides whether the prompt may go out in
// the clear, so only its saying that it has nobody else does that, and a TEE provider may
// rank behind them after any other answer. The same whether they were known, and so left out
// of the first preview, or turned up in it.
func TestSealable_OnlyNobodyElsePermitsPlaintext(t *testing.T) {
	spml := slAddr("5", 0)
	list := func(providers ...previewProvider) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(previewResponse{Providers: providers})
		}
	}
	for name, tc := range map[string]struct {
		without http.HandlerFunc // the answer to a preview that excludes the SPML provider
		clear   bool
	}{
		"nobody":                     {slError(403, "provider_not_allowed"), true},
		"nobody is up":               {slError(503, "no_available_provider"), true},
		"nobody in the tier":         {slError(503, "no_provider_for_trust_mode"), true},
		"nobody in price":            {slError(400, "no_provider_within_max_price"), true},
		"nobody that can":            {slError(400, "model_not_capable"), true},
		"nobody for the parameters":  {slError(400, "unsupported_parameter"), true},
		"nobody left":                {slError(404, "model_not_found"), true},
		"nobody for the account":     {slError(501, "og_not_supported"), true},
		"an empty list":              {list(), true},
		"the block list is too long": {slError(400, "invalid_provider_header"), false},
		"another 400":                {slError(400, "invalid_request"), false},
		"another 403":                {slError(403, "insufficient_scope"), false},
		"a firewall's 403":           {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(403) }, false},
		"a proxy's 404":              {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(404) }, false},
		"parameters not checked":     {slError(503, "unsupported_parameter"), false},
		"policy unreadable":          {slError(503, "routing_policy_unavailable"), false},
		"a gateway in front fails":   {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) }, false},
		"the router fails":           {slError(500, "internal_error"), false},
		"the caller is rate limited": {slError(429, "rate_limit_exceeded"), false},
		"the block list is not read": {list(previewProvider{Address: spml}), false},
	} {
		for _, known := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, known %v", name, known), func(t *testing.T) {
				t.Parallel()
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if strings.Contains(r.Header.Get(ProviderBlockHeader), spml) {
						tc.without(w, r)
						return
					}
					list(previewProvider{Address: spml})(w, r)
				}))
				t.Cleanup(srv.Close)
				r := New(srv.URL, WithQuoteVerification(qvVerifier(t), discardLogger()),
					WithOnChainVerification(slChain{}, true, discardLogger()))
				if known {
					r.spml.add(spml)
				}
				_, err := core.NewWithResolver(r).Complete(core.WithPlaintextPermitted(context.Background()), wire.Request{
					"model": json.RawMessage(`"m"`), "messages": json.RawMessage(`[{"role":"user","content":"hi"}]`),
				})
				if err == nil || errors.Is(err, core.ErrNoEncryptedProvider) != tc.clear {
					t.Errorf("err = %v, want the request sent in the clear: %v", err, tc.clear)
				}
			})
		}
	}
}

// A block list the router does not take, ours with a long one of the caller's, does not cost
// a request the TEE provider the router offers without ours.
func TestSealable_BlockListRefused(t *testing.T) {
	spml, tee := slAddr("5", 0), slAddr("7", 0)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(ProviderBlockHeader) != "" {
			slError(400, "invalid_provider_header")(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(previewResponse{Providers: []previewProvider{{Address: spml}, {Address: tee}}})
	}))
	t.Cleanup(srv.Close)
	r := New(srv.URL, WithQuoteVerification(qvVerifier(t), discardLogger()), WithOnChainVerification(slChain{}, true, discardLogger()))
	r.spml.add(spml)
	cands, err := r.Resolve(context.Background(), endpoint.Chat, wire.Request{})
	if err != nil || cands.Len() != 1 {
		t.Errorf("Resolve = %v, %v; want the TEE provider", cands, err)
	}
}

// A model with SPML providers only is a model without encryption, not one whose provider
// failed a check: a caller that permits plaintext is served in the clear, unless the router
// says required. A provider that did fail a check still rules it out.
func TestSealable_SPMLOnlyFollowsTheCaller(t *testing.T) {
	quotes := pidServer(t, pidQuote(t, qvMeasurement(0xaa), pidMRConfigID(t, 1, "")), nil).URL
	spml := slAddrs("5", 1)
	for name, tc := range map[string]struct {
		s       *slRouter
		permits bool
		want    error
	}{
		"the caller permits plaintext":  {&slRouter{ranked: spml}, true, core.ErrNoEncryptedProvider},
		"it does not":                   {&slRouter{ranked: spml}, false, core.ErrNoSealableProvider},
		"the router says required":      {&slRouter{ranked: spml, transit: "required"}, true, core.ErrNoSealableProvider},
		"beside one that failed":        {&slRouter{ranked: append(slAddrs("6", 1), spml...)}, true, core.ErrProviderRefused},
		"4 of them and one that failed": {&slRouter{ranked: append(slAddrs("5", 4), slAddrs("6", 1)...)}, true, core.ErrProviderRefused},
	} {
		t.Run(name, func(t *testing.T) {
			tc.s.quotes = quotes
			ctx := context.Background()
			if tc.permits {
				ctx = core.WithPlaintextPermitted(ctx)
			}
			_, err := core.NewWithResolver(slNew(t, tc.s)).Complete(ctx, wire.Request{
				"model": json.RawMessage(`"m"`), "messages": json.RawMessage(`[{"role":"user","content":"hi"}]`),
			})
			if !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

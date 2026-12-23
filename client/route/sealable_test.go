package route

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/client/chain"
	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// slRouter answers route previews as the 0G Router does: the best 4 of ranked that
// X-0G-Provider-Block does not name, and a 403 when that leaves nobody.
type slRouter struct {
	ranked  []string
	quotes  string // where every provider's quote is, when one is wanted
	transit string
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
			resp.Providers = append(resp.Providers, previewProvider{Address: a, CanonicalID: "m", Endpoint: s.quotes, ModelID: "m"})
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
		"among others":                   {[]string{tee[0], slAddr("5", 0), tee[1]}, tee, 1},
		"the first 4":                    {append(slAddrs("5", 4), tee...), tee, 2},
		"the first 9":                    {append(slAddrs("5", 9), tee...), tee, 3},
		"then supply lines":              {slices.Concat(slAddrs("5", 4), line, tee), tee, 3},
		"nobody else":                    {slAddrs("5", 2), nil, 2},
		"more than it goes past":         {append(slAddrs("5", 16), tee...), nil, 4},
		"supply lines alone, as before":  {line, nil, 1},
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

// The second answer decides whether a request nobody could be sealed for may go out in the
// clear, so only the router saying it has nobody else counts as that.
func TestSealable_SecondAnswer(t *testing.T) {
	same := func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(previewResponse{Providers: []previewProvider{{Address: slAddr("5", 0)}}})
	}
	for name, tc := range map[string]struct {
		again http.HandlerFunc
		fails bool
	}{
		"nobody":                     {slError(503, "no_available_provider"), false},
		"nobody in price":            {slError(400, "no_provider_within_max_price"), false},
		"an empty list":              {func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"providers":[]}`)) }, false},
		"the header is not read":     {same, false},
		"policy unreadable":          {slError(503, "routing_policy_unavailable"), true},
		"a gateway in front fails":   {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) }, true},
		"the router fails":           {slError(500, "internal_error"), true},
		"the caller is rate limited": {slError(429, "rate_limit_exceeded"), true},
	} {
		t.Run(name, func(t *testing.T) {
			s := &slRouter{ranked: slAddrs("5", 1), again: tc.again}
			cands, err := slNew(t, s).Resolve(context.Background(), endpoint.Chat, wire.Request{})
			if (err != nil) != tc.fails || err == nil && cands.Len() != 0 {
				t.Errorf("Resolve = %v, %v; want it to fail: %v", cands, err, tc.fails)
			}
		})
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

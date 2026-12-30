package route

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/chain"
	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/metrics"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// ProviderBlockHeader names providers the router must not send a request to, on top of
// what the account and the API key exclude. Several values are one list.
const ProviderBlockHeader = "X-0G-Provider-Block"

const (
	// maxMorePreviews is how many more previews one request asks for to get past providers
	// nothing can be sealed to. The router offers 4 at a time, so this gets past 16 of them
	// ranked ahead of the first that can be.
	maxMorePreviews = 3
	// gpuLookupTimeout bounds reading where the candidates of one preview run their GPUs.
	// Usually the signer cache answers. A candidate not read in time stays a candidate:
	// materialize asks again before anything is sealed to it.
	gpuLookupTimeout = 3 * time.Second
	// morePreviewTimeout bounds one more preview when what the router already answered is
	// enough to go on, so a slow one holds the request up no longer than this.
	morePreviewTimeout = 3 * time.Second
	// spmlTTL is how long a provider read as SPML is left out of the first preview without
	// being read again. The warmer reads the ones it knows more often than that.
	spmlTTL = 5 * time.Minute
	// maxKnownSPML leaves a caller most of the router's 100 entries.
	maxKnownSPML = 32
)

// spmlProviders remembers which providers the chain said run their GPU outside the TEE, so
// that a preview can leave them out from the start. The zero value is empty.
type spmlProviders struct {
	mu sync.Mutex
	at map[string]time.Time // when each was last read, by chain.ProviderKey
}

func (s *spmlProviders) add(address string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.at == nil {
		s.at = map[string]time.Time{}
	}
	s.at[chain.ProviderKey(address)] = time.Now()
}

func (s *spmlProviders) remove(address string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.at, chain.ProviderKey(address))
}

// list is the ones read within spmlTTL, sorted, and forgets the others.
func (s *spmlProviders) list() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for key, at := range s.at {
		if time.Since(at) >= spmlTTL {
			delete(s.at, key)
			continue
		}
		out = append(out, key)
	}
	slices.Sort(out)
	return out[:min(len(out), maxKnownSPML)]
}

// previewSealable previews req and returns the candidates that can be sealed to: not supply
// lines, and not providers whose GPU is outside the TEE (SPML here, though a standard provider
// is one too: chain.GPUOutsideTEE), both of which the router ranks among the rest.
//
// The router offers only its best few, so each of those takes the place of one that can be
// sealed to. The SPML providers already known are therefore excluded from the start, and
// when one not known turns up, or nobody that can be sealed to does, the router is asked
// again without the ones dropped. If it then says it has nobody left the list is empty, which
// core ends as a request nobody could be sealed for: refused, or sent in the clear if the
// caller permits that.
//
// Asking again may only improve on an answer that stands without it: one with a provider
// that can be sealed to, or one of supply lines alone. If that preview fails or is slow, the
// answer stands. One with SPML providers and nobody that can be sealed to does not: a
// provider that can be may rank behind them, and the prompt must not go out in the clear for
// any reason but the router saying there is none (noOtherProvider). Short of that — the
// preview fails, the router ignores the header, or SPML providers still come after
// maxMorePreviews — the request fails.
func (r *Router) previewSealable(ctx context.Context, ep endpoint.Endpoint, req wire.Request) ([]previewProvider, string, error) {
	exclude := r.spml.list()
	nobodyElse := false // the router's last answer about the providers left was that there are none
	offered, transit, err := r.previewExcluding(ctx, ep, req, exclude)
	if len(exclude) > 0 && err != nil {
		nobodyElse = noOtherProvider(err)
		if nobodyElse || objects(err) {
			// Only they serve this model, or the request is at fault, or the block list
			// (the caller's is in it) is; without them excluded the router tells which.
			offered, transit, err = r.previewTransit(ctx, ep, req)
			if !nobodyElse {
				exclude = nil // it has not said who is left without them
			}
		}
	}
	if err != nil {
		return nil, "", err
	}
	out, lines, spml := r.dropUnsealable(ctx, offered, &ep)
	sawSPML := len(spml) > 0
	for range maxMorePreviews {
		more := notIn(spml, exclude)
		if len(out) == 0 {
			more = append(more, notIn(lines, exclude)...)
		}
		if len(more) == 0 {
			break // nobody new to get past, or the router does not honour the header
		}
		exclude = append(exclude, more...)
		stands := len(out) > 0 || !sawSPML
		pctx, cancel := ctx, context.CancelFunc(func() {})
		if stands {
			pctx, cancel = context.WithTimeout(ctx, morePreviewTimeout)
		}
		var t string
		offered, t, err = r.previewExcluding(pctx, ep, req, exclude)
		cancel()
		if nobodyElse = noOtherProvider(err); nobodyElse || err != nil && stands {
			break
		}
		if err != nil {
			return nil, "", err
		}
		if t == core.TransitRequired {
			transit = t // a veto, whichever answer has it
		}
		var next []previewProvider
		if next, lines, spml = r.dropUnsealable(ctx, offered, &ep); len(next) > 0 {
			out = next
		}
		sawSPML = sawSPML || len(spml) > 0
	}
	if len(out) == 0 && sawSPML && !nobodyElse {
		return nil, "", upstream(http.StatusServiceUnavailable, fmt.Errorf(
			"no provider of %s offered so far can be sealed to, and the router did not say there is no other", modelDesc(req)))
	}
	return out, transit, nil
}

// previewExcluding is previewTransit with exclude added to the providers the caller
// excludes.
func (r *Router) previewExcluding(ctx context.Context, ep endpoint.Endpoint, req wire.Request, exclude []string) ([]previewProvider, string, error) {
	if len(exclude) > 0 {
		h := core.ForwardedHeadersFrom(ctx).Clone()
		if h == nil {
			h = http.Header{}
		}
		BlockProviders(h, exclude)
		ctx = core.WithForwardedHeaders(ctx, h)
	}
	return r.previewTransit(ctx, ep, req)
}

// notIn is the well-formed addresses of providers that list does not have, each once.
func notIn(providers []previewProvider, list []string) (out []string) {
	for _, p := range providers {
		if key := chain.ProviderKey(p.Address); isAddress(key) && !slices.Contains(list, key) && !slices.Contains(out, key) {
			out = append(out, key)
		}
	}
	return out
}

// dropUnsealable splits providers into the ones that can be sealed to, in their order, the
// supply lines, and the ones the chain says run their GPU outside a TEE, which it counts and
// remembers. One the chain could not be read for is kept. Without a registry there is
// nothing to ask.
//
// With tool lines on (WithToolLines), a tool request keeps those alone, and an inference
// request, ep nil included, none of them.
func (r *Router) dropUnsealable(ctx context.Context, providers []previewProvider, ep *endpoint.Endpoint) (out, lines, spml []previewProvider) {
	if r.toolLinesOnly && ep != nil && ep.Tool != "" {
		if r.tools == nil {
			return nil, providers, nil
		}
		out, lines = r.previewLines(ctx, r.tools, *ep, providers, nil)
		return out, lines, nil
	}
	providers, tools := r.splitToolLines(providers)
	out = dropSupplyLines(providers)
	if len(out) < len(providers) {
		for _, p := range providers {
			if isSupplyLine(p.Address) {
				lines = append(lines, p)
			}
		}
	}
	if r.registry != nil && len(out) != 0 {
		out, spml = r.dropOutsideTEE(ctx, out)
	}
	// An address-only probe cannot judge a TeeTLS endpoint or vendor.
	// Decide whether to wait for discovery only after excluding SPML.
	if ep != nil {
		out, lines = r.previewLines(ctx, r.lines, *ep, out, lines)
	}
	return out, append(lines, tools...), spml
}

func (r *Router) dropOutsideTEE(ctx context.Context, out []previewProvider) (kept, spml []previewProvider) {
	lctx, cancel := context.WithTimeout(ctx, gpuLookupTimeout)
	defer cancel()
	outside := make([]bool, len(out))
	var wg sync.WaitGroup
	for i, p := range out {
		if !isAddress(p.Address) || isTeeLineAddress(p.Address) {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			outside[i] = r.gpuOutsideTEE(lctx, p.Address)
		}()
	}
	wg.Wait()
	for i, p := range out {
		if outside[i] {
			metrics.OnChainGrounding(string(groundingGPUOutsideTEE))
			r.spml.add(p.Address)
			spml = append(spml, p)
			continue
		}
		kept = append(kept, p)
	}
	return kept, spml
}

// NoneSealable reports whether nothing can be sealed to any of the providers at addresses:
// each is a Standard line, a disabled TeeTLS line, or one the chain says runs its GPU
// outside a TEE. An enabled TeeTLS line needs the full preview to judge its vendor
// and endpoint. An empty list or an unreadable chain remains inconclusive.
func (r *Router) NoneSealable(ctx context.Context, addresses []string) bool {
	providers := make([]previewProvider, 0, len(addresses))
	for _, a := range addresses {
		if isTeeLineAddress(a) && isAddress(strings.ToLower(a)) && !r.teeEnforced() {
			continue
		}
		providers = append(providers, previewProvider{Address: a})
	}
	out, _, _ := r.dropUnsealable(ctx, providers, nil)
	return len(addresses) > 0 && len(out) == 0
}

// gpuOutsideTEE reports whether the chain says the provider runs its GPU outside a TEE. As
// in groundSignerOnChain, a cached reading that says so is read again live first, within
// the same rate limit, and stands if that fails.
func (r *Router) gpuOutsideTEE(ctx context.Context, address string) bool {
	got, err := r.registry.AcknowledgedSigner(ctx, address)
	if err != nil || !chain.GPUOutsideTEE(got.Verifiability) {
		return false
	}
	if got.Cached && r.signerRevalidate.allow(chain.ProviderKey(address), signerRevalidateWindow) {
		if fresh, err := r.registry.RefreshSigner(ctx, address); err == nil {
			return chain.GPUOutsideTEE(fresh.Verifiability)
		}
	}
	return true
}

// noOtherProvider reports whether a preview that excluded providers failed because the
// router has nobody else for the request, which is what lets a prompt go out in the clear.
// So it is only ever a yes for an answer that says exactly that: a 200 that lists nobody, or
// an error code the router gives when a routing rule leaves no provider — the block list
// itself, or a price, a capability or a tier nobody left meets. A status alone says less: the
// router also answers 400 to a block list it finds too long, and what is in front of it
// answers 403 with no code.
func noOtherProvider(err error) bool {
	var ce *core.Error
	if !errors.As(err, &ce) {
		return false
	}
	if !ce.Answer {
		return ce.Status == http.StatusServiceUnavailable // a 200 that lists nobody (previewOnce)
	}
	var body struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if json.Unmarshal([]byte(ce.Body), &body) != nil {
		return false
	}
	switch code := body.Error.Code; code {
	case "provider_not_allowed", "no_available_provider",
		"model_not_capable", "model_not_found", "og_not_supported", "usd_not_supported":
		return true
	case "unsupported_parameter":
		return ce.Status == http.StatusBadRequest // its 503 is that the router could not tell
	default:
		return strings.HasPrefix(code, "no_provider_for_") || strings.HasPrefix(code, "no_provider_within_")
	}
}

// objects reports whether err is the router, or what is in front of it, refusing a preview
// for what is in it.
func objects(err error) bool {
	var ce *core.Error
	return errors.As(err, &ce) && ce.Answer && (ce.Status == http.StatusBadRequest || ce.Status == http.StatusForbidden)
}

// BlockProviders adds addresses to the providers h excludes (ProviderBlockHeader).
//
// The router takes 100 entries and answers 400 past that, so what h already excludes is
// not repeated: its entry for one of addresses, or for one upstream behind it, says less
// than ours. A caller with more than that of its own still gets the 400. Dropping either
// list's entries would route the request where one of them forbids.
func BlockProviders(h http.Header, addresses []string) {
	if len(addresses) == 0 {
		return
	}
	list := slices.Clone(addresses)
	refused := make(map[string]bool, len(list))
	for _, a := range list {
		refused[strings.ToLower(a)] = true
	}
	for _, part := range strings.Split(strings.Join(h.Values(ProviderBlockHeader), ","), ",") {
		part = strings.TrimSpace(part)
		addr, upstream, qualified := strings.Cut(part, "/")
		if part == "" || refused[strings.ToLower(addr)] && (!qualified || upstream != "") {
			continue
		}
		list = append(list, part) // a malformed entry too: refusing it is the router's
	}
	h.Set(ProviderBlockHeader, strings.Join(list, ","))
}

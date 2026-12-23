package route

import (
	"context"
	"encoding/json"
	"errors"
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
	// maxPreviewsPastSPML is how many more previews one request asks for while every
	// provider it was offered is one nothing can be sealed to. The router offers 4 at a
	// time, so this gets past 16 of them ranked ahead of the first that can be.
	maxPreviewsPastSPML = 3
	// gpuLookupTimeout bounds reading where the candidates of one preview run their GPUs.
	// Usually the signer cache answers. A candidate not read in time stays a candidate:
	// materialize asks again before anything is sealed to it.
	gpuLookupTimeout = 3 * time.Second
)

// sealable drops the previewed candidates nothing can be sealed to: supply lines, and
// providers whose GPU is outside the TEE (SPML), which the router ranks among the rest.
//
// The router offers only its best few. When all of those are dropped and an SPML provider
// is among them, a TEE provider may be ranked right behind, so it is asked again with the
// ones it offered excluded, until it offers one that can be sealed to or has nobody left.
// In that case the list is empty, which core ends as a request nobody could be sealed for:
// refused, or sent in the clear if the caller permits that.
func (r *Router) sealable(ctx context.Context, ep endpoint.Endpoint, req wire.Request,
	offered []previewProvider, transit string) ([]previewProvider, string, error) {
	out, spml := r.dropGPUOutsideTEE(ctx, dropSupplyLines(offered))
	if spml == 0 {
		return out, transit, nil
	}
	var exclude []string
	for range maxPreviewsPastSPML {
		if len(out) > 0 {
			break
		}
		had := len(exclude)
		for _, p := range offered {
			if key := chain.ProviderKey(p.Address); isAddress(key) && !slices.Contains(exclude, key) {
				exclude = append(exclude, key)
			}
		}
		if len(exclude) == had {
			break // the router does not honour the header
		}
		h := core.ForwardedHeadersFrom(ctx).Clone()
		if h == nil {
			h = http.Header{}
		}
		BlockProviders(h, exclude)
		more, t, err := r.previewTransit(core.WithForwardedHeaders(ctx, h), ep, req)
		if err != nil {
			if noOtherProvider(err) {
				break
			}
			return nil, "", err
		}
		if t == core.TransitRequired {
			transit = t // a veto, whichever answer has it
		}
		offered = more
		out, _ = r.dropGPUOutsideTEE(ctx, dropSupplyLines(offered))
	}
	return out, transit, nil
}

// dropGPUOutsideTEE removes the candidates the chain says run their GPU outside a TEE,
// keeping the order of the rest, and counts them. One the chain could not be read for is
// kept. Without a registry there is nothing to ask.
func (r *Router) dropGPUOutsideTEE(ctx context.Context, providers []previewProvider) ([]previewProvider, int) {
	if r.registry == nil || len(providers) == 0 {
		return providers, 0
	}
	lctx, cancel := context.WithTimeout(ctx, gpuLookupTimeout)
	defer cancel()
	outside := make([]bool, len(providers))
	var wg sync.WaitGroup
	for i, p := range providers {
		if !isAddress(p.Address) {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			outside[i] = r.gpuOutsideTEE(lctx, p.Address)
		}()
	}
	wg.Wait()
	out := providers[:0:0]
	for i, p := range providers {
		if outside[i] {
			metrics.OnChainGrounding(string(groundingGPUOutsideTEE))
			continue
		}
		out = append(out, p)
	}
	return out, len(providers) - len(out)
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
// router has nobody else for the request, rather than because it could not answer. Its
// first preview was answered, so what a 4xx objects to is what is left without them: the
// providers' prices, capabilities or none at all.
func noOtherProvider(err error) bool {
	var ce *core.Error
	if !errors.As(err, &ce) {
		return false
	}
	switch ce.Status {
	case http.StatusBadRequest, http.StatusForbidden, http.StatusNotFound, http.StatusNotImplemented:
		return true
	case http.StatusServiceUnavailable:
		if !ce.Answer {
			return true // a 200 that lists nobody (previewOnce)
		}
		var body struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		// Any other 503 is the router, or what is in front of it, not working.
		return json.Unmarshal([]byte(ce.Body), &body) == nil &&
			(body.Error.Code == "no_available_provider" || strings.HasPrefix(body.Error.Code, "no_provider_for_"))
	}
	return false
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

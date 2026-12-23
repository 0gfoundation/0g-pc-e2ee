package main

import (
	"net/http"
	"net/http/httputil"
	"strings"

	"github.com/0gfoundation/0g-pc-e2ee/client/route"
)

// providerBlockHeader names providers the router must not send a request to, on top of
// what the account and the API key exclude. Several values are one list.
const providerBlockHeader = "X-0G-Provider-Block"

// checkCleartextProviders makes the cleartext proxy p apply the provider checks
// (route/cleartext.go): it names the providers a request must not reach, and counts the
// one that served it. It returns p; a nil providers leaves p as it is.
//
// On p rather than on the routes that use it, so every unsealed request is covered: a
// model outside -seal-models, a surface nothing seals, and a request sent in the clear at
// its caller's word.
func checkCleartextProviders(p *httputil.ReverseProxy, providers route.CleartextProviders) *httputil.ReverseProxy {
	if providers == nil {
		return p
	}
	rewrite, modify := p.Rewrite, p.ModifyResponse
	p.Rewrite = func(pr *httputil.ProxyRequest) {
		rewrite(pr)
		if reachesProvider(pr.Out.Method) {
			blockProviders(pr.Out.Header, providers)
		}
	}
	p.ModifyResponse = func(resp *http.Response) error {
		if served := resp.Header.Get("X-Provider"); served != "" && reachesProvider(resp.Request.Method) {
			providers.Served(served)
		}
		return modify(resp)
	}
	return p
}

// reachesProvider reports whether a request of this method can be routed to a provider;
// a read (the catalog, a job's status) names one at most.
func reachesProvider(method string) bool {
	return method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions
}

// blockProviders adds the refused providers to h, beside any the caller excluded.
func blockProviders(h http.Header, providers route.CleartextProviders) {
	if providers == nil {
		return
	}
	if refused := providers.Blocked(); len(refused) > 0 {
		h.Add(providerBlockHeader, strings.Join(refused, ","))
	}
}

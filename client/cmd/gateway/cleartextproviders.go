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
		if reachesProvider(pr.Out) {
			blockProviders(pr.Out.Header, providers)
		}
	}
	p.ModifyResponse = func(resp *http.Response) error {
		if served := resp.Header.Get("X-Provider"); served != "" && reachesProvider(resp.Request) {
			providers.Served(served)
		}
		return modify(resp)
	}
	return p
}

// reachesProvider reports whether r can be routed to a provider. A read (the catalog, a
// job's status) names one at most; a GET that upgrades opens a session with one
// (/v1/realtime).
func reachesProvider(r *http.Request) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return r.Header.Get("Upgrade") != ""
	}
	return true
}

// blockProviders adds the refused providers to h, beside any the caller excluded.
//
// The router takes 100 entries and answers 400 past that, so what the caller already
// excluded is not repeated: its entry for a refused provider, or for one upstream behind
// it, says less than ours. A caller with more than that of its own still gets the 400.
// Dropping either list's entries would route the request where one of them forbids.
func blockProviders(h http.Header, providers route.CleartextProviders) {
	if providers == nil {
		return
	}
	list := providers.Blocked()
	if len(list) == 0 {
		return
	}
	refused := make(map[string]bool, len(list))
	for _, a := range list {
		refused[strings.ToLower(a)] = true
	}
	for _, part := range strings.Split(strings.Join(h.Values(providerBlockHeader), ","), ",") {
		part = strings.TrimSpace(part)
		addr, upstream, qualified := strings.Cut(part, "/")
		if part == "" || refused[strings.ToLower(addr)] && (!qualified || upstream != "") {
			continue
		}
		list = append(list, part) // a malformed entry too: refusing it is the router's
	}
	h.Set(providerBlockHeader, strings.Join(list, ","))
}

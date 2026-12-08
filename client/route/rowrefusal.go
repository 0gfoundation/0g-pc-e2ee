package route

// rowrefusal.go decides, per provider, whether a bound request tells the
// provider it handles a row refusal (SPEC §7.8) by sealing `_accept`.
//
// Same source of truth as the response binding (respbind.go), for a related
// reason: a broker that predates §7.8 forwards `_accept` upstream like any
// other field, so it is sent only to a provider that advertises
// `"e2ee_features": ["row-refusal"]` in its /v1/quote reply, and that is read
// only from the warmer's fetch at the provider's ON-CHAIN serving URL, a path
// the router neither chooses nor sits on.
//
// The downgrade a router could attempt here is mild: making this gateway
// believe a provider does NOT accept refusals only means its requests are
// served as today (forwarded, a refused parameter ignored or failing upstream).
// It cannot make the gateway act on a refusal it did not get — that needs a
// frame sealed under the request's binding value (wire.OpenRefusal). It is
// still read from the warmer only, so the two features cannot disagree about
// which replies count.

import (
	"encoding/json"
	"slices"
)

// WithRowRefusal makes the Router accept row refusals (SPEC §7.8) from every
// provider whose quote, fetched by the warmer at its on-chain URL, advertises
// them, on requests that are also bound (WithResponseBinding): a refusal is
// acted on only when bound. Without the warmer it does nothing.
func WithRowRefusal() Option {
	return func(r *Router) { r.rowRefusal = newRespBindStore(maxProviderIdentities) }
}

// quoteAdvertisesFeature reports whether a /v1/quote reply lists feature among
// its `e2ee_features`. A reply without the field, or one this version cannot
// read, does not.
func quoteAdvertisesFeature(reply []byte, feature string) bool {
	var r struct {
		Features []string `json:"e2ee_features"`
	}
	if err := json.Unmarshal(reply, &r); err != nil {
		return false
	}
	return slices.Contains(r.Features, feature)
}

// acceptsRefusal is what routeCandidates.Provider sets
// core.Provider.AcceptRefusal from: the warmer saw addr advertise the feature,
// and requests to addr are bound.
func (r *Router) acceptsRefusal(addr string) bool {
	return r.rowRefusal != nil && r.bindsResponse(addr) && r.rowRefusal.supports(addr)
}

// AcceptsRowRefusal reports whether this router was built WithRowRefusal: its
// warmer records which providers advertise the feature, and requests to those
// carry `_accept`. It says nothing about any one provider.
func (r *Router) AcceptsRowRefusal() bool { return r.rowRefusal != nil }

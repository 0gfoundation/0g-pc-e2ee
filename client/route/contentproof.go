package route

// contentproof.go says, per provider, whether it signs the content of a request
// that asks for it (SPEC §8.3). Its /v1/quote reply lists "content-proof" among
// `e2ee_features`.
//
// It is read only where the response binding is, from the warmer's fetch at the
// provider's on-chain URL, and changes under the same rules (respbind.go). A
// router that could add the feature would have the salt sent to a broker that does
// not know the field and hands it to the model; one that could strip it would make
// proofs unavailable. Neither can forge one.
//
// The feature does not count for a provider registered as passing requests to a
// vendor (chain.ForwardsToVendor). It must not offer this, and a check of its proof
// fails (`pcverify content`), so the caller is told before anything is sent.

// WithContentProofs lets a request that asks for a content proof
// (core.WithContentProof) be sealed to the providers whose quote, fetched by the
// warmer at the provider's on-chain URL, offers it. Without it, or without the
// warmer, no provider does, and such a request is refused.
func WithContentProofs() Option {
	return func(r *Router) { r.contentProof = newFeatureStore(maxProviderIdentities) }
}

// offersContentProof is what core.Provider.ContentProof is set from. Only on the
// quote-verified path, as for the binding: a signature is worth checking only when
// its key came from a verified quote.
func (r *Router) offersContentProof(addr string) bool {
	return r.contentProof != nil && r.verifier != nil && r.contentProof.supports(addr)
}

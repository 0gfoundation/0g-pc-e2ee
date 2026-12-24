package route

import (
	"context"
	"errors"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/client/chain"
	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/attest"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// typedResolver resolves every address to one endpoint, with a verifiability.
type typedResolver struct{ url, verifiability string }

func (f typedResolver) ServiceInfo(context.Context, string) (chain.ServiceInfo, error) {
	return chain.ServiceInfo{URL: f.url, Signer: qvSignerStr, Acknowledged: true, Verifiability: f.verifiability}, nil
}

func (typedResolver) Services(context.Context) ([]chain.Service, error) { return nil, nil }

func spmlSigner(s string) chain.Signer {
	return chain.Signer{Address: s, Acknowledged: true, Verifiability: chain.VerifiabilitySPML}
}

// An SPML provider passes every other check — its broker is an enclave with a good quote
// and an acknowledged signer — and nothing is sealed to it all the same, in warn mode too:
// it is no candidate, and is refused when it turns out to be one only on the way to the
// seal. It leaves no identity record: a panel would show nothing but passes for a GPU
// outside the TEE.
func TestSPML_NeverSealedTo(t *testing.T) {
	for _, enforce := range []bool{true, false} {
		srv := pidServer(t, pidQuote(t, qvMeasurement(0xaa), pidMRConfigID(t, 1, "")), nil)
		reg := &stubRegistry{err: errors.New("rpc down")}
		r := New(srv.URL, WithQuoteVerification(qvVerifier(t), discardLogger()),
			WithOnChainVerification(reg, enforce, discardLogger()))
		cands, err := r.Resolve(context.Background(), endpoint.Chat, wire.Request{})
		if err != nil || cands.Len() != 1 {
			t.Fatalf("enforce=%v: a provider the chain could not be read for is no candidate: %v", enforce, err)
		}
		spml := spmlSigner(qvSignerStr)
		reg.err, reg.refresh = nil, &spml
		reg.signer, reg.ack, reg.cached, reg.verifiability = qvSignerStr, true, true, chain.VerifiabilitySPML
		if _, err := cands.Provider(context.Background(), 0); err == nil {
			t.Errorf("enforce=%v: sealed to an SPML provider", enforce)
		} else if errors.Is(err, core.ErrProviderRefused) {
			t.Errorf("enforce=%v: %v counts as a failed check, which rules out the plaintext its caller may permit", enforce, err)
		}
		// This router does not read the block list, so whether it has another is not known.
		if cands, err := r.Resolve(context.Background(), endpoint.Chat, wire.Request{}); err == nil {
			t.Errorf("enforce=%v: %d candidates, want an error", enforce, cands.Len())
		}
		if id, ok := r.ProviderIdentity(testProviderAddr); ok {
			t.Errorf("enforce=%v: published an identity for it: %+v", enforce, id)
		}
	}
}

// A cached SPML reading is re-read live before it refuses anybody, like any other
// negative: the service may have been re-registered since.
func TestSPML_CachedReadingIsRevalidated(t *testing.T) {
	r := newOnChainRouter(&stubRegistry{signer: ocSigner, ack: true, cached: true, verifiability: chain.VerifiabilitySPML,
		refresh: &chain.Signer{Address: ocSigner, Acknowledged: true, Verifiability: "TeeML"}}, true)
	g, err := r.groundSignerOnChain(context.Background(), ocProvider, ocSigner)
	if err != nil || g.outcome != groundingOK || !g.revalidated {
		t.Errorf("got %+v, %v; want a revalidated ok", g, err)
	}

	live := spmlSigner(ocSigner)
	r = newOnChainRouter(&stubRegistry{signer: ocSigner, ack: true, cached: true, verifiability: "TeeML", refresh: &live}, true)
	if g, err := r.groundSignerOnChain(context.Background(), ocProvider, ocSigner); err != nil || g.revalidated {
		t.Errorf("a cached agreement was re-read: %+v, %v", g, err)
	}
}

// A sweep neither verifies nor counts an SPML provider, and withdraws what an earlier
// sweep published about it.
func TestSPML_NotWarmed(t *testing.T) {
	srv := pidServer(t, pidQuote(t, qvMeasurement(0xaa), pidMRConfigID(t, 1, "")), nil)
	r := pidRouter(t, srv.URL, pidAllowAll(), attest.ModeEnforce, &stubRegistry{signer: qvSignerStr, ack: true})
	r.WarmOnce(context.Background(), typedResolver{srv.URL, "TeeML"})
	if _, ok := r.ProviderIdentity(testProviderAddr); !ok || r.WarmState().Ready != 1 {
		t.Fatalf("setup: an ordinary provider was not warmed: %+v", r.WarmState())
	}

	r.WarmOnce(context.Background(), typedResolver{srv.URL, chain.VerifiabilitySPML})
	if got := r.WarmState(); got.Ready != 0 || got.Total != 1 {
		t.Errorf("ready %d of %d, want 0 of 1", got.Ready, got.Total)
	}
	if id, ok := r.ProviderIdentity(testProviderAddr); ok {
		t.Errorf("its identity is still published: %+v", id)
	}
}

// Warn mode proceeds when the chain cannot be read, but not past a cached reading that
// says SPML.
func TestSPML_CachedReadingStandsWhenTheReReadFails(t *testing.T) {
	r := newOnChainRouter(&stubRegistry{signer: ocSigner, ack: true, cached: true, verifiability: chain.VerifiabilitySPML,
		refreshErr: errors.New("rpc down")}, false)
	g, err := r.groundSignerOnChain(context.Background(), ocProvider, ocSigner)
	if err == nil || g.outcome != groundingGPUOutsideTEE {
		t.Errorf("got %+v, %v; want a refusal", g, err)
	}
}

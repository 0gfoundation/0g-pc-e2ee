package route

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/client/chain"
	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/attest"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// quoteServer lists one provider, 0xa, whose quote advertises features.
func quoteServer(t *testing.T, features *atomic.Value) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/providers", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"object":"list","data":[{"address":"0xa"}]}`))
	})
	mux.HandleFunc("GET /v1/quote", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"quote": "00", "e2ee_features": features.Load()})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// The warmer's fetch at the on-chain URL turns a provider's proofs on and off, and
// one feature says nothing about the other.
func TestWarmer_DecidesContentProofs(t *testing.T) {
	var features atomic.Value
	features.Store([]string{wire.FeatureContentProof})
	srv := quoteServer(t, &features)
	r := New(srv.URL, WithQuoteVerification(qvVerifier(t), discardLogger()), WithContentProofs(), WithResponseBinding())

	if r.offersContentProof("0xa") {
		t.Fatal("offered before any sweep")
	}
	r.WarmOnce(context.Background(), fakeResolver{url: srv.URL})
	if !r.offersContentProof("0xa") {
		t.Fatal("a sweep that read the feature did not turn content proofs on")
	}
	if r.bindsResponse("0xa") {
		t.Fatal("content-proof turned the response binding on")
	}
	features.Store([]string{wire.FeatureResponseBind})
	r.WarmOnce(context.Background(), fakeResolver{url: srv.URL})
	if r.offersContentProof("0xa") {
		t.Fatal("a sweep that read its absence did not turn content proofs off")
	}
	if !r.bindsResponse("0xa") {
		t.Fatal("resp-bind did not turn the response binding on")
	}
}

// The request path's quote comes from a URL the router chose, so it decides nothing.
func TestRequestPathQuoteDoesNotDecideContentProofs(t *testing.T) {
	var features atomic.Value
	features.Store([]string{wire.FeatureContentProof})
	srv := quoteServer(t, &features)
	r := New(srv.URL, WithQuoteVerification(qvVerifier(t), discardLogger()), WithContentProofs())
	res, _, err := r.verifiedProviderCached(context.Background(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if !res.facts.contentProof {
		t.Fatal("precondition: the reply's feature should be read")
	}
	if r.offersContentProof("0xa") {
		t.Fatal("a request-path quote turned content proofs on")
	}
}

func TestContentProofsNeedTheOptionAndAVerifier(t *testing.T) {
	var features atomic.Value
	features.Store([]string{wire.FeatureContentProof})
	srv := quoteServer(t, &features)

	off := New(srv.URL, WithQuoteVerification(qvVerifier(t), discardLogger()))
	off.WarmOnce(context.Background(), fakeResolver{url: srv.URL})
	if off.offersContentProof("0xa") {
		t.Fatal("offered without WithContentProofs")
	}
	noVerifier := New(srv.URL, WithContentProofs())
	noVerifier.contentProof.observe("0xa", true)
	if noVerifier.offersContentProof("0xa") {
		t.Fatal("offered without quote verification")
	}
}

// Both forms of a candidate carry it: the filter of a proof request reads the preview
// first, and then the materialized provider.
func TestProviderCarriesContentProof(t *testing.T) {
	srv := qvServer(t, 0)
	m := qvMeasurement(0xaa)
	v := attest.New(attest.BootChainPolicy{Allowed: []attest.BootChain{attest.BootChainOf(m)}},
		attest.WithQuoteParser(qvParser(m, qvReportData(t))))
	r := New(srv.URL, WithQuoteVerification(v, discardLogger()), WithContentProofs())

	read := func() (preview, full core.Provider) {
		t.Helper()
		cands, err := r.Resolve(context.Background(), endpoint.Chat, wire.Request{})
		if err != nil {
			t.Fatal(err)
		}
		if full, err = cands.Provider(context.Background(), 0); err != nil {
			t.Fatal(err)
		}
		return cands.(interface{ Preview(int) core.Provider }).Preview(0), full
	}
	if p, f := read(); p.ContentProof || f.ContentProof {
		t.Fatal("ContentProof set before the warmer saw the provider advertise it")
	}
	r.contentProof.observe(testProviderAddr, true)
	if p, f := read(); !p.ContentProof || !f.ContentProof {
		t.Fatalf("ContentProof: preview %v, provider %v, want both", p.ContentProof, f.ContentProof)
	}
}

// A provider that passes requests to a vendor must not sign content (SPEC §8.3), and
// pcverify fails what it signs. One that offers it anyway is not asked.
func TestWarmer_NoContentProofFromAForwarder(t *testing.T) {
	var features atomic.Value
	features.Store([]string{wire.FeatureContentProof, wire.FeatureResponseBind})
	srv := quoteServer(t, &features)
	r := New(srv.URL, WithQuoteVerification(qvVerifier(t), discardLogger()), WithContentProofs(), WithResponseBinding())
	info := chain.ServiceInfo{URL: srv.URL, Signer: qvSignerStr, Acknowledged: true, Verifiability: "TeeML"}
	for _, tc := range []struct {
		providerType string
		want         bool
	}{{"", true}, {chain.ProviderTypeCentralized, false}, {"", true}, {chain.ProviderTypeStandard, false}} {
		info.ProviderType = tc.providerType
		r.warmProvider(context.Background(), "0xa", info, true)
		if got := r.offersContentProof("0xa"); got != tc.want {
			t.Errorf("registered as %q: offered %v, want %v", tc.providerType, got, tc.want)
		}
		if !r.bindsResponse("0xa") {
			t.Errorf("registered as %q: the response binding is off", tc.providerType)
		}
	}
}

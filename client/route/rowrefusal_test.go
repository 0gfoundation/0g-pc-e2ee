package route

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/attest"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

func TestQuoteAdvertisesFeature(t *testing.T) {
	for _, tc := range []struct {
		reply string
		want  bool
	}{
		{`{"quote":"00","e2ee_features":["resp-bind","row-refusal"]}`, true},
		{`{"quote":"00","e2ee_features":["resp-bind"]}`, false},
		{`{"quote":"00"}`, false},
		{`{"quote":"00","e2ee_features":"row-refusal"}`, false},
		{`not json`, false},
	} {
		if got := quoteAdvertisesFeature([]byte(tc.reply), wire.FeatureRowRefusal); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.reply, got, tc.want)
		}
	}
}

// refusalServer is featureServer advertising both features, row-refusal
// switchable.
func refusalServer(t *testing.T, addrs []string, refusal *atomic.Bool) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/providers", func(w http.ResponseWriter, r *http.Request) {
		data := make([]map[string]string, 0, len(addrs))
		for _, a := range addrs {
			data = append(data, map[string]string{"address": a})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"object": "list", "data": data})
	})
	mux.HandleFunc("GET /v1/quote", func(w http.ResponseWriter, r *http.Request) {
		if refusal.Load() {
			_, _ = w.Write([]byte(`{"quote":"00","e2ee_features":["resp-bind","row-refusal"]}`))
			return
		}
		_, _ = w.Write([]byte(`{"quote":"00","e2ee_features":["resp-bind"]}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// The warmer decides, in both directions; and acceptance needs the binding.
func TestWarmer_DecidesTheRowRefusal(t *testing.T) {
	var refusal atomic.Bool
	refusal.Store(true)
	srv := refusalServer(t, []string{"0xa"}, &refusal)
	r := New(srv.URL, WithQuoteVerification(qvVerifier(t), discardLogger()), WithResponseBinding(), WithRowRefusal())

	if r.acceptsRefusal("0xa") {
		t.Fatal("accepting before any sweep")
	}
	r.WarmOnce(context.Background(), fakeResolver{url: srv.URL})
	if !r.acceptsRefusal("0xa") {
		t.Fatal("a sweep that read the feature did not turn acceptance on")
	}
	refusal.Store(false)
	r.WarmOnce(context.Background(), fakeResolver{url: srv.URL})
	if r.acceptsRefusal("0xa") {
		t.Fatal("a sweep that read its absence did not turn acceptance off")
	}

	// Without the binding there is nothing to accept a refusal under.
	refusal.Store(true)
	unbound := New(srv.URL, WithQuoteVerification(qvVerifier(t), discardLogger()), WithRowRefusal())
	unbound.WarmOnce(context.Background(), fakeResolver{url: srv.URL})
	if unbound.acceptsRefusal("0xa") {
		t.Fatal("accepting refusals on unbound requests")
	}
	// Without the option, never.
	off := New(srv.URL, WithQuoteVerification(qvVerifier(t), discardLogger()), WithResponseBinding())
	off.WarmOnce(context.Background(), fakeResolver{url: srv.URL})
	if off.acceptsRefusal("0xa") {
		t.Fatal("accepting refusals without WithRowRefusal")
	}
}

// The request path's quote is read but never acted on.
func TestRequestPathQuoteDoesNotDecideTheRowRefusal(t *testing.T) {
	var refusal atomic.Bool
	refusal.Store(true)
	srv := refusalServer(t, nil, &refusal)
	r := New(srv.URL, WithQuoteVerification(qvVerifier(t), discardLogger()), WithResponseBinding(), WithRowRefusal())
	r.respBind.observe("0xa", true)
	res, _, err := r.verifiedProviderCached(context.Background(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if !res.facts.rowRefusal {
		t.Fatal("precondition: the reply's feature should be read")
	}
	if r.acceptsRefusal("0xa") {
		t.Fatal("a request-path quote turned acceptance on")
	}
}

// The materialized candidate carries the warmer's decision for its address.
func TestProviderCarriesTheRowRefusal(t *testing.T) {
	srv := qvServer(t, 0)
	m := qvMeasurement(0xaa)
	v := attest.New(attest.BootChainPolicy{Allowed: []attest.BootChain{attest.BootChainOf(m)}},
		attest.WithQuoteParser(qvParser(m, qvReportData(t))))
	r := New(srv.URL, WithQuoteVerification(v, discardLogger()), WithResponseBinding(), WithRowRefusal())

	materialize := func() bool {
		t.Helper()
		cands, err := r.Resolve(context.Background(), endpoint.Chat, wire.Request{})
		if err != nil {
			t.Fatalf("Resolve: %v", err)
		}
		prov, err := cands.Provider(context.Background(), 0)
		if err != nil {
			t.Fatalf("Provider: %v", err)
		}
		return prov.AcceptRefusal
	}
	r.respBind.observe(testProviderAddr, true)
	if materialize() {
		t.Fatal("AcceptRefusal set before the warmer saw the provider advertise it")
	}
	r.rowRefusal.observe(testProviderAddr, true)
	if !materialize() {
		t.Fatal("AcceptRefusal not set for a provider the warmer saw advertise it")
	}
}

package route

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/chain"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/metrics"
)

func discardLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// fakeResolver resolves every provider address to one endpoint URL.
type fakeResolver struct{ url string }

func (f fakeResolver) ServiceInfo(context.Context, string) (chain.ServiceInfo, error) {
	return chain.ServiceInfo{URL: f.url, Signer: qvSignerStr, Acknowledged: true}, nil
}

func (fakeResolver) Services(context.Context) ([]chain.Service, error) { return nil, nil }

// countingRegistry counts lookups, split by whether they went through the cache
// (AcknowledgedSigner) or forced a live read (RefreshSigner) — the warmer must do
// the latter, or a still-fresh entry would satisfy it and nothing gets warmed.
type countingRegistry struct {
	n         int32
	refreshes int32
	signer    string
	ack       bool
	// failing, when set, makes every lookup fail — the shape of an unreachable chain
	// RPC, which a sweep must not count as a prepared provider.
	failing atomic.Bool
}

func (c *countingRegistry) AcknowledgedSigner(context.Context, string) (chain.Signer, error) {
	atomic.AddInt32(&c.n, 1)
	if c.failing.Load() {
		return chain.Signer{}, errors.New("rpc down")
	}
	return chain.Signer{Address: c.signer, Acknowledged: c.ack}, nil
}

func (c *countingRegistry) RefreshSigner(ctx context.Context, providerAddr string) (chain.Signer, error) {
	atomic.AddInt32(&c.refreshes, 1)
	return c.AcknowledgedSigner(ctx, providerAddr)
}

// warmerServer serves /v1/providers (the given addresses) and /v1/quote (counted
// in hits; status != 0 makes it fail).
func warmerServer(t *testing.T, hits *int32, addrs []string, status *int32) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/providers", func(w http.ResponseWriter, r *http.Request) {
		type entry struct {
			Address string `json:"address"`
		}
		data := make([]entry, 0, len(addrs))
		for _, a := range addrs {
			data = append(data, entry{Address: a})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"object": "list", "data": data})
	})
	mux.HandleFunc("GET /v1/quote", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(hits, 1)
		if s := int(atomic.LoadInt32(status)); s != 0 {
			http.Error(w, "boom", s)
			return
		}
		_, _ = w.Write([]byte(`{"quote":"00"}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestWarmer_ListProviderAddrs(t *testing.T) {
	var hits, status int32
	srv := warmerServer(t, &hits, []string{"0xa", "0xb"}, &status)
	addrs, err := New(srv.URL).listProviderAddrs(context.Background())
	if err != nil {
		t.Fatalf("listProviderAddrs: %v", err)
	}
	if len(addrs) != 2 || addrs[0] != "0xa" || addrs[1] != "0xb" {
		t.Errorf("addrs = %v, want [0xa 0xb]", addrs)
	}
}

func TestWarmer_ListProviderAddrsDedup(t *testing.T) {
	var hits, status int32
	// A provider serving several models appears once per model — the same address
	// repeated, in mixed casing. listProviderAddrs must collapse those to one,
	// case-insensitively, keeping first-seen order and the original casing.
	srv := warmerServer(t, &hits, []string{"0xa", "0xB", "0xa", "0xc", "0xA", "0xb"}, &status)
	addrs, err := New(srv.URL).listProviderAddrs(context.Background())
	if err != nil {
		t.Fatalf("listProviderAddrs: %v", err)
	}
	want := []string{"0xa", "0xB", "0xc"}
	if len(addrs) != len(want) {
		t.Fatalf("addrs = %v, want %v", addrs, want)
	}
	for i := range want {
		if addrs[i] != want[i] {
			t.Errorf("addrs[%d] = %q, want %q (full: %v)", i, addrs[i], want[i], addrs)
		}
	}
}

func TestWarmer_WarmThenServeFromCacheThenRefresh(t *testing.T) {
	var hits, status int32
	srv := warmerServer(t, &hits, []string{"0xa"}, &status)
	r := New(srv.URL, WithQuoteVerification(qvVerifier(t), discardLogger()))
	res := fakeResolver{url: srv.URL}

	// Warm: one verification.
	r.WarmOnce(context.Background(), res)
	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Fatalf("after warm: hits = %d, want 1", got)
	}
	// A request-path lookup now hits the warm cache — no new fetch.
	if _, _, err := r.verifiedKeys(context.Background(), srv.URL); err != nil {
		t.Fatalf("verifiedKeys: %v", err)
	}
	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Errorf("request should hit warm cache: hits = %d, want 1", got)
	}
	// Refresh-ahead forces a re-verification (must NOT be a cache hit).
	r.WarmOnce(context.Background(), res)
	if got := atomic.LoadInt32(&hits); got != 2 {
		t.Errorf("refresh should re-verify: hits = %d, want 2", got)
	}
}

func TestWarmer_EvictsOnRefreshFailure(t *testing.T) {
	var hits, status int32
	srv := warmerServer(t, &hits, []string{"0xa"}, &status)
	r := New(srv.URL, WithQuoteVerification(qvVerifier(t), discardLogger()))
	res := fakeResolver{url: srv.URL}

	r.WarmOnce(context.Background(), res) // success → cached
	quoteURL, err := deriveQuoteURL(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := r.quoteCache.get(quoteURL); !ok {
		t.Fatal("expected a warm cache entry")
	}

	atomic.StoreInt32(&status, http.StatusServiceUnavailable) // quote now fails
	r.WarmOnce(context.Background(), res)                     // refresh fails → evict
	if _, ok := r.quoteCache.get(quoteURL); ok {
		t.Error("stale entry should be evicted after a failed refresh")
	}
}

// A provider counts as prepared only when the whole chain of preconditions a
// request needs is satisfied. A deployment gate reads this number, so an
// unreachable chain RPC has to show up in it — otherwise a side that can verify
// nobody would still look ready to cut traffic over to.
func TestWarmer_WarmStateCountsOnlyFullyPreparedProviders(t *testing.T) {
	var hits, status int32
	srv := warmerServer(t, &hits, []string{"0xa"}, &status)
	reg := &countingRegistry{signer: qvSignerStr, ack: true}
	r := New(srv.URL,
		WithQuoteVerification(qvVerifier(t), discardLogger()),
		WithOnChainVerification(reg, true, discardLogger()))
	res := fakeResolver{url: srv.URL}

	r.WarmOnce(context.Background(), res)
	s := r.WarmState()
	if s.At.IsZero() {
		t.Fatal("a completed sweep must stamp WarmState.At")
	}
	if s.Ready != 1 || s.Total != 1 {
		t.Errorf("WarmState = %+v, want Ready 1 of 1", s)
	}

	// The quote endpoint goes down: nothing is servable, so nothing is ready.
	atomic.StoreInt32(&status, http.StatusServiceUnavailable)
	r.WarmOnce(context.Background(), res)
	if s := r.WarmState(); s.Ready != 0 || s.Total != 1 {
		t.Errorf("WarmState = %+v, want Ready 0 of 1 once quotes fail", s)
	}

	// Quotes recover but the chain does not: under enforce a request still could not
	// use this provider, so it must not count as ready.
	atomic.StoreInt32(&status, 0)
	reg.failing.Store(true)
	r.WarmOnce(context.Background(), res)
	if s := r.WarmState(); s.Ready != 0 {
		t.Errorf("WarmState = %+v, want Ready 0 while the chain RPC is unreadable", s)
	}
}

// A sweep that cannot even enumerate providers prepared none of them — the honest
// readiness answer, and not one that should leave a previous "ready" standing.
func TestWarmer_WarmStateRecordedWhenListFails(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()
	r := New(srv.URL, WithQuoteVerification(qvVerifier(t), discardLogger()))

	r.WarmOnce(context.Background(), fakeResolver{url: srv.URL})
	s := r.WarmState()
	if s.At.IsZero() {
		t.Error("a failed enumeration should still stamp a sweep time")
	}
	if s.Ready != 0 {
		t.Errorf("WarmState = %+v, want Ready 0", s)
	}
}

// Shutdown must not make a healthy process look unready on its way out.
func TestWarmer_CancelledSweepLeavesWarmStateAlone(t *testing.T) {
	var hits, status int32
	srv := warmerServer(t, &hits, []string{"0xa"}, &status)
	r := New(srv.URL, WithQuoteVerification(qvVerifier(t), discardLogger()))
	res := fakeResolver{url: srv.URL}

	r.WarmOnce(context.Background(), res)
	before := r.WarmState()
	if before.Ready != 1 {
		t.Fatalf("setup: WarmState = %+v, want Ready 1", before)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r.WarmOnce(ctx, res)

	// The READINESS fields must survive: a shutdown must not publish "nothing is
	// ready" on its way out. Started does advance — a sweep really did begin — and
	// that only ever makes the process look more current, never less.
	got := r.WarmState()
	if got.At != before.At || got.Ready != before.Ready || got.Total != before.Total {
		t.Errorf("WarmState = %+v after a cancelled sweep, want its result untouched (%+v)", got, before)
	}
}

func TestWarmer_WarmsGroundingCache(t *testing.T) {
	var hits, status int32
	srv := warmerServer(t, &hits, []string{"0xa"}, &status)
	reg := &countingRegistry{signer: qvSignerStr, ack: true}
	r := New(srv.URL,
		WithQuoteVerification(qvVerifier(t), discardLogger()),
		WithOnChainVerification(reg, false, discardLogger()))

	r.WarmOnce(context.Background(), fakeResolver{url: srv.URL})
	if got := atomic.LoadInt32(&reg.n); got != 1 {
		t.Errorf("grounding warm calls = %d, want 1", got)
	}
	// It must be a FORCED read: an ordinary lookup is satisfied by a still-fresh
	// entry, so the sweep would warm nothing and the entry would expire on its own
	// schedule — the phase-luck this refresh-ahead exists to remove.
	if got := atomic.LoadInt32(&reg.refreshes); got != 1 {
		t.Errorf("grounding refreshes = %d, want 1 (the warmer must force a live read)", got)
	}
}

func TestWarmer_RunWarmerStopsOnCancel(t *testing.T) {
	var hits, status int32
	srv := warmerServer(t, &hits, []string{"0xa"}, &status)
	r := New(srv.URL, WithQuoteVerification(qvVerifier(t), discardLogger()))

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		r.RunWarmer(ctx, time.Hour, fakeResolver{url: srv.URL})
		close(done)
	}()
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("RunWarmer did not return after context cancellation")
	}
}

func TestWarmer_NoopWithoutVerifier(t *testing.T) {
	var hits, status int32
	srv := warmerServer(t, &hits, []string{"0xa"}, &status)
	// No WithQuoteVerification → warmer is a no-op.
	New(srv.URL).WarmOnce(context.Background(), fakeResolver{url: srv.URL})
	if got := atomic.LoadInt32(&hits); got != 0 {
		t.Errorf("warmer without verifier should be a no-op: hits = %d, want 0", got)
	}
}

// A lookup that SUCCEEDS but does not vouch for the quote-bound signer is not a
// prepared provider: enforce would skip it, so counting it ready would send
// traffic to a side where every request fails. The warmer has to ask the same
// question a request asks, not merely "did the RPC answer".
func TestWarmer_UnacknowledgedSignerIsNotReadyUnderEnforce(t *testing.T) {
	var hits, status int32
	srv := warmerServer(t, &hits, []string{"0xa"}, &status)
	reg := &countingRegistry{signer: qvSignerStr, ack: false} // answers, but vouches for nobody
	r := New(srv.URL,
		WithQuoteVerification(qvVerifier(t), discardLogger()),
		WithOnChainVerification(reg, true, discardLogger()))

	r.WarmOnce(context.Background(), fakeResolver{url: srv.URL})
	if s := r.WarmState(); s.Ready != 0 {
		t.Errorf("WarmState = %+v, want Ready 0 (the chain acknowledges no signer)", s)
	}
}

// Same for a signer that disagrees with the quote.
func TestWarmer_MismatchedSignerIsNotReadyUnderEnforce(t *testing.T) {
	var hits, status int32
	srv := warmerServer(t, &hits, []string{"0xa"}, &status)
	reg := &countingRegistry{signer: "0x0000000000000000000000000000000000000009", ack: true}
	r := New(srv.URL,
		WithQuoteVerification(qvVerifier(t), discardLogger()),
		WithOnChainVerification(reg, true, discardLogger()))

	r.WarmOnce(context.Background(), fakeResolver{url: srv.URL})
	if s := r.WarmState(); s.Ready != 0 {
		t.Errorf("WarmState = %+v, want Ready 0 (chain and quote name different signers)", s)
	}
}

// Under WARN mode the request path proceeds ungrounded, so a chain problem must
// not make this side look unusable — reporting our own RPC's bad day as the
// standby's would block a cutover to a process serving every request fine. The
// shipped compose runs warn mode, so this is the live configuration.
func TestWarmer_ChainProblemsDoNotBlockReadinessUnderWarn(t *testing.T) {
	for _, tc := range []struct {
		name string
		reg  *countingRegistry
		down bool
	}{
		{"unacknowledged", &countingRegistry{signer: qvSignerStr, ack: false}, false},
		{"mismatch", &countingRegistry{signer: "0x0000000000000000000000000000000000000009", ack: true}, false},
		{"rpc down", &countingRegistry{signer: qvSignerStr, ack: true}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var hits, status int32
			srv := warmerServer(t, &hits, []string{"0xa"}, &status)
			if tc.down {
				tc.reg.failing.Store(true)
			}
			r := New(srv.URL,
				WithQuoteVerification(qvVerifier(t), discardLogger()),
				WithOnChainVerification(tc.reg, false, discardLogger())) // warn

			r.WarmOnce(context.Background(), fakeResolver{url: srv.URL})
			if s := r.WarmState(); s.Ready != 1 {
				t.Errorf("WarmState = %+v, want Ready 1: warn mode serves this provider fine", s)
			}
		})
	}
}

// A sweep cancelled while working on its LAST provider leaves the loop by exhausting
// it, not through the in-loop guard, so the guard has to be repeated after the loop.
// Without it the sweep falls through and publishes "0 of N prepared" on shutdown —
// the alert series and the WarmState /readyz answers from, both wrong, and reachable
// on every deploy rather than in some corner.
func TestWarmer_CancelDuringLastProviderDoesNotPublishSweep(t *testing.T) {
	var hits, status int32
	// One provider, so cancelling while its quote is in flight cancels the sweep on
	// its way out of the last iteration.
	srv := warmerServer(t, &hits, []string{"0xa"}, &status)
	res := fakeResolver{url: srv.URL}

	// The registry cancels the sweep from inside the per-provider work, once the
	// loop's top-of-iteration guard has already let the only provider through.
	ctx, cancel := context.WithCancel(context.Background())
	reg := &cancellingRegistry{cancel: cancel}
	r := New(srv.URL, WithQuoteVerification(qvVerifier(t), discardLogger()),
		WithOnChainVerification(reg, false, discardLogger()))

	r.WarmOnce(context.Background(), res) // prime, so a real Ready count exists to clobber
	primed := r.WarmState()
	if primed.Ready != 1 {
		t.Fatalf("setup: WarmState = %+v, want Ready 1", primed)
	}

	// Armed only now: cancelling during the priming sweep would leave ctx already done
	// at the next sweep's entry, where the loop's own guard catches it — testing the
	// guard that was already there instead of the one after the loop.
	reg.arm()
	sweeps := metricValue(t, `zg_gateway_warmer_sweeps_total{result="ok"}`)
	r.WarmOnce(ctx, res)

	if got := r.WarmState(); got.At != primed.At || got.Ready != primed.Ready {
		t.Errorf("WarmState = %+v after a sweep cancelled on its last provider, want its result untouched (%+v)",
			got, primed)
	}
	if got := metricValue(t, `zg_gateway_warmer_sweeps_total{result="ok"}`); got != sweeps {
		t.Errorf("warmer_sweeps_total{result=ok} moved by %v, want 0: a cancelled sweep is not a success", got-sweeps)
	}
}

// cancellingRegistry cancels the sweep's context from inside the per-provider work,
// after the loop's top-of-iteration guard has already let that provider through. It
// stays inert until armed, so a priming sweep can run to completion first.
type cancellingRegistry struct {
	cancel context.CancelFunc
	armed  atomic.Bool
	// failWhenArmed makes the armed refresh return ctx.Err() instead of a healthy
	// reading — the truer shutdown shape, where the cancellation the registry is
	// reporting is the one it just caused. A caller wants it when the point is what the
	// warmer does with a FAILED lookup on a dying context, rather than merely that the
	// sweep stops.
	failWhenArmed bool
}

func (c *cancellingRegistry) arm() { c.armed.Store(true) }

func (c *cancellingRegistry) AcknowledgedSigner(context.Context, string) (chain.Signer, error) {
	return chain.Signer{Address: qvSignerStr, Acknowledged: true}, nil
}

func (c *cancellingRegistry) RefreshSigner(ctx context.Context, addr string) (chain.Signer, error) {
	if c.armed.Load() {
		c.cancel()
		if c.failWhenArmed {
			return chain.Signer{}, context.Canceled
		}
	}
	return chain.Signer{Address: qvSignerStr, Acknowledged: true}, nil
}

// A chain reading that acknowledges nobody must count as a mismatch even when the
// quote refresh failed first and left no quote-bound signer to compare against.
// Folding !Acknowledged into the comparison alone made it reachable only with a
// quote in hand, so this provider — unusable under enforce for TWO independent
// reasons — was counted "ok" on the signer axis, hiding the chain-side reason
// behind the quote-side one.
func TestWarmer_UnacknowledgedCountsAsMismatchWhenQuoteRefreshFailed(t *testing.T) {
	var hits, status int32
	srv := warmerServer(t, &hits, []string{"0xa"}, &status)
	atomic.StoreInt32(&status, http.StatusInternalServerError) // quote refresh fails
	reg := &countingRegistry{signer: qvSignerStr, ack: false}  // chain vouches for nobody
	r := New(srv.URL,
		WithQuoteVerification(qvVerifier(t), discardLogger()),
		WithOnChainVerification(reg, false, discardLogger()))

	before := metricValue(t, `zg_gateway_warmer_signer_refreshes_total{result="mismatch"}`)
	okBefore := metricValue(t, `zg_gateway_warmer_signer_refreshes_total{result="ok"}`)
	r.WarmOnce(context.Background(), fakeResolver{url: srv.URL})

	if got := metricValue(t, `zg_gateway_warmer_signer_refreshes_total{result="mismatch"}`); got != before+1 {
		t.Errorf("mismatch counter moved by %v, want 1 (the chain acknowledged nobody)", got-before)
	}
	if got := metricValue(t, `zg_gateway_warmer_signer_refreshes_total{result="ok"}`); got != okBefore {
		t.Errorf("ok counter moved by %v, want 0: nothing agreed here", got-okBefore)
	}
}

// The narrower case the new bucket exists for: the chain DID acknowledge someone, so
// it is not a mismatch, but the quote refresh failed so no comparison happened. That
// is neither "ok" (nothing was confirmed) nor "mismatch" (nothing disagreed).
func TestWarmer_NoQuoteSignerCountsAsUnchecked(t *testing.T) {
	var hits, status int32
	srv := warmerServer(t, &hits, []string{"0xa"}, &status)
	atomic.StoreInt32(&status, http.StatusInternalServerError) // quote refresh fails
	reg := &countingRegistry{signer: qvSignerStr, ack: true}   // chain acknowledges someone
	r := New(srv.URL,
		WithQuoteVerification(qvVerifier(t), discardLogger()),
		WithOnChainVerification(reg, false, discardLogger()))

	before := metricValue(t, `zg_gateway_warmer_signer_refreshes_total{result="unchecked"}`)
	okBefore := metricValue(t, `zg_gateway_warmer_signer_refreshes_total{result="ok"}`)
	mmBefore := metricValue(t, `zg_gateway_warmer_signer_refreshes_total{result="mismatch"}`)
	r.WarmOnce(context.Background(), fakeResolver{url: srv.URL})

	if got := metricValue(t, `zg_gateway_warmer_signer_refreshes_total{result="unchecked"}`); got != before+1 {
		t.Errorf("unchecked counter moved by %v, want 1", got-before)
	}
	if got := metricValue(t, `zg_gateway_warmer_signer_refreshes_total{result="ok"}`); got != okBefore {
		t.Errorf("ok counter moved by %v, want 0: no comparison was made", got-okBefore)
	}
	if got := metricValue(t, `zg_gateway_warmer_signer_refreshes_total{result="mismatch"}`); got != mmBefore {
		t.Errorf("mismatch counter moved by %v, want 0: nothing disagreed", got-mmBefore)
	}
}

// perServiceTypeCatalog serves GET /v1/providers with a different answer per
// service_type, so a test can fail exactly one of them.
func perServiceTypeCatalog(t *testing.T, byType map[string][]string, failing map[string]int) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/providers", func(w http.ResponseWriter, r *http.Request) {
		st := r.URL.Query().Get("service_type")
		if code, bad := failing[st]; bad {
			http.Error(w, "boom", code)
			return
		}
		type entry struct {
			Address string `json:"address"`
		}
		data := make([]entry, 0)
		for _, a := range byType[st] {
			data = append(data, entry{Address: a})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"object": "list", "data": data})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// One service type failing must not fail the whole enumeration.
//
// WarmOnce turns an enumeration error into finishSweep(0, 0), which makes
// /readyz report not-ready and stops the blue/green cutover at gate 2. So an
// all-or-nothing enumeration hands that outcome to a much smaller cause: a
// router that does not serve text-to-image at all, or that 5xxs that one catalog
// query for a second, would take a completely healthy chat gateway out of
// rotation. It also contradicted WarmOnce's own documented rule that individual
// failures are logged and skipped, never fatal to the sweep.
func TestWarmer_OneFailingServiceTypeDoesNotFailTheSweep(t *testing.T) {
	srv := perServiceTypeCatalog(t,
		map[string][]string{DefaultServiceType: {"0xa", "0xb"}},
		map[string]int{ServiceTypeTextToImage: http.StatusInternalServerError})

	r := New(srv.URL, WithWarmServiceTypes(DefaultServiceType, ServiceTypeTextToImage))
	r.logger = discardLogger()
	addrs, err := r.listProviderAddrs(context.Background())
	if err != nil {
		t.Fatalf("one failing service type must not fail enumeration: %v", err)
	}
	if len(addrs) != 2 || addrs[0] != "0xa" || addrs[1] != "0xb" {
		t.Errorf("addrs = %v, want the healthy service type's [0xa 0xb]", addrs)
	}
}

// ...but when NO service type can be enumerated there is nothing to report but a
// failure: the catalog is unreachable, and calling that a ready sweep would be
// worse than the over-strict behavior this replaces.
func TestWarmer_AllServiceTypesFailingIsStillAnError(t *testing.T) {
	srv := perServiceTypeCatalog(t, nil, map[string]int{
		DefaultServiceType:     http.StatusInternalServerError,
		ServiceTypeTextToImage: http.StatusInternalServerError,
	})

	r := New(srv.URL, WithWarmServiceTypes(DefaultServiceType, ServiceTypeTextToImage))
	r.logger = discardLogger()
	if _, err := r.listProviderAddrs(context.Background()); err == nil {
		t.Fatal("no service type could be enumerated; that must be an error")
	}
}

// A caller that derives its warm list from the rows it serves legitimately
// passes one service type twice: /v1/chat/completions and /v1/messages are both
// "chatbot". The option collapses that, so a sweep enumerates each fleet once.
//
// The waste was one extra catalog GET per sweep, not repeated verification (the
// sweep already de-duplicates by provider address), which is why this asserts the
// REQUEST COUNT rather than the resulting address list — a version that only
// checked the addresses passed before the dedup existed.
func TestWarmer_DuplicateServiceTypesAreEnumeratedOnce(t *testing.T) {
	var mu sync.Mutex
	hits := map[string]int{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/providers", func(w http.ResponseWriter, r *http.Request) {
		st := r.URL.Query().Get("service_type")
		mu.Lock()
		hits[st]++
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"object": "list", "data": []map[string]string{{"address": "0xa"}}})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	// Exactly what proxycli hands us for a gateway serving every row.
	var warm []string
	for _, ep := range endpoint.All {
		warm = append(warm, ep.ServiceType)
	}
	r := New(srv.URL, WithWarmServiceTypes(warm...))
	r.logger = discardLogger()
	if _, err := r.listProviderAddrs(context.Background()); err != nil {
		t.Fatalf("listProviderAddrs: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	for st, n := range hits {
		if n != 1 {
			t.Errorf("service type %q was enumerated %d times, want 1", st, n)
		}
	}
	// And every distinct fleet still is enumerated — a dedup that dropped one
	// would also make every count 1.
	want := map[string]struct{}{}
	for _, ep := range endpoint.All {
		want[ep.ServiceType] = struct{}{}
	}
	if len(hits) != len(want) {
		t.Errorf("enumerated %d distinct service types (%v), want %d (%v)", len(hits), hits, len(want), want)
	}
}

// addrResolver resolves the addresses it lists and fails the rest.
type addrResolver map[string]string

func (a addrResolver) ServiceInfo(_ context.Context, addr string) (chain.ServiceInfo, error) {
	if u, ok := a[addr]; ok {
		return chain.ServiceInfo{URL: u, Signer: qvSignerStr, Acknowledged: true}, nil
	}
	return chain.ServiceInfo{}, errors.New("not registered")
}

func (addrResolver) Services(context.Context) ([]chain.Service, error) { return nil, nil }

// countingResolver is addrResolver counting the lookups of each address.
type countingResolver struct {
	addrResolver
	mu   sync.Mutex
	hits map[string]int
}

func (c *countingResolver) ServiceInfo(ctx context.Context, addr string) (chain.ServiceInfo, error) {
	c.mu.Lock()
	c.hits[addr]++
	c.mu.Unlock()
	return c.addrResolver.ServiceInfo(ctx, addr)
}

func (c *countingResolver) count(addr string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hits[addr]
}

// An extra warm list's providers are prepared, but readiness is what it would
// be without them: here no chat provider can be used, and a usable tool
// provider does not make the gateway ready, nor moves a warmer counter. Only
// the canonical ids named are warmed, not the service type's every provider; a
// provider listed under both is warmed once, as the counted one; a catalog
// that cannot list the extra one fails nothing.
func TestWarmer_ExtraWarmModelsAreWarmedNotCounted(t *testing.T) {
	var quotes atomic.Int32
	var toolStatus atomic.Int32
	var asked sync.Map // canonical_id values asked of the tool type
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/providers", func(w http.ResponseWriter, r *http.Request) {
		type entry struct {
			Address     string `json:"address"`
			CanonicalID string `json:"canonical_id,omitempty"`
		}
		q := r.URL.Query()
		var data []entry
		switch q.Get("service_type") {
		case DefaultServiceType:
			data = []entry{{Address: "0xa"}}
		case "tool":
			if toolStatus.Load() != 0 {
				http.Error(w, "boom", int(toolStatus.Load()))
				return
			}
			asked.Store(q.Get("canonical_id"), true)
			// A catalog that does not filter on canonical_id: the warmer drops
			// the entry that names another tool, and the one that names none.
			data = []entry{{Address: "0xT", CanonicalID: "web-search"}, {Address: "0xA", CanonicalID: "web-search"},
				{Address: "0xF", CanonicalID: "web-fetch"}, {Address: "0xE"}}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"object": "list", "data": data})
	})
	mux.HandleFunc("GET /v1/quote", func(w http.ResponseWriter, r *http.Request) {
		quotes.Add(1)
		_, _ = w.Write([]byte(`{"quote":"00"}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	// The chat provider 0xa cannot be resolved; the tool providers can.
	res := &countingResolver{addrResolver: addrResolver{"0xT": srv.URL, "0xA": srv.URL, "0xF": srv.URL, "0xE": srv.URL}, hits: map[string]int{}}
	reg := &countingRegistry{signer: qvSignerStr, ack: true}

	r := New(srv.URL, WithQuoteVerification(qvVerifier(t), discardLogger()), WithOnChainVerification(reg, false, discardLogger()),
		WithWarmServiceTypes(DefaultServiceType), WithExtraWarmModels("tool", "web-search"))
	r.logger = discardLogger()
	okBefore, failedBefore := providerRefreshes(t, "ok"), providerRefreshes(t, "endpoint_failed")
	signerBefore := signerRefreshes(t)
	r.WarmOnce(context.Background(), res)
	if s := r.WarmState(); s.Ready != 0 || s.Total != 1 {
		t.Errorf("WarmState = %+v, want Ready 0 of 1: the tool provider is not counted", s)
	}
	if _, ok := asked.Load("web-search"); !ok {
		t.Error("the catalog was not asked for canonical_id=web-search")
	}
	if quotes.Load() != 1 || res.count("0xT") != 1 || atomic.LoadInt32(&reg.refreshes) != 1 {
		t.Errorf("quotes %d, 0xT resolved %d, signers refreshed %d: want the tool provider warmed once",
			quotes.Load(), res.count("0xT"), atomic.LoadInt32(&reg.refreshes))
	}
	// Another tool's provider is not warmed, nor one that names no tool, and
	// one the counted list has already (0xa, here as 0xA) is not warmed again
	// as an extra one.
	if res.count("0xF") != 0 || res.count("0xE") != 0 || res.count("0xA") != 0 {
		t.Errorf("resolved 0xF %d times, 0xE %d times, 0xA %d times, want none", res.count("0xF"), res.count("0xE"), res.count("0xA"))
	}
	// Nor is it in the warmer's metrics: only the chat provider's failure is,
	// and the tool provider's signer refresh is in none.
	if ok, failed := providerRefreshes(t, "ok")-okBefore, providerRefreshes(t, "endpoint_failed")-failedBefore; ok != 0 || failed != 1 {
		t.Errorf("refreshes counted: ok +%v, endpoint_failed +%v, want +0 and +1 (the chat provider's)", ok, failed)
	}
	if got := signerRefreshes(t) - signerBefore; got != 0 {
		t.Errorf("signer refreshes counted +%v, want +0", got)
	}

	// Its catalog failing changes nothing the sweep reports.
	toolStatus.Store(http.StatusInternalServerError)
	r.WarmOnce(context.Background(), res)
	if s := r.WarmState(); s.Ready != 0 || s.Total != 1 || s.At.IsZero() {
		t.Errorf("WarmState = %+v after the extra list failed to list", s)
	}

	// Listed among the counted types, the same providers would make it ready,
	// and be counted.
	r = New(srv.URL, WithQuoteVerification(qvVerifier(t), discardLogger()), WithOnChainVerification(reg, false, discardLogger()),
		WithWarmServiceTypes(DefaultServiceType, "tool"))
	r.logger = discardLogger()
	toolStatus.Store(0)
	signerBefore = signerRefreshes(t)
	r.WarmOnce(context.Background(), res)
	if s := r.WarmState(); s.Ready != 3 || s.Total != 4 {
		t.Errorf("counted: WarmState = %+v, want Ready 3 of 4", s)
	}
	if got := signerRefreshes(t) - signerBefore; got != 3 {
		t.Errorf("counted: signer refreshes +%v, want +3", got)
	}
}

// The extra lists are listed and prepared only once the sweep has published
// its result, so readiness never waits on them; and a shutdown while they are
// prepared leaves that result standing.
func TestWarmer_ExtraWarmModelsAfterTheSweep(t *testing.T) {
	var toolListed atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/providers", func(w http.ResponseWriter, r *http.Request) {
		type entry struct {
			Address     string `json:"address"`
			CanonicalID string `json:"canonical_id,omitempty"`
		}
		var data []entry
		switch r.URL.Query().Get("service_type") {
		case DefaultServiceType:
			data = []entry{{Address: "0xa"}}
		case "tool":
			toolListed.Store(true)
			data = []entry{{Address: "0xT", CanonicalID: "web-search"}, {Address: "0xU", CanonicalID: "web-search"}}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"object": "list", "data": data})
	})
	mux.HandleFunc("GET /v1/quote", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"quote":"00"}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	r := New(srv.URL, WithQuoteVerification(qvVerifier(t), discardLogger()),
		WithWarmServiceTypes(DefaultServiceType), WithExtraWarmModels("tool", "web-search"))
	r.logger = discardLogger()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var (
		mu        sync.Mutex
		atExtra   []WarmState
		listedYet []bool
	)
	res := &hookResolver{addrResolver: addrResolver{"0xa": srv.URL, "0xT": srv.URL, "0xU": srv.URL}, hook: func(addr string) {
		mu.Lock()
		defer mu.Unlock()
		switch addr {
		case "0xa":
			listedYet = append(listedYet, toolListed.Load())
		case "0xT":
			// The counted result is out before the first extra provider is
			// prepared, gauge included; then the gateway shuts down.
			atExtra = append(atExtra, r.WarmState())
			if g := warmerReadyGauge(t); g != 1 {
				t.Errorf("ready-providers gauge = %v as the extras start, want 1", g)
			}
			cancel()
		case "0xU":
			t.Error("an extra provider was prepared after the shutdown")
		}
	}}
	r.WarmOnce(ctx, res)
	if len(listedYet) != 1 || listedYet[0] {
		t.Errorf("the extra list was read before the counted providers were prepared (%v)", listedYet)
	}
	if len(atExtra) != 1 || atExtra[0].Ready != 1 || atExtra[0].Total != 1 || atExtra[0].At.IsZero() {
		t.Fatalf("WarmState as the extras start = %+v, want the sweep's result, Ready 1 of 1", atExtra)
	}
	if s := r.WarmState(); s.Ready != 1 || s.Total != 1 || !s.At.Equal(atExtra[0].At) {
		t.Errorf("WarmState after a shutdown among the extras = %+v, want %+v", s, atExtra[0])
	}
}

// warmerReadyGauge is the ready-providers gauge, as /metrics shows it.
func warmerReadyGauge(t *testing.T) float64 {
	t.Helper()
	rec := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	m := regexp.MustCompile(`(?m)^zg_gateway_warmer_ready_providers (\S+)$`).FindStringSubmatch(rec.Body.String())
	if m == nil {
		t.Fatal("no warmer_ready_providers gauge in /metrics")
	}
	v, err := strconv.ParseFloat(m[1], 64)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// hookResolver is addrResolver calling hook before each lookup.
type hookResolver struct {
	addrResolver
	hook func(addr string)
}

func (h *hookResolver) ServiceInfo(ctx context.Context, addr string) (chain.ServiceInfo, error) {
	h.hook(addr)
	return h.addrResolver.ServiceInfo(ctx, addr)
}

// The extra warm lists, as the option builds them: empty values dropped,
// each list once, calls adding up.
func TestWithExtraWarmModels(t *testing.T) {
	r := New("http://router.invalid", WithExtraWarmModels("tool", "web-search", "", "web-search"),
		WithExtraWarmModels("tool", "file-parse"), WithExtraWarmModels("", "x"))
	want := []extraWarmList{{"tool", "web-search"}, {"tool", "file-parse"}}
	if !slices.Equal(r.extraWarm, want) {
		t.Errorf("extraWarm = %v, want %v", r.extraWarm, want)
	}
}

// signerRefreshes is the warmer's signer refresh counter, every result
// summed, as /metrics shows it.
func signerRefreshes(t *testing.T) float64 {
	t.Helper()
	rec := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	re := regexp.MustCompile(`(?m)^zg_gateway_warmer_signer_refreshes_total\{result="[^"]*"\} (\S+)$`)
	sum := 0.0
	for _, m := range re.FindAllStringSubmatch(rec.Body.String(), -1) {
		v, err := strconv.ParseFloat(m[1], 64)
		if err != nil {
			t.Fatal(err)
		}
		sum += v
	}
	return sum
}

// providerRefreshes is the warmer's per-provider refresh counter for result,
// as /metrics shows it.
func providerRefreshes(t *testing.T, result string) float64 {
	t.Helper()
	rec := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	re := regexp.MustCompile(`(?m)^zg_gateway_warmer_provider_refreshes_total\{result="` + result + `"\} (\S+)$`)
	m := re.FindStringSubmatch(rec.Body.String())
	if m == nil {
		return 0
	}
	v, err := strconv.ParseFloat(m[1], 64)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// A provider that is never sealed to is counted as a refresh that failed when a
// counted sweep reads it, the cleartext check's included, and in nothing when
// only an extra warm list names it.
func TestWarmProviderCountsOnlyCountedProviders(t *testing.T) {
	r := New("http://router.invalid")
	r.logger = discardLogger()
	for result, info := range map[string]chain.ServiceInfo{
		"endpoint_failed": {},
		"gpu_outside_tee": {URL: "http://provider.invalid", Verifiability: chain.VerifiabilitySPML},
	} {
		before := providerRefreshes(t, result)
		if r.warmProvider(context.Background(), "0xT", info, false) {
			t.Errorf("%s: prepared", result)
		}
		if got := providerRefreshes(t, result) - before; got != 0 {
			t.Errorf("%s: an extra list's provider counted +%v, want +0", result, got)
		}
		r.verifyCleartext(context.Background(), []*cleartextProvider{{address: "0xT", service: info}}, false)
		if got := providerRefreshes(t, result) - before; got != 1 {
			t.Errorf("%s: the cleartext check's provider counted +%v, want +1", result, got)
		}
	}
}

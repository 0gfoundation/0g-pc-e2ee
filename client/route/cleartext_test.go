package route

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/chain"
	"github.com/0gfoundation/0g-pc-e2ee/client/metrics"
	"github.com/0gfoundation/0g-pc-e2ee/client/registry"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/attest"
)

// ctResolver is the chain as the sweeps read it, changeable between sweeps: every service
// in it is at one URL.
type ctResolver struct {
	url, verifiability string
	err                error
	services           []string
	unacknowledged     bool
}

func (c *ctResolver) ServiceInfo(_ context.Context, a string) (chain.ServiceInfo, error) {
	if c.err != nil {
		return chain.ServiceInfo{}, c.err
	}
	if !slices.Contains(c.services, a) {
		return chain.ServiceInfo{}, errors.New("execution reverted")
	}
	return chain.ServiceInfo{URL: c.url, Verifiability: c.verifiability, Acknowledged: !c.unacknowledged}, nil
}

func (c *ctResolver) Services(ctx context.Context) ([]chain.Service, error) {
	var out []chain.Service
	for _, a := range c.services {
		info, err := c.ServiceInfo(ctx, a)
		if err != nil {
			return nil, err
		}
		out = append(out, chain.Service{Provider: a, ServiceInfo: info})
	}
	return out, c.err
}

// ctFixture is a Router with the cleartext check on over one provider's real quote.
type ctFixture struct {
	r    *Router
	gate *cleartextGate
	res  *ctResolver
	recs *fakeRecords
	now  time.Time
	logs bytes.Buffer
}

func newCT(t *testing.T, address, vector string, enforce bool, recs *fakeRecords, reg chain.SignerRegistry) *ctFixture {
	t.Helper()
	if reg == nil {
		raw, err := attest.DecodeQuoteResponse(rtVector(t, vector, nil))
		if err != nil {
			t.Fatal(err)
		}
		qb, err := attest.ParseTDXQuoteBody(raw)
		if err != nil {
			t.Fatal(err)
		}
		rd, err := attest.ParseReportData(qb.ReportData[:])
		if err != nil {
			t.Fatal(err)
		}
		reg = &stubRegistry{signer: rd.SignerAddr, ack: true}
	}
	f := &ctFixture{recs: recs, now: time.Now()}
	r, url := enRouterURL(t, address, vector, fleetStub(), recs, WithOnChainVerification(reg, true, discardLogger()))
	r.providerEnforce = enforce
	f.r, f.res = r, &ctResolver{url: url, verifiability: "TeeML", services: []string{address}}
	r.CleartextProviders(slog.New(slog.NewTextHandler(&f.logs, nil)))
	f.gate = r.cleartext
	f.gate.now = func() time.Time { return f.now }
	return f
}

// sweep is one round of both sweeps, in the order RunWarmer settles into.
func (f *ctFixture) sweep() {
	f.r.WarmOnce(context.Background(), f.res)
	f.r.sweepCleartext(context.Background(), f.res)
}

// dueRecords makes the next sweep ask the registry again. The judge is emptied, not
// replaced: the last sweep's observation may still be reading it.
func (f *ctFixture) dueRecords() {
	f.r.records.mu.Lock()
	defer f.r.records.mu.Unlock()
	clear(f.r.records.m)
}

func (f *ctFixture) want(t *testing.T, step, address string, want cleartextVerdict) {
	t.Helper()
	if got := f.gate.verdict(address); got != want {
		t.Errorf("%s: verdict = %s, want %s", step, got, want)
	}
	var blocked []string
	if want.refused() && f.r.providerEnforce {
		blocked = []string{strings.ToLower(address)}
	}
	if got := f.gate.Blocked(); !slices.Equal(got, blocked) {
		t.Errorf("%s: Blocked = %v, want %v", step, got, blocked)
	}
}

// The verdict on each kind of provider, and that only the refused ones are blocked. No
// request was sealed to any of them: a model nothing seals has no other source than the
// warmer.
func TestCleartext_Verdicts(t *testing.T) {
	const testnet, cn20 = "testnet-rehearsal-v0.5.4", "cn20-2026-10-16"
	for _, tc := range []struct {
		name, address, vector string
		recs                  *fakeRecords
		reg                   chain.SignerRegistry
		want                  cleartextVerdict
	}{
		{"registered", prTestnetProvider, testnet, admitted(prTestnetProvider), nil, cleartextPass},
		{"not registered", prTestnetProvider, testnet, admitted(), nil, cleartextNoRecord},
		{"record revoked", prTestnetProvider, testnet, newFakeRecords(map[string]registry.Verdict{prTestnetProvider: prRevoked}),
			nil, cleartextRefuted},
		{"registered, runs a build that is not a release", prCN20Provider, cn20, admitted(prCN20Provider), nil, cleartextRefuted},
		{"registered, chain names another signer", prTestnetProvider, testnet, admitted(prTestnetProvider),
			&stubRegistry{signer: ocOther, ack: true}, cleartextRefuted},
		{"registered, chain unreadable", prTestnetProvider, testnet, admitted(prTestnetProvider),
			&stubRegistry{err: errors.New("rpc down")}, cleartextUnverified},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, enforce := range []bool{true, false} {
				f := newCT(t, tc.address, tc.vector, enforce, tc.recs, tc.reg)
				f.want(t, "before any sweep", tc.address, cleartextUnknown)
				f.sweep()
				f.want(t, "swept", tc.address, tc.want)
				if got := strings.Contains(f.logs.String(), strings.ToLower(tc.address)); got != tc.want.refused() {
					t.Errorf("logged = %v, want %v:\n%s", got, tc.want.refused(), f.logs.String())
				}
			}
		})
	}
}

// What claims no TEE deployment is not judged by a record it cannot have: an SPML provider, a
// standard one, which may have no quote at all, and a supply line are served in the clear by
// design.
func TestCleartext_NotJudged(t *testing.T) {
	for _, v := range []string{"SPML", "standard"} {
		for _, hasQuote := range []bool{true, false} {
			f := newCT(t, prTestnetProvider, "testnet-rehearsal-v0.5.4", true, admitted(), nil)
			f.res.verifiability = v
			if !hasQuote {
				f.res.url = "http://127.0.0.1:0"
			}
			f.sweep()
			f.want(t, fmt.Sprintf("%s, has a quote: %v", v, hasQuote), prTestnetProvider, cleartextGPUOutsideTEE)
		}
	}

	const line = "0x000000003F00000000000000000000000000abcd"
	f := newCT(t, line, "testnet-rehearsal-v0.5.4", true, admitted(), nil)
	f.res.services = nil // the chain does not know it
	f.sweep()
	f.want(t, "supply line", line, cleartextSupplyLine)
}

// A provider that passed is not dropped for being unverifiable for a while, and is once
// that lasts; a verdict against it takes effect at once.
func TestCleartext_GraceIsForUnverifiedOnly(t *testing.T) {
	f := newCT(t, prTestnetProvider, "testnet-rehearsal-v0.5.4", true, admitted(prTestnetProvider), nil)
	f.sweep()
	f.want(t, "registered", prTestnetProvider, cleartextPass)

	good := f.res.url
	f.res.url = "http://127.0.0.1:0"
	f.r.identities = newIdentityStore(providerIdentityTTL, maxProviderIdentities) // the record lapsed
	f.sweep()
	f.want(t, "quote unreachable", prTestnetProvider, cleartextPass)
	f.now = f.now.Add(cleartextGrace)
	f.sweep()
	f.want(t, "still unreachable", prTestnetProvider, cleartextUnverified)

	f.res.url = good
	f.sweep()
	f.want(t, "back", prTestnetProvider, cleartextPass)
	f.recs.set(prTestnetProvider, prRevoked)
	f.dueRecords()
	f.sweep()
	f.want(t, "revoked", prTestnetProvider, cleartextRefuted)
}

// A provider is judged for as long as the chain has a service for it, so one that is
// refused cannot get out by losing its acknowledgement, and for a while longer: a node may
// answer from an old state.
func TestCleartext_LeavesWithItsService(t *testing.T) {
	f := newCT(t, prTestnetProvider, "testnet-rehearsal-v0.5.4", true, admitted(), nil)
	f.sweep()
	f.res.unacknowledged = true
	f.now = f.now.Add(cleartextGrace)
	f.sweep()
	f.want(t, "no longer acknowledged", prTestnetProvider, cleartextNoRecord)
	f.res.services = nil
	f.sweep()
	f.want(t, "not listed once", prTestnetProvider, cleartextNoRecord)
	f.now = f.now.Add(cleartextGrace)
	f.sweep()
	f.want(t, "gone", prTestnetProvider, cleartextUnknown)
}

// ctRegistry is a chain that names wrong as every provider's signer until it is acknowledged
// again, and right from then on.
type ctRegistry struct {
	wrong, right *stubRegistry
	again        atomic.Bool
}

func (c *ctRegistry) now() *stubRegistry {
	if c.again.Load() {
		return c.right
	}
	return c.wrong
}

func (c *ctRegistry) AcknowledgedSigner(ctx context.Context, a string) (chain.Signer, error) {
	return c.now().AcknowledgedSigner(ctx, a)
}

func (c *ctRegistry) RefreshSigner(ctx context.Context, a string) (chain.Signer, error) {
	return c.now().RefreshSigner(ctx, a)
}

// A provider refused for the time its broker's upgrade takes, until its new signer is
// acknowledged, is back soon after that and not at the next sweep.
func TestCleartext_RefusedIsBackBeforeTheNextSweep(t *testing.T) {
	f := newCT(t, prTestnetProvider, "testnet-rehearsal-v0.5.4", true, admitted(prTestnetProvider), nil)
	reg := &ctRegistry{wrong: &stubRegistry{signer: ocOther, ack: true}, right: f.r.registry.(*stubRegistry)}
	f.r.registry, f.gate.recheck = reg, 10*time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.r.runCleartext(ctx, time.Hour, f.res, nil)
	}()
	defer func() { cancel(); <-done }()
	until := func(want cleartextVerdict) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); f.gate.verdict(prTestnetProvider) != want; time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("verdict = %s, want %s", f.gate.verdict(prTestnetProvider), want)
			}
		}
	}
	until(cleartextRefuted)
	reg.again.Store(true)
	until(cleartextPass)
	if got := f.gate.Blocked(); len(got) != 0 {
		t.Errorf("Blocked = %v, want none", got)
	}
}

// Between sweeps only what enforce refuses is verified again, and not a provider the chain
// does not acknowledge now, which the router does not route to: it may be gone for good.
func TestCleartext_RechecksOnlyWhoIsRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		enforce, unacknowledged bool
		recs                    *fakeRecords
		want                    int32
	}{
		"refused":                         {true, false, admitted(), 1},
		"refused, no longer acknowledged": {true, true, admitted(), 0},
		"passing":                         {true, false, admitted(prTestnetProvider), 0},
		"not enforced":                    {false, false, admitted(), 0},
	} {
		t.Run(name, func(t *testing.T) {
			f := newCT(t, prTestnetProvider, "testnet-rehearsal-v0.5.4", tc.enforce, tc.recs, nil)
			f.sweep()
			reg := f.r.registry.(*stubRegistry)
			before := reg.refreshs
			f.res.unacknowledged = tc.unacknowledged
			f.r.recheckCleartext(context.Background(), f.res)
			if got := reg.refreshs - before; got != tc.want {
				t.Errorf("verified %d providers, want %d", got, tc.want)
			}
		})
	}
}

// Anybody can register a service. One the chain does not acknowledge is not routed to, so
// it takes no place among the 100 the router accepts in a block list.
func TestCleartext_NeverAcknowledged(t *testing.T) {
	f := newCT(t, prTestnetProvider, "testnet-rehearsal-v0.5.4", true, admitted(), nil)
	f.res.unacknowledged = true
	f.sweep()
	f.want(t, "unacknowledged", prTestnetProvider, cleartextUnknown)
}

// The registry is read in the background. A sweep's verdicts wait for the reads it
// started, so the list it logs does not call a provider unverified for want of an answer
// already on its way.
func TestCleartext_SweepWaitsForItsLookups(t *testing.T) {
	recs := admitted()
	recs.gate = make(chan struct{})
	f := newCT(t, prTestnetProvider, "testnet-rehearsal-v0.5.4", false, recs, nil)
	time.AfterFunc(100*time.Millisecond, func() { close(recs.gate) })
	f.sweep()
	if got := f.logs.String(); !strings.Contains(got, "=no_record") || strings.Contains(got, "=unverified") {
		t.Errorf("logged:\n%s\nwant no_record", got)
	}
}

// A provider refused on a verdict does not get its earlier pass back by going
// unverifiable, which it can do at will by not answering for its quote.
func TestCleartext_RefusalEndsTheGrace(t *testing.T) {
	for name, tc := range map[string]struct {
		against registry.Verdict
		want    cleartextVerdict
	}{"revoked": {prRevoked, cleartextRefuted}, "record gone": {prAbsent, cleartextNoRecord}} {
		t.Run(name, func(t *testing.T) {
			f := newCT(t, prTestnetProvider, "testnet-rehearsal-v0.5.4", true, admitted(prTestnetProvider), nil)
			f.sweep()
			f.want(t, "registered", prTestnetProvider, cleartextPass)
			f.recs.set(prTestnetProvider, tc.against)
			f.dueRecords()
			f.sweep()
			f.want(t, name, prTestnetProvider, tc.want)

			f.res.url = "http://127.0.0.1:0"
			f.r.identities = newIdentityStore(providerIdentityTTL, maxProviderIdentities)
			f.sweep()
			f.want(t, "then unreachable", prTestnetProvider, cleartextUnverified)
		})
	}
}

// A sweep that could not read the chain learned nothing about where a provider's GPU is. An
// SPML provider stays one, and one never read is not refused for it: it may be SPML.
func TestCleartext_SPMLAndAFailedRead(t *testing.T) {
	f := newCT(t, prTestnetProvider, "testnet-rehearsal-v0.5.4", true, admitted(), nil)
	f.res.verifiability, f.res.err = chain.VerifiabilitySPML, errors.New("rpc down")
	f.sweep()
	f.want(t, "never read", prTestnetProvider, cleartextUnknown)
	f.res.err = nil
	f.sweep()
	f.want(t, "read", prTestnetProvider, cleartextGPUOutsideTEE)
	f.res.err = errors.New("rpc down")
	f.now = f.now.Add(2 * cleartextGrace)
	f.sweep()
	f.want(t, "chain unreadable", prTestnetProvider, cleartextGPUOutsideTEE)
	f.res.err, f.res.verifiability = nil, "TeeML"
	f.sweep()
	f.want(t, "re-registered", prTestnetProvider, cleartextNoRecord)
}

// A provider the router's catalog leaves out is judged like any other: one that serves only
// a service type nothing seals, or one that left the catalog by changing the owned_by it
// reports, which the router still routes to. It does not count towards readiness.
func TestCleartext_JudgedOutsideTheCatalog(t *testing.T) {
	byType := map[string][]string{DefaultServiceType: {ocProvider}, "": {ocProvider, prTestnetProvider}}
	catalog := perServiceTypeCatalog(t, byType, nil)
	f := newCT(t, prTestnetProvider, "testnet-rehearsal-v0.5.4", true, admitted(), nil)
	f.r.providersURL = catalog.URL + "/v1/providers"
	f.sweep()
	f.want(t, "another service type", prTestnetProvider, cleartextNoRecord)
	byType[""] = []string{ocProvider}
	for range 3 {
		f.now = f.now.Add(cleartextGrace)
		f.sweep()
		f.want(t, "left the catalog", prTestnetProvider, cleartextNoRecord)
	}
	if got := f.r.WarmState().Total; got != 1 {
		t.Errorf("readiness counts %d providers, want the 1 it could seal to", got)
	}
}

// A provider this gateway never seals to is nothing the sealed sweep waits for: while its
// quote hangs, sweeps go on completing, so the quote cache stays warm and /readyz answers.
func TestCleartext_HungProviderDoesNotHoldTheSealedSweep(t *testing.T) {
	release := make(chan struct{})
	hung := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer hung.Close()
	defer close(release)
	const hanging = "0x1111111111111111111111111111111111111111"
	f := newCT(t, prTestnetProvider, "testnet-rehearsal-v0.5.4", false, admitted(prTestnetProvider), nil)
	f.r.providersURL = perServiceTypeCatalog(t, map[string][]string{
		DefaultServiceType: {prTestnetProvider}, "": {prTestnetProvider, hanging},
	}, nil).URL + "/v1/providers"

	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		f.r.RunWarmer(ctx, 20*time.Millisecond, hangingResolver{f.res, hanging, hung.URL})
	}()
	deadline := time.Now().Add(10 * time.Second)
	var first time.Time
	for sweeps := 0; sweeps < 3 && time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if at := f.r.WarmState().At; at.After(first) {
			first, sweeps = at, sweeps+1
		}
	}
	if got := f.r.WarmState(); got.Ready != 1 || got.Total != 1 {
		t.Errorf("ready %d of %d, want 1 of 1: the sealed sweep waited for a provider it does not seal to", got.Ready, got.Total)
	}
	cancel()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Error("RunWarmer did not stop")
	}
}

// hangingResolver is a ctResolver with one more service, at a URL that never answers.
type hangingResolver struct {
	*ctResolver
	address, at string
}

func (h hangingResolver) ServiceInfo(ctx context.Context, a string) (chain.ServiceInfo, error) {
	if a == h.address {
		return chain.ServiceInfo{URL: h.at, Verifiability: "TeeML", Acknowledged: true}, nil
	}
	return h.ctResolver.ServiceInfo(ctx, a)
}

func (h hangingResolver) Services(ctx context.Context) ([]chain.Service, error) {
	out, err := h.ctResolver.Services(ctx)
	info, _ := h.ServiceInfo(ctx, h.address)
	return append(out, chain.Service{Provider: h.address, ServiceInfo: info}), err
}

// The warmer verifies what the router's catalog lists for a sealed service type, and the
// cleartext sweep does not repeat it. What only this sweep verifies, it verifies each time.
func TestCleartext_ReusesTheWarmersVerification(t *testing.T) {
	for name, tc := range map[string]struct {
		inCatalog string
		want      int
	}{"sealed too": {prTestnetProvider, 0}, "only here": {ocProvider, 1}} {
		t.Run(name, func(t *testing.T) {
			f := newCT(t, prTestnetProvider, "testnet-rehearsal-v0.5.4", true, admitted(prTestnetProvider), nil)
			var quotes atomic.Int32
			up, err := url.Parse(f.res.url)
			if err != nil {
				t.Fatal(err)
			}
			proxy := httputil.NewSingleHostReverseProxy(up)
			front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				quotes.Add(1)
				proxy.ServeHTTP(w, r)
			}))
			defer front.Close()
			f.res.url = front.URL
			f.r.providersURL = perServiceTypeCatalog(t, map[string][]string{DefaultServiceType: {tc.inCatalog}}, nil).URL + "/v1/providers"
			for range 3 {
				f.r.WarmOnce(context.Background(), f.res)
				before := quotes.Load()
				f.r.sweepCleartext(context.Background(), f.res)
				if got := int(quotes.Load() - before); got != tc.want {
					t.Errorf("the cleartext sweep fetched %d quotes, want %d", got, tc.want)
				}
				f.want(t, "swept", prTestnetProvider, cleartextPass)
				f.now = f.now.Add(4 * time.Minute)
			}
		})
	}
}

// How many providers each verdict holds is exported per sweep, and goes back to 0: with
// enforce on, a refused provider serves nothing, so no request count shows it.
func TestCleartext_ExportsTheFleetByVerdict(t *testing.T) {
	f := newCT(t, prTestnetProvider, "testnet-rehearsal-v0.5.4", true, admitted(), nil)
	want := func(step string, noRecord, pass string) {
		t.Helper()
		rec := httptest.NewRecorder()
		metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		for verdict, n := range map[string]string{"no_record": noRecord, "pass": pass, "refuted": "0"} {
			line := `zg_gateway_cleartext_providers{verdict="` + verdict + `"} ` + n + "\n"
			if !strings.Contains(rec.Body.String(), line) {
				t.Errorf("%s: no %q", step, line)
			}
		}
	}
	f.sweep()
	want("not registered", "1", "0")
	f.recs.set(prTestnetProvider, prApproved) // registered since
	f.dueRecords()
	f.sweep()
	want("registered", "0", "1")
}

// An address of a supply line's form is a provider like any other once the chain has a
// service for it: such an address can be ground, so the form must not be a way out of the
// check. That holds while the chain is unreadable too, and one not acknowledged is no
// supply line either.
func TestCleartext_GroundAddressIsJudged(t *testing.T) {
	const ground = "0x00000000AB000000000000000000000000001234"
	f := newCT(t, prTestnetProvider, "testnet-rehearsal-v0.5.4", true, admitted(), nil)
	f.res.services = []string{ground}
	f.res.unacknowledged = true
	f.sweep()
	if got := f.gate.verdict(ground); got != cleartextUnknown {
		t.Errorf("not acknowledged: verdict = %s, want %s", got, cleartextUnknown)
	}
	refused := func(step string) {
		t.Helper()
		if got := f.gate.verdict(ground); !got.refused() {
			t.Errorf("%s: verdict = %s, want it refused", step, got)
		}
		if !slices.Contains(f.gate.Blocked(), strings.ToLower(ground)) {
			t.Errorf("%s: not blocked", step)
		}
	}
	f.res.unacknowledged = false
	f.sweep()
	refused("registered on chain")
	f.res.err = errors.New("rpc down")
	f.sweep()
	refused("chain unreadable")
}

// The router failing to serve its catalog, for however long, neither lets a refused
// provider back in nor fails one that passes.
func TestCleartext_CatalogUnreadable(t *testing.T) {
	for name, tc := range map[string]struct {
		recs *fakeRecords
		want cleartextVerdict
	}{"refused": {admitted(), cleartextNoRecord}, "passing": {admitted(prTestnetProvider), cleartextPass}} {
		t.Run(name, func(t *testing.T) {
			failing := map[string]int{}
			catalog := perServiceTypeCatalog(t, map[string][]string{
				DefaultServiceType: {prTestnetProvider}, "": {prTestnetProvider},
			}, failing)
			f := newCT(t, prTestnetProvider, "testnet-rehearsal-v0.5.4", true, tc.recs, nil)
			f.r.providersURL = catalog.URL + "/v1/providers"
			f.sweep()
			failing[DefaultServiceType], failing[""] = 503, 503
			for range 3 {
				f.now = f.now.Add(cleartextGrace)
				f.r.identities = newIdentityStore(providerIdentityTTL, maxProviderIdentities) // the records lapsed
				f.sweep()
				f.want(t, "catalog down", prTestnetProvider, tc.want)
			}
			if got := f.r.WarmState(); got.At.IsZero() || got.Total != 0 {
				t.Errorf("readiness = %+v, want the failed sweep's 0 of 0", got)
			}
		})
	}
}

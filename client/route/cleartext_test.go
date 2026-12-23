package route

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/chain"
	"github.com/0gfoundation/0g-pc-e2ee/client/metrics"
	"github.com/0gfoundation/0g-pc-e2ee/client/registry"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/attest"
)

// ctResolver is the chain as a sweep reads it, changeable between sweeps.
type ctResolver struct {
	url, verifiability string
	err                error
}

func (c *ctResolver) ServiceInfo(context.Context, string) (chain.ServiceInfo, error) {
	return chain.ServiceInfo{URL: c.url, Verifiability: c.verifiability}, c.err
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
	f.r, f.res = r, &ctResolver{url: url, verifiability: "TeeML"}
	r.CleartextProviders(slog.New(slog.NewTextHandler(&f.logs, nil)))
	f.gate = r.cleartext
	f.gate.now = func() time.Time { return f.now }
	return f
}

func (f *ctFixture) sweep() { f.r.WarmOnce(context.Background(), f.res) }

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

// What claims no TEE deployment is not judged by a record it cannot have: an SPML
// provider and a supply line are served in the clear by design.
func TestCleartext_NotJudged(t *testing.T) {
	f := newCT(t, prTestnetProvider, "testnet-rehearsal-v0.5.4", true, admitted(), nil)
	f.res.verifiability = chain.VerifiabilitySPML
	f.sweep()
	f.want(t, "SPML", prTestnetProvider, cleartextGPUOutsideTEE)

	const line = "0x000000003F00000000000000000000000000abcd"
	f = newCT(t, line, "testnet-rehearsal-v0.5.4", true, admitted(), nil)
	f.res.err = errors.New("execution reverted") // the chain does not know it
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

// A sweep goes on without a service type the router failed to list. A provider refused
// before stays refused through that, and is forgotten once it is gone for good.
func TestCleartext_MissingFromOneListing(t *testing.T) {
	f := newCT(t, prTestnetProvider, "testnet-rehearsal-v0.5.4", true, admitted(), nil)
	f.sweep()
	f.gate.swept(context.Background(), nil, nil)
	f.want(t, "not listed once", prTestnetProvider, cleartextNoRecord)
	f.now = f.now.Add(cleartextGrace)
	f.gate.swept(context.Background(), nil, nil)
	f.want(t, "gone", prTestnetProvider, cleartextUnknown)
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

// A sweep that could not read the chain for a provider learned nothing about where its
// GPU is, so an SPML provider stays one.
func TestCleartext_SPMLOutlivesAFailedRead(t *testing.T) {
	f := newCT(t, prTestnetProvider, "testnet-rehearsal-v0.5.4", true, admitted(), nil)
	f.res.verifiability = chain.VerifiabilitySPML
	f.sweep()
	f.res.err = errors.New("rpc down")
	f.sweep()
	f.want(t, "chain unreadable", prTestnetProvider, cleartextGPUOutsideTEE)
	f.res.err, f.res.verifiability = nil, "TeeML"
	f.sweep()
	f.want(t, "re-registered", prTestnetProvider, cleartextNoRecord)
}

// A provider that serves only a service type this gateway has no sealed surface for is
// judged too, and does not count towards readiness, which is about sealing.
func TestCleartext_CoversUnsealedServiceTypes(t *testing.T) {
	const line = "0x000000003F00000000000000000000000000abcd"
	catalog := perServiceTypeCatalog(t, map[string][]string{
		DefaultServiceType: {ocProvider},
		"":                 {ocProvider, prTestnetProvider, line},
	}, nil)
	f := newCT(t, prTestnetProvider, "testnet-rehearsal-v0.5.4", true, admitted(), nil)
	f.r.providersURL = catalog.URL + "/v1/providers"
	f.sweep()
	if got := f.gate.verdict(prTestnetProvider); got != cleartextNoRecord {
		t.Errorf("verdict = %s, want %s", got, cleartextNoRecord)
	}
	if got := f.r.WarmState().Total; got != 1 {
		t.Errorf("readiness counts %d providers, want the 1 it could seal to", got)
	}

	// Nor is it listed when nothing asks.
	f.r.cleartext = nil
	if got := f.r.unsealedProviderAddrs(context.Background(), nil); got != nil {
		t.Errorf("listed %v without the check", got)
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
// check. That holds for a service type nothing seals, and while the chain is unreadable.
func TestCleartext_GroundAddressIsJudged(t *testing.T) {
	const ground = "0x00000000AB000000000000000000000000001234"
	catalog := perServiceTypeCatalog(t, map[string][]string{
		DefaultServiceType: {ocProvider},
		"":                 {ocProvider, ground},
	}, nil)
	f := newCT(t, prTestnetProvider, "testnet-rehearsal-v0.5.4", true, admitted(), nil)
	f.r.providersURL = catalog.URL + "/v1/providers"
	f.sweep()
	refused := func(step string) {
		t.Helper()
		if got := f.gate.verdict(ground); !got.refused() {
			t.Errorf("%s: verdict = %s, want it refused", step, got)
		}
		if !slices.Contains(f.gate.Blocked(), strings.ToLower(ground)) {
			t.Errorf("%s: not blocked", step)
		}
	}
	refused("registered on chain")
	f.res.err = errors.New("rpc down")
	f.sweep()
	refused("chain unreadable")
}

// The router failing to list its whole catalog, for however long, neither lets a refused
// provider back in nor fails one that passes.
func TestCleartext_CatalogUnreadable(t *testing.T) {
	for name, tc := range map[string]struct {
		recs *fakeRecords
		want cleartextVerdict
	}{"refused": {admitted(), cleartextNoRecord}, "passing": {admitted(prTestnetProvider), cleartextPass}} {
		t.Run(name, func(t *testing.T) {
			failing := map[string]int{}
			catalog := perServiceTypeCatalog(t, map[string][]string{
				DefaultServiceType: {ocProvider},
				"":                 {ocProvider, prTestnetProvider},
			}, failing)
			f := newCT(t, prTestnetProvider, "testnet-rehearsal-v0.5.4", true, tc.recs, nil)
			f.r.providersURL = catalog.URL + "/v1/providers"
			f.sweep()
			failing[""] = 503
			for range 3 {
				f.now = f.now.Add(cleartextGrace)
				f.r.identities = newIdentityStore(providerIdentityTTL, maxProviderIdentities) // the records lapsed
				f.sweep()
				if got := f.gate.verdict(prTestnetProvider); got != tc.want {
					t.Fatalf("verdict = %s, want %s", got, tc.want)
				}
			}
			if got := f.r.WarmState().Total; got != 1 {
				t.Errorf("readiness counts %d providers, want the 1 it could seal to", got)
			}
		})
	}
}

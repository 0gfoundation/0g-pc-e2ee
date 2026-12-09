package route

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/evidence"
	"github.com/0gfoundation/0g-pc-e2ee/client/registry"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/attest"
)

// enRouter serves a real /v1/quote reply at address and returns a Router judging it
// against recs (no registry when nil), with provider enforce on unless an option turns it
// off.
func enRouter(t *testing.T, address, vector string, rels evidence.ReleaseVerifier, recs ProviderRecordChecker,
	extra ...Option) *Router {
	t.Helper()
	r, _ := enRouterURL(t, address, vector, rels, recs, extra...)
	return r
}

// enRouterURL is enRouter, also returning the provider's URL.
func enRouterURL(t *testing.T, address, vector string, rels evidence.ReleaseVerifier, recs ProviderRecordChecker,
	extra ...Option) (*Router, string) {
	t.Helper()
	opts := []Option{WithProviderEnforce(true)}
	if recs != nil {
		opts = append(opts, WithProviderRecords(recs, discardLogger()))
	}
	r, srv := rtRouterAt(t, address, rtVector(t, vector, nil), rels, append(opts, extra...)...)
	return r, srv.URL
}

// admitted is a registry with a record in force for each of addresses.
func admitted(addresses ...string) *fakeRecords {
	m := map[string]registry.Verdict{}
	for _, a := range addresses {
		m[a] = prApproved
	}
	return newFakeRecords(m)
}

// The gate on the live vectors: testnet's rehearsal CVM runs v0.5.4 under a record in
// force, so it is sealed to; cn-20 swapped in a build that is not a release, whatever its
// record says; a provider with no record is refused though its build is a release —
// no_baseline is not a pass — as is one whose record was revoked; cn-1, which never
// swapped (runtime not_checked), passes on its record alone; and with no registry at all
// nothing passes.
func TestProviderEnforce_Gate(t *testing.T) {
	const cn1 = "0x000000bb000000000000000000000000000000bb"
	revoked := newFakeRecords(map[string]registry.Verdict{prTestnetProvider: prRevoked})
	for _, tc := range []struct {
		name, address, vector string
		recs                  ProviderRecordChecker
		refused               []string // the checks named in the refusal
	}{
		{"testnet on its record", prTestnetProvider, "testnet-rehearsal-v0.5.4", admitted(prTestnetProvider), nil},
		{"cn-20 admitted", prCN20Provider, "cn20-2026-10-16", admitted(prCN20Provider),
			[]string{"runtime_release no_match"}},
		{"cn-20 not admitted", prCN20Provider, "cn20-2026-10-16", admitted(), []string{"runtime_release no_match",
			"provider_record no_baseline"}},
		{"testnet build, no record", prTestnetProvider, "testnet-rehearsal-v0.5.4", admitted(),
			[]string{"provider_record no_baseline"}},
		{"testnet build, record revoked", prTestnetProvider, "testnet-rehearsal-v0.5.4", revoked,
			[]string{"provider_record no_match"}},
		{"cn-1, never swapped, admitted", cn1, "cn1-2026-10-16", admitted(cn1), nil},
		{"cn-1, never swapped, no record", cn1, "cn1-2026-10-16", admitted(),
			[]string{"provider_record no_baseline"}},
		{"no registry", prTestnetProvider, "testnet-rehearsal-v0.5.4", nil, []string{"provider_record not_checked"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := enRouter(t, tc.address, tc.vector, fleetStub(), tc.recs)
			err := rtServe(r)
			if len(tc.refused) == 0 {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("sealed to a provider that does not pass")
			}
			for _, want := range tc.refused {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("refusal %q does not name %q", err, want)
				}
			}
			for _, check := range []string{"runtime_release", "provider_record"} {
				named := false
				for _, want := range tc.refused {
					named = named || strings.HasPrefix(want, check)
				}
				if !named && strings.Contains(err.Error(), check) {
					t.Errorf("refusal %q names %s, which passed", err, check)
				}
			}
			// Refused, and still reported with the verdicts that refused it.
			if _, ok := r.ProviderIdentity(tc.address); !ok {
				t.Error("a refused provider left no record")
			}
		})
	}
}

// Off by default: the same provider enforce refuses is sealed to.
func TestProviderEnforce_OffSealsAnyway(t *testing.T) {
	r := enRouter(t, prCN20Provider, "cn20-2026-10-16", fleetStub(), admitted(), WithProviderEnforce(false))
	if err := rtServe(r); err != nil {
		t.Fatalf("refused with enforce off: %v", err)
	}
}

// A build seen for the first time is waited for, not refused for being new; a verdict
// that does not come within the bound is a check that did not run, and refuses — and
// the check carries on, so the next request finds it.
func TestProviderEnforce_WaitsForTheReleaseVerdict(t *testing.T) {
	rels := fleetStub()
	rels.gate = make(chan struct{})
	r := enRouter(t, prTestnetProvider, "testnet-rehearsal-v0.5.4", rels, admitted(prTestnetProvider))
	go func() { time.Sleep(100 * time.Millisecond); close(rels.gate) }()
	if err := rtServe(r); err != nil {
		t.Fatalf("a new build that answered within the bound was refused: %v", err)
	}

	rels = fleetStub()
	rels.gate = make(chan struct{})
	r = enRouter(t, prTestnetProvider, "testnet-rehearsal-v0.5.4", rels, admitted(prTestnetProvider),
		func(r *Router) { r.providerEnforceWaitTO = 50 * time.Millisecond })
	err := rtServe(r)
	if err == nil || !strings.Contains(err.Error(), "unavailable") {
		t.Fatalf("a verdict that never came: %v", err)
	}
	close(rels.gate)
	deadline := time.Now().Add(5 * time.Second)
	for {
		if err = rtServe(r); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("still refused after the verdict landed: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Without a release verifier nothing can pass, and nothing does.
func TestProviderEnforce_NoReleaseVerifierRefusesEverything(t *testing.T) {
	r := enRouter(t, prTestnetProvider, "testnet-rehearsal-v0.5.4", nil, admitted(prTestnetProvider))
	err := rtServe(r)
	if err == nil || !strings.Contains(err.Error(), "runtime_release not_checked") {
		t.Fatalf("got %v", err)
	}
}

// A provider a request would refuse is not ready: the warmer counts it out, as it does
// one the on-chain registry does not vouch for under that enforce.
func TestProviderEnforce_WarmerReadiness(t *testing.T) {
	for _, tc := range []struct {
		name, address, vector string
		ready                 int
	}{
		{"passes", prTestnetProvider, "testnet-rehearsal-v0.5.4", 1},
		{"refused", prCN20Provider, "cn20-2026-10-16", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := attest.DecodeQuoteResponse(rtVector(t, tc.vector, nil))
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
			r, url := enRouterURL(t, tc.address, tc.vector, fleetStub(), admitted(tc.address),
				WithOnChainVerification(&stubRegistry{signer: rd.SignerAddr, ack: true}, true, discardLogger()))
			r.WarmOnce(context.Background(), fakeResolver{url: url})
			if got := r.WarmState(); got.Total != 1 || got.Ready != tc.ready {
				t.Fatalf("ready %d of %d, want %d of 1", got.Ready, got.Total, tc.ready)
			}
		})
	}
}

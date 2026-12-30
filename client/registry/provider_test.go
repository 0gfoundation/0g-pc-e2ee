package registry

import (
	"encoding/hex"
	"testing"
)

// NewProviders reads the environment's chain from the embedded deployments and defaults
// the endpoint to that chain's public one.
func TestNewProviders(t *testing.T) {
	p, err := NewProviders("staging", "")
	if err != nil {
		t.Fatal(err)
	}
	if p.ChainID != ChainTestnet || p.URL != DefaultRPC[ChainTestnet] {
		t.Errorf("staging: chain %d at %s", p.ChainID, p.URL)
	}
	if p, err := NewProviders("staging", "http://node:8545"); err != nil || p.URL != "http://node:8545" {
		t.Errorf("an endpoint given: %v %v", p, err)
	}
	if _, err := NewProviders("galileo", ""); err == nil {
		t.Error("an environment with no deployments entry was accepted")
	}
}

// A registry that cannot be read is Unknown — not Rejected, which would be a finding
// against the provider — and is labelled with the environment asked.
func TestCheckProviderUnreachable(t *testing.T) {
	p, err := NewProviders("staging", "http://127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	v := p.CheckProvider(t.Context(), digest32("a1"), [20]byte{1})
	if v.Outcome != Unknown || v.Env != "staging" || v.ChainID != ChainTestnet {
		t.Fatalf("got %s in %s/%d: %s", v.Outcome, v.Env, v.ChainID, v.Detail)
	}
	want := RecordID(KindProviderCompose, PlatformDstack, digest32("a1"), ProviderScope([20]byte{1}))
	if v.RecordID != want {
		t.Errorf("record id %x, want %x", v.RecordID, want)
	}
}

// Deployed follows deployments.json: staging has a registry, mainnet does not yet, and
// that is what decides whether the registry or the built-in allowlist judges a provider's
// OS image.
func TestProvidersDeployed(t *testing.T) {
	for env, want := range map[string]bool{EnvStaging: true, EnvMainnet: false} {
		p, err := NewProviders(env, "http://127.0.0.1:1")
		if err != nil {
			t.Fatal(err)
		}
		if got := p.Deployed(); got != want {
			t.Errorf("%s: Deployed() = %v, want %v", env, got, want)
		}
	}
}

func TestTeeTLSComposeUsesEmptyScope(t *testing.T) {
	p, err := NewProviders("staging", "http://127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	hash := digest32("a1")
	v := p.CheckTeeTLSCompose(t.Context(), hash)
	// Independent cast abi-encode / keccak vector for kind 4, dstack,
	// digest 0xa1 (left padded), and keccak256(empty bytes).
	const want = "03d4dbedd0aaadf95578a64873012e1ea881e63bc17c0aada8b210b666541383"
	if v.Outcome != Unknown || hex.EncodeToString(v.RecordID[:]) != want {
		t.Fatalf("unexpected TeeTLS lookup: %+v", v)
	}
}

func TestToolComposeUsesItsKindAndEmptyScope(t *testing.T) {
	p, err := NewProviders("staging", "http://127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	v := p.CheckToolCompose(t.Context(), digest32("a1"))
	// Computed apart from this package, as TestTeeTLSComposeUsesEmptyScope's, for kind 5.
	const want = "dab3997a92a13245a957f7934d988a74fc29dbdcdec31ba82508a262169dafa8"
	if v.Outcome != Unknown || hex.EncodeToString(v.RecordID[:]) != want {
		t.Fatalf("unexpected tool lookup: %+v", v)
	}
}

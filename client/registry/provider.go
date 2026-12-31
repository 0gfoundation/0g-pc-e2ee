package registry

import (
	"context"
	"fmt"
	"time"
)

// DefaultRPC is the public JSON-RPC endpoint of each registry chain.
var DefaultRPC = map[uint64]string{
	ChainMainnet: "https://evmrpc.0g.ai",
	ChainTestnet: "https://evmrpc-testnet.0g.ai",
}

// Providers answers, for a long-running process, whether one environment's registry
// approves a provider's compose now: the PROVIDER_COMPOSE record for (compose hash,
// provider address) is in force at the chain's latest finalized block. That is §8's rule
// for a certificate issued now, so a record that is retired, revoked, compromised or still
// in its timelock does not approve.
type Providers struct {
	Env     string
	ChainID uint64
	URL     string
}

// NewProviders returns env's provider check, read through url (empty: the chain's public
// endpoint).
func NewProviders(env, url string) (*Providers, error) {
	e, err := Deployments(env)
	if err != nil {
		return nil, err
	}
	if url == "" {
		url = DefaultRPC[e.ChainID]
	}
	if url == "" {
		return nil, fmt.Errorf("no JSON-RPC endpoint for chain %d", e.ChainID)
	}
	return &Providers{Env: env, ChainID: e.ChainID, URL: url}, nil
}

// Deployed reports whether the environment has a registry deployed. Where it has, the
// registry decides which OS images a provider may boot (PROVIDER_OS_IMAGE); where it has
// not, every answer is NotCovered and the allowlist built into the binary stands in.
func (p *Providers) Deployed() bool {
	e, err := Deployments(p.Env)
	return err == nil && len(e.Deployments) > 0
}

// CheckProvider reads the record for composeHash run by provider. Each call reads the
// chain afresh, at its latest finalized block: a Registry keeps the block it read first,
// which is right for one verification run and wrong for a process that runs for weeks.
func (p *Providers) CheckProvider(ctx context.Context, composeHash [32]byte, provider [20]byte) Verdict {
	g, err := New(p.Env, p.URL)
	if err != nil {
		return Verdict{Outcome: Unknown, Detail: err.Error(), Env: p.Env, ChainID: p.ChainID}
	}
	return g.Check(ctx, KindProviderCompose, composeHash, ProviderScope(provider), time.Now())
}

// CheckTeeTLSCompose checks the reviewed forwarder, independent of the
// Router's synthetic address. Empty scope is not an encoded zero address.
func (p *Providers) CheckTeeTLSCompose(ctx context.Context, composeHash [32]byte) Verdict {
	g, err := New(p.Env, p.URL)
	if err != nil {
		return Verdict{Outcome: Unknown, Detail: err.Error(), Env: p.Env, ChainID: p.ChainID}
	}
	return g.Check(ctx, KindProviderTeeTLSCompose, composeHash, nil, time.Now())
}

// CheckToolCompose checks a tool machine's compose (PROVIDER_TOOL_COMPOSE), whose
// scope is empty as CheckTeeTLSCompose's is. A record approves the code: it does not
// show that 0G operates the machine.
func (p *Providers) CheckToolCompose(ctx context.Context, composeHash [32]byte) Verdict {
	g, err := New(p.Env, p.URL)
	if err != nil {
		return Verdict{Outcome: Unknown, Detail: err.Error(), Env: p.Env, ChainID: p.ChainID}
	}
	return g.Check(ctx, KindProviderToolCompose, composeHash, nil, time.Now())
}

// CheckProviderOS reads the PROVIDER_OS_IMAGE record for an OS image digest
// (SHA-256(MRTD ‖ RTMR1 ‖ RTMR2), evidence.OSImageDigest): whether a provider may boot it.
// The record has an empty scope, so the answer is the same for every provider on that
// image. Read afresh at the latest finalized block, as CheckProvider is.
func (p *Providers) CheckProviderOS(ctx context.Context, digest [32]byte) Verdict {
	g, err := New(p.Env, p.URL)
	if err != nil {
		return Verdict{Outcome: Unknown, Detail: err.Error(), Env: p.Env, ChainID: p.ChainID}
	}
	return g.Check(ctx, KindProviderOSImage, digest, nil, time.Now())
}

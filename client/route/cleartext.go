package route

// cleartext.go applies the provider checks to requests this gateway does NOT seal.
//
// WHY. A model outside -seal-models goes to the router as it is, and the router alone
// picks the provider. Every check in this package sits on the sealed path, so a provider
// with no registry record, or a revoked one, was kept out of sealed traffic and still
// served everything else. The warmer already verifies every provider in the catalog, for
// sealed models or not, so the verdicts exist; this file is what asks about them.
//
// WHAT IT CAN AND CANNOT DO. The gateway names the providers that do not pass to the
// router (X-0G-Provider-Block), which keeps the choice, the pricing and the fallback the
// router's. That is a rule for an honest router, not a proof against a dishonest one: it
// could ignore the header, but it already reads these prompts. What ran is counted from
// X-Provider, equally the router's word. Only sealing proves who answered.
//
// WHO IS JUDGED. The providers of the last sweep's catalog, of every service type, that
// claim a TEE deployment.
// Two kinds claim none, so they have nothing a record could admit and are never named:
//   - a supply line, an API the router's operator runs: an address of its form
//     (isSupplyLine) that the chain has no service for. The form alone would let a
//     provider out of the check, as anybody can grind such an address and register it;
//   - an SPML provider (chain.GPUOutsideTEE), whose GPU is outside the TEE. Being
//     unsealable is its published property, not a failed check.
// A provider the catalog gained since the last sweep is not known yet and is not named
// until the next one. Neither is any before the first sweep completes: refusing every
// unsealed request until then would take the supply lines down with each restart. A
// blue/green cutover waits for that sweep (/readyz); a restart in place does not.

import (
	"context"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/chain"
	"github.com/0gfoundation/0g-pc-e2ee/client/metrics"
)

// CleartextProviders is what the gateway's cleartext proxy asks about providers.
type CleartextProviders interface {
	// Blocked lists the providers a cleartext request must not be routed to, sorted.
	// It is empty without WithProviderEnforce.
	Blocked() []string
	// Served counts a cleartext response by the verdict on the provider the router
	// says answered it.
	Served(address string)
}

// cleartextGrace is how long a provider that passed goes on passing while it cannot be
// verified: its quote endpoint is restarting, or Intel's collateral service, the chain or
// the registry cannot be read. The sealed path retries such a provider on the next
// request; here a verdict stands until the next sweep, so without this one missed sweep
// would drop a healthy provider for minutes. A verdict AGAINST the provider has no grace.
const cleartextGrace = 15 * time.Minute

// cleartextVerdict is the conclusion on one provider, and the metric label it counts
// under.
type cleartextVerdict string

const (
	cleartextPass cleartextVerdict = "pass"
	// cleartextNoRecord: verified, and the registry has no record for what it booted.
	cleartextNoRecord cleartextVerdict = "no_record"
	// cleartextRefuted: a check ran and went against it — the on-chain signer, a record
	// not in force, or a broker build that is not an accepted release.
	cleartextRefuted cleartextVerdict = "refuted"
	// cleartextUnverified: no quote of it verified, or a check could not run, for longer
	// than cleartextGrace.
	cleartextUnverified cleartextVerdict = "unverified"

	// Not judged: see the file comment.
	cleartextSupplyLine    cleartextVerdict = "supply_line"
	cleartextGPUOutsideTEE cleartextVerdict = "gpu_outside_tee"
	cleartextUnknown       cleartextVerdict = "unknown"
)

// refused reports whether v keeps a provider from cleartext requests under enforce.
func (v cleartextVerdict) refused() bool {
	return v == cleartextNoRecord || v == cleartextRefuted || v == cleartextUnverified
}

// cleartextGate is CleartextProviders over a Router's records.
type cleartextGate struct {
	router *Router
	logger *slog.Logger
	now    func() time.Time

	mu sync.Mutex
	// fleet is the last completed sweep's catalog, without the supply lines, by
	// chain.ProviderKey, plus what recent sweeps listed (cleartextGrace): a sweep goes on
	// without a service type the router failed to list, and a provider must not stop
	// being refused for that.
	fleet map[string]*cleartextProvider
	// logged is the last list of refused providers logged, so it is logged on change.
	logged string
}

type cleartextProvider struct {
	address       string
	gpuOutsideTEE bool
	passedAt      time.Time
	listedAt      time.Time
}

// CleartextProviders turns on the check for cleartext requests and returns it. It judges
// from what the warmer records, so it is meaningful only on a Router whose warmer runs,
// with quote and on-chain verification and provider records. Call it before the warmer
// starts. Without WithProviderEnforce it only counts and logs.
func (r *Router) CleartextProviders(logger *slog.Logger) CleartextProviders {
	if logger == nil {
		logger = slog.Default()
	}
	r.cleartext = &cleartextGate{router: r, logger: logger, now: time.Now}
	return r.cleartext
}

// known lists the providers the check judges.
func (g *cleartextGate) known() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Sorted(maps.Keys(g.fleet))
}

// swept takes the catalog a completed sweep walked, and whether each provider runs its GPU
// outside a TEE, for those the chain has a service for and was read. nil is a Router
// without the check.
func (g *cleartextGate) swept(ctx context.Context, addrs []string, gpuOutsideTEE map[string]bool) {
	if g == nil {
		return
	}
	// The registry and release lookups the sweep started run in the background. Give them
	// one bounded wait together, or the last providers swept read as unverified. Before
	// taking the lock: requests ask for verdicts meanwhile.
	wctx, cancel := context.WithTimeout(ctx, g.router.enforceWait())
	for _, a := range addrs {
		if id, ok := g.router.identities.get(a); ok {
			g.router.providerPasses(wctx, a, quoteFacts{runtime: id.runtime, record: id.record})
		}
	}
	cancel()

	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	fleet := make(map[string]*cleartextProvider, len(addrs))
	for key, p := range g.fleet {
		if now.Sub(p.listedAt) < cleartextGrace {
			fleet[key] = p
		}
	}
	for _, a := range addrs {
		key := chain.ProviderKey(a)
		outside, read := gpuOutsideTEE[key]
		was, ok := g.fleet[key]
		if isSupplyLine(key) && !read && !ok {
			continue
		}
		p := &cleartextProvider{address: key, gpuOutsideTEE: outside, listedAt: now}
		if ok {
			p.passedAt = was.passedAt
			if !read {
				p.gpuOutsideTEE = was.gpuOutsideTEE
			}
		}
		fleet[key] = p
	}
	g.fleet = fleet

	refused := make([]string, 0, len(fleet))
	counts := map[cleartextVerdict]int{}
	for _, p := range fleet {
		v := g.judge(p)
		counts[v]++
		if v.refused() {
			refused = append(refused, p.address+"="+string(v))
		}
	}
	// Every verdict, so that one no provider has any more goes back to 0.
	for _, v := range []cleartextVerdict{cleartextPass, cleartextNoRecord, cleartextRefuted, cleartextUnverified, cleartextGPUOutsideTEE} {
		metrics.CleartextFleet(string(v), counts[v])
	}
	slices.Sort(refused)
	if list := strings.Join(refused, " "); list != g.logged {
		g.logged = list
		g.logger.Warn("providers that do not pass the provider checks for cleartext requests changed",
			"enforce", g.router.providerEnforce, "count", len(refused), "providers", list)
	}
}

// judge is the verdict on p now, from the record of its last verification. Called with
// g.mu held.
func (g *cleartextGate) judge(p *cleartextProvider) cleartextVerdict {
	if p.gpuOutsideTEE {
		return cleartextGPUOutsideTEE
	}
	// The registry and release verdicts in it are judged as it is read, so a record
	// revoked or added since the sweep counts now.
	id, ok := g.router.ProviderIdentity(p.address)
	if ok {
		switch {
		case id.OnChainSigner == VerdictNoMatch, id.ProviderRecord == VerdictNoMatch, id.RuntimeRelease == VerdictNoMatch:
			p.passedAt = time.Time{} // or going unverifiable next would restore the pass
			return cleartextRefuted
		case id.ProviderRecord == VerdictNoBaseline:
			p.passedAt = time.Time{}
			return cleartextNoRecord
		case id.OnChainSigner == VerdictPass && id.ProviderRecord == VerdictPass && g.router.runtimePasses(id.RuntimeRelease):
			p.passedAt = g.now()
			return cleartextPass
		}
	}
	if !p.passedAt.IsZero() && g.now().Sub(p.passedAt) < cleartextGrace {
		return cleartextPass
	}
	return cleartextUnverified
}

func (g *cleartextGate) Blocked() []string {
	if !g.router.providerEnforce {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []string
	for _, p := range g.fleet {
		if g.judge(p).refused() {
			out = append(out, p.address)
		}
	}
	slices.Sort(out)
	return out
}

func (g *cleartextGate) Served(address string) {
	metrics.CleartextProvider(string(g.verdict(address)))
}

func (g *cleartextGate) verdict(address string) cleartextVerdict {
	key := chain.ProviderKey(address)
	g.mu.Lock()
	defer g.mu.Unlock()
	if p, ok := g.fleet[key]; ok {
		return g.judge(p)
	}
	if isSupplyLine(key) {
		return cleartextSupplyLine
	}
	return cleartextUnknown
}

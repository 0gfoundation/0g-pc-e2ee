package route

// cleartext.go applies the provider checks to requests this gateway does NOT seal.
//
// WHY. A model outside -seal-models goes to the router as it is, and the router alone
// picks the provider. Every check in this package sits on the sealed path, so a provider
// with no registry record, or a revoked one, was kept out of sealed traffic and still
// served everything else. The warmer's verification works for any provider, sealed to or
// not, so this file runs it for all of them and asks what came of it.
//
// WHAT IT CAN AND CANNOT DO. The gateway names the providers that do not pass to the
// router (X-0G-Provider-Block), which keeps the choice, the pricing and the fallback the
// router's. That is a rule for an honest router, not a proof against a dishonest one: it
// could ignore the header, but it already reads these prompts. What ran is counted from
// X-Provider, equally the router's word. Only sealing proves who answered.
//
// WHO IS JUDGED. The providers the chain acknowledges, of every service type, that claim a
// TEE deployment. The chain and not the router's catalog: the catalog leaves out providers
// the router does route to (it lists only those whose self-reported owned_by is ours), so a
// refused provider could have edited itself out of it. One the chain never acknowledged is
// left out, because the router does not route to it and anybody can register one; one that
// was acknowledged stays judged until its service is gone.
//
// Two kinds claim no TEE deployment, so they have nothing a record could admit and are
// never named:
//   - a supply line, an API the router's operator runs: an address of its form
//     (isSupplyLine) that the chain has no service for. The form alone would let a
//     provider out of the check, as anybody can grind such an address and register it;
//   - one the chain says computes outside a TEE (chain.GPUOutsideTEE): SPML, or a
//     standard provider, which only forwards. Being unsealable is its published property,
//     not a failed check. Nor is saying so a way out: the contract takes back the
//     acknowledgement of a service whose verifiability changes, and the router drops it
//     until the owner gives it again.
//
// A provider is judged from the first sweep that read its service from the chain and tried
// to verify it. Until then it is not named: a chain that cannot be read says nothing about
// a provider, not even whether its GPU is in a TEE. So after a restart nothing is refused
// until the first sweep completes, which is well before the warmer's own (/readyz) unless a
// provider hangs, and a newly acknowledged provider is not until the next one.
//
// ITS OWN SWEEP. runCleartext runs beside the warmer rather than in it. Its providers
// include ones this gateway never seals to, and one of those not answering must not delay
// the sealed sweep, its quote cache or /readyz. Neither does it depend on the router's
// catalog, so an outage of that does not let the records of healthy providers lapse.
//
// Between sweeps, under enforce, it verifies again the providers being refused, every
// cleartextRecheck. A broker upgrade is refused while it lasts: a new enclave has a signer the
// chain does not name until the owner acknowledges it. Once that is done the provider is fine,
// and the router routes to it again within a minute, so it must not stay refused until the next
// sweep, minutes away. The sealed path reads the chain again on the spot instead
// (groundSignerOnChain).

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
	// Without WithProviderEnforce it has the tool lines only (WithToolLines), which
	// serve no inference request whatever the checks say.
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
//
// It is also how long a provider missing from the chain's list is kept, against a node that
// answers from an old state.
const cleartextGrace = 15 * time.Minute

const (
	// cleartextWorkers is how many providers a sweep verifies at a time. One that hangs
	// takes quoteVerifyTimeout, so in turn a few of them would outlast the records of the
	// rest.
	cleartextWorkers = 8
	// cleartextReuse is how recent the warmer's own verification of a provider must be for
	// a sweep not to repeat it. Below any warm interval in use, so what only this sweep
	// verifies is verified every time.
	cleartextReuse = 2 * time.Minute
	// cleartextRecheck is how often the providers being refused are verified again between
	// sweeps. Below the minute the router takes to route to a provider acknowledged again.
	cleartextRecheck = 30 * time.Second
)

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
	// recheck is cleartextRecheck, but in tests.
	recheck time.Duration

	mu sync.Mutex
	// fleet is who the check judges, by chain.ProviderKey: see WHO IS JUDGED.
	fleet map[string]*cleartextProvider
	// onChain is every address the chain has a service for, acknowledged or not; nil until
	// it was read once.
	onChain map[string]bool
	// warmedAt is when each provider was last verified, by either sweep.
	warmedAt map[string]time.Time
	// logged is the last list of refused providers logged, so it is logged on change.
	logged string
}

type cleartextProvider struct {
	address string
	// service is its last reading from the chain, made at listedAt.
	service  chain.ServiceInfo
	listedAt time.Time
	passedAt time.Time
}

// CleartextProviders turns on the check for cleartext requests and returns it. It judges
// from what the warmer records, so it is meaningful only on a Router whose warmer runs,
// with quote and on-chain verification and provider records. Call it before the warmer
// starts. Without WithProviderEnforce it only counts and logs.
func (r *Router) CleartextProviders(logger *slog.Logger) CleartextProviders {
	if logger == nil {
		logger = slog.Default()
	}
	r.cleartext = &cleartextGate{router: r, logger: logger, now: time.Now, recheck: cleartextRecheck, warmedAt: map[string]time.Time{}}
	return r.cleartext
}

// runCleartext sweeps for the cleartext check until ctx is cancelled: at once, then after
// each sweep of the warmer (warmed), whose verifications it reuses, or an interval after its
// own last one when the warmer's takes longer. In between it goes over the refused providers.
func (r *Router) runCleartext(ctx context.Context, interval time.Duration, endpoints EndpointResolver, warmed <-chan struct{}) {
	for {
		r.sweepCleartext(ctx, endpoints)
		if !r.recheckUntilDue(ctx, interval, endpoints, warmed) {
			return
		}
	}
}

// recheckUntilDue verifies the refused providers every g.recheck until the next sweep is due,
// and reports whether it is; if not, ctx was cancelled.
func (r *Router) recheckUntilDue(ctx context.Context, interval time.Duration, endpoints EndpointResolver, warmed <-chan struct{}) bool {
	due, recheck := time.NewTimer(interval), time.NewTimer(r.cleartext.recheck)
	defer due.Stop()
	defer recheck.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-warmed:
			return true
		case <-due.C:
			return true
		case <-recheck.C:
			r.recheckCleartext(ctx, endpoints)
			recheck.Reset(r.cleartext.recheck) // from its end, so that a slow one cannot crowd out the sweep
		}
	}
}

// sweepCleartext verifies the providers the cleartext check judges and judges them. When
// the chain cannot list its services it goes over the ones already known.
func (r *Router) sweepCleartext(ctx context.Context, endpoints EndpointResolver) {
	g := r.cleartext
	services, err := endpoints.Services(ctx)
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		r.logger.Warn("cleartext check: could not list the services on chain; going over the known providers", "err", err)
	}
	fleet := g.listed(services, err == nil)
	r.verifyCleartext(ctx, slices.Collect(maps.Values(fleet)), true)
	if ctx.Err() != nil {
		return // what a cancelled sweep did not verify is no verdict on anybody
	}
	g.swept(ctx, fleet)
}

// recheckCleartext verifies the providers being refused again and judges them on that. Not
// one the chain does not acknowledge now: the router does not route to it, and it may have
// been shut down for good. Without enforce nobody is refused.
func (r *Router) recheckCleartext(ctx context.Context, endpoints EndpointResolver) {
	g := r.cleartext
	refused := g.blockedChain()
	if len(refused) == 0 {
		return
	}
	services, err := endpoints.Services(ctx)
	if err != nil {
		return // they stay refused, and the next sweep logs it if it lasts
	}
	fleet := g.listed(nil, false)
	var again []*cleartextProvider
	for _, s := range services {
		if p := fleet[chain.ProviderKey(s.Provider)]; p != nil && s.Acknowledged && slices.Contains(refused, p.address) {
			p.service, p.listedAt = s.ServiceInfo, g.now()
			again = append(again, p)
		}
	}
	if len(again) == 0 {
		return
	}
	r.verifyCleartext(ctx, again, false)
	if ctx.Err() != nil {
		return
	}
	g.swept(ctx, fleet)
}

// verifyCleartext verifies providers, cleartextWorkers at a time; with reuse, not those a sweep
// just did.
func (r *Router) verifyCleartext(ctx context.Context, providers []*cleartextProvider, reuse bool) {
	slots := make(chan struct{}, cleartextWorkers)
	var wg sync.WaitGroup
	for _, p := range providers {
		if reuse && r.cleartext.warmedRecently(p.address) {
			continue
		}
		slots <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() { <-slots; wg.Done() }()
			r.warmProvider(ctx, p.address, p.service, true)
		}()
	}
	wg.Wait()
}

// listed is the fleet the next sweep goes over: the known one, brought up to date with the
// chain's services when those could be read (ok). It takes effect in swept, once each of
// them was verified.
func (g *cleartextGate) listed(services []chain.Service, ok bool) map[string]*cleartextProvider {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	fleet := make(map[string]*cleartextProvider, len(g.fleet))
	for key, p := range g.fleet {
		if !ok || now.Sub(p.listedAt) < cleartextGrace {
			fleet[key] = &cleartextProvider{address: key, service: p.service, listedAt: p.listedAt}
		}
	}
	if !ok {
		return fleet
	}
	g.onChain = make(map[string]bool, len(services))
	for _, s := range services {
		key := chain.ProviderKey(s.Provider)
		g.onChain[key] = true
		if g.fleet[key] == nil && !s.Acknowledged {
			continue
		}
		fleet[key] = &cleartextProvider{address: key, service: s.ServiceInfo, listedAt: now}
	}
	return fleet
}

// warmed notes that a sweep just verified a provider. nil is a Router without the check.
func (g *cleartextGate) warmed(address string) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.warmedAt[chain.ProviderKey(address)] = g.now()
}

func (g *cleartextGate) warmedRecently(key string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	at, ok := g.warmedAt[key]
	return ok && g.now().Sub(at) < cleartextReuse
}

// swept makes fleet, each of which was just verified, the one the check judges.
func (g *cleartextGate) swept(ctx context.Context, fleet map[string]*cleartextProvider) {
	// The registry and release lookups the verifications started run in the background.
	// Give them one bounded wait together, or the last providers swept read as unverified.
	// Before taking the lock: requests ask for verdicts meanwhile.
	wctx, cancel := context.WithTimeout(ctx, g.router.enforceWait())
	for key := range fleet {
		if id, ok := g.router.identities.get(key); ok {
			g.router.providerPasses(wctx, key, quoteFacts{runtime: id.runtime, record: id.record})
		}
	}
	cancel()

	g.mu.Lock()
	defer g.mu.Unlock()
	for key, p := range fleet {
		if was, ok := g.fleet[key]; ok {
			p.passedAt = was.passedAt // as requests have left it since listed
		}
	}
	g.fleet = fleet
	for key, at := range g.warmedAt {
		if g.now().Sub(at) >= cleartextReuse {
			delete(g.warmedAt, key)
		}
	}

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
	if chain.GPUOutsideTEE(p.service.Verifiability) {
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
	out := g.blockedChain()
	if tools := g.router.toolLineAddresses(); len(tools) > 0 {
		out = append(out, tools...)
		slices.Sort(out)
	}
	if !g.router.providerEnforce || g.router.lines == nil {
		return out
	}
	for addr, line := range g.router.lines.gateLines(false) {
		if _, v := g.router.lineStatus(line, true); v.refused() {
			out = append(out, addr)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Only chain providers can be rechecked via EndpointResolver.Services.
func (g *cleartextGate) blockedChain() []string {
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
	if g.router.teeEnforced() && isTeeLineAddress(key) && isAddress(key) {
		_, v := g.router.lineStatus(g.router.lines.gateLines(false)[key], false)
		return v
	}
	if isSupplyLine(key) && g.onChain != nil && !g.onChain[key] {
		return cleartextSupplyLine
	}
	return cleartextUnknown
}

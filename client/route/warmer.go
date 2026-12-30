package route

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/chain"
	"github.com/0gfoundation/0g-pc-e2ee/client/metrics"
)

// EndpointResolver resolves a provider's serving endpoint by its on-chain
// address; *chain.OnChainRegistry satisfies it via ServiceInfo. The warmer uses
// it so each provider's endpoint comes from the authoritative on-chain registry
// (the router catalog is used only to ENUMERATE which providers exist, not for
// their endpoints).
type EndpointResolver interface {
	ServiceInfo(ctx context.Context, providerAddr string) (chain.ServiceInfo, error)
	// Services lists every provider registered on chain, whole or an error. The cleartext
	// check takes the providers it judges from it (cleartext.go).
	Services(ctx context.Context) ([]chain.Service, error)
}

// providerListResponse is the subset of GET /v1/providers the warmer reads — the
// addresses for chain providers and the public origin of each TeeTLS line.
type providerListResponse struct {
	Data []struct {
		Address     string `json:"address"`
		CanonicalID string `json:"canonical_id"`
		Endpoint    string `json:"endpoint"`
		ServiceType string `json:"service_type"`
		TrustMode   string `json:"trust_mode"`
		// Decode only for TeeTLS. A malformed vendor must not break chain discovery.
		ProviderIdentity json.RawMessage `json:"provider_identity"`
	} `json:"data"`
}

// listProviderAddrs enumerates provider on-chain addresses from the router's
// catalog (GET /v1/providers?service_type=…) for the Router's configured service
// type. Ordinary providers always resolve their endpoint from chain.
//
// The catalog is per-(provider, model), so a provider serving several models
// appears once per model — the same address (and endpoint) repeated. A quote is
// per-enclave, not per-model, so the returned list is de-duplicated by address
// (case-insensitively, since the catalog may use EIP-55 or lowercase) to avoid
// verifying the same provider once per model. First-seen order and casing are
// preserved so downstream on-chain lookups get the address as the router sent it.
func (r *Router) listProviderAddrs(ctx context.Context) ([]string, error) {
	// Enumerate every service type this router warms, de-duplicating across them:
	// the catalog is per-(provider, model) and a quote is per-ENCLAVE, so an
	// address serving both chat and image models must be verified once, not once
	// per service type.
	//
	// One service type failing is logged and skipped, NOT fatal to the sweep —
	// the same rule WarmOnce applies to an individual provider, and for the same
	// reason. Failing the whole enumeration hands a much bigger outcome to a much
	// smaller cause: WarmOnce turns an enumeration error into finishSweep(0, 0),
	// which makes /readyz report not-ready and stops the blue/green cutover at
	// gate 2. So a router that does not serve text-to-image, or that 5xxs that one
	// catalog query for a second, would take a completely healthy chat gateway
	// out of rotation. Only when NO service type could be enumerated is there
	// nothing to say but "the catalog is unreachable".
	var (
		addrs    []string
		failures []error
		ok       int
	)
	seen := make(map[string]struct{})
	for _, st := range r.warmServiceTypes {
		got, err := r.listProviderAddrsFor(ctx, st, "")
		if err != nil {
			// A cancelled context is our own shutdown, not a catalog fault: stop
			// immediately and let WarmOnce's ctx.Err() branch leave the counters alone,
			// rather than spending the remaining types on a doomed sweep and reporting
			// their failures as if the router were down.
			if ctx.Err() != nil {
				return nil, err
			}
			failures = append(failures, fmt.Errorf("service type %q: %w", st, err))
			continue
		}
		ok++
		for _, a := range got {
			k := strings.ToLower(a)
			if _, dup := seen[k]; dup {
				continue
			}
			seen[k] = struct{}{}
			addrs = append(addrs, a)
		}
	}
	if ok == 0 {
		return nil, fmt.Errorf("no service type could be enumerated: %w", errors.Join(failures...))
	}
	if len(failures) > 0 {
		r.logger.Warn("warmer: some service types could not be enumerated; warming the rest",
			"err", errors.Join(failures...), "enumerated", ok, "of", len(r.warmServiceTypes))
	}
	return addrs, nil
}

// Public catalog requests never forward inference credentials or routing headers.
func (r *Router) fetchProviderList(ctx context.Context, u string, limit int64) (providerListResponse, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return providerListResponse{}, err
	}
	resp, err := r.http.Do(httpReq)
	if err != nil {
		return providerListResponse{}, fmt.Errorf("list providers: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return providerListResponse{}, fmt.Errorf("read providers list: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return providerListResponse{}, fmt.Errorf("providers list returned %d", resp.StatusCode)
	}
	if int64(len(body)) > limit {
		return providerListResponse{}, errors.New("provider list too large")
	}
	var pl providerListResponse
	if err := json.Unmarshal(body, &pl); err != nil {
		return providerListResponse{}, fmt.Errorf("decode providers list: %w", err)
	}
	return pl, nil
}

// listProviderAddrsFor lists serviceType's providers; with a canonicalID, only
// those serving it: asked of the catalog (canonical_id=), and an entry whose
// canonical_id is not that one, or is missing, is dropped here too, should the
// catalog not filter on it.
func (r *Router) listProviderAddrsFor(ctx context.Context, serviceType, canonicalID string) ([]string, error) {
	u := r.providersURL + "?service_type=" + url.QueryEscape(serviceType)
	if canonicalID != "" {
		u += "&canonical_id=" + url.QueryEscape(canonicalID)
	}
	pl, err := r.fetchProviderList(ctx, u, maxControlBodyBytes)
	if err != nil {
		return nil, err
	}
	addrs := make([]string, 0, len(pl.Data))
	seen := make(map[string]bool, len(pl.Data))
	for _, p := range pl.Data {
		if p.Address == "" || (canonicalID != "" && p.CanonicalID != canonicalID) {
			continue
		}
		key := strings.ToLower(p.Address)
		// TeeTLS lines have synthetic addresses, never resolve them on chain.
		if r.lines != nil && isTeeLineAddress(key) && isAddress(key) {
			continue
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		addrs = append(addrs, p.Address)
	}
	return addrs, nil
}

// refreshQuote forces a (singleflighted) re-verification of endpoint and updates
// the cache — bypassing the cache-hit short-circuit so a still-valid entry is
// actually refreshed. On failure it evicts any stale entry so a provider that has
// gone bad (TCB downgrade, unreachable, revoked) is not served from cache until
// its TTL lapses.
//
// It returns the whole verification result, not just the keys. The signer lets a
// caller check it against the chain the way a request would, rather than assuming a
// successful refresh means a usable provider; the facts are what the provider-identity
// record is built from, and this is the only place in a sweep that holds them (they
// are derived from the quote reply, which nothing downstream sees).
//
// The quote URL comes back too, and on the FAILURE path as well as the success one —
// the caller needs it to evict that provider's identity record, which is this
// eviction's counterpart in the other store. Empty only when the endpoint itself
// would not parse, in which case there was no URL to attempt.
func (r *Router) refreshQuote(ctx context.Context, endpoint string) (quoteResult, string, error) {
	quoteURL, err := deriveQuoteURL(endpoint)
	if err != nil {
		return quoteResult{}, "", err
	}
	res, err := r.verifyAndCache(ctx, quoteURL)
	if err != nil {
		// Evict on a genuine verification failure (provider gone bad), but NOT when
		// our own context was cancelled (e.g. shutdown): that says nothing about the
		// provider and must not drop a still-good entry.
		// TeeTLS handles its own eviction inside the shared flight.
		if r.linePolicy == nil && ctx.Err() == nil {
			r.quoteCache.del(quoteURL)
		}
		return quoteResult{}, quoteURL, err
	}
	return res, quoteURL, nil
}

// cachedSignerVerdict answers, for the RECORD only, what a request's grounding would
// conclude about providerAddr right now — used when the sweep's own forced re-read of
// the chain failed.
//
// Without it a chain outage shorter than the cache's grace window made the two
// writers disagree in a way neither of them was wrong about, and the sweep won. The
// asymmetry is by design at both ends: a sweep calls RefreshSigner, which bypasses the
// cache, the grace window AND the failure cooldown, because a sweep feeds readiness
// and enforce mode must mean the chain was actually READ; a request calls
// AcknowledgedSigner, which answers a grace-window reading as groundingOKStale, i.e.
// VerdictPass, because staleness disqualifies a negative and never a positive. So for
// the duration of the outage requests kept passing while every sweep overwrote the
// record with unavailable — same endpoint, so putWarmed saw no conflict to defer on —
// and with the sweep interval under the record TTL the sweep owned the steady state.
// The record then described our own RPC's health rather than the provider's.
//
// The reading is free: RefreshSigner's failure has just stamped the cooldown, so this
// lookup is answered from the stale entry or the remembered error without a live
// attempt (chain/cache.go, AcknowledgedSigner).
//
// It can only ever UPGRADE unavailable to pass, never produce a finding, and that
// bound is load-bearing rather than caution. A cached reading that DISAGREES is not a
// verdict in the request path either: groundSignerOnChain revalidates it live before
// ruling, and the live re-read is precisely what just failed — so a request meeting
// this state also lands on lookup_failed. Reporting no_match here would accuse a
// provider on evidence the rest of this package refuses to rule on.
//
// prepared is deliberately NOT revisited by the caller on the strength of this. That
// answers a different question — "could a cutover to this side serve traffic?" — where
// under enforce a chain we could not read live is a real reason to say no.
func (r *Router) cachedSignerVerdict(ctx context.Context, providerAddr, quoteSigner string) Verdict {
	// A cancelled sweep writes no record, so there is no verdict to compute — and the
	// lookup would be a live attempt, since a cancellation is not stamped as a failure.
	if ctx.Err() != nil || quoteSigner == "" {
		return VerdictUnavailable
	}
	got, err := r.registry.AcknowledgedSigner(ctx, providerAddr)
	if err != nil || !signerAgrees(got, quoteSigner) {
		return VerdictUnavailable
	}
	return VerdictPass
}

// WarmState describes one source's most recently completed warmer sweep.
type WarmState struct {
	// At is when the sweep finished. Zero means no sweep has completed yet — a
	// just-started process, which a caller should treat as not-ready rather than as
	// ready-by-default.
	At time.Time
	// Started is when the most recent sweep BEGAN, which may be after At if one is
	// running now. A staleness check must consider both: a sweep that is merely slow
	// is not a warmer that has stalled, and sweep duration grows with the provider
	// count — each one costs a DCAP verify plus a chain read, serially, and both get
	// slower exactly when the upstreams are unwell. Judging on At alone would call a
	// process not-ready for taking too long to re-confirm what it is still happily
	// serving from cache.
	Started time.Time
	// Ready counts providers that passed all checks for their source, including
	// signer grounding for chain providers or registry approval for TeeTLS.
	Ready int
	// Total counts providers in the readiness sweep, so a caller can tell
	// "nobody is ready" from "there is nobody".
	Total int
}

// WarmState returns the chain sweep, or the TeeTLS sweep for standalone
// callers without a chain verifier. Use ReadinessStates for Gateway cutover.
func (r *Router) WarmState() WarmState {
	r.warmMu.Lock()
	defer r.warmMu.Unlock()
	if r.verifier == nil && r.lines != nil {
		return r.teeWarmState
	}
	return r.warmState
}

// Preserve sweep timestamps, but a request may have replaced the TeeTLS
// catalog since the last sweep. Recount from the current caches without I/O.
func (r *Router) ReadinessStates() (chain WarmState, tee *WarmState) {
	r.warmMu.Lock()
	chain, s := r.warmState, r.teeWarmState
	r.warmMu.Unlock()
	if r.lines == nil {
		return chain, nil
	}
	s.Ready, s.Total = r.countReadyTeeLines()
	return chain, &s
}

// beginSweep stamps the start of a sweep, leaving the previous sweep's result in
// place — that result stays the honest answer until this one produces a new one.
func (r *Router) beginSweep(state *WarmState) {
	r.warmMu.Lock()
	state.Started = time.Now()
	r.warmMu.Unlock()
}

// finishSweep records what a completed sweep found, preserving Started.
func (r *Router) finishSweep(state *WarmState, ready, total int) {
	r.warmMu.Lock()
	state.At = time.Now()
	state.Ready = ready
	state.Total = total
	r.warmMu.Unlock()
}

// WarmOnce prepares each configured source once, using the same verification
// and cache as request handling. Discovered lines never require an EndpointResolver.
func (r *Router) WarmOnce(ctx context.Context, endpoints EndpointResolver) {
	var wg sync.WaitGroup
	chainEnabled := r.verifier != nil && endpoints != nil
	if r.lines != nil {
		wg.Go(func() { r.warmTeeLines(ctx, !chainEnabled) })
	}
	if r.tools != nil {
		wg.Go(func() { r.warmToolLines(ctx) })
	}
	if chainEnabled {
		r.warmChain(ctx, endpoints)
	}
	wg.Wait()
}

const teeWarmWorkers = 4

func (r *Router) runTeeWarmer(ctx context.Context, interval time.Duration, lineOnly bool) {
	runLineWarmer(ctx, interval, func(ctx context.Context) { r.warmTeeLines(ctx, lineOnly) },
		func(ctx context.Context) { r.recheckTeeLines(ctx, lineOnly) })
}

func runLineWarmer(ctx context.Context, interval time.Duration, sweep, recheck func(context.Context)) {
	// Use one schedule so the 30-second recheck and a four-minute sweep
	// never fire back to back for the same failed line.
	var nextSweep time.Time
	for ctx.Err() == nil {
		if now := time.Now(); !now.Before(nextSweep) {
			nextSweep = now.Add(interval)
			sweep(ctx)
		} else {
			recheck(ctx)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(min(cleartextRecheck, time.Until(nextSweep))):
		}
	}
}

// In mixed mode the chain sweep owns the existing aggregate metrics.
func (r *Router) warmTeeLines(ctx context.Context, lineOnly bool) {
	r.beginSweep(&r.teeWarmState)
	// Fetch the unfiltered public catalog independently of the chain sweep.
	// This also works during startup, without any authenticated request.
	if err := r.refreshTeeCatalog(ctx, true); err != nil && ctx.Err() == nil {
		r.lines.logger.Warn("warmer: TeeTLS catalog unavailable", "err", err)
	}
	r.verifyLines(ctx, r.lines, true)
	if ctx.Err() != nil {
		return
	}
	ready, total := r.countReadyTeeLines()
	metrics.WarmerReadyTeeLines(ready)
	if lineOnly {
		metrics.WarmerSweep("ok")
		metrics.WarmerSweepSucceeded()
		metrics.WarmerReadyProviders(ready)
	}
	r.finishSweep(&r.teeWarmState, ready, total)
}

// Retry cold lines between sweeps without reloading the directory, forcing
// healthy quotes or extending the readiness lifetime of the last full sweep.
func (r *Router) recheckTeeLines(ctx context.Context, lineOnly bool) {
	r.verifyLines(ctx, r.lines, false)
	if ctx.Err() != nil {
		return
	}
	ready, total := r.countReadyTeeLines()
	metrics.WarmerReadyTeeLines(ready)
	r.warmMu.Lock()
	r.teeWarmState.Ready, r.teeWarmState.Total = ready, total
	r.warmMu.Unlock()
	if lineOnly {
		metrics.WarmerReadyProviders(ready)
	}
}

// Judge the current directory after waiting. A line can be replaced or its
// cached quote can expire while other verifications are still running.
func (r *Router) countReadyTeeLines() (int, int) { return r.countReady(r.lines) }

func (r *Router) countReady(d *TeeLines) (int, int) {
	lines := d.gateLines(true)
	if !r.lineEnforced(d.tool) {
		return 0, len(lines)
	}
	ready := 0
	for _, line := range lines {
		if ok, _ := r.lineStatus(line, false); ok {
			ready++
		}
	}
	return ready, len(lines)
}

func (r *Router) verifyLines(ctx context.Context, d *TeeLines, full bool) {
	// The counter is the warmer's own, which the tools never moved.
	count := metrics.WarmerProviderRefresh
	if d.tool {
		count = func(string) {}
	}
	var wg sync.WaitGroup
	defer wg.Wait()
	slots := make(chan struct{}, teeWarmWorkers)
	for addr, line := range d.snapshot() {
		if line == nil || (!full && r.lineReady(line)) {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case slots <- struct{}{}:
		}
		wg.Go(func() {
			defer func() { <-slots }()
			if ctx.Err() != nil {
				return
			}
			var q quoteResult
			var err error
			if full {
				q, _, err = line.verifier.refreshQuote(ctx, line.Endpoint)
			} else {
				q, _, err = line.verifier.verifiedProviderCached(ctx, line.Endpoint)
			}
			if err == nil {
				err = r.approveLine(ctx, line, q.facts)
			}
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				count("verify_failed")
				line.verifier.logger.Warn("warmer: "+line.kindName()+" quote verification failed", "line", addr, "err", err)
				return
			}
			count("ok")
		})
	}
}

// warmChain enumerates provider addresses from the router catalog and
// resolves their endpoints and acknowledged signers from the registry.
func (r *Router) warmChain(ctx context.Context, endpoints EndpointResolver) {
	r.beginSweep(&r.warmState)
	addrs, err := r.listProviderAddrs(ctx)
	if err != nil {
		if ctx.Err() != nil {
			// The enumeration failed because WE are shutting down, which says nothing
			// about this process's ability to serve. Leave the counters and the warm
			// state untouched, exactly as the per-provider loop below does — otherwise a
			// clean shutdown would publish "0 providers ready" on its way out and make a
			// healthy process look broken to anything reading readiness.
			return
		}
		metrics.WarmerSweep("list_failed")
		r.logger.Warn("warmer: list providers failed", "err", err)
		// A sweep that could not even enumerate providers prepared none of them, which
		// is the honest readiness answer — not "unknown", and certainly not "ready".
		// The gauge has to move with it: leaving it at the last sweep's count would
		// let the alert built on it stay green while /readyz reports not-ready, which
		// is the one combination guaranteed to waste an operator's time.
		metrics.WarmerReadyProviders(0)
		r.finishSweep(&r.warmState, 0, 0)
		return
	}
	ready := 0
	for _, addr := range addrs {
		if ctx.Err() != nil {
			// A cancelled sweep is neither a success nor a provider failure; leave the
			// sweep counters AND the warm state untouched, so a shutdown cannot make a
			// healthy process look unready on its way out.
			return
		}
		info, err := endpoints.ServiceInfo(ctx, addr)
		if err != nil {
			metrics.WarmerProviderRefresh("endpoint_failed")
			r.logger.Warn("warmer: resolve endpoint failed", "provider", addr, "err", err)
			continue
		}
		if r.warmProvider(ctx, addr, info, true) {
			ready++
		}
	}
	// Re-checked HERE as well as at the top of the loop, because the loop can also be
	// left by finishing its LAST provider while the context is already cancelled — the
	// guard above never runs again, and the sweep would fall through to publish
	// "0 of N prepared" on its way out. That is the same false unready this function
	// takes care to avoid everywhere else (see the list_failed path and the loop
	// guard), and it lands on the metric an alert pages on plus the WarmState /readyz
	// answers from, so a concurrent probe during a deploy would see it too.
	if ctx.Err() != nil {
		return
	}
	// The sweep ran to completion (individual provider failures are counted above,
	// not fatal); stamp the liveness gauge so an alert can fire if sweeps stall.
	metrics.WarmerSweep("ok")
	metrics.WarmerSweepSucceeded()
	metrics.WarmerReadyProviders(ready)
	r.finishSweep(&r.warmState, ready, len(addrs))

	// Only now the extra lists' providers (WithExtraWarmModels): the sweep's
	// result is published, so readiness never waits on them, and a shutdown
	// while they are warmed leaves that result as it is.
	for _, addr := range r.listExtraAddrs(ctx, addrs) {
		if ctx.Err() != nil {
			return
		}
		info, err := endpoints.ServiceInfo(ctx, addr)
		if err != nil {
			r.logger.Warn("warmer: resolve endpoint failed", "provider", addr, "err", err)
			continue
		}
		r.warmProvider(ctx, addr, info, false)
	}
}

// listExtraAddrs is the providers of the extra warm lists not already in
// have, de-duplicated as listProviderAddrs does. A list that cannot be read
// is logged and skipped: it decides nothing about the sweep.
func (r *Router) listExtraAddrs(ctx context.Context, have []string) []string {
	seen := make(map[string]bool, len(have))
	for _, a := range have {
		seen[strings.ToLower(a)] = true
	}
	var out []string
	for _, l := range r.extraWarm {
		got, err := r.listProviderAddrsFor(ctx, l.serviceType, l.canonicalID)
		if err != nil {
			if ctx.Err() == nil {
				r.logger.Warn("warmer: an extra warm list could not be enumerated", "service_type", l.serviceType,
					"canonical_id", l.canonicalID, "err", err)
			}
			continue
		}
		for _, a := range got {
			if k := strings.ToLower(a); !seen[k] {
				seen[k] = true
				out = append(out, a)
			}
		}
	}
	return out
}

// warmProvider verifies one provider at the endpoint its on-chain service names, and
// reports whether a request could be sealed to it now. Both sweeps run it: WarmOnce, and
// the cleartext check's (cleartext.go).
//
// counts is false for a provider found only under an extra warm list
// (WithExtraWarmModels): it then moves none of the warmer's own counters (provider
// and signer refreshes). What its preparation records elsewhere it records as any
// provider's would: the quote verification, provider-record and on-chain metrics
// count it.
func (r *Router) warmProvider(ctx context.Context, addr string, info chain.ServiceInfo, counts bool) (prepared bool) {
	providerRefresh := func(outcome string) {
		if counts {
			metrics.WarmerProviderRefresh(outcome)
		}
	}
	signerRefresh := func(outcome string) {
		if counts {
			metrics.WarmerSignerRefresh(outcome)
		}
	}
	if info.URL == "" {
		providerRefresh("endpoint_failed")
		r.logger.Warn("warmer: no endpoint on chain", "provider", addr)
		return false
	}
	if chain.GPUOutsideTEE(info.Verifiability) {
		// Nothing is ever sealed to it (groundSignerOnChain), so there is nothing to
		// warm. And nothing to publish: its broker's quote would pass every check a
		// panel shows, and say nothing about the GPU that reads the prompt.
		providerRefresh("gpu_outside_tee")
		r.spml.add(addr)
		if quoteURL, err := deriveQuoteURL(info.URL); err == nil {
			r.forgetWarmedProviderIdentity(addr, quoteURL)
		}
		r.cleartext.warmed(addr)
		return false
	}
	r.spml.remove(addr)
	prepared = true
	verified, quoteURL, err := r.refreshQuote(ctx, info.URL)
	// Tracked apart from prepared, which the on-chain block below also lowers: only
	// the QUOTE's outcome decides whether a provider-identity record may be written
	// at all, and a provider that verified but failed its signer check is recorded
	// (with the verdict that failed it) exactly as the request path records one.
	quoteVerified := err == nil
	if err != nil {
		providerRefresh("verify_failed")
		r.logger.Warn("warmer: verify failed", "provider", addr, "endpoint", info.URL, "err", err)
		prepared = false
	} else {
		providerRefresh("ok")
	}
	quoteSigner := verified.signer
	// The on-chain verdict for the record, in the same vocabulary the request path
	// reports. Assigned per arm below rather than through onchainVerdictOf because a
	// sweep produces no groundingOutcome to translate: it never calls
	// groundSignerOnChain (no cached-reading-then-revalidate dance — see the comment
	// on the refresh below), so there is nothing for that function to map. The
	// conclusions are the ones it would reach from the same evidence.
	onchain := VerdictNotChecked
	// Refresh the on-chain signer-grounding cache too (when configured), so the
	// first real request pays neither the DCAP verify nor the registry RPC. This
	// uses RefreshSigner rather than an ordinary lookup on purpose: an ordinary
	// lookup is satisfied by a still-fresh entry and so would warm nothing, which
	// left the entry to expire on its own schedule — the sweep interval and the
	// registry TTL are independently phased, so whether a request found a warm
	// entry came down to luck. Forcing the read each sweep makes it a true
	// refresh-ahead (interval under TTL ⇒ always warm), and it costs one eth_call
	// per provider per sweep.
	//
	// Still best-effort: the request path does the authoritative grounding, and a
	// failure here only means the next request may pay the RPC itself (or, if the
	// chain is unreachable, fall back on the cache's grace window).
	if r.registry != nil {
		got, err := r.registry.RefreshSigner(ctx, addr)
		switch {
		case err != nil:
			signerRefresh("failed")
			r.logger.Warn("warmer: signer refresh failed", "provider", addr, "err", err)
			// Never a finding: OUR chain RPC having a bad minute must not reach a panel as
			// an accusation against the provider (see onchainVerdictOf on why
			// lookup_failed is the one outcome that must not collapse). But "unavailable"
			// is not automatic either — see cachedSignerVerdict, which asks what a request
			// would conclude at this moment instead of reporting our forced read's failure
			// as the last word.
			onchain = r.cachedSignerVerdict(ctx, addr, quoteSigner)
			// Only enforce mode turns this into "a request could not use this provider".
			// Under warn the request path proceeds ungrounded, so calling the provider
			// unprepared here would make /readyz refuse a cutover to a side that is in
			// fact serving every request — reporting OUR chain RPC's problem as the
			// standby's.
			prepared = prepared && !r.onchainEnforce
		case !got.Acknowledged || (quoteSigner != "" && !signerAgrees(got, quoteSigner)):
			// The lookup worked and disagreed. Ask the same question a request asks,
			// rather than treating "the RPC answered" as success: an unacknowledged or
			// mismatched signer is a provider enforce would skip, so counting it ready
			// would send traffic to a side where every request fails.
			//
			// !Acknowledged is tested on its own, ahead of the comparison, because it
			// needs no quote to interpret: a chain that vouches for NOBODY fails hop 5
			// whatever the quote says. Folding it into signerAgrees alone made it
			// reachable only with a quote signer in hand, so an unacknowledged provider
			// whose quote refresh had also failed was counted "ok" — hiding the second,
			// independent reason that provider can never become ready behind the first.
			signerRefresh("mismatch")
			r.logger.Warn("warmer: on-chain signer does not vouch for the quote-bound signer",
				"provider", addr, "quote_signer", quoteSigner,
				"onchain_signer", got.Address, "acknowledged", got.Acknowledged)
			// Both halves of this arm are VerdictNoMatch — the same collapse the request
			// path makes: an operator responds differently to "the chain vouches for
			// nobody" than to "it vouches for someone else", which is why the log line
			// above carries both, but to a reader asking "is this the provider the chain
			// vouches for?" the answer is no either way.
			onchain = VerdictNoMatch
			prepared = prepared && !r.onchainEnforce
		case quoteSigner == "":
			// The chain acknowledges someone, but refreshQuote failed above so there is
			// no quote-bound signer to compare it against. Its own bucket rather than
			// "ok": nothing was actually checked, and "ok" is the series an operator
			// reads as "agreement confirmed". prepared is already false from
			// verify_failed, which is the metric that says why.
			signerRefresh("unchecked")
			// Unavailable for the same reason this is its own metric bucket: the
			// comparison did not happen. Not left at not_checked, which would claim this
			// deployment does not run the check when in fact it ran and could not
			// conclude. Normally this arm means the quote refresh failed and no record is
			// written at all, but it is not assumed: a verification that somehow bound no
			// signer would still be recorded, and "unavailable" is the honest verdict for
			// a comparison that had nothing to compare.
			onchain = r.cachedSignerVerdict(ctx, addr, quoteSigner)
		default:
			signerRefresh("ok")
			onchain = VerdictPass
		}
	}
	// Publish or withdraw what a panel may say about this provider, so it can be
	// named — compose hash, containers, verdicts — before any request has been sealed
	// to it (see provideridentity.go). The quote's outcome decides which, because
	// QuoteDCAP is VerdictPass in every record that exists: a verified provider is
	// recorded with whatever on-chain verdict it reached (mirroring the request path,
	// which records a candidate enforce mode REJECTS rather than letting an older pass
	// stand), and one whose quote did NOT verify has its record dropped.
	//
	// The drop is the half that only matters once the warmer is running. Before it,
	// "the quote did not verify" meant no record was ever written; now a record
	// already exists for practically every provider, so a failing sweep that only
	// declined to write would leave the previous sweep's `pass` standing for the rest
	// of its TTL — publishing an enclave as verified minutes after this gateway
	// established it cannot verify it at all. Symmetric with refreshQuote's eviction
	// of the quote cache, and re-established every sweep: a provider that recovers is
	// recorded again on the next one rather than serving a penalty.
	//
	// Warmed, not served, in both directions: where a sweep and a request verified
	// DIFFERENT endpoints for one address — the router advertising something other
	// than what the chain says — the served record wins, because it describes the
	// enclave a user's prompt actually went to. A sweep neither overwrites it nor
	// drops it. See identityStore.putWarmed and delWarmed.
	//
	// Both skipped on a cancelled context, for the same reason the sweep counters and
	// the quote-cache eviction are: a cancellation is OURS, not the provider's. The
	// signer refresh returns ctx.Err() when we are shutting down, which lands in its
	// `failed` arm and would stamp VerdictUnavailable over a perfectly good `pass`;
	// the quote fetch fails the same way, and would drop a record on the strength of
	// our own shutdown.
	if ctx.Err() == nil {
		if quoteVerified {
			// The one place the response binding is decided (respbind.go): this quote
			// came from the provider's on-chain URL, not from anything the router chose.
			if r.respBind != nil {
				r.respBind.observe(addr, verified.facts.respBind)
			}
			// And content proofs, for the same reason (contentproof.go).
			if r.contentProof != nil {
				r.contentProof.observe(addr, verified.facts.contentProof && !chain.ForwardsToVendor(info.ProviderType))
			}
			r.recordWarmedProviderIdentity(providerIdentityOf(addr, info.URL, verified, onchain))
			r.observeRecord(addr, verified.facts.record)
			r.cleartext.warmed(addr)
			// Under provider enforce, a provider whose checks do not pass is one a
			// request would refuse, so it is not ready — the same reading the on-chain
			// arms above give their enforce. Judging it here also fetches the release
			// verdicts it needs, so the first request after a sweep does not wait for
			// them.
			if r.providerEnforce && prepared {
				if failed, _, _ := r.providerPasses(ctx, addr, verified.facts); len(failed) > 0 {
					prepared = false
					r.logger.Debug("warmer: provider does not pass the provider checks (provider enforce)",
						"provider", addr, "checks", len(failed))
				}
			}
		} else {
			r.forgetWarmedProviderIdentity(addr, quoteURL)
		}
	}
	return prepared
}

// RunWarmer warms once immediately, then re-warms every interval until ctx is
// cancelled. interval should sit a bit under the quote TTL (refresh-ahead) so
// cached entries never expire between requests. It blocks; callers run it in a
// goroutine tied to the server lifecycle. Discovered TeeTLS and tool lines run on their own
// schedule, even without a chain resolver. Only chain sweeps signal cleartext checks.
//
// The cleartext check's sweep runs beside it, when that check is on, so a provider this
// gateway never seals to cannot hold up the ones it does (runCleartext).
func (r *Router) RunWarmer(ctx context.Context, interval time.Duration, endpoints EndpointResolver) {
	if interval <= 0 {
		return
	}
	chainEnabled := r.verifier != nil && endpoints != nil
	if r.lines != nil {
		var local sync.WaitGroup
		local.Go(func() { r.runTeeWarmer(ctx, interval, !chainEnabled) })
		defer local.Wait()
	}
	if r.tools != nil {
		var local sync.WaitGroup
		local.Go(func() { r.runToolWarmer(ctx, interval) })
		defer local.Wait()
	}
	if !chainEnabled {
		return
	}
	warmed := make(chan struct{}, 1)
	if r.cleartext != nil {
		done := make(chan struct{})
		go func() {
			defer close(done)
			r.runCleartext(ctx, interval, endpoints, warmed)
		}()
		defer func() { <-done }()
	}
	warm := func() {
		r.warmChain(ctx, endpoints)
		select {
		case warmed <- struct{}{}:
		default:
		}
	}
	warm()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			warm()
		}
	}
}

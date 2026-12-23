package chain

import (
	"context"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
)

// DefaultGrace is the grace window Cached uses when none is given: how long past
// its TTL an entry stays usable if the refresh RPC is failing. See Cached for why
// this is generous.
const DefaultGrace = 30 * time.Minute

// Cached wraps a SignerRegistry with a per-provider TTL cache, a grace window, a
// failure cooldown, and single-flighted refreshes. A provider's acknowledged
// teeSignerAddress changes only on re-registration, so caching keeps the chain RPC
// off the request path while a bounded TTL still lets a rotation take effect.
//
// The three behaviors past plain caching all answer the same problem: the route
// resolver grounds EVERY candidate on the request path, so anything the chain does
// badly, the data plane does badly.
//
//   - Grace window — when the TTL lapses and the refresh fails, the expired entry
//     stays usable for grace, marked Stale. Otherwise an RPC outage fails every
//     candidate of every request: a total outage caused by our own dependency.
//   - Failure cooldown — a failure suppresses live attempts for FailureCooldown.
//     The grace window alone stops requests FAILING but not paying: the inner
//     registry retries with backoff before giving up, so every request would spend
//     that budget before falling back. Any success clears the mark.
//   - Single-flight — concurrent misses for one provider collapse into one RPC, so
//     a TTL expiry under load cannot stampede an endpoint already struggling.
//
// Callers MUST honor one asymmetry: a CACHED reading (Stale, or merely within its
// TTL — see Signer.Cached) is good enough to CONFIRM that a quote-bound signer
// matches, and never good enough to REJECT one. A broker upgrade rotates the
// signer, so a cached entry disagreeing with a freshly quoted one is the expected
// shape of a benign rollout, indistinguishable from an attack if you rule on it.
// A caller about to reject calls RefreshSigner first.
//
// Only successful lookups become cached VALUES; a failure is never stored as
// though it were a reading. A non-positive ttl disables caching entirely; a
// non-positive grace disables the grace window, restoring strict fail-on-error.
func Cached(inner SignerRegistry, ttl, grace time.Duration) SignerRegistry {
	if ttl <= 0 {
		return inner
	}
	return &cachedRegistry{
		inner:    inner,
		ttl:      ttl,
		grace:    grace,
		cooldown: FailureCooldown,
		entries:  make(map[string]cacheEntry),
		failures: make(map[string]failure),
		now:      time.Now,
	}
}

// FailureCooldown is how long a failed lookup suppresses further live attempts
// for the same provider. Sized so an outage costs one probe per provider per
// half-minute instead of one per request, while a recovery is picked up within
// that same half-minute.
const FailureCooldown = 30 * time.Second

type cacheEntry struct {
	// signer is the reading as the chain gave it, never marked Cached or Stale: hit
	// marks the copy it hands out.
	signer  Signer
	expires time.Time
}

// hit is e's reading as a cache answer.
func (e cacheEntry) hit(stale bool) Signer {
	s := e.signer
	s.Cached, s.Stale = true, stale
	return s
}

// failure remembers the last failed lookup for a provider, so the cooldown can
// answer immediately with the same error instead of paying the retry budget again.
type failure struct {
	at  time.Time
	err error
}

type cachedRegistry struct {
	inner    SignerRegistry
	ttl      time.Duration
	grace    time.Duration
	cooldown time.Duration
	now      func() time.Time
	mu       sync.Mutex
	entries  map[string]cacheEntry
	failures map[string]failure
	sf       singleflight.Group
}

// AcknowledgedSigner returns a fresh cached entry when there is one, otherwise
// refreshes from the chain. If that refresh fails and an expired entry is still
// within the grace window, the expired value is returned with Stale set rather
// than failing the caller. While a recent failure is in cooldown the live attempt
// is skipped altogether, so an ongoing outage is answered immediately — from the
// stale entry when there is one, otherwise with the error the last attempt gave.
func (c *cachedRegistry) AcknowledgedSigner(ctx context.Context, providerAddr string) (Signer, error) {
	key := ProviderKey(providerAddr)
	now := c.now()

	if e, ok := c.load(key); ok && now.Before(e.expires) {
		return e.hit(false), nil
	}

	if f, ok := c.recentFailure(key, now); ok {
		if stale, ok := c.staleWithinGrace(key, now); ok {
			return stale, nil
		}
		return Signer{}, f.err
	}

	got, err := c.refresh(ctx, providerAddr)
	if err == nil {
		return got, nil
	}
	// Re-read the clock: the lookup above can take seconds (the inner registry
	// retries with backoff), and stamping the failure with the time we STARTED would
	// backdate the cooldown by that much — a 30s window worth 20s — and widen the
	// grace comparison by the same amount.
	now = c.now()
	c.noteFailure(ctx, key, now, err)
	if stale, ok := c.staleWithinGrace(key, now); ok {
		return stale, nil
	}
	return Signer{}, err
}

// RefreshSigner reads through to the chain, bypassing the cache, the grace window
// AND the failure cooldown, and caches a success. A caller uses it when it needs
// evidence it is willing to act NEGATIVELY on — see the asymmetry documented on
// Cached — and that is worth the full retry budget even mid-outage, because the
// alternative is condemning a provider on no evidence. It stays cheap in aggregate
// because it runs only when a reading and a quote disagree, not on the ordinary
// path.
func (c *cachedRegistry) RefreshSigner(ctx context.Context, providerAddr string) (Signer, error) {
	got, err := c.refresh(ctx, providerAddr)
	if err != nil {
		c.noteFailure(ctx, ProviderKey(providerAddr), c.now(), err)
	}
	return got, err
}

// noteFailure records a failed lookup UNLESS the caller is the one that gave up.
// refresh returns the caller's own ctx.Err() when its context ends mid-lookup, and
// that says nothing about the chain: a client that disconnects would otherwise
// stamp a cooldown on the provider, making unrelated requests skip the live lookup
// and answer "context canceled" for someone else's cancellation. The same guard,
// for the same reason, as the quote cache's eviction in warmer.refreshQuote.
func (c *cachedRegistry) noteFailure(ctx context.Context, key string, now time.Time, err error) {
	if ctx.Err() != nil {
		return
	}
	c.recordFailure(key, now, err)
}

// recentFailure reports a failure still inside the cooldown, so a caller can
// answer without attempting the chain again.
func (c *cachedRegistry) recentFailure(key string, now time.Time) (failure, bool) {
	if c.cooldown <= 0 {
		return failure{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	f, ok := c.failures[key]
	if !ok || !now.Before(f.at.Add(c.cooldown)) {
		return failure{}, false
	}
	return f, true
}

func (c *cachedRegistry) recordFailure(key string, now time.Time, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failures == nil {
		c.failures = make(map[string]failure)
	}
	if _, held := c.failures[key]; !held &&
		!room(c.failures, now, func(f failure) time.Time { return f.at.Add(c.cooldown) }) {
		return
	}
	c.failures[key] = failure{at: now, err: err}
}

// maxCachedProviders caps how many providers each map tracks. Keys are provider
// addresses the untrusted router chose, and neither map has a natural eviction —
// entries are only overwritten, failures only cleared by a success — so without a
// bound a router pairing invented addresses with one real endpoint grows both
// without limit. Every entry does go inert at a known time, though (an entry past
// expires+grace is never returned; a failure past the cooldown never suppresses
// anything), so the sweep is free and holds the maps to providers that are
// actually live. The cap is orders of magnitude above any real provider count.
const maxCachedProviders = 4096

// room reports whether a NEW key may be added, sweeping inert entries first when
// the map is full. Declining is always safe here: both maps are optimizations, and
// the worst a skipped write costs is a live lookup that would otherwise have been
// answered from memory.
func room[V any](m map[string]V, now time.Time, deadline func(V) time.Time) bool {
	if len(m) < maxCachedProviders {
		return true
	}
	sweepExpired(m, now, deadline)
	return len(m) < maxCachedProviders
}

// sweepExpired deletes every entry whose deadline has passed. It is only used on
// maps whose entries go inert at a known time, so a swept entry and a missing one
// mean the same thing to every reader.
func sweepExpired[V any](m map[string]V, now time.Time, deadline func(V) time.Time) {
	for k, v := range m {
		if !now.Before(deadline(v)) {
			delete(m, k)
		}
	}
}

func (c *cachedRegistry) clearFailure(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.failures, key)
}

// refresh performs a single-flighted live lookup and caches a success.
//
// What "live" means here is worth stating exactly, because a caller may REJECT a
// provider on it. The leader's read is issued after the disagreement that prompted
// it. A caller that joins a call already in flight instead gets a read issued
// slightly BEFORE it observed that disagreement — still a real chain read, never a
// cache entry, but up to one RPC old. Rejecting on it is sound as long as the
// window stays that small: it is bounded by one lookup, and the caller-side rate
// limit (route.signerRevalidate) means the next disagreement gets its own read.
func (c *cachedRegistry) refresh(ctx context.Context, providerAddr string) (Signer, error) {
	key := ProviderKey(providerAddr)
	ch := c.sf.DoChan(key, func() (any, error) {
		// Detach from whichever caller happened to lead so its cancellation cannot
		// fail the lookup for everyone coalesced onto it; the inner registry bounds
		// the call with its own per-attempt deadlines. Each caller still honors its
		// OWN context in the select below.
		lookupCtx := context.WithoutCancel(ctx)
		// RefreshSigner, not AcknowledgedSigner: this function's whole contract is "read
		// live". Asking the inner registry for a possibly-cached value and then clearing
		// the provenance flags below would MANUFACTURE freshness — handing a caller that
		// is willing to reject on this reading something it must not reject on. Harmless
		// with the unwrapped *OnChainRegistry the binaries use, where the two are the
		// same call, and wrong the moment anyone nests a cache.
		got, err := c.inner.RefreshSigner(lookupCtx, providerAddr)
		if err != nil {
			return Signer{}, err
		}
		// Read live, so whatever the inner registry said about its own caching is dropped.
		got.Cached, got.Stale = false, false
		c.store(key, cacheEntry{signer: got, expires: c.now().Add(c.ttl)})
		// A success ends the outage as far as this provider is concerned; drop the mark
		// so the next expiry goes straight to a live read rather than waiting out a
		// cooldown that no longer describes reality.
		c.clearFailure(key)
		return got, nil
	})
	select {
	case <-ctx.Done():
		return Signer{}, ctx.Err()
	case res := <-ch:
		if res.Err != nil {
			return Signer{}, res.Err
		}
		// A shared result is neither Stale nor Cached: it came from a live read, and
		// every caller coalesced onto it gets the same live evidence.
		return res.Val.(Signer), nil
	}
}

// staleWithinGrace returns an expired entry that is still inside the grace
// window, marked Stale.
func (c *cachedRegistry) staleWithinGrace(key string, now time.Time) (Signer, bool) {
	if c.grace <= 0 {
		return Signer{}, false
	}
	e, ok := c.load(key)
	if !ok || !now.Before(e.expires.Add(c.grace)) {
		return Signer{}, false
	}
	return e.hit(true), true
}

func (c *cachedRegistry) load(key string) (cacheEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	return e, ok
}

func (c *cachedRegistry) store(key string, e cacheEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, held := c.entries[key]; !held &&
		!room(c.entries, c.now(), func(e cacheEntry) time.Time { return e.expires.Add(c.grace) }) {
		return
	}
	c.entries[key] = e
}

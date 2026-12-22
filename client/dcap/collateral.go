package dcap

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/metrics"
	"github.com/google/go-tdx-guest/verify/trust"
)

// intelPCSBase is the Intel Provisioning Certification Service host+scheme that
// go-tdx-guest fetches DCAP collateral from (TCB Info, QE Identity, PCK/root
// CRLs) — the URLs are api.trustedservices.intel.com/{sgx,tdx}/certification/v4/…
// A PCCS (e.g. Phala's hosted pccs.phala.network) mirrors the same paths under
// its own host, so a rewrite is a pure host swap that leaves the path+query —
// and thus the FMSPC / ca / encoding parameters — untouched.
const intelPCSBase = "https://api.trustedservices.intel.com"

// pccsRewriteGetter rewrites Intel PCS collateral URLs to a configured PCCS base
// before delegating to inner. It exists so a deployment that cannot (or prefers
// not to) reach Intel PCS directly can point collateral fetches at a PCCS mirror
// without go-tdx-guest knowing. Only api.trustedservices.intel.com URLs — the
// FMSPC-specific TCB Info, the QE Identity, and the PCK CRL — are rewritten; any
// other URL passes through unchanged, so an unrecognized host is never silently
// redirected.
//
// One collateral fetch is deliberately NOT covered: the SGX root-CA CRL, whose
// URL comes from the root certificate's own distribution point on a different
// Intel host (certificates.trustedservices.intel.com) with a different path
// layout, so a host-only swap cannot map it to a PCCS mirror. When revocation
// checking is on, that one request still goes to Intel and fails closed if it
// cannot be reached. It is still de-duplicated by the caching layer.
type pccsRewriteGetter struct {
	base  string // PCCS base, no trailing slash, e.g. https://pccs.phala.network
	inner trust.HTTPSGetter
}

func newPCCSRewriteGetter(base string, inner trust.HTTPSGetter) *pccsRewriteGetter {
	return &pccsRewriteGetter{base: strings.TrimRight(base, "/"), inner: inner}
}

func (g *pccsRewriteGetter) Get(u string) (map[string][]string, []byte, error) {
	if rest, ok := strings.CutPrefix(u, intelPCSBase); ok {
		u = g.base + rest
	}
	return g.inner.Get(u)
}

// collateralEntry is one cached collateral fetch (the getter contract returns
// response headers alongside the body — the *-Issuer-Chain headers matter, so
// both are cached).
type collateralEntry struct {
	header map[string][]string
	body   []byte
	exp    time.Time
}

// cachingGetter memoizes successful collateral fetches by URL for a bounded TTL,
// so the expensive DCAP path does not re-fetch the same TCB Info / QE Identity /
// CRLs for every provider and every warmer sweep. The collateral URL is the
// natural dedup key: the FMSPC-specific TCB Info URL carries ?fmspc=…, so caching
// by URL dedups per FMSPC (providers on the same platform share it), while the
// FMSPC-independent QE Identity and root-CA CRL collapse to one entry across all
// providers.
//
// The TTL is bounded on PURPOSE. Collateral is time-sensitive: TCB Info and QE
// Identity carry nextUpdate, and — most importantly — a PCK/root CRL can revoke a
// platform key at any time. Caching means a freshly published revocation is not
// observed until the entry expires, so the TTL is the acceptable revocation-lag
// window; keep it well under the collateral's nextUpdate and short enough that
// revocation staleness is tolerable (revocation is a secondary defense behind
// measurement + report_data binding and on-chain signer grounding). Only
// successful fetches are cached — an error is never memoized, so a transient
// outage does not stick.
type cachingGetter struct {
	ttl   time.Duration
	inner trust.HTTPSGetter
	mu    sync.Mutex
	m     map[string]collateralEntry
}

func newCachingGetter(ttl time.Duration, inner trust.HTTPSGetter) *cachingGetter {
	return &cachingGetter{ttl: ttl, inner: inner, m: make(map[string]collateralEntry)}
}

func (g *cachingGetter) Get(u string) (map[string][]string, []byte, error) {
	g.mu.Lock()
	if e, ok := g.m[u]; ok && time.Now().Before(e.exp) {
		g.mu.Unlock()
		metrics.CollateralCacheLookup(true)
		// Hand back a copy of the body: the same entry is shared by every caller, so
		// returning the stored slice directly would let one caller's mutation poison
		// the collateral another verification reads. (go-tdx-guest treats it as
		// read-only today; the copy keeps that from being load-bearing.)
		return e.header, append([]byte(nil), e.body...), nil
	}
	g.mu.Unlock()
	metrics.CollateralCacheLookup(false)

	// Miss (or expired): fetch. Two callers can race the same URL here and both
	// fetch; that is a harmless duplicate — the fetch is an idempotent GET and both
	// store the same value — so no singleflight is warranted for this path. The
	// fetch latency and outcome are metered (this is the Intel PCS / PCCS dependency
	// the cache shields).
	start := time.Now()
	header, body, err := g.inner.Get(u)
	metrics.CollateralFetch(err == nil, time.Since(start))
	if err != nil {
		return nil, nil, err
	}
	// Store an independent copy so the cache owns its bytes, decoupled from both the
	// inner getter's slice and the body we return to this caller.
	g.mu.Lock()
	g.m[u] = collateralEntry{header: header, body: append([]byte(nil), body...), exp: time.Now().Add(g.ttl)}
	g.mu.Unlock()
	return header, body, nil
}

// signedMemberGetter fails a TCB Info or QE Identity response whose body holds its
// Intel-signed member ("tcbInfo", "enclaveIdentity") more than once, whether under
// that exact name or in another letter case (GATEWAY-EVIDENCE.md §5.2).
//
// go-tdx-guest checks Intel's signature over the bytes of the member named exactly
// "tcbInfo" (or "enclaveIdentity"), the last one if the name repeats, but evaluates
// the quote against a struct that encoding/json fills from every member whose name
// matches case-insensitively, the later over the earlier. A body carrying the signed
// member and, after it, an unsigned "TcbInfo" therefore passes the signature check
// while its TCB levels, FMSPC, QE masks or dates come from bytes Intel never signed.
// Intel serves each member once, so a response that repeats one was altered after
// Intel signed it: by whoever relayed it (a PCCS mirror) or stored it (an archived
// capture). Rejecting it here, before go-tdx-guest reads it, leaves exactly one
// member for both readings to agree on.
type signedMemberGetter struct {
	inner trust.HTTPSGetter
}

func (g signedMemberGetter) Get(u string) (map[string][]string, []byte, error) {
	return g.GetContext(context.Background(), u)
}

// GetContext forwards the context to inner, so a context-aware getter (the library
// default retries until the context ends) keeps that behavior under this wrapper.
func (g signedMemberGetter) GetContext(ctx context.Context, u string) (map[string][]string, []byte, error) {
	header, body, err := trust.GetWith(ctx, g.inner, u)
	if err != nil {
		return header, body, err
	}
	if name := signedMember(u); name != "" {
		if n := membersNamed(body, name); n > 1 {
			return nil, nil, fmt.Errorf("the response for %s holds %d members named %q in some letter case; Intel signs one", u, n, name)
		}
	}
	return header, body, nil
}

// signedMember names the member Intel signs in the response to u, or returns "" for
// a URL whose response is not such a document (the CRLs are DER, signed whole).
func signedMember(u string) string {
	switch {
	case strings.Contains(u, "/tdx/certification/v4/tcb?"):
		return "tcbInfo"
	case strings.Contains(u, "/tdx/certification/v4/qe/identity"):
		return "enclaveIdentity"
	}
	return ""
}

// membersNamed counts the top-level members of the JSON object body whose name
// equals name under the case folding encoding/json uses to match a struct field (for
// these all-ASCII names that is strings.EqualFold: an underscore or hyphen is not
// folded away). Names are compared after JSON unescaping, as the decoder compares
// them. A body that is not an object, or stops parsing, is counted up to where it
// stops: go-tdx-guest's own decoding rejects it.
func membersNamed(body []byte, name string) int {
	d := json.NewDecoder(bytes.NewReader(body))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return 0
	}
	n := 0
	for d.More() {
		t, err := d.Token()
		if err != nil {
			return n
		}
		if k, ok := t.(string); ok && strings.EqualFold(k, name) {
			n++
		}
		var v json.RawMessage
		if err := d.Decode(&v); err != nil {
			return n
		}
	}
	return n
}

// effectiveGetter assembles the collateral getter for the parser from the Config:
// over the caller's Getter (or go-tdx-guest's default when none is given), an
// optional PCCS host rewrite, then the signed-member check, then an optional dedup
// cache. Caching is the OUTER layer so it keys on the URL the verifier requests (the
// canonical Intel PCS URL) — dedup then works identically whether or not a PCCS
// rewrite is in play — and so a response the check rejects is never cached. The
// check sits outside the rewrite so it, too, sees the canonical URL.
func (cfg Config) effectiveGetter() trust.HTTPSGetter {
	inner := cfg.Getter
	if inner == nil {
		inner = trust.DefaultHTTPSGetter()
	}
	if cfg.PCCSBaseURL != "" {
		inner = newPCCSRewriteGetter(cfg.PCCSBaseURL, inner)
	}
	inner = signedMemberGetter{inner: inner}
	if cfg.CollateralTTL > 0 {
		inner = newCachingGetter(cfg.CollateralTTL, inner)
	}
	return inner
}

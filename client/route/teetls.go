package route

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/dcap"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/evidence"
	"github.com/0gfoundation/0g-pc-e2ee/client/sig"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/attest"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/crypto"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/proof"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
	"golang.org/x/crypto/sha3"
	"golang.org/x/sync/singleflight"
)

// TeeLines keeps the latest discovery per synthetic address. Each endpoint
// gets an isolated quote cache. In-flight requests retain their own snapshot.
//
// The same type holds the tool lines (toolline.go), apart from the TeeTLS ones: tool
// says which these are.
type TeeLines struct {
	tool                 bool
	mu                   sync.Mutex
	current              map[string]*teeLine
	noVendor             map[string]bool
	pending              map[string]teeHint
	updated, lastRefresh time.Time
	refresh              singleflight.Group
	client               *http.Client
	verifier             *attest.Verifier
	logger               *slog.Logger
}

// Preview can veto cleartext routing, but can never supply a dial target.
type teeHint struct {
	endpoint string
	at       time.Time
}

type teeLine struct {
	Address, Endpoint string
	tool              bool // a tool line (toolline.go), not a TeeTLS one
	verifier          *Router

	// Only the cleartext gate may use these facts during an outage.
	// An origin change creates a new teeLine with no prior approval.
	mu               sync.Mutex
	passedAt         time.Time
	record           recordFacts
	runtime          runtimeFacts
	quoteUnavailable bool
}

func WithTeeLines(lines *TeeLines) Option {
	return func(r *Router) {
		r.lines = lines
		if lines != nil && r.logger == nil {
			r.logger = lines.logger
		}
	}
}

// Accept only the HTTPS origins issued for Phala dstack applications.
// Neither a redirect nor a proxy may change the destination.
var teeOrigin = regexp.MustCompile("^https://[0-9a-f]{40}-[0-9]{1,5}[.]dstack-[a-z0-9-]{1,63}[.]phala[.]network$")

var carrierNetwork = netip.MustParsePrefix("100.64.0.0/10")

func checkTeePeer(_, address string, _ syscall.RawConn) error {
	peer, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	ip := peer.Addr().Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || carrierNetwork.Contains(ip) {
		return errors.New("non-public supply line destination")
	}
	return nil
}

func NewTeeLines(cfg dcap.Config, logger *slog.Logger) *TeeLines {
	tr := core.NewPooledTransport()
	tr.Proxy = nil
	tr.DialContext = (&net.Dialer{Timeout: 10 * time.Second, Control: checkTeePeer}).DialContext
	if logger == nil {
		logger = slog.Default()
	}
	return &TeeLines{
		logger:  logger,
		current: make(map[string]*teeLine),
		pending: make(map[string]teeHint),
		client: &http.Client{
			Transport:     tr,
			Timeout:       20 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		// The outer router enforces OS and compose records after DCAP verification.
		verifier: attest.New(attest.BootChainPolicy{}, attest.WithMeasurementMode(attest.ModeWarn), attest.WithQuoteParser(dcap.NewTeeTLSQuoteParser(cfg))),
	}
}

const (
	maxTeeLines = 256
	// Bound the use of a previous snapshot during catalog outages.
	teeDiscoveryTTL = 10 * time.Minute
	// A missing or changed candidate must not cause a catalog fetch per request.
	teeRefreshCooldown = 2 * time.Second
	// Leave room for chain and user exclusions in the Router's block header.
	maxPendingTeeLines = 32
)

func (d *TeeLines) snapshot() map[string]*teeLine {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.snapshotLocked()
}

func (d *TeeLines) snapshotLocked() map[string]*teeLine {
	// The map is immutable after publication. On expiry keep the addresses
	// blocked for unsealed traffic, without reusing or warming their old keys.
	if time.Since(d.updated) > teeDiscoveryTTL {
		blocked := make(map[string]*teeLine, len(d.current))
		for addr := range d.current {
			blocked[addr] = nil
		}
		return blocked
	}
	return d.current
}

// Remember unknown addresses and changed origins across retries, including a
// successful but stale directory read. Never retain arbitrary preview URLs.
func (d *TeeLines) observePreview(candidates []previewProvider) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, p := range candidates {
		addr := strings.ToLower(p.Address)
		if !isTeeLineAddress(addr) || !isAddress(addr) {
			continue
		}
		previous, pending := d.pending[addr]
		if l := d.current[addr]; l != nil && (p.Endpoint == "" || p.Endpoint == l.Endpoint) {
			// A rollout can be rolled back. Only explicit agreement with a
			// catalog fetched after the conflict can withdraw the hint.
			if pending && p.Endpoint == l.Endpoint && d.updated.After(previous.at) {
				delete(d.pending, addr)
			}
			continue
		}
		if !pending && len(d.pending) >= maxPendingTeeLines {
			return false
		}
		if p.Endpoint != "" {
			previous.endpoint = "invalid"
			if teeOrigin.MatchString(p.Endpoint) {
				previous.endpoint = p.Endpoint
			}
		}
		previous.at = time.Now()
		d.pending[addr] = previous
	}
	return true
}

// Keep preview exclusions separate from the catalog used for verification.
// The warmer must still be able to fetch and verify the replacement.
func (d *TeeLines) gateLines(readiness bool) map[string]*teeLine {
	d.mu.Lock()
	defer d.mu.Unlock()
	lines := d.snapshotLocked()
	if len(d.pending) == 0 && (!readiness || len(d.noVendor) == 0) {
		return lines
	}
	lines = maps.Clone(lines)
	for addr := range d.pending {
		lines[addr] = nil
	}
	if readiness {
		for addr := range d.noVendor {
			lines[addr] = nil
		}
	}
	return lines
}

// Replace the whole catalog in one step. Repeated model rows are expected.
// Ambiguous, missing or unsafe origins block only the affected address.
func (d *TeeLines) publishCatalog(origins map[string]string, noVendor map[string]bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	next := make(map[string]*teeLine, len(origins))
	for addr, origin := range origins {
		if !teeOrigin.MatchString(origin) {
			next[addr] = nil
			continue
		}
		if old := d.current[addr]; old != nil && old.Endpoint == origin && time.Since(d.updated) <= teeDiscoveryTTL {
			next[addr] = old
			continue
		}
		v := New("", WithQuoteVerification(d.verifier, d.logger), WithHTTPClient(d.client))
		next[addr] = &teeLine{Address: addr, Endpoint: origin, tool: d.tool, verifier: v}
		v.linePolicy = next[addr]
	}
	for addr, hint := range d.pending {
		l, listed := next[addr]
		if l != nil && (hint.endpoint == "" || hint.endpoint == l.Endpoint) ||
			!listed && time.Since(hint.at) >= teeDiscoveryTTL {
			delete(d.pending, addr)
		}
	}
	d.current, d.noVendor = next, noVendor
	d.updated = time.Now()
}

func (r *Router) refreshTeeCatalog(ctx context.Context, scheduled bool) error {
	return r.refreshCatalog(ctx, r.lines, scheduled)
}

func (r *Router) refreshCatalog(ctx context.Context, d *TeeLines, scheduled bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	ch := r.startRefresh(ctx, d, scheduled)
	select {
	case <-ctx.Done():
		return ctx.Err()
	case res := <-ch:
		return res.Err
	}
}

func (r *Router) startRefresh(ctx context.Context, d *TeeLines, scheduled bool) <-chan singleflight.Result {
	// The fetch belongs to everyone sharing it, including the scheduled
	// warmer. Each waiter can leave without cancelling someone else's work.
	return d.refresh.DoChan("providers", func() (any, error) {
		d.mu.Lock()
		if !scheduled && time.Since(d.lastRefresh) < teeRefreshCooldown {
			d.mu.Unlock()
			return nil, nil
		}
		d.mu.Unlock()
		// Even a slow failure must leave a full cooldown. A skipped
		// lookup must never extend it under sustained demand.
		defer func() {
			d.mu.Lock()
			d.lastRefresh = time.Now()
			d.mu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), r.attemptTimeout())
		defer cancel()
		u := r.providersURL
		if d.tool {
			u += "?service_type=" + toolServiceType // the unfiltered list leaves tools out
		}
		pl, err := r.fetchProviderList(ctx, u, 8<<20)
		if err != nil {
			return nil, err
		}
		if pl.Data == nil {
			return nil, errors.New("missing provider list")
		}
		if d.tool {
			origins, err := toolOrigins(pl)
			if err != nil {
				return nil, err
			}
			d.publishCatalog(origins, nil)
			return nil, nil
		}
		seen := make(map[string]bool) // address -> at least one usable vendor
		origins := make(map[string]string)
		for _, row := range pl.Data {
			addr := strings.ToLower(row.Address)
			if !isTeeLineAddress(addr) || !isAddress(addr) {
				continue
			}
			var vendor string
			eligible := teeLineService(row.ServiceType) && json.Unmarshal(row.ProviderIdentity, &vendor) == nil && validVendor(&vendor)
			seen[addr] = seen[addr] || eligible
			if len(seen) > maxTeeLines {
				return nil, errors.New("too many TeeTLS lines")
			}
			// Router omits the origin on standard-only services such as TTS.
			// Never use those rows to establish or disqualify a sealed origin.
			if row.TrustMode == "standard" && row.ServiceType != "" && !teeLineService(row.ServiceType) {
				continue
			}
			if old, ok := origins[addr]; ok && old != row.Endpoint {
				origins[addr] = ""
			} else {
				origins[addr] = row.Endpoint
			}
		}
		// Keep a line with no verifiable origin on the cleartext block list.
		noVendor := make(map[string]bool)
		for addr, eligible := range seen {
			if !eligible {
				noVendor[addr] = true
			}
			if _, ok := origins[addr]; !ok {
				origins[addr] = ""
			}
		}
		d.publishCatalog(origins, noVendor)
		return nil, nil
	})
}

func validVendor(id *string) bool {
	return id != nil && *id != "" && !strings.ContainsAny(*id, ": \t\r\n")
}

// lineEnforced reports whether every check a supply line of this kind needs can run.
func (r *Router) lineEnforced(tool bool) bool {
	if tool {
		return r.toolEnforced()
	}
	return r.teeEnforced()
}

func (r *Router) teeEnforced() bool {
	return r.lines != nil && r.providerEnforce && r.osRecords != nil && r.records != nil && r.releases != nil
}

// A preview endpoint is only a hint. Resolve the entire batch against
// one public catalog, preserving rank and never dialing a preview URL.
// d is the kind of line ep is served by. Beside TeeTLS lines, candidates on chain are
// kept; a tool request has tool lines only, so the others are skipped.
func (r *Router) previewLines(ctx context.Context, d *TeeLines, ep endpoint.Endpoint, candidates, skipped []previewProvider) ([]previewProvider, []previewProvider) {
	var catalog map[string]*teeLine
	tool := d != nil && d.tool
	isLine := isTeeLineAddress
	canSeal := r.teeEnforced() && teeLineEndpoint(ep)
	if tool {
		isLine, canSeal = isToolLineAddress, r.toolEnforced() && ep.Tool != ""
	}
	match := func(p previewProvider) (*teeLine, bool) {
		addr := strings.ToLower(p.Address)
		if !canSeal || !tool && !validVendor(p.ProviderIdentity) || !isAddress(addr) {
			return nil, false
		}
		if catalog == nil {
			catalog = d.snapshot()
		}
		line := catalog[addr]
		if line == nil || (p.Endpoint != "" && p.Endpoint != line.Endpoint) {
			return nil, true
		}
		return line, false
	}
	var missing, usable bool
	for i, p := range candidates {
		if !isLine(p.Address) {
			usable = usable || !tool
			continue
		}
		line, refresh := match(p)
		candidates[i].line = line
		missing = missing || refresh
		usable = usable || line != nil
	}
	if missing && ctx.Err() == nil {
		if usable {
			r.startRefresh(ctx, d, false)
		} else {
			// Bound waiting once per batch. The shared fetch may finish
			// later for the warmer and subsequent requests.
			wait, cancel := context.WithTimeout(ctx, morePreviewTimeout)
			defer cancel()
			if r.refreshCatalog(wait, d, false) == nil {
				catalog = d.snapshot()
				for i, p := range candidates {
					if !isLine(p.Address) {
						continue
					}
					candidates[i].line, _ = match(p)
				}
			}
		}
	}
	kept := candidates[:0]
	for _, p := range candidates {
		if tool || isLine(p.Address) {
			if p.line == nil {
				skipped = append(skipped, p)
				continue
			}
			p.Endpoint = p.line.Endpoint
		}
		kept = append(kept, p)
	}
	return kept, skipped
}

func (r *Router) materializeLine(ctx context.Context, l *teeLine, p previewProvider, up string, stale crypto.PublicKey) (core.Provider, error) {
	q, _, err := l.verifier.freshProvider(ctx, l.Endpoint, stale)
	if err != nil {
		return core.Provider{}, err
	}
	if err := r.approveLine(ctx, l, q.facts); err != nil {
		return core.Provider{}, err
	}
	// Keep the signer and encryption key from the same verified snapshot.
	// Refreshing the cache must not change the signer for an in-flight request.
	if l.tool {
		return toolLineProvider(l, p, up, q), nil
	}
	vendor := *p.ProviderIdentity
	return core.Provider{
		TeeRoute: &core.TeeRoutePolicy{Vendor: vendor},
		URL:      up, Endpoint: l.Endpoint, Address: p.Address,
		RouterProviderIdentity: p.ProviderIdentity, Model: p.CanonicalID,
		EncPubKey: q.encPub, SignerAddr: q.signer, BindResponse: true,
	}, nil
}

// Always recheck PC Trust, including on a quote-cache hit. A preview
// chooses a candidate but cannot approve its OS or its compose.
func (r *Router) approveLine(ctx context.Context, l *teeLine, facts quoteFacts) error {
	if !r.lineEnforced(l.tool) {
		return upstream(0, refusal(fmt.Errorf("%s registry enforcement required", l.kindName())))
	}
	// Re-evaluate the current cache entry, never an in-flight request's
	// older snapshot, when recording a pass or observing a revocation.
	defer r.lineReady(l)
	os := r.awaitOSRecord(ctx, facts.record.os)
	if os.verdict != VerdictPass {
		return upstream(0, refusal(fmt.Errorf("%s OS image not approved: %s", l.kindName(), os.verdict)))
	}
	facts.record.kind = l.recordKind()
	if l.tool {
		return r.approveToolCompose(ctx, l, facts.record)
	}
	return r.refuseProvider(ctx, l.Address, facts)
}

func teeQuoteUnavailable(err error) bool {
	// The verifier marks every DCAP error as a refusal for the sealed path.
	// Only a confirmed collateral outage is eligible for cleartext grace.
	if errors.Is(err, dcap.ErrCollateralUnavailable) {
		return true
	}
	if errors.Is(err, core.ErrProviderRefused) {
		return false
	}
	var e *core.Error
	if errors.As(err, &e) && e.Status != 0 {
		return e.Status == http.StatusTooManyRequests || e.Status >= 500 && e.Status < 600
	}
	// A dial error can also be the local destination guard rejecting a
	// private IP. Match only network failures, never net.OpError as a whole.
	var dns *net.DNSError
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout() ||
		errors.As(err, &dns) || errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF)
}

// A failed verification always evicts the encryption keys. Only a known
// temporary outage can preserve an earlier cleartext decision.
func (l *teeLine) quoteFailed(url string, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.verifier.quoteCache.del(url)
	l.quoteUnavailable = teeQuoteUnavailable(err)
	if !l.quoteUnavailable {
		l.passedAt = time.Time{}
	}
}

func (r *Router) lineReady(l *teeLine) bool {
	ready, _ := r.lineStatus(l, true)
	return ready
}

// Return strict readiness and the cleartext verdict. Probes cannot start
// registry lookups or extend grace. A negative verdict always ends grace.
func (r *Router) lineStatus(l *teeLine, refresh bool) (bool, cleartextVerdict) {
	if l == nil {
		return false, cleartextUnverified
	}
	u, err := deriveQuoteURL(l.Endpoint)
	if err != nil || !r.lineEnforced(l.tool) {
		return false, cleartextUnverified
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	q, fresh := l.verifier.quoteCache.get(u)
	record, runtime := l.record, l.runtime
	if fresh {
		l.quoteUnavailable = false
		record, runtime = q.facts.record, q.facts.runtime
		record.kind = l.recordKind()
		if record.observed != l.record.observed {
			l.passedAt = time.Time{}
		}
	} else if l.passedAt.IsZero() || (!l.quoteUnavailable && !l.verifier.quoteCache.expired(u)) {
		return false, cleartextUnverified
	}
	os := r.judgeOSRecord(record.os, refresh).verdict
	compose := r.judgeRecord(l.Address, record, refresh).verdict
	rt := VerdictPass // a tool line has no component that changes its images as it runs
	if !l.tool {
		rt = r.judgeRuntime(runtime, lookup{start: refresh}).verdict
	}
	if fresh && os == VerdictPass && compose == VerdictPass && r.runtimePasses(rt) {
		if refresh {
			l.passedAt, l.record, l.runtime = time.Now(), record, runtime
		}
		return true, cleartextPass
	}
	// Check all three even during a quote outage: an observed revocation
	// must also prevent a later RPC outage from restoring the old pass.
	if (os != VerdictPass && os != VerdictUnavailable) ||
		(compose != VerdictPass && compose != VerdictUnavailable) ||
		(!r.runtimePasses(rt) && rt != VerdictUnavailable) {
		l.passedAt = time.Time{}
		if os == VerdictNoBaseline || compose == VerdictNoBaseline {
			return false, cleartextNoRecord
		}
		return false, cleartextRefuted
	}
	// A refresh may still be waiting for Intel when the previous quote
	// expires. A definitive refusal already cleared passedAt in quoteFailed.
	if !l.passedAt.IsZero() && time.Since(l.passedAt) < cleartextGrace {
		return false, cleartextPass
	}
	return false, cleartextUnverified
}

func signedBy(text, signature, signer string) bool {
	if !strings.HasPrefix(signature, "0x") {
		return false
	}
	b, e := hex.DecodeString(signature[2:])
	if e != nil {
		return false
	}
	a, e := sig.Recover(text, b)
	return e == nil && strings.EqualFold(a, signer)
}

func (l *teeLine) checkQuote(q quoteReply, signer string, composeHash [attest.ComposeHashLen]byte, haveHash bool, rtmr3 [evidence.RTMRLen]byte) error {
	if !haveHash || len(q.appCompose) == 0 || evidence.GateAppCompose(q.appCompose, composeHash) != nil {
		return fmt.Errorf("%s launch manifest mismatch", l.kindName())
	}

	// An approved compose may run in several CVMs. Do not accept a
	// signed quote relayed from a different Phala application.
	appID, err := l.verifier.readAppID(q.body, rtmr3, l.Endpoint)
	if errors.Is(err, errReaderFailed) {
		return err
	}
	if err != nil || !strings.HasPrefix(l.Endpoint, "https://"+appID+"-") {
		return fmt.Errorf("%s endpoint does not match attested app-id", l.kindName())
	}
	h := sha3.NewLegacyKeccak256()
	h.Write(q.body)
	if !signedBy(string(h.Sum(nil)), q.signature, signer) {
		return fmt.Errorf("%s quote response signature does not match attested signer", l.kindName())
	}
	if !quoteAdvertises(q.body, wire.FeatureResponseBind) {
		return fmt.Errorf("missing %s response binding", l.kindName())
	}
	return nil
}

// Core verifies the primary signature against the actual request and response
// ciphertext. Bind the signed route to those same two hashes and quote signer.
func decodeTeeProof(body []byte, p core.Provider) (proof.ChatSignature, error) {
	var s struct {
		proof.ChatSignature
		Route struct {
			proof.ChatSignature
			Vendor string `json:"provider_identity"`
			Type   string `json:"provider_type"`
		} `json:"routing_proof"`
	}
	if json.Unmarshal(body, &s) != nil {
		return proof.ChatSignature{}, errors.New("invalid TeeTLS proof")
	}
	r := s.Route
	_, hashes, ok := strings.Cut(s.Text, ":")
	if !ok || r.Type != "centralized" || !validVendor(p.RouterProviderIdentity) || r.Vendor != *p.RouterProviderIdentity || p.TeeRoute == nil || p.TeeRoute.Vendor != r.Vendor {
		return proof.ChatSignature{}, errors.New("TeeTLS vendor mismatch")
	}
	if r.Text != "zg-sig-v1/teetls-route:"+hashes+":"+r.Vendor || !signedBy(r.Text, r.Signature, p.SignerAddr) {
		return proof.ChatSignature{}, errors.New("TeeTLS routing proof mismatch")
	}
	return s.ChatSignature, nil
}

func teeLineService(service string) bool {
	for _, ep := range endpoint.All {
		if ep.ServiceType == service && teeLineEndpoint(ep) {
			return true
		}
	}
	return false
}

func teeLineEndpoint(ep endpoint.Endpoint) bool {
	switch ep.Path {
	case endpoint.Chat.Path, endpoint.Anthropic.Path, endpoint.Image.Path, endpoint.Speech.Path, endpoint.Embedding.Path, endpoint.Decisions.Path:
		return true
	}
	return false
}

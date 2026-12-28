package route

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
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
	"golang.org/x/crypto/sha3"
	"golang.org/x/sync/singleflight"
)

// TeeLines keeps the latest discovery per synthetic address. Each endpoint
// gets an isolated quote cache. In-flight requests retain their own snapshot.
type TeeLines struct {
	mu                 sync.Mutex
	current            map[string]*teeLine
	updated, attempted time.Time
	refresh            singleflight.Group
	client             *http.Client
	verifier           *attest.Verifier
	logger             *slog.Logger
}

type teeLine struct {
	Address, Endpoint string
	verifier          *Router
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
		return errors.New("non-public TeeTLS destination")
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
		client: &http.Client{
			Transport:     tr,
			Timeout:       20 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		// The outer router enforces OS and compose records after DCAP verification.
		verifier: attest.New(attest.BootChainPolicy{}, attest.WithMeasurementMode(attest.ModeWarn), attest.WithQuoteParser(dcap.NewQuoteParser(cfg))),
	}
}

const (
	maxTeeLines = 256
	// Bound the use of a previous snapshot during catalog outages.
	teeDiscoveryTTL = 10 * time.Minute
	// A missing or changed candidate must not cause a catalog fetch per request.
	teeRefreshCooldown = 2 * time.Second
)

func (d *TeeLines) snapshot() map[string]*teeLine {
	d.mu.Lock()
	defer d.mu.Unlock()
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

// Replace the whole catalog in one step. Repeated model rows are expected.
// Ambiguous, missing or unsafe origins block only the affected address.
func (d *TeeLines) publish(origins map[string]string) {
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
		next[addr] = &teeLine{Address: addr, Endpoint: origin, verifier: v}
		v.linePolicy = next[addr]
	}
	d.current = next
	d.updated = time.Now()
}

func (r *Router) refreshTeeCatalog(ctx context.Context, scheduled bool) error {
	d := r.lines
	if err := ctx.Err(); err != nil {
		return err
	}
	// The fetch belongs to everyone sharing it, including the scheduled
	// warmer. Each waiter can leave without cancelling someone else's work.
	ch := d.refresh.DoChan("providers", func() (any, error) {
		d.mu.Lock()
		if !scheduled && time.Since(d.attempted) < teeRefreshCooldown {
			d.mu.Unlock()
			return nil, nil
		}
		d.attempted = time.Now()
		d.mu.Unlock()
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), r.attemptTimeout())
		defer cancel()
		pl, err := r.fetchProviderList(ctx, r.providersURL, 8<<20)
		if err != nil {
			return nil, err
		}
		if pl.Data == nil {
			return nil, errors.New("missing provider list")
		}
		seen := make(map[string]bool)
		origins := make(map[string]string)
		for _, row := range pl.Data {
			addr := strings.ToLower(row.Address)
			if !isTeeLineAddress(addr) || !isAddress(addr) {
				continue
			}
			seen[addr] = true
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
		for addr := range seen {
			if _, ok := origins[addr]; !ok {
				origins[addr] = ""
			}
		}
		d.publish(origins)
		return nil, nil
	})
	select {
	case <-ctx.Done():
		return ctx.Err()
	case res := <-ch:
		return res.Err
	}
}

func validVendor(id *string) bool {
	return id != nil && *id != "" && !strings.ContainsAny(*id, ": \t\r\n")
}

func (r *Router) teeEnforced() bool {
	return r.lines != nil && r.providerEnforce && r.osRecords != nil && r.records != nil && r.releases != nil
}

func (r *Router) previewTeeLine(ctx context.Context, ep endpoint.Endpoint, p previewProvider) *teeLine {
	addr := strings.ToLower(p.Address)
	if !r.teeEnforced() || !teeLineEndpoint(ep) || !validVendor(p.ProviderIdentity) || !isAddress(addr) || !isTeeLineAddress(addr) {
		return nil
	}
	line := r.lines.snapshot()[addr]
	// An optional preview endpoint is only a change hint and consistency
	// check. It can never populate the cache or become a network destination.
	if line == nil || (p.Endpoint != "" && p.Endpoint != line.Endpoint) {
		if err := r.refreshTeeCatalog(ctx, false); err != nil {
			return nil
		}
		line = r.lines.snapshot()[addr]
	}
	if line == nil || (p.Endpoint != "" && p.Endpoint != line.Endpoint) {
		return nil
	}
	return line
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
	vendor := *p.ProviderIdentity
	return core.Provider{
		TeeRoute: &core.TeeRoutePolicy{Vendor: vendor},
		URL:      up, Endpoint: l.Endpoint, Address: p.Address,
		RouterProviderIdentity: p.ProviderIdentity, Model: p.CanonicalID,
		EncPubKey: q.encPub, SignerAddr: q.signer, BindResponse: true,
	}, nil
}

// Always recheck PC Trust, including on a quote-cache hit. A preview
// chooses a candidate but cannot approve its OS or TeeTLS compose.
func (r *Router) approveLine(ctx context.Context, l *teeLine, facts quoteFacts) error {
	if !r.teeEnforced() {
		return upstream(0, refusal(errors.New("TeeTLS registry enforcement required")))
	}
	os := r.awaitOSRecord(ctx, facts.record.os)
	if os.verdict != VerdictPass {
		return upstream(0, refusal(fmt.Errorf("TeeTLS OS image not approved: %s", os.verdict)))
	}
	facts.record.teeTLS = true
	return r.refuseProvider(ctx, l.Address, facts)
}

// Never wait on the network in the unsealed proxy. A cold/expired quote or
// pending verdict keeps the line blocked until the warmer verifies it.
func (r *Router) lineReady(l *teeLine) bool {
	u, err := deriveQuoteURL(l.Endpoint)
	if err != nil {
		return false
	}
	q, ok := l.verifier.quoteCache.get(u)
	q.facts.record.teeTLS = true
	return ok && r.judgeOSRecord(q.facts.record.os, true).verdict == VerdictPass &&
		r.judgeRecord(l.Address, q.facts.record, true).verdict == VerdictPass &&
		r.runtimePasses(r.judgeRuntime(q.facts.runtime, lookup{start: true}).verdict)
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
		return errors.New("TeeTLS launch manifest mismatch")
	}

	// An approved compose may run in several CVMs. Do not accept a
	// signed quote relayed from a different Phala application.
	appID, err := l.verifier.readAppID(q.body, rtmr3, l.Endpoint)
	if errors.Is(err, errReaderFailed) {
		return err
	}
	if err != nil || !strings.HasPrefix(l.Endpoint, "https://"+appID+"-") {
		return errors.New("TeeTLS endpoint does not match attested app-id")
	}
	h := sha3.NewLegacyKeccak256()
	h.Write(q.body)
	if !signedBy(string(h.Sum(nil)), q.signature, signer) {
		return errors.New("TeeTLS quote response signature does not match attested signer")
	}
	if !quoteAdvertisesRespBind(q.body) {
		return errors.New("missing TeeTLS response binding")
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
	if r.Text != hashes+":centralized:"+r.Vendor || !signedBy(r.Text, r.Signature, p.SignerAddr) {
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

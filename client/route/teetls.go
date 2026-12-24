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
)

// TeeLines keeps the latest discovery per synthetic address. Each endpoint
// gets an isolated quote cache. In-flight requests retain their own snapshot.
type TeeLines struct {
	mu       sync.Mutex
	current  map[string]teeEntry
	client   *http.Client
	verifier *attest.Verifier
	logger   *slog.Logger
}

type teeEntry struct {
	line              *teeLine
	previewed, listed time.Time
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
		current: make(map[string]teeEntry),
		client: &http.Client{
			Transport:     tr,
			Timeout:       20 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		// The outer router enforces OS and compose records after DCAP verification.
		verifier: attest.New(attest.BootChainPolicy{}, attest.WithMeasurementMode(attest.ModeWarn), attest.WithQuoteParser(dcap.NewQuoteParser(cfg))),
	}
}

func (d *TeeLines) snapshot() map[string]*teeLine {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.expire(time.Now())
	out := make(map[string]*teeLine, len(d.current))
	for addr, entry := range d.current {
		out[addr] = entry.line
	}
	return out
}

const (
	maxTeeLines     = 256
	teeDiscoveryTTL = 30 * time.Minute
)

// Bound background work after a line is retired. The catalog can keep
// an address blocked, but only a fresh preview keeps its origin warm.
// Caller holds d.mu.
func (d *TeeLines) expire(now time.Time) {
	for addr, entry := range d.current {
		if now.Sub(entry.previewed) <= teeDiscoveryTTL {
			continue
		}
		if now.Sub(entry.listed) > teeDiscoveryTTL {
			delete(d.current, addr)
		} else if entry.line != nil {
			entry.line = nil
			d.current[addr] = entry
		}
	}
}

// An empty origin records a catalog observation only. Discovery never
// authenticates a line. Its quote must still pass approval before use.
func (d *TeeLines) discover(addr, origin string) *teeLine {
	addr = strings.ToLower(addr)
	if !isAddress(addr) || !isTeeLineAddress(addr) || (origin != "" && !teeOrigin.MatchString(origin)) {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	if _, known := d.current[addr]; !known && len(d.current) >= maxTeeLines {
		d.expire(now)
		if len(d.current) >= maxTeeLines {
			return nil
		}
	}
	entry := d.current[addr]
	if origin == "" {
		entry.listed = now
	} else {
		entry.previewed = now
		if entry.line == nil || entry.line.Endpoint != origin {
			v := New("", WithQuoteVerification(d.verifier, d.logger), WithHTTPClient(d.client))
			entry.line = &teeLine{Address: addr, Endpoint: origin, verifier: v}
			v.linePolicy = entry.line
		}
	}
	d.current[addr] = entry
	return entry.line
}

func validVendor(id *string) bool {
	return id != nil && *id != "" && !strings.ContainsAny(*id, ": \t\r\n")
}

func (r *Router) teeEnforced() bool {
	return r.lines != nil && r.providerEnforce && r.osRecords != nil && r.records != nil && r.releases != nil
}

func (r *Router) previewTeeLine(ep endpoint.Endpoint, p previewProvider) *teeLine {
	if !r.teeEnforced() || !teeLineEndpoint(ep) || !validVendor(p.ProviderIdentity) || p.Endpoint == "" {
		return nil
	}
	return r.lines.discover(p.Address, p.Endpoint)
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
// chooses a candidate but cannot approve its OS or scoped compose.
func (r *Router) approveLine(ctx context.Context, l *teeLine, facts quoteFacts) error {
	if !r.teeEnforced() {
		return upstream(0, refusal(errors.New("TeeTLS registry enforcement required")))
	}
	os := r.awaitOSRecord(ctx, facts.record.os)
	if os.verdict != VerdictPass {
		return upstream(0, refusal(fmt.Errorf("TeeTLS OS image not approved: %s", os.verdict)))
	}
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
	appID, err := evidence.LoggedAppID(q.body, rtmr3)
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

func teeLineEndpoint(ep endpoint.Endpoint) bool {
	switch ep.Path {
	case endpoint.Chat.Path, endpoint.Anthropic.Path, endpoint.Image.Path, endpoint.Speech.Path, endpoint.Embedding.Path, endpoint.Decisions.Path:
		return true
	}
	return false
}

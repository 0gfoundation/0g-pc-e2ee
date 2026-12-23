package route

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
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

// TeeLines is an operator-owned trust root. A preview can select a configured
// line, but cannot supply its verification policy or credential destination.
type TeeLines map[string]*teeLine
type teeLine struct {
	Address       string              `json:"address"`
	Endpoint      string              `json:"endpoint"`
	ProofEnv      string              `json:"proof_env"`
	MRTD          string              `json:"mrtd"`
	RTMR1         string              `json:"rtmr1"`
	RTMR2         string              `json:"rtmr2"`
	Compose       string              `json:"compose_sha256"`
	Vendors       map[string][]string `json:"vendors"`
	DefaultVendor string              `json:"default_vendor"`
	token         string
	verifier      *Router
}

func WithTeeLines(lines TeeLines) Option { return func(r *Router) { r.lines = lines } }

func validDigest(s string, n int) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == n && s == strings.ToLower(s)
}

// LoadTeeLines validates the entire policy before any credential is used.
// Each endpoint is an origin, never a path or a redirect target.
func LoadTeeLines(path string, cfg dcap.Config, logger *slog.Logger) (TeeLines, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseTeeLines(raw, "", cfg, logger)
}

// LoadPinnedTeeLines verifies the exact policy bytes against a literal digest in
// the measured compose. The injected policy cannot select another secret.
func LoadPinnedTeeLines(encoded, digest string, cfg dcap.Config, logger *slog.Logger) (TeeLines, error) {
	raw, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || !validDigest(digest, 32) || fmt.Sprintf("%x", sha256.Sum256(raw)) != digest {
		return nil, errors.New("invalid TeeTLS policy encoding or digest")
	}
	return parseTeeLines(raw, "TEETLS_PROOF_TOKEN", cfg, logger)
}

func parseTeeLines(raw []byte, requiredEnv string, cfg dcap.Config, logger *slog.Logger) (TeeLines, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var list []teeLine
	if dec.Decode(&list) != nil || len(list) == 0 || dec.Decode(new(any)) != io.EOF {
		return nil, errors.New("expected a nonempty TeeTLS policy array")
	}
	lines := make(TeeLines)
	parser := dcap.NewQuoteParser(cfg)
	for i := range list {
		l := &list[i]
		u, e := url.Parse(l.Endpoint)
		addr := strings.ToLower(l.Address)
		if !isAddress(addr) || !strings.HasPrefix(addr, supplyLineAddressPrefix) || lines[addr] != nil {
			return nil, fmt.Errorf("invalid or duplicate TeeTLS identity at index %d", i)
		}
		if e != nil || u.Hostname() == "" || u.User != nil || u.Scheme != "https" || l.Endpoint != "https://"+u.Host {
			return nil, fmt.Errorf("invalid TeeTLS origin at index %d", i)
		}
		if requiredEnv != "" && l.ProofEnv != requiredEnv {
			return nil, errors.New("unexpected TeeTLS proof credential name")
		}
		l.token = os.Getenv(l.ProofEnv)
		if len(l.token) < 32 || strings.ContainsAny(l.token, " \t\n\r") {
			return nil, fmt.Errorf("missing or invalid TeeTLS proof credential at index %d", i)
		}
		if len(l.Vendors) == 0 || (l.DefaultVendor != "" && (len(l.Vendors) != 1 || len(l.Vendors[l.DefaultVendor]) == 0)) || !validDigest(l.Compose, 32) {
			return nil, fmt.Errorf("missing or invalid TeeTLS vendor or compose pin at index %d", i)
		}
		for vendor, pins := range l.Vendors {
			if vendor == "" || strings.ContainsAny(vendor, ": \t\r\n") || len(pins) == 0 {
				return nil, errors.New("invalid TeeTLS vendor")
			}
			for _, pin := range pins {
				if !validDigest(pin, 32) {
					return nil, errors.New("invalid TeeTLS leaf SHA256")
				}
			}
		}
		for _, reg := range []string{l.MRTD, l.RTMR1, l.RTMR2} {
			if reg != strings.ToLower(reg) {
				return nil, fmt.Errorf("invalid TeeTLS boot pin at index %d: expected lowercase hex", i)
			}
		}
		boot, err := evidence.ParseBootChain(l.MRTD, l.RTMR1, l.RTMR2)
		if err != nil {
			return nil, fmt.Errorf("invalid TeeTLS boot pin at index %d: %w", i, err)
		}
		v := attest.New(attest.BootChainPolicy{Allowed: []attest.BootChain{boot}}, attest.WithMeasurementMode(attest.ModeEnforce), attest.WithQuoteParser(parser))
		// Dedicated cache per policy: a chain provider's cached quote must never
		// satisfy the independent line policy, even if the URLs coincide.
		hc := &http.Client{
			Transport:     core.NewPooledTransport(),
			Timeout:       20 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
		l.verifier = New("", WithQuoteVerification(v, logger), WithHTTPClient(hc))
		l.verifier.linePolicy = l
		lines[addr] = l
	}
	return lines, nil
}

func (l *teeLine) vendor(id *string) string {
	if id == nil || *id == "" {
		return l.DefaultVendor
	}
	return *id
}

// Keep ordinary brokers in order. Standard lines and untrusted TEE claims
// must never trigger a quote fetch or a credentialed signature lookup.
func (lines TeeLines) candidates(ps []previewProvider) []previewProvider {
	out := ps[:0:0]
	for _, p := range ps {
		addr := strings.ToLower(p.Address)
		if !strings.HasPrefix(addr, supplyLineAddressPrefix) && !p.TEEEnabled {
			out = append(out, p)
			continue
		}
		l := lines[addr]
		if l != nil && p.TEEEnabled && p.Endpoint == l.Endpoint && len(l.Vendors[l.vendor(p.ProviderIdentity)]) != 0 {
			out = append(out, p)
		}
	}
	return out
}

func (l *teeLine) materialize(ctx context.Context, p previewProvider, up string, stale crypto.PublicKey) (core.Provider, error) {
	q, _, err := l.verifier.freshProvider(ctx, l.Endpoint, stale)
	if err != nil {
		return core.Provider{}, err
	}
	// Keep the signer and encryption key from the same verified snapshot.
	// Refreshing the cache must not change the signer for an in-flight request.
	vendor := l.vendor(p.ProviderIdentity)
	return core.Provider{
		TeeRoute: &core.TeeRoutePolicy{Vendor: vendor, Pins: l.Vendors[vendor]},
		URL:      up, Endpoint: l.Endpoint, Address: p.Address,
		RouterProviderIdentity: p.ProviderIdentity, Model: p.CanonicalID,
		EncPubKey: q.encPub, SignerAddr: q.signer, BindResponse: true,
	}, nil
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

func (l *teeLine) checkQuote(q quoteReply, signer string, composeHash [attest.ComposeHashLen]byte, haveHash bool) error {
	if !haveHash || hex.EncodeToString(composeHash[:]) != l.Compose || len(q.appCompose) == 0 || evidence.GateAppCompose(q.appCompose, composeHash) != nil {
		return errors.New("TeeTLS launch manifest mismatch")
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
func (l *teeLine) decodeProof(body []byte, p core.Provider) (proof.ChatSignature, error) {
	var s struct {
		proof.ChatSignature
		Route struct {
			proof.ChatSignature
			Vendor string `json:"provider_identity"`
			Type   string `json:"provider_type"`
			Leaf   string `json:"tls_cert_fingerprint"`
		} `json:"routing_proof"`
	}
	if json.Unmarshal(body, &s) != nil {
		return proof.ChatSignature{}, errors.New("invalid TeeTLS proof")
	}
	r := s.Route
	_, hashes, ok := strings.Cut(s.Text, ":")
	if !ok || r.Type != "centralized" || r.Vendor != l.vendor(p.RouterProviderIdentity) || !slices.Contains(l.Vendors[r.Vendor], r.Leaf) {
		return proof.ChatSignature{}, errors.New("TeeTLS vendor or leaf fingerprint mismatch")
	}
	if r.Text != hashes+":centralized:"+r.Vendor+":"+r.Leaf || !signedBy(r.Text, r.Signature, p.SignerAddr) {
		return proof.ChatSignature{}, errors.New("TeeTLS routing proof mismatch")
	}
	return s.ChatSignature, nil
}

func teeLineEndpoint(ep endpoint.Endpoint) bool {
	switch ep.Path {
	case endpoint.Chat.Path, endpoint.Anthropic.Path, endpoint.Image.Path, endpoint.AsyncImage.Path, endpoint.Speech.Path, endpoint.Embedding.Path, endpoint.Decisions.Path:
		return true
	}
	return false
}

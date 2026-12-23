package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/evidence"
	"github.com/0gfoundation/0g-pc-e2ee/client/registry"
)

var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

// What a run does with a certificate.
const (
	actRevoke  = "revoke"  // it may be revoked
	actSkip    = "skip"    // nothing to do: expired, or revoked already
	actRefuse  = "refuse"  // it must not be revoked
	actRevoked = "revoked" // the CA accepted the revocation
	actFailed  = "failed"  // the CA did not
)

// target is one certificate and what was decided about it. It is also the entry the
// run's -out document carries, which 0g-pc-records files.
type target struct {
	CertSHA256 string    `json:"cert_sha256"`
	Serial     string    `json:"serial"`
	Issuer     string    `json:"issuer"`
	NotBefore  time.Time `json:"not_before"`
	NotAfter   time.Time `json:"not_after"`
	// ComposeHash is the release the certificate's evidence proves, and RecordState the
	// state of its GATEWAY record now (registry.Verdict.State). Empty without evidence.
	ComposeHash string `json:"compose_hash,omitempty"`
	RecordState string `json:"record_state,omitempty"`
	Action      string `json:"action"`
	Detail      string `json:"detail"`
	// RequestedAt is when the CA accepted the revocation, and Reason the one given.
	RequestedAt *time.Time `json:"requested_at,omitempty"`
	Reason      string     `json:"reason,omitempty"`

	der []byte
	// foreign: it is for other names too, a wildcard over the domain say.
	foreign bool
}

// archive is a checkout of 0g-pc-records' evidence branch.
type archive struct {
	fsys   fs.FS
	domain string
}

func (a archive) evidenceDir() string { return path.Join("evidence", "dstack", a.domain) }
func (a archive) historyDir() string  { return path.Join("ct-history", a.domain) }

// certs lists the digest of every certificate on file for the domain: those with
// evidence and those Certificate Transparency showed.
func (a archive) certs() ([]string, error) {
	seen := map[string]bool{}
	for _, d := range []string{a.evidenceDir(), a.historyDir()} {
		ents, err := fs.ReadDir(a.fsys, d)
		if err != nil {
			return nil, fmt.Errorf("%w: is -archive a checkout of 0g-pc-records' evidence branch?", err)
		}
		for _, e := range ents {
			if e.IsDir() && sha256Hex.MatchString(e.Name()) {
				seen[e.Name()] = true
			}
		}
	}
	out := make([]string, 0, len(seen))
	for c := range seen {
		out = append(out, c)
	}
	sort.Strings(out)
	return out, nil
}

// cert is the certificate with this digest, from whichever file holds it. The digest
// is of the bytes, so where they came from does not matter.
func (a archive) cert(sum string) (*x509.Certificate, error) {
	files := []string{path.Join(a.historyDir(), sum, "cert.der")}
	quotes, err := fs.ReadDir(a.fsys, path.Join(a.evidenceDir(), sum))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	for _, q := range quotes {
		files = append(files, path.Join(a.evidenceDir(), sum, q.Name(), "bundle", "cert-"+a.domain+".pem"))
	}
	for _, f := range files {
		b, err := fs.ReadFile(a.fsys, f)
		if err != nil {
			continue
		}
		if p, _ := pem.Decode(b); p != nil {
			b = p.Bytes
		}
		if digest(b) == sum {
			return x509.ParseCertificate(b)
		}
	}
	return nil, fmt.Errorf("certificate %s is not in the archive", sum)
}

func digest(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// assess decides whether a certificate may be revoked. Only two things make revoking
// right: nobody is served it, and the release it belongs to is no longer approved. What
// cannot be established is refused, except, with -accept-undecided, a certificate whose
// release is unknown or whose registry is not deployed: that is a person's call.
func (r *run) assess(ctx context.Context, sum string) (*target, error) {
	leaf, err := r.archive.cert(sum)
	if err != nil {
		return nil, err
	}
	t := &target{
		CertSHA256: sum, Serial: hex.EncodeToString(leaf.SerialNumber.Bytes()), Issuer: leaf.Issuer.String(),
		NotBefore: leaf.NotBefore.UTC(), NotAfter: leaf.NotAfter.UTC(), der: leaf.Raw,
	}
	decide := func(action, format string, a ...any) (*target, error) {
		t.Action, t.Detail = action, fmt.Sprintf(format, a...)
		return t, nil
	}
	if !r.now().Before(leaf.NotAfter) {
		return decide(actSkip, "expired")
	}
	// The authorization covers this domain alone. A wildcard over it is someone else's.
	if len(leaf.DNSNames) != 1 || !strings.EqualFold(leaf.DNSNames[0], r.names.domain) || len(leaf.IPAddresses) > 0 {
		t.foreign = true
		return decide(actRefuse, "it is for %s, not for %s alone", strings.Join(leaf.DNSNames, ", "), r.names.domain)
	}
	if !slices.Contains(leaf.Issuer.Organization, "Let's Encrypt") {
		return decide(actRefuse, "issued by %s: revoke it at that CA", leaf.Issuer)
	}

	// The release first, whatever is decided below: -compose selects by it.
	sub, err := fs.Sub(r.archive.fsys, r.archive.evidenceDir())
	if err != nil {
		return nil, err
	}
	res, err := evidence.VerifyArchivedCert(sub, r.names.domain, sum, r.verify)
	if err != nil {
		return nil, err
	}
	rel := r.release(res)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	t.ComposeHash, t.RecordState = rel.compose, rel.state

	if where := r.served[sum]; where != "" {
		return decide(actRefuse, "served now, by %s", where)
	}
	if rc := res.Revocation; rc != nil && rc.State == evidence.RevocationRevoked {
		return decide(actSkip, "already revoked, at %s (%s)", rc.RevokedAt.UTC().Format(time.RFC3339), rc.Reason)
	}
	switch {
	case rel.blocked:
		return decide(actRefuse, "%s", rel.detail)
	case rel.retired:
		return decide(actRevoke, "%s", rel.detail)
	case r.acceptUndecided:
		return decide(actRevoke, "%s; accepted (-accept-undecided)", rel.detail)
	}
	return decide(actRefuse, "%s (-accept-undecided to revoke it all the same)", rel.detail)
}

// releaseState is what a certificate's evidence and the registry say about the release
// it belongs to. Neither blocked nor retired: undecided.
type releaseState struct {
	compose, state string // empty when no record proves a compose hash
	blocked        bool   // still approved, or it cannot be told
	retired        bool   // proven, and not approved now
	detail         string
}

// release judges the certificate's release as if it were issued now: what is asked is
// whether the release may still run, not whether it was approved at issuance. A record
// that does not prove its compose hash can stop the revocation, never allow it.
func (r *run) release(res evidence.CertResult) releaseState {
	out := releaseState{detail: "no evidence on file proves which release it belongs to"}
	for _, rec := range res.Records {
		if !sha256Hex.MatchString(rec.ComposeHash) {
			continue
		}
		var d [32]byte
		hex.Decode(d[:], []byte(rec.ComposeHash)) // cannot fail: it is 64 hex digits
		proven := true
		for _, s := range []int{evidence.StepEvidence, evidence.StepQuote, evidence.StepBinding, evidence.StepEventLog} {
			proven = proven && rec.Steps[s].Outcome == evidence.Pass
		}
		v := r.verify.Registry(registry.KindGateway, d, r.now())
		state := v.State()
		if proven {
			out.compose, out.state = rec.ComposeHash, state
		}
		name := "its release " + rec.ComposeHash[:12] + "…"
		switch state {
		case "retired", "revoked", "compromised", "absent":
			if proven && !out.blocked {
				out.retired, out.detail = true, fmt.Sprintf("%s is %s in the registry", name, state)
			}
		case string(registry.NotCovered):
			if proven && !out.blocked {
				out.detail = fmt.Sprintf("%s: %s, so nothing says it is retired", name, v.Detail)
			}
		case string(registry.Approved):
			out.blocked, out.detail = true, name+" is approved now; retire its record first"
		case "pending":
			out.blocked, out.detail = true, name+" has a record on its way into force"
		default:
			out.blocked, out.detail = true, name+": "+v.Detail
		}
	}
	return out
}

// readServed records every certificate being served now: at the public name and on
// each side directly. The standby's counts as much as the live one: it is what a
// rollback serves.
//
// The public name and the live side must answer, with a certificate that verifies:
// without them there is no telling what is served. Another side may be gone while its
// DNS records are still there, which is how a retired side normally looks, so for those
// an unanswered connection is only reported; the registry still guards its certificate.
func (r *run) readServed(ctx context.Context, sw switches) error {
	r.served = map[string]string{}
	add := func(host, name string, must bool) error {
		var leaf *x509.Certificate
		var err error
		for try := range 3 {
			if try > 0 && r.sleep(ctx, 3*time.Second) != nil {
				break
			}
			if leaf, err = r.probe(ctx, host, must); err == nil {
				break
			}
		}
		if err != nil {
			if must {
				return fmt.Errorf("cannot tell what %s serves: %s: %w", name, host, err)
			}
			r.logf("%-12s no answer at %s (%v)", name, host, err)
			return nil
		}
		sum := digest(leaf.Raw)
		r.logf("%-12s serves %s", name, sum)
		if r.served[sum] == "" {
			r.served[sum] = name
		}
		return nil
	}
	if err := add(r.names.domain, "the public name", true); err != nil {
		return err
	}
	for _, s := range sw.sides {
		live := s.label == sw.live
		name := "side " + s.label
		if live {
			name += " (live)"
		}
		if len(s.hosts) == 0 {
			if live {
				return fmt.Errorf("cannot tell what %s serves: it %s", name, s.missing)
			}
			r.logf("%-12s %s", name, s.missing)
		}
		for _, h := range s.hosts {
			if err := add(h, name, live); err != nil {
				return err
			}
		}
	}
	return nil
}

// probeTLS is the certificate host presents. With verify it must be a trusted one for
// domain; the name asked for is host's own, which is how the platform's gateway routes
// to a side.
func probeTLS(domain string) func(ctx context.Context, host string, verify bool) (*x509.Certificate, error) {
	return func(ctx context.Context, host string, verify bool) (*x509.Certificate, error) {
		return dialLeaf(ctx, net.JoinHostPort(host, "443"), host, domain, nil, verify)
	}
}

func dialLeaf(ctx context.Context, addr, sni, domain string, roots *x509.CertPool, verify bool) (*x509.Certificate, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	// Verified below, against domain rather than the name connected to.
	d := tls.Dialer{Config: &tls.Config{ServerName: sni, InsecureSkipVerify: true}}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	chain := conn.(*tls.Conn).ConnectionState().PeerCertificates
	if verify {
		pool := x509.NewCertPool()
		for _, c := range chain[1:] {
			pool.AddCert(c)
		}
		if _, err := chain[0].Verify(x509.VerifyOptions{DNSName: domain, Intermediates: pool, Roots: roots}); err != nil {
			return nil, err
		}
	}
	return chain[0], nil
}

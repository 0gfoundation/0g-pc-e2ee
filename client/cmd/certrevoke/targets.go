package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io/fs"
	"net"
	"regexp"
	"slices"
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
	// Revocation is what the CA's CRL said before the run (GATEWAY-EVIDENCE.md §6.4).
	Revocation string `json:"revocation,omitempty"`
	// Action is one of the constants above. "revoke" after a run that applied means it
	// did not get that far.
	Action string `json:"action"`
	Detail string `json:"detail"`
	// RequestedAt is when the CA accepted the revocation, and Reason the one given.
	RequestedAt *time.Time `json:"requested_at,omitempty"`
	Reason      string     `json:"reason,omitempty"`

	der []byte
	// foreign: it is for other names too, a wildcard over the domain say.
	foreign bool
	// claims are the compose hashes its evidence names, proven or not.
	claims []string
}

// assess decides whether a certificate may be revoked. Only two things make revoking
// right: nobody is served it, and the release it belongs to is no longer approved. What
// cannot be established is refused, except, with -accept-undecided, a certificate whose
// release is unknown or not said to be retired: that is a person's call.
func (r *run) assess(ctx context.Context, named string) (*target, error) {
	sum, leaf, err := r.archive.find(named)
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
	// The CRL is asked below, for certificates without evidence too.
	cfg := r.verify
	cfg.Revocation = nil
	res, err := evidence.VerifyArchivedCert(sub, r.names.domain, sum, cfg)
	if err != nil {
		return nil, err
	}
	rel := r.release(ctx, res)
	t.ComposeHash, t.RecordState, t.claims = rel.compose, rel.state, rel.claims
	rc := r.verify.Revocation(leaf, r.archive.chains)
	t.Revocation = string(rc.State)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	if where := r.served[certID(leaf)]; where != "" {
		return decide(actRefuse, "served now, by %s", where)
	}
	if rc.State == evidence.RevocationRevoked {
		return decide(actSkip, "already revoked, at %s (%s)", rc.RevokedAt.UTC().Format(time.RFC3339), rc.Reason)
	}
	if rc.State.Undecided() {
		rel.detail += "; whether it is revoked already could not be checked: " + rc.Detail
	}
	switch {
	case rel.standing == blocked:
		return decide(actRefuse, "%s", rel.detail)
	case rel.standing == retired:
		return decide(actRevoke, "%s", rel.detail)
	case !r.acceptUndecided:
		return decide(actRefuse, "%s (-accept-undecided to revoke it all the same)", rel.detail)
	case len(r.silent) > 0:
		// Nothing else would stop this certificate from being the one such a side serves.
		return decide(actRefuse, "%s; and side %s publishes an address but shows no certificate, so it may be serving this one (-gone if its CVM is deleted)",
			rel.detail, strings.Join(r.silent, ", "))
	}
	return decide(actRevoke, "%s; accepted (-accept-undecided)", rel.detail)
}

// standing is what the evidence and the registry say about a release, or about all the
// releases a certificate's records name. The greatest one holds.
type standing int

const (
	unproven  standing = iota // no record proves which release it is
	retired                   // proven, and its record was ended
	undecided                 // nothing says it is retired
	blocked                   // still approved, or it cannot be told
)

// releaseState is the standing of the release a certificate belongs to.
type releaseState struct {
	standing
	compose, state string   // the release that decided; empty when no record proves one
	claims         []string // every compose hash a record names, proven or not
	detail         string
}

// release judges the certificate's release as if it were issued now: what is asked is
// whether the release may still run, not whether it was approved at issuance. What
// proves a record's compose hash is every step but the approval of the compose itself:
// the event log that names it is only as good as the OS image that wrote it.
//
// Records can name several releases, of a CVM upgraded in place say, and any of them may
// be the one still holding the key. So the certificate is retired only when every one of
// them is. A record that proves nothing can stop the revocation, never allow it.
func (r *run) release(ctx context.Context, res evidence.CertResult) releaseState {
	out := releaseState{detail: "no evidence on file proves which release it belongs to"}
	for _, rec := range res.Records {
		if !sha256Hex.MatchString(rec.ComposeHash) {
			if out.standing < undecided {
				out.standing, out.compose, out.state = undecided, "", ""
				out.detail = "a record on file does not say which release it is of"
			}
			continue
		}
		var d [32]byte
		hex.Decode(d[:], []byte(rec.ComposeHash)) // cannot fail: it is 64 hex digits
		proven := true
		for i, s := range rec.Steps {
			// Skipped did not apply, which counts as a pass (§6): V5, where the quote
			// itself carries the compose hash.
			ok := s.Outcome == evidence.Pass || s.Outcome == evidence.Skipped
			proven = proven && (i == evidence.StepCodeIdentity || ok)
		}
		state, detail := recordNow(r.registry(ctx, d))
		out.claims = append(out.claims, rec.ComposeHash)

		name := "its release " + rec.ComposeHash[:12] + "…"
		var is standing
		switch state {
		case "retired", "revoked", "compromised":
			if !proven {
				continue
			}
			is, detail = retired, fmt.Sprintf("%s is %s in the registry", name, state)
		case string(registry.NotCovered), earlierOnly, "absent":
			// No record is not a retired one: a side can run a release that was never
			// published, from before the registry or by mistake.
			is, detail = undecided, fmt.Sprintf("%s: %s, so nothing says it is retired", name, detail)
		case string(registry.Approved):
			is, detail = blocked, name+" is approved now; retire its record first"
		case "pending":
			is, detail = blocked, name+" has a record on its way into force"
		default:
			is, detail = blocked, name+": "+detail
		}
		if is <= out.standing {
			continue
		}
		out.standing, out.detail, out.compose, out.state = is, detail, "", ""
		if proven {
			out.compose, out.state = rec.ComposeHash, state
		}
	}
	return out
}

// earlierOnly is the state of a record that is in force in an earlier deployment of the
// registry and that the current one does not hold. It may have been left behind because
// the release was over, or not have been taken over yet: only a person can say.
const earlierOnly = "earlier_only"

// recordNow is a record's state from its verdict in each deployment, oldest first.
func recordNow(vs []registry.Verdict) (state, detail string) {
	for i := len(vs) - 1; i >= 0; i-- {
		switch s := vs[i].State(); {
		case s == "absent":
			continue
		case i < len(vs)-1 && (s == "approved" || s == "pending"):
			return earlierOnly, "its record was never retired in the registry's earlier deployment, and the current one has none"
		default:
			return s, vs[i].Detail
		}
	}
	return "absent", "the registry has no record of it"
}

// readServed records every certificate being served now: at the public name and on
// each side directly. The standby's counts as much as the live one: it is what a
// rollback serves.
//
// The public name and the live side must answer, with a certificate that verifies:
// without them there is no telling what is served. Another side may be gone while its
// DNS records are still there, which is how a retired side normally looks and also how
// an outage does. Those are kept in r.silent unless -gone names them: the registry
// guards the certificate of a side that is only out of reach, and where the registry
// decides nothing, assess refuses.
func (r *run) readServed(ctx context.Context, sw switches) error {
	r.served, r.silent = map[string]string{}, nil
	add := func(host, name string, must bool) (bool, error) {
		var leaf *x509.Certificate
		var err error
		for try := range 3 {
			if try > 0 && r.sleep(ctx, 3*time.Second) != nil {
				break
			}
			if leaf, err = r.probe(ctx, host, must); err == nil {
				// The platform's own certificate, say, is not the side answering.
				if err = leaf.VerifyHostname(r.names.domain); err == nil {
					break
				}
			}
		}
		if err != nil {
			if must {
				return false, fmt.Errorf("cannot tell what %s serves: %s: %w", name, host, err)
			}
			r.logf("%-12s no answer at %s (%v)", name, host, err)
			return false, nil
		}
		r.logf("%-12s serves %s", name, digest(leaf.Raw))
		if id := certID(leaf); r.served[id] == "" {
			r.served[id] = name
		}
		return true, nil
	}
	if slices.Contains(r.gone, sw.live) {
		return fmt.Errorf("-gone names side %s, which is live", sw.live)
	}
	if _, err := add(r.names.domain, "the public name", true); err != nil {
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
		silent := s.published && len(s.hosts) == 0
		for _, h := range s.hosts {
			ok, err := add(h, name, live)
			if err != nil {
				return err
			}
			silent = silent || !ok
		}
		if silent && !slices.Contains(r.gone, s.label) {
			r.silent = append(r.silent, s.label)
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

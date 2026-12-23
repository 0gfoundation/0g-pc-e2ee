package evidence

// crl.go is the certificate-revocation check of protocol/GATEWAY-EVIDENCE.md §6.4:
// has the CA revoked the certificate under test, read from the CRL the certificate
// names and verified with the CA that issued the certificate.

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
	"golang.org/x/crypto/x509roots/fallback/bundle"
)

// RevocationState is the outcome of the §6.4 check.
type RevocationState string

const (
	// RevocationClear: the CA's current CRL covers the certificate and does not list it.
	RevocationClear RevocationState = "not_revoked"
	// RevocationRevoked: the CA's current CRL lists the certificate. It fails from RevokedAt.
	RevocationRevoked RevocationState = "revoked"
	// RevocationUnknown: the certificate has not expired and the check could not
	// decide (no CRL named, no path to a trusted CA, or a CRL that is
	// unreachable, stale, not verifiable or not covering it).
	RevocationUnknown RevocationState = "unknown"
	// RevocationExpired: the certificate is past notAfter. CAs drop expired
	// certificates from their CRLs, so the CRL no longer says anything about it.
	RevocationExpired RevocationState = "expired"
	// RevocationSkipped: the certificate has not expired and the caller asked not to
	// check it (SkipRevocation). Like RevocationUnknown, not a pass.
	RevocationSkipped RevocationState = "not_checked"
)

// Undecided reports whether the check left open if the certificate is revoked: it
// could not decide, or was skipped. Neither is evidence against the certificate, and
// neither lets it count as fully verified.
func (s RevocationState) Undecided() bool {
	return s == RevocationUnknown || s == RevocationSkipped
}

// RevocationCheck is the result of checking one certificate against its CA's CRL.
type RevocationCheck struct {
	State RevocationState
	// URL is the CRL the certificate names, when the check got as far as reading it off.
	URL string
	// RevokedAt and Reason are the CRL entry's, when State is RevocationRevoked. Reason is the
	// RFC 5280 CRLReason name; "unspecified" when the entry carries none.
	RevokedAt time.Time
	Reason    string
	// ThisUpdate and NextUpdate are the CRL's, when one was parsed and verified.
	ThisUpdate, NextUpdate time.Time
	// Detail says what was found, or why the check could not decide.
	Detail string
}

const (
	// maxCRLBytes bounds one CRL download. Let's Encrypt shards its CRLs (a few hundred
	// kilobytes each); a mass revocation can make one much larger.
	maxCRLBytes = 16 << 20
	// maxCRLCache bounds what one checker keeps for reuse. A CRL past it is still
	// judged, and fetched again if another certificate names it.
	maxCRLCache = 64 << 20
	// crlFetchTimeout bounds one CRL download, which also never takes more than a
	// quarter of the time the run has left: a CA that does not answer must not use up
	// the time the other certificates' checks need.
	crlFetchTimeout = 10 * time.Second
)

// crlClockSkew tolerates a verifier clock slightly behind the CA's.
const crlClockSkew = 5 * time.Minute

var (
	oidIssuingDistributionPoint = asn1.ObjectIdentifier{2, 5, 29, 28}
	oidDeltaCRLIndicator        = asn1.ObjectIdentifier{2, 5, 29, 27}
	oidAuthorityKeyID           = asn1.ObjectIdentifier{2, 5, 29, 35}
	oidCRLNumber                = asn1.ObjectIdentifier{2, 5, 29, 20}
)

// crlReasons are RFC 5280 §5.3.1's CRLReason names.
var crlReasons = map[int]string{
	0: "unspecified", 1: "keyCompromise", 2: "cACompromise", 3: "affiliationChanged",
	4: "superseded", 5: "cessationOfOperation", 6: "certificateHold",
	8: "removeFromCRL", 9: "privilegeWithdrawn", 10: "aACompromise",
}

// CRLReasonName is the RFC 5280 name of a CRLReason code.
func CRLReasonName(code int) string {
	if n, ok := crlReasons[code]; ok {
		return n
	}
	return fmt.Sprintf("reason %d", code)
}

// CRLURL is the CRL the certificate names: the first http or https URI among its CRL
// distribution points.
func CRLURL(leaf *x509.Certificate) (string, error) {
	for _, u := range leaf.CRLDistributionPoints {
		if p, err := url.Parse(u); err == nil && (p.Scheme == "http" || p.Scheme == "https") && p.Host != "" {
			return u, nil
		}
	}
	return "", errors.New("the certificate names no CRL distribution point")
}

// mozillaRoots are the CAs in Mozilla's root store, as this build carries it.
var mozillaRoots = sync.OnceValue(func() *x509.CertPool {
	pool := x509.NewCertPool()
	for r := range bundle.Roots() {
		c, err := x509.ParseCertificate(r.Certificate)
		if err != nil {
			continue // a root that does not parse vouches for nothing
		}
		if r.Constraint != nil {
			pool.AddCertWithConstraint(c, r.Constraint)
		} else {
			pool.AddCert(c)
		}
	}
	return pool
})

// issuingCA is the CA certificate that signed leaf: the second certificate of a path
// from leaf to one of roots, valid at now. chains are the certificate lists that may
// complete that path, one per source.
//
// With roots nil the path is looked for with mozillaRoots, then with the system's. The
// order matters on macOS and Windows, where system roots mean the platform's verifier.
// Apple's applies its own revocation data and rejects a certificate it knows to be
// revoked, which would leave no issuer to verify the CRL with, and so report as
// undecided the very certificates this check is for. Against a pool of its own,
// crypto/x509 builds the path itself, the same on every platform. The system's roots
// are left for a CA only this machine trusts.
//
// Verifying the leaf's signature is not enough to name the issuer. Anyone can file a
// record, so anyone can put beside the leaf a certificate that carries the CA's public
// key but not its CRL-signing right, or another key the same signature verifies under;
// taking it for the issuer would turn a revoked certificate's result into unknown. A
// path to a root holds only certificates a CA issued. Each chain is tried on its own,
// so what one record carries cannot spoil another's.
func issuingCA(leaf *x509.Certificate, chains [][]*x509.Certificate, roots *x509.CertPool, now time.Time) (*x509.Certificate, error) {
	if roots != nil {
		return issuingCAUnder(leaf, chains, roots, now)
	}
	if ca, err := issuingCAUnder(leaf, chains, mozillaRoots(), now); err == nil {
		return ca, nil
	}
	return issuingCAUnder(leaf, chains, nil, now)
}

// issuingCAUnder is issuingCA for one root pool; nil is the system's.
func issuingCAUnder(leaf *x509.Certificate, chains [][]*x509.Certificate, roots *x509.CertPool, now time.Time) (*x509.Certificate, error) {
	err := errors.New("no certificate chain was given")
	for _, chain := range chains {
		pool := x509.NewCertPool()
		for _, c := range chain {
			if c != nil {
				pool.AddCert(c)
			}
		}
		paths, verr := leaf.Verify(x509.VerifyOptions{
			Roots: roots, Intermediates: pool, CurrentTime: now,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		})
		if verr != nil {
			err = verr
			continue
		}
		for _, path := range paths {
			if len(path) > 1 {
				return path[1], nil
			}
		}
		err = errors.New("the certificate is itself a root")
	}
	return nil, err
}

// JudgeCRL decides §6.4 for leaf from der, the CRL read from crlURL. issuer is the CA
// certificate that signed leaf, already verified to a trusted root (issuingCA). now is
// the evaluation time.
func JudgeCRL(der []byte, crlURL string, leaf, issuer *x509.Certificate, now time.Time) RevocationCheck {
	rc := RevocationCheck{State: RevocationUnknown, URL: crlURL}
	unknown := func(format string, a ...any) RevocationCheck {
		rc.State, rc.Detail = RevocationUnknown, fmt.Sprintf(format, a...)
		return rc
	}
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		return unknown("CRL does not parse: %v", err)
	}
	if !bytes.Equal(crl.RawIssuer, leaf.RawIssuer) {
		return unknown("CRL issuer %q is not the certificate's issuer %q", crl.Issuer, leaf.Issuer)
	}
	if err := crl.CheckSignatureFrom(issuer); err != nil {
		return unknown("CRL signature does not verify with the certificate's issuer: %v", err)
	}
	rc.ThisUpdate, rc.NextUpdate = crl.ThisUpdate.UTC(), crl.NextUpdate.UTC()
	switch {
	case crl.ThisUpdate.After(now.Add(crlClockSkew)):
		return unknown("CRL thisUpdate %s is in the future", rc.ThisUpdate.Format(time.RFC3339))
	case crl.NextUpdate.IsZero():
		return unknown("CRL has no nextUpdate, so its freshness cannot be judged")
	case !now.Before(crl.NextUpdate):
		return unknown("CRL is stale: nextUpdate %s has passed", rc.NextUpdate.Format(time.RFC3339))
	}
	if err := crlCovers(crl, crlURL); err != nil {
		return unknown("%v", err)
	}
	for _, e := range crl.RevokedCertificateEntries {
		if e.SerialNumber != nil && e.SerialNumber.Cmp(leaf.SerialNumber) == 0 {
			rc.State = RevocationRevoked
			rc.RevokedAt = e.RevocationTime.UTC()
			rc.Reason = CRLReasonName(e.ReasonCode)
			rc.Detail = fmt.Sprintf("revoked by the CA at %s (%s)", rc.RevokedAt.Format(time.RFC3339), rc.Reason)
			return rc
		}
	}
	rc.State = RevocationClear
	rc.Detail = fmt.Sprintf("not on the CA's CRL (issued %s, next update by %s)",
		rc.ThisUpdate.Format(time.RFC3339), rc.NextUpdate.Format(time.RFC3339))
	return rc
}

// crlCovers checks that crl is a complete CRL for the certificates that name crlURL:
// not a delta CRL, not indirect, not restricted to some reasons or to CA or attribute
// certificates, and, when it carries an issuing distribution point, one that names
// crlURL. A sharded CA's other shards are validly signed too, so without that last
// check a shard that does not list the certificate could stand in for the one that does.
func crlCovers(crl *x509.RevocationList, crlURL string) error {
	for _, ext := range crl.Extensions {
		switch {
		case ext.Id.Equal(oidDeltaCRLIndicator):
			return errors.New("CRL is a delta CRL, which does not list every revocation")
		case ext.Id.Equal(oidIssuingDistributionPoint):
			idp, err := parseIssuingDistributionPoint(ext.Value)
			if err != nil {
				return fmt.Errorf("CRL issuing distribution point: %v", err)
			}
			switch {
			case idp.indirect:
				return errors.New("CRL is indirect")
			case idp.onlySomeReasons:
				return errors.New("CRL covers only some revocation reasons")
			case idp.onlyCACerts || idp.onlyAttributeCerts:
				return errors.New("CRL covers only CA or attribute certificates")
			case idp.relativeName:
				return errors.New("CRL names its distribution point relative to its issuer, which this verifier does not resolve")
			}
			// An extension that names no URL says the CRL is partial without saying
			// which part it is, so it does not match either.
			if len(idp.uris) == 0 {
				return errors.New("CRL has an issuing distribution point that names no URL, so what it covers is not known")
			}
			if !contains(idp.uris, crlURL) {
				return fmt.Errorf("CRL is for %v, not %s", idp.uris, crlURL)
			}
		case ext.Id.Equal(oidAuthorityKeyID), ext.Id.Equal(oidCRLNumber):
		case ext.Critical:
			return fmt.Errorf("CRL carries critical extension %v, which this verifier does not understand", ext.Id)
		}
	}
	return nil
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

// issuingDistributionPoint is RFC 5280 §5.2.5's extension, as far as §6.4 reads it.
type issuingDistributionPoint struct {
	uris                                           []string // fullName's URIs
	relativeName                                   bool     // nameRelativeToCRLIssuer
	onlyUserCerts, onlyCACerts, onlyAttributeCerts bool
	onlySomeReasons, indirect                      bool
}

func parseIssuingDistributionPoint(v []byte) (idp issuingDistributionPoint, err error) {
	bad := errors.New("malformed")
	s := cryptobyte.String(v)
	var seq cryptobyte.String
	if !s.ReadASN1(&seq, cbasn1.SEQUENCE) || !s.Empty() {
		return idp, bad
	}
	var dp cryptobyte.String
	var hasDP bool
	if !seq.ReadOptionalASN1(&dp, &hasDP, cbasn1.Tag(0).ContextSpecific().Constructed()) {
		return idp, bad
	}
	if hasDP {
		var full cryptobyte.String
		var hasFull bool
		if !dp.ReadOptionalASN1(&full, &hasFull, cbasn1.Tag(0).ContextSpecific().Constructed()) {
			return idp, bad
		}
		if !hasFull {
			idp.relativeName = true
		}
		for !full.Empty() {
			var name cryptobyte.String
			var tag cbasn1.Tag
			if !full.ReadAnyASN1(&name, &tag) {
				return idp, bad
			}
			if tag == cbasn1.Tag(6).ContextSpecific() { // uniformResourceIdentifier
				idp.uris = append(idp.uris, string(name))
			}
		}
	}
	boolean := func(tag int, out *bool) bool {
		var b cryptobyte.String
		var present bool
		if !seq.ReadOptionalASN1(&b, &present, cbasn1.Tag(tag).ContextSpecific()) {
			return false
		}
		if present {
			if len(b) != 1 {
				return false
			}
			*out = b[0] != 0
		}
		return true
	}
	if !boolean(1, &idp.onlyUserCerts) || !boolean(2, &idp.onlyCACerts) {
		return idp, bad
	}
	var reasons cryptobyte.String
	if !seq.ReadOptionalASN1(&reasons, &idp.onlySomeReasons, cbasn1.Tag(3).ContextSpecific()) {
		return idp, bad
	}
	if !boolean(4, &idp.indirect) || !boolean(5, &idp.onlyAttributeCerts) || !seq.Empty() {
		return idp, bad
	}
	return idp, nil
}

// RevocationChecker runs §6.4 for one certificate: leaf, and certificate lists that may
// link it to a root, one per source (a record's certificate file, a handshake).
type RevocationChecker func(ctx context.Context, leaf *x509.Certificate, chains [][]*x509.Certificate) RevocationCheck

// RevocationOptions are NewRevocationChecker's settings. The zero value is the default.
type RevocationOptions struct {
	// Client fetches the CRLs. Its timeout and redirect policy are not used: each
	// download has its own bound, and a redirect is not followed. Nil: http.DefaultClient.
	Client *http.Client
	// Roots are the CAs a certificate must chain to. Nil: Mozilla's, as this build
	// carries them, or the system's.
	Roots *x509.CertPool
	// Now is the evaluation time. Nil: time.Now.
	Now func() time.Time
}

func expiredCheck(leaf *x509.Certificate, now time.Time) (RevocationCheck, bool) {
	if now.Before(leaf.NotAfter) {
		return RevocationCheck{}, false
	}
	return RevocationCheck{State: RevocationExpired, Detail: fmt.Sprintf(
		"expired %s; CAs drop expired certificates from their CRLs", leaf.NotAfter.UTC().Format(time.RFC3339))}, true
}

// SkipRevocation is the checker of a run asked not to check: it fetches nothing and
// says so, so that a skipped check is reported as one rather than left out.
func SkipRevocation(_ context.Context, leaf *x509.Certificate, _ [][]*x509.Certificate) RevocationCheck {
	if rc, expired := expiredCheck(leaf, time.Now()); expired {
		return rc
	}
	return RevocationCheck{State: RevocationSkipped, Detail: "not checked, as asked"}
}

// NewRevocationChecker fetches each CRL once per checker, so a run over many
// certificates of one shard reads it once; the bytes are judged again for every
// certificate.
//
// A CRL is fetched only for a certificate that chains to a trusted root. The archive
// is open to anyone's records, and a certificate's CRL URL is whatever its signer
// wrote: without that rule a self-signed certificate could send the verifier to any
// address, one on its own network included. For the same reason redirects are not
// followed. A host that let a download time out is not asked again.
func NewRevocationChecker(o RevocationOptions) RevocationChecker {
	client := http.Client{}
	if o.Client != nil {
		client = *o.Client
	}
	client.Timeout = 0 // fetchCRL's context bounds it
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	now := o.Now
	if now == nil {
		now = time.Now
	}
	type fetched struct {
		der []byte
		err error
	}
	var mu sync.Mutex
	cache := map[string]fetched{}
	cached := 0
	stalled := map[string]error{} // by host
	get := func(ctx context.Context, u string) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		if f, ok := cache[u]; ok {
			return f.der, f.err
		}
		p, err := url.Parse(u)
		if err != nil {
			return nil, err
		}
		if err := stalled[p.Host]; err != nil {
			return nil, fmt.Errorf("%s did not answer in time earlier in this run (%w)", p.Host, err)
		}
		limit := crlFetchTimeout
		if d, ok := ctx.Deadline(); ok {
			limit = min(limit, time.Until(d)/4)
		}
		fctx, cancel := context.WithTimeout(ctx, limit)
		defer cancel()
		der, err := fetchCRL(fctx, &client, u)
		switch {
		case err != nil && ctx.Err() != nil: // the run ended, which says nothing about the CA
		case err != nil && fctx.Err() != nil:
			stalled[p.Host] = err
		case cached+len(der) <= maxCRLCache:
			cache[u] = fetched{der, err}
			cached += len(der)
		}
		return der, err
	}
	return func(ctx context.Context, leaf *x509.Certificate, chains [][]*x509.Certificate) RevocationCheck {
		t := now()
		if rc, expired := expiredCheck(leaf, t); expired {
			return rc
		}
		u, err := CRLURL(leaf)
		if err != nil {
			return RevocationCheck{State: RevocationUnknown, Detail: err.Error()}
		}
		issuer, err := issuingCA(leaf, chains, o.Roots, t)
		if err != nil {
			return RevocationCheck{State: RevocationUnknown, URL: u, Detail: fmt.Sprintf(
				"CRL not fetched: the certificate does not chain to a trusted CA: %v", err)}
		}
		der, err := get(ctx, u)
		if err != nil {
			return RevocationCheck{State: RevocationUnknown, URL: u, Detail: fmt.Sprintf("CRL not obtained: %v", err)}
		}
		return JudgeCRL(der, u, leaf, issuer, t)
	}
}

func fetchCRL(ctx context.Context, client *http.Client, u string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", u, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxCRLBytes+1))
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", u, err)
	}
	if len(b) > maxCRLBytes {
		return nil, fmt.Errorf("GET %s: larger than %d bytes", u, maxCRLBytes)
	}
	return b, nil
}

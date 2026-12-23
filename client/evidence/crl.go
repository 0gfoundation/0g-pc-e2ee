package evidence

// crl.go is the certificate-revocation check of protocol/GATEWAY-EVIDENCE.md §6.4:
// has the CA revoked the certificate under test, read from the CRL the certificate
// names and verified with the key that signed the certificate.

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
)

// RevocationState is the outcome of the §6.4 check.
type RevocationState string

const (
	// RevocationClear: the CA's current CRL covers the certificate and does not list it.
	RevocationClear RevocationState = "not_revoked"
	// RevocationRevoked: the CA's current CRL lists the certificate. It fails from RevokedAt.
	RevocationRevoked RevocationState = "revoked"
	// RevocationUnknown: the certificate has not expired and the check could not
	// decide (no CRL named, unreachable, stale, not verifiable, not covering it).
	RevocationUnknown RevocationState = "unknown"
	// RevocationExpired: the certificate is past notAfter. CAs drop expired
	// certificates from their CRLs, so the CRL no longer says anything about it.
	RevocationExpired RevocationState = "expired"
)

// RevocationCheck is the result of checking one certificate against its CA's CRL.
type RevocationCheck struct {
	State RevocationState
	// URL is the CRL that was read, when the certificate names one.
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

// maxCRLBytes bounds a CRL download. Let's Encrypt shards its CRLs (a few hundred
// kilobytes each); a mass revocation can make one much larger, so the bound is generous.
const maxCRLBytes = 64 << 20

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

// issuerOf is the certificate in candidates whose key signed leaf. Whoever holds that
// key is the CA for this certificate, so the CRL must verify with it; nothing else
// about the candidate (its name, its own chain) matters here.
func issuerOf(leaf *x509.Certificate, candidates []*x509.Certificate) *x509.Certificate {
	for _, c := range candidates {
		if c != nil && !c.Equal(leaf) && leaf.CheckSignatureFrom(c) == nil {
			return c
		}
	}
	return nil
}

// JudgeCRL decides §6.4 for leaf from der, the CRL read from crlURL. candidates are
// certificates that may include leaf's issuer (the chain a record or a handshake
// carried). now is the evaluation time.
func JudgeCRL(der []byte, crlURL string, leaf *x509.Certificate, candidates []*x509.Certificate, now time.Time) RevocationCheck {
	rc := RevocationCheck{State: RevocationUnknown, URL: crlURL}
	unknown := func(format string, a ...any) RevocationCheck {
		rc.State, rc.Detail = RevocationUnknown, fmt.Sprintf(format, a...)
		return rc
	}
	issuer := issuerOf(leaf, candidates)
	if issuer == nil {
		return unknown("no certificate in the chain verifies the leaf's signature, so the CRL cannot be verified")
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
			if len(idp.uris) > 0 && !contains(idp.uris, crlURL) {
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

// RevocationChecker runs §6.4 for one certificate: leaf, and certificates that may
// include its issuer.
type RevocationChecker func(ctx context.Context, leaf *x509.Certificate, candidates []*x509.Certificate) RevocationCheck

// NewRevocationChecker fetches CRLs with client (http.DefaultClient when nil) and
// judges them at now() (time.Now when nil). Each CRL is fetched once per checker, so
// a run over many certificates of one shard reads it once; the bytes are judged again
// for every certificate.
func NewRevocationChecker(client *http.Client, now func() time.Time) RevocationChecker {
	if client == nil {
		client = http.DefaultClient
	}
	if now == nil {
		now = time.Now
	}
	type fetched struct {
		der []byte
		err error
	}
	var mu sync.Mutex
	cache := map[string]*fetched{}
	return func(ctx context.Context, leaf *x509.Certificate, candidates []*x509.Certificate) RevocationCheck {
		t := now()
		if !t.Before(leaf.NotAfter) {
			return RevocationCheck{State: RevocationExpired, Detail: fmt.Sprintf(
				"expired %s; CAs drop expired certificates from their CRLs", leaf.NotAfter.UTC().Format(time.RFC3339))}
		}
		u, err := CRLURL(leaf)
		if err != nil {
			return RevocationCheck{State: RevocationUnknown, Detail: err.Error()}
		}
		mu.Lock()
		f, ok := cache[u]
		if !ok {
			f = &fetched{}
			f.der, f.err = fetchCRL(ctx, client, u)
			if f.err == nil || ctx.Err() == nil {
				cache[u] = f
			}
		}
		mu.Unlock()
		if f.err != nil {
			return RevocationCheck{State: RevocationUnknown, URL: u, Detail: fmt.Sprintf("CRL not obtained: %v", f.err)}
		}
		return JudgeCRL(f.der, u, leaf, candidates, t)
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

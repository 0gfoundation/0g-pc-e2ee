package evidence

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// crlCA is a test CA: a self-signed issuer and a leaf it signed, which names crlURL.
type crlCA struct {
	key    *ecdsa.PrivateKey
	cert   *x509.Certificate
	leaf   *x509.Certificate
	crlURL string
}

var crlNow = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

func newCRLCA(t *testing.T, name, crlURL string) *crlCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{Organization: []string{"Test CA"}, CommonName: name},
		NotBefore: crlNow.Add(-365 * 24 * time.Hour), NotAfter: crlNow.Add(365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca := &crlCA{key: key, crlURL: crlURL}
	if ca.cert, err = x509.ParseCertificate(der); err != nil {
		t.Fatal(err)
	}
	ca.leaf = ca.issue(t, big.NewInt(0x1234), crlNow.Add(-24*time.Hour), crlNow.Add(89*24*time.Hour))
	return ca
}

func (ca *crlCA) issue(t *testing.T, serial *big.Int, notBefore, notAfter time.Time) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "router-api.0g.ai"},
		DNSNames:  []string{"router-api.0g.ai"},
		NotBefore: notBefore, NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ca.crlURL != "" {
		tmpl.CRLDistributionPoints = []string{ca.crlURL}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

type crlOpts struct {
	thisUpdate, nextUpdate time.Time
	entries                []x509.RevocationListEntry
	extra                  []pkix.Extension
	signer                 *crlCA // sign with this CA's key and name instead
}

func (ca *crlCA) crl(t *testing.T, o crlOpts) []byte {
	t.Helper()
	if o.thisUpdate.IsZero() {
		o.thisUpdate = crlNow.Add(-6 * time.Hour)
	}
	if o.nextUpdate.IsZero() {
		o.nextUpdate = crlNow.Add(9 * 24 * time.Hour)
	}
	signer := ca
	if o.signer != nil {
		signer = o.signer
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(7), ThisUpdate: o.thisUpdate, NextUpdate: o.nextUpdate,
		RevokedCertificateEntries: o.entries, ExtraExtensions: o.extra,
	}, signer.cert, signer.key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// idpExt builds an issuing distribution point naming uris, with the given boolean
// fields set: 1 onlyContainsUserCerts, 2 onlyContainsCACerts, 4 indirectCRL,
// 5 onlyContainsAttributeCerts; reasons adds onlySomeReasons.
func idpExt(t *testing.T, uris []string, bools []int, reasons bool) pkix.Extension {
	t.Helper()
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		if uris != nil {
			b.AddASN1(cbasn1.Tag(0).ContextSpecific().Constructed(), func(b *cryptobyte.Builder) {
				b.AddASN1(cbasn1.Tag(0).ContextSpecific().Constructed(), func(b *cryptobyte.Builder) {
					for _, u := range uris {
						b.AddASN1(cbasn1.Tag(6).ContextSpecific(), func(b *cryptobyte.Builder) { b.AddBytes([]byte(u)) })
					}
				})
			})
		}
		set := map[int]bool{}
		for _, x := range bools {
			set[x] = true
		}
		boolean := func(tag int) {
			if set[tag] {
				b.AddASN1(cbasn1.Tag(tag).ContextSpecific(), func(b *cryptobyte.Builder) { b.AddUint8(0xff) })
			}
		}
		boolean(1)
		boolean(2)
		if reasons {
			b.AddASN1(cbasn1.Tag(3).ContextSpecific(), func(b *cryptobyte.Builder) { b.AddBytes([]byte{0x07, 0x80}) })
		}
		boolean(4)
		boolean(5)
	})
	v, err := b.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return pkix.Extension{Id: oidIssuingDistributionPoint, Critical: true, Value: v}
}

func TestJudgeCRL(t *testing.T) {
	const u = "http://crl.example/90.crl"
	ca := newCRLCA(t, "CA", u)
	other := newCRLCA(t, "CA", u) // same name, different key
	stranger := newCRLCA(t, "Another CA", u)
	revokedAt := crlNow.Add(-2 * time.Hour)
	entry := func(serial int64, reason int) x509.RevocationListEntry {
		return x509.RevocationListEntry{SerialNumber: big.NewInt(serial), RevocationTime: revokedAt, ReasonCode: reason}
	}
	mine := []x509.RevocationListEntry{entry(0x1234, 5)}
	strangers := []x509.RevocationListEntry{entry(0x9999, 1)}

	for _, tc := range []struct {
		name       string
		der        []byte
		url        string
		candidates []*x509.Certificate
		want       RevocationState
		detail     string
	}{
		{"not listed", ca.crl(t, crlOpts{entries: strangers}), u, nil, RevocationClear, "not on the CA's CRL"},
		{"listed", ca.crl(t, crlOpts{entries: mine}), u, nil, RevocationRevoked, "cessationOfOperation"},
		{"listed without a reason", ca.crl(t, crlOpts{entries: []x509.RevocationListEntry{entry(0x1234, 0)}}), u, nil, RevocationRevoked, "unspecified"},
		{"shard names this URL", ca.crl(t, crlOpts{extra: []pkix.Extension{idpExt(t, []string{u}, []int{1}, false)}}), u, nil, RevocationClear, ""},
		{"shard names another URL", ca.crl(t, crlOpts{extra: []pkix.Extension{idpExt(t, []string{"http://crl.example/91.crl"}, []int{1}, false)}}), u, nil, RevocationUnknown, "not " + u},
		{"indirect", ca.crl(t, crlOpts{extra: []pkix.Extension{idpExt(t, []string{u}, []int{4}, false)}}), u, nil, RevocationUnknown, "indirect"},
		{"some reasons only", ca.crl(t, crlOpts{extra: []pkix.Extension{idpExt(t, []string{u}, nil, true)}}), u, nil, RevocationUnknown, "some revocation reasons"},
		{"CA certificates only", ca.crl(t, crlOpts{extra: []pkix.Extension{idpExt(t, []string{u}, []int{2}, false)}}), u, nil, RevocationUnknown, "only CA"},
		{"relative name", ca.crl(t, crlOpts{extra: []pkix.Extension{{Id: oidIssuingDistributionPoint, Critical: true, Value: []byte{0x30, 0x04, 0xa0, 0x02, 0xa1, 0x00}}}}), u, nil, RevocationUnknown, "relative"},
		{"malformed shard", ca.crl(t, crlOpts{extra: []pkix.Extension{{Id: oidIssuingDistributionPoint, Critical: true, Value: []byte{0x30, 0x01}}}}), u, nil, RevocationUnknown, "malformed"},
		{"delta", ca.crl(t, crlOpts{extra: []pkix.Extension{{Id: oidDeltaCRLIndicator, Critical: true, Value: []byte{0x02, 0x01, 0x05}}}}), u, nil, RevocationUnknown, "delta"},
		{"unknown critical extension", ca.crl(t, crlOpts{extra: []pkix.Extension{{Id: []int{1, 2, 3, 4}, Critical: true, Value: []byte{0x05, 0x00}}}}), u, nil, RevocationUnknown, "critical extension"},
		{"unknown non-critical extension", ca.crl(t, crlOpts{extra: []pkix.Extension{{Id: []int{1, 2, 3, 4}, Value: []byte{0x05, 0x00}}}}), u, nil, RevocationClear, ""},
		{"stale", ca.crl(t, crlOpts{thisUpdate: crlNow.Add(-10 * 24 * time.Hour), nextUpdate: crlNow.Add(-time.Hour)}), u, nil, RevocationUnknown, "stale"},
		{"from the future", ca.crl(t, crlOpts{thisUpdate: crlNow.Add(time.Hour), nextUpdate: crlNow.Add(48 * time.Hour)}), u, nil, RevocationUnknown, "in the future"},
		{"same name, another key", ca.crl(t, crlOpts{signer: other}), u, nil, RevocationUnknown, "signature does not verify"},
		{"another issuer", ca.crl(t, crlOpts{signer: stranger}), u, nil, RevocationUnknown, "is not the certificate's issuer"},
		{"no issuer among the candidates", ca.crl(t, crlOpts{}), u, []*x509.Certificate{other.cert, stranger.cert}, RevocationUnknown, "no certificate in the chain"},
		{"not a CRL", []byte("not a CRL"), u, nil, RevocationUnknown, "does not parse"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cands := tc.candidates
			if cands == nil {
				// The real issuer among decoys, and the leaf itself, which must not be
				// taken for its own issuer.
				cands = []*x509.Certificate{ca.leaf, stranger.cert, ca.cert}
			}
			got := JudgeCRL(tc.der, tc.url, ca.leaf, cands, crlNow)
			if got.State != tc.want || !strings.Contains(got.Detail, tc.detail) {
				t.Fatalf("got %s (%s), want %s containing %q", got.State, got.Detail, tc.want, tc.detail)
			}
			if got.State == RevocationRevoked && !got.RevokedAt.Equal(revokedAt) {
				t.Errorf("revoked at %s, want %s", got.RevokedAt, revokedAt)
			}
		})
	}
}

func TestRevocationChecker(t *testing.T) {
	var hits atomic.Int32
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != "/90.crl" {
			http.NotFound(w, r)
			return
		}
		w.Write(body)
	}))
	defer srv.Close()
	ca := newCRLCA(t, "CA", srv.URL+"/90.crl")
	body = ca.crl(t, crlOpts{entries: []x509.RevocationListEntry{{SerialNumber: big.NewInt(0x5678), RevocationTime: crlNow.Add(-time.Hour)}}})
	check := NewRevocationChecker(srv.Client(), func() time.Time { return crlNow })
	ctx := context.Background()

	if got := check(ctx, ca.leaf, []*x509.Certificate{ca.cert}); got.State != RevocationClear || got.URL != srv.URL+"/90.crl" {
		t.Fatalf("leaf: %+v", got)
	}
	revoked := ca.issue(t, big.NewInt(0x5678), crlNow.Add(-48*time.Hour), crlNow.Add(30*24*time.Hour))
	if got := check(ctx, revoked, []*x509.Certificate{ca.cert}); got.State != RevocationRevoked {
		t.Fatalf("revoked leaf: %+v", got)
	}
	if n := hits.Load(); n != 1 {
		t.Errorf("CRL fetched %d times, want once for one URL", n)
	}

	expired := ca.issue(t, big.NewInt(0x5678), crlNow.Add(-100*24*time.Hour), crlNow.Add(-10*24*time.Hour))
	if got := check(ctx, expired, nil); got.State != RevocationExpired {
		t.Errorf("expired leaf: %+v", got)
	}
	if n := hits.Load(); n != 1 {
		t.Errorf("an expired certificate's CRL was fetched")
	}

	missing := newCRLCA(t, "CA", srv.URL+"/91.crl")
	if got := check(ctx, missing.leaf, []*x509.Certificate{missing.cert}); got.State != RevocationUnknown || !strings.Contains(got.Detail, "404") {
		t.Errorf("unreachable CRL: %+v", got)
	}
	none := newCRLCA(t, "CA", "")
	if got := check(ctx, none.leaf, []*x509.Certificate{none.cert}); got.State != RevocationUnknown || !strings.Contains(got.Detail, "names no CRL") {
		t.Errorf("no CRL named: %+v", got)
	}
}

// A revoked certificate is `revoked` whatever its records conclude, and the issuer is
// looked for among the certificates every record carries.
func TestVerifyArchivedCertRevoked(t *testing.T) {
	ca := newCRLCA(t, "CA", "http://crl.example/90.crl")
	certSum := sha256.Sum256(ca.leaf.Raw)
	certHex := hex.EncodeToString(certSum[:])
	quote := []byte(`{"quote":"00"}`)
	quoteSum := sha256.Sum256(quote)
	pemOf := func(cs ...*x509.Certificate) []byte {
		var out []byte
		for _, c := range cs {
			out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
		}
		return out
	}
	dir := certHex + "/" + hex.EncodeToString(quoteSum[:]) + "/bundle/"
	fsys := fstest.MapFS{
		dir + certName("router-api.0g.ai"): {Data: pemOf(ca.leaf, ca.cert)},
		dir + quoteName:                    {Data: quote},
	}
	var gotLeaf *x509.Certificate
	var gotCands []*x509.Certificate
	cfg := ArchiveConfig{
		VerifyQuote: func(raw, capture []byte, floor time.Time) (time.Time, bool, error) { return floor, true, nil },
		Revocation: func(leaf *x509.Certificate, candidates []*x509.Certificate) RevocationCheck {
			gotLeaf, gotCands = leaf, candidates
			return RevocationCheck{State: RevocationRevoked, RevokedAt: crlNow, Reason: "cessationOfOperation"}
		},
	}
	res, err := VerifyArchivedCert(fsys, "router-api.0g.ai", certHex, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != Revoked || res.Revocation == nil || res.Revocation.State != RevocationRevoked {
		t.Fatalf("status %s, revocation %+v", res.Status, res.Revocation)
	}
	if !gotLeaf.Equal(ca.leaf) || len(gotCands) != 1 || !gotCands[0].Equal(ca.cert) {
		t.Errorf("checked leaf %v with candidates %v", gotLeaf != nil, len(gotCands))
	}

	// Not revoked: the records decide, as before.
	cfg.Revocation = func(*x509.Certificate, []*x509.Certificate) RevocationCheck {
		return RevocationCheck{State: RevocationClear}
	}
	if res, _ = VerifyArchivedCert(fsys, "router-api.0g.ai", certHex, cfg); res.Status == Revoked || res.Revocation == nil {
		t.Errorf("not revoked: status %s, revocation %+v", res.Status, res.Revocation)
	}

	// No record: nothing to check, and no check reported.
	res, _ = VerifyArchivedCert(fstest.MapFS{}, "router-api.0g.ai", certHex, cfg)
	if res.Status != NoRecord || res.Revocation != nil {
		t.Errorf("no record: status %s, revocation %+v", res.Status, res.Revocation)
	}
}

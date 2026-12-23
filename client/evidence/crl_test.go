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
	"os"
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
		name   string
		der    []byte
		url    string
		want   RevocationState
		detail string
	}{
		{"not listed", ca.crl(t, crlOpts{entries: strangers}), u, RevocationClear, "not on the CA's CRL"},
		{"listed", ca.crl(t, crlOpts{entries: mine}), u, RevocationRevoked, "cessationOfOperation"},
		{"listed without a reason", ca.crl(t, crlOpts{entries: []x509.RevocationListEntry{entry(0x1234, 0)}}), u, RevocationRevoked, "unspecified"},
		{"shard names this URL", ca.crl(t, crlOpts{extra: []pkix.Extension{idpExt(t, []string{u}, []int{1}, false)}}), u, RevocationClear, ""},
		{"shard names another URL", ca.crl(t, crlOpts{extra: []pkix.Extension{idpExt(t, []string{"http://crl.example/91.crl"}, []int{1}, false)}}), u, RevocationUnknown, "not " + u},
		{"shard names no URL", ca.crl(t, crlOpts{extra: []pkix.Extension{idpExt(t, nil, []int{1}, false)}}), u, RevocationUnknown, "names no URL"},
		{"shard names an empty list", ca.crl(t, crlOpts{extra: []pkix.Extension{idpExt(t, []string{}, []int{1}, false)}}), u, RevocationUnknown, "names no URL"},
		{"indirect", ca.crl(t, crlOpts{extra: []pkix.Extension{idpExt(t, []string{u}, []int{4}, false)}}), u, RevocationUnknown, "indirect"},
		{"some reasons only", ca.crl(t, crlOpts{extra: []pkix.Extension{idpExt(t, []string{u}, nil, true)}}), u, RevocationUnknown, "some revocation reasons"},
		{"CA certificates only", ca.crl(t, crlOpts{extra: []pkix.Extension{idpExt(t, []string{u}, []int{2}, false)}}), u, RevocationUnknown, "only CA"},
		{"relative name", ca.crl(t, crlOpts{extra: []pkix.Extension{{Id: oidIssuingDistributionPoint, Critical: true, Value: []byte{0x30, 0x04, 0xa0, 0x02, 0xa1, 0x00}}}}), u, RevocationUnknown, "relative"},
		{"malformed shard", ca.crl(t, crlOpts{extra: []pkix.Extension{{Id: oidIssuingDistributionPoint, Critical: true, Value: []byte{0x30, 0x01}}}}), u, RevocationUnknown, "malformed"},
		{"delta", ca.crl(t, crlOpts{extra: []pkix.Extension{{Id: oidDeltaCRLIndicator, Critical: true, Value: []byte{0x02, 0x01, 0x05}}}}), u, RevocationUnknown, "delta"},
		{"unknown critical extension", ca.crl(t, crlOpts{extra: []pkix.Extension{{Id: []int{1, 2, 3, 4}, Critical: true, Value: []byte{0x05, 0x00}}}}), u, RevocationUnknown, "critical extension"},
		{"unknown non-critical extension", ca.crl(t, crlOpts{extra: []pkix.Extension{{Id: []int{1, 2, 3, 4}, Value: []byte{0x05, 0x00}}}}), u, RevocationClear, ""},
		{"stale", ca.crl(t, crlOpts{thisUpdate: crlNow.Add(-10 * 24 * time.Hour), nextUpdate: crlNow.Add(-time.Hour)}), u, RevocationUnknown, "stale"},
		{"from the future", ca.crl(t, crlOpts{thisUpdate: crlNow.Add(time.Hour), nextUpdate: crlNow.Add(48 * time.Hour)}), u, RevocationUnknown, "in the future"},
		{"same name, another key", ca.crl(t, crlOpts{signer: other}), u, RevocationUnknown, "signature does not verify"},
		{"another issuer", ca.crl(t, crlOpts{signer: stranger}), u, RevocationUnknown, "is not the certificate's issuer"},
		{"not a CRL", []byte("not a CRL"), u, RevocationUnknown, "does not parse"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := JudgeCRL(tc.der, tc.url, ca.leaf, ca.cert, crlNow)
			if got.State != tc.want || !strings.Contains(got.Detail, tc.detail) {
				t.Fatalf("got %s (%s), want %s containing %q", got.State, got.Detail, tc.want, tc.detail)
			}
			if got.State == RevocationRevoked && !got.RevokedAt.Equal(revokedAt) {
				t.Errorf("revoked at %s, want %s", got.RevokedAt, revokedAt)
			}
		})
	}
}

// chainsOf is one source's certificates, as a record or a handshake gives them.
func chainsOf(cs ...*x509.Certificate) [][]*x509.Certificate { return [][]*x509.Certificate{cs} }

func rootsOf(cs ...*x509.Certificate) *x509.CertPool {
	p := x509.NewCertPool()
	for _, c := range cs {
		p.AddCert(c)
	}
	return p
}

func atCRLNow() time.Time { return crlNow }

func TestRevocationChecker(t *testing.T) {
	var hits atomic.Int32
	var body []byte
	mux := http.NewServeMux()
	mux.HandleFunc("/90.crl", func(w http.ResponseWriter, r *http.Request) { hits.Add(1); w.Write(body) })
	mux.HandleFunc("/moved.crl", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/90.crl", http.StatusFound) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	ca := newCRLCA(t, "CA", srv.URL+"/90.crl")
	missing := newCRLCA(t, "CA 2", srv.URL+"/91.crl")
	none := newCRLCA(t, "CA 3", "")
	moved := newCRLCA(t, "CA 4", srv.URL+"/moved.crl")
	untrusted := newCRLCA(t, "CA 5", srv.URL+"/90.crl")
	body = ca.crl(t, crlOpts{entries: []x509.RevocationListEntry{{SerialNumber: big.NewInt(0x5678), RevocationTime: crlNow.Add(-time.Hour)}}})
	check := NewRevocationChecker(RevocationOptions{Client: srv.Client(), Now: atCRLNow,
		Roots: rootsOf(ca.cert, missing.cert, none.cert, moved.cert)})
	ctx := context.Background()

	// A certificate no trusted CA issued names its URL itself: it must not be fetched.
	if got := check(ctx, untrusted.leaf, chainsOf(untrusted.cert)); got.State != RevocationUnknown || !strings.Contains(got.Detail, "does not chain to a trusted CA") {
		t.Errorf("untrusted issuer: %+v", got)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("a URL from an untrusted certificate was fetched")
	}

	if got := check(ctx, ca.leaf, chainsOf(ca.cert)); got.State != RevocationClear || got.URL != srv.URL+"/90.crl" {
		t.Fatalf("leaf: %+v", got)
	}
	revoked := ca.issue(t, big.NewInt(0x5678), crlNow.Add(-48*time.Hour), crlNow.Add(30*24*time.Hour))
	if got := check(ctx, revoked, chainsOf(ca.cert)); got.State != RevocationRevoked {
		t.Fatalf("revoked leaf: %+v", got)
	}
	if n := hits.Load(); n != 1 {
		t.Errorf("CRL fetched %d times, want once for one URL", n)
	}

	expired := ca.issue(t, big.NewInt(0x5678), crlNow.Add(-100*24*time.Hour), crlNow.Add(-10*24*time.Hour))
	if got := check(ctx, expired, nil); got.State != RevocationExpired {
		t.Errorf("expired leaf: %+v", got)
	}
	if got := check(ctx, missing.leaf, chainsOf(missing.cert)); got.State != RevocationUnknown || !strings.Contains(got.Detail, "404") {
		t.Errorf("unreachable CRL: %+v", got)
	}
	if got := check(ctx, none.leaf, chainsOf(none.cert)); got.State != RevocationUnknown || !strings.Contains(got.Detail, "names no CRL") {
		t.Errorf("no CRL named: %+v", got)
	}
	if got := check(ctx, moved.leaf, chainsOf(moved.cert)); got.State != RevocationUnknown || !strings.Contains(got.Detail, "302") {
		t.Errorf("redirected CRL: %+v", got)
	}
	if n := hits.Load(); n != 1 {
		t.Errorf("%d fetches, want 1: an expired certificate's CRL or a redirect was fetched", n)
	}
}

// Anyone can file a record. One that puts a forged issuer beside a revoked certificate
// (the CA's name and public key, without its CRL-signing right), or a pile of
// certificates named like the CA, must not turn the result into unknown.
func TestRevocationCheckerForgedIssuer(t *testing.T) {
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(body) }))
	defer srv.Close()
	ca := newCRLCA(t, "CA", srv.URL+"/90.crl")
	body = ca.crl(t, crlOpts{entries: []x509.RevocationListEntry{{SerialNumber: ca.leaf.SerialNumber, RevocationTime: crlNow.Add(-time.Hour)}}})

	attacker := newCRLCA(t, "CA", "")
	forge := func(pub *ecdsa.PublicKey, serial int64) *x509.Certificate {
		tmpl := *ca.cert
		tmpl.SerialNumber, tmpl.KeyUsage = big.NewInt(serial), x509.KeyUsageCertSign
		der, err := x509.CreateCertificate(rand.Reader, &tmpl, attacker.cert, pub, attacker.key)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	forged := forge(&ca.key.PublicKey, 99)
	if err := ca.leaf.CheckSignatureFrom(forged); err != nil {
		t.Fatalf("the forged issuer does not verify the leaf, so this tests nothing: %v", err)
	}
	var pile []*x509.Certificate // more than crypto/x509 will try for one path
	for i := range int64(150) {
		pile = append(pile, forge(&attacker.key.PublicKey, 1000+i))
	}
	for name, chains := range map[string][][]*x509.Certificate{
		"before the issuer":  chainsOf(forged, ca.cert),
		"in its own record":  {{forged}, {ca.cert}},
		"a pile in a record": {pile, {ca.cert}},
	} {
		check := NewRevocationChecker(RevocationOptions{Client: srv.Client(), Now: atCRLNow, Roots: rootsOf(ca.cert)})
		if got := check(context.Background(), ca.leaf, chains); got.State != RevocationRevoked {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// The production certificate's issuer is found with the roots this build carries, never
// asking the platform's verifier: Apple's rejects a certificate it knows is revoked, and
// the CRL would then not be read.
func TestIssuingCAWithoutSystemRoots(t *testing.T) {
	b, err := os.ReadFile("../../protocol/testdata/gateway-evidence/blobs/6ff5b9685c0133e1d0eaa42ca005e3a614d133b570784e9cd58f33db591e9bf7")
	if err != nil {
		t.Fatal(err)
	}
	chain, err := parseCertChain(b)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := issuingCAUnder(chain[0], [][]*x509.Certificate{chain[1:]}, mozillaRoots(), chain[0].NotBefore.Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if !ca.Equal(chain[1]) {
		t.Errorf("issuer %s, want %s", ca.Subject, chain[1].Subject)
	}
}

// A CA that does not answer costs a bounded part of the run, once, and leaves the
// other CAs' certificates checked.
func TestRevocationCheckerStalledHost(t *testing.T) {
	release := make(chan struct{})
	var stalls atomic.Int32
	stuck := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		stalls.Add(1)
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer stuck.Close()
	defer close(release)
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(body) }))
	defer srv.Close()
	a := newCRLCA(t, "Stuck CA", stuck.URL+"/1.crl")
	b := newCRLCA(t, "Stuck CA 2", stuck.URL+"/2.crl")
	ok := newCRLCA(t, "CA", srv.URL+"/90.crl")
	body = ok.crl(t, crlOpts{})

	const run = 4 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), run)
	defer cancel()
	check := NewRevocationChecker(RevocationOptions{Now: atCRLNow, Roots: rootsOf(a.cert, b.cert, ok.cert)})
	start := time.Now()
	if got := check(ctx, a.leaf, chainsOf(a.cert)); got.State != RevocationUnknown {
		t.Errorf("stalled: %+v", got)
	}
	if got := check(ctx, b.leaf, chainsOf(b.cert)); got.State != RevocationUnknown || !strings.Contains(got.Detail, "did not answer in time earlier") {
		t.Errorf("same host, another shard: %+v", got)
	}
	if got := check(ctx, ok.leaf, chainsOf(ok.cert)); got.State != RevocationClear {
		t.Errorf("another CA: %+v", got)
	}
	if d := time.Since(start); d > run/2 {
		t.Errorf("one stalled host took %s of a %s run", d, run)
	}
	if n := stalls.Load(); n != 1 {
		t.Errorf("the stalled host was asked %d times, want once", n)
	}
}

// A revoked certificate whose record does not pass keeps its status, and the issuer is
// looked for in the chain each record carries.
func TestVerifyArchivedCertRevokedButNotAttested(t *testing.T) {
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
	var gotChains [][]*x509.Certificate
	cfg := ArchiveConfig{
		VerifyQuote: func(raw, capture []byte, floor time.Time) (time.Time, bool, error) { return floor, true, nil },
		Revocation: func(leaf *x509.Certificate, chains [][]*x509.Certificate) RevocationCheck {
			gotLeaf, gotChains = leaf, chains
			return RevocationCheck{State: RevocationRevoked, RevokedAt: crlNow, Reason: "cessationOfOperation"}
		},
	}
	res, err := VerifyArchivedCert(fsys, "router-api.0g.ai", certHex, cfg)
	if err != nil {
		t.Fatal(err)
	}
	// What a hijacker of the domain can stage: a certificate of their own, a record that
	// does not pass, and a revocation they asked the CA for.
	if res.Status != AttestationFailed || res.Revocation == nil || res.Revocation.State != RevocationRevoked {
		t.Fatalf("status %s, revocation %+v", res.Status, res.Revocation)
	}
	if !gotLeaf.Equal(ca.leaf) || len(gotChains) != 1 || len(gotChains[0]) != 1 || !gotChains[0][0].Equal(ca.cert) {
		t.Errorf("checked leaf %v with %d chain(s)", gotLeaf != nil, len(gotChains))
	}

	// Not revoked: the same status.
	cfg.Revocation = func(*x509.Certificate, [][]*x509.Certificate) RevocationCheck {
		return RevocationCheck{State: RevocationClear}
	}
	if res, _ = VerifyArchivedCert(fsys, "router-api.0g.ai", certHex, cfg); res.Status != AttestationFailed || res.Revocation == nil {
		t.Errorf("not revoked: status %s, revocation %+v", res.Status, res.Revocation)
	}

	// No record: nothing to check, and no check reported.
	res, _ = VerifyArchivedCert(fstest.MapFS{}, "router-api.0g.ai", certHex, cfg)
	if res.Status != NoRecord || res.Revocation != nil {
		t.Errorf("no record: status %s, revocation %+v", res.Status, res.Revocation)
	}
}

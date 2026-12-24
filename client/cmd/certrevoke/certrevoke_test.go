package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/evidence"
	"github.com/0gfoundation/0g-pc-e2ee/client/registry"
)

func (w *world) revoke(req request) ([]*target, error) {
	return w.run.revoke(context.Background(), req)
}

// untouched fails if anything was written, or asked of the CA.
func (w *world) untouched() {
	w.t.Helper()
	if e := w.writes(); len(e) > 0 {
		w.t.Errorf("something was done: %v", e)
	}
}

// settled fails unless the switch is where it was and nothing of ours is left behind.
func (w *world) settled() {
	w.t.Helper()
	n := w.run.names
	if got := w.at("CNAME", n.acmeSwitch()); got != n.acmeSide("a") {
		w.t.Errorf("issuance switch left on %s", got)
	}
	if got := w.at("TXT", n.ops()); got != "" {
		w.t.Errorf("challenge record left behind: %s", got)
	}
	if got := w.at("TXT", n.acmeSide("a")); got != `"side a's own"` {
		w.t.Errorf("side a's own challenge record was touched: %q", got)
	}
}

func TestRevokesARetiredRelease(t *testing.T) {
	for _, by := range []string{"cert", "compose"} {
		t.Run(by, func(t *testing.T) {
			w := newWorld(t)
			sum, compose := w.fileVector("positive-staging-side-b")
			other, _ := w.fileVector("positive-staging-side-c")
			w.approval[compose] = "retired"
			req := request{certs: []string{sum}, apply: true}
			if by == "compose" {
				req = request{composes: []string{compose}, apply: true}
			}
			got, err := w.revoke(req)
			if err != nil {
				t.Fatalf("%v\n%s", err, w.out.String())
			}
			if len(got) != 1 || got[0].CertSHA256 != sum || got[0].Action != actRevoked || got[0].ComposeHash != compose ||
				got[0].RecordState != "retired" || got[0].RequestedAt == nil || got[0].Reason != "cessationOfOperation" {
				t.Fatalf("targets %+v (other certificate: %s)", got, other)
			}
			if len(w.revoked) != 1 || digest(w.revoked[0].Raw) != sum {
				t.Fatalf("revoked %v", w.revoked)
			}
			w.settled()
			// The switch is back before anything is revoked, and the authorization, which
			// could also issue, does not outlive the run.
			n := w.run.names
			want := []string{
				"order",
				"create TXT " + n.ops(),
				"update " + n.acmeSwitch() + " -> " + n.ops(),
				"validate valid",
				"update " + n.acmeSwitch() + " -> " + n.acmeSide("a"),
				"delete TXT " + n.ops(),
				"revoke " + sum,
				"deactivate",
			}
			if e := w.writes(); !slices.Equal(e, want) {
				t.Errorf("events\n  %s\nwant\n  %s", strings.Join(e, "\n  "), strings.Join(want, "\n  "))
			}
			// The CA's resolvers may still hold the switch's old target.
			if !slices.Contains(w.events, "sleep 1m0s") {
				t.Errorf("did not wait out the switch's TTL: %v", w.events)
			}
		})
	}
}

func TestDryRunDoesNothing(t *testing.T) {
	w := newWorld(t)
	sum, compose := w.fileVector("positive-staging-side-b")
	w.approval[compose] = "retired"
	got, err := w.revoke(request{certs: []string{sum}})
	if err != nil || len(got) != 1 || got[0].Action != actRevoke {
		t.Fatalf("%+v, %v", got, err)
	}
	w.untouched()
}

// What the registry says about the release decides, unless the certificate is served.
func TestDecision(t *testing.T) {
	for _, tc := range []struct {
		name, state      string
		plain, undecided string // the action without and with -accept-undecided
	}{
		{"retired", "retired", actRevoke, actRevoke},
		{"revoked record", "revoked", actRevoke, actRevoke},
		{"compromised", "compromised", actRevoke, actRevoke},
		{"never published", "absent", actRefuse, actRevoke},
		{"approved", "approved", actRefuse, actRefuse},
		{"pending", "pending", actRefuse, actRefuse},
		{"registry unreadable", "unknown", actRefuse, actRefuse},
		{"registry not deployed", "not_covered", actRefuse, actRevoke},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, accept := range []bool{false, true} {
				w := newWorld(t)
				w.run.acceptUndecided = accept
				sum, compose := w.fileVector("positive-staging-side-b")
				w.approval[compose] = tc.state
				want := tc.plain
				if accept {
					want = tc.undecided
				}
				got, err := w.revoke(request{certs: []string{sum}})
				if len(got) != 1 || got[0].Action != want {
					t.Fatalf("accept %v: %+v, %v; want %s", accept, got, err, want)
				}
				if (err != nil) != (want == actRefuse) {
					t.Errorf("accept %v: error %v for %s", accept, err, want)
				}
			}
		})
	}
}

// Evidence that does not prove its compose hash cannot allow a revocation, and can
// stop one.
func TestUnprovenEvidence(t *testing.T) {
	for state, want := range map[string]string{"retired": "accept-undecided", "approved": "is approved now"} {
		w := newWorld(t)
		sum, compose := w.fileVector("positive-staging-side-b")
		w.approval[compose] = state
		w.run.verify.VerifyTimestamp = nil // V2 is then at best incomplete
		got, err := w.revoke(request{certs: []string{sum}, apply: true})
		if err == nil || got[0].Action != actRefuse || !strings.Contains(got[0].Detail, want) {
			t.Errorf("%s: %+v, %v", state, got[0], err)
		}
		w.untouched()
	}
}

func TestRefusesWhatIsServed(t *testing.T) {
	for _, host := range []string{testDomain, "appa-443s." + testBase, "appb-443s." + testBase} {
		w := newWorld(t)
		w.run.acceptUndecided = true
		if host == testDomain { // a certificate only the public name shows
			w.tls[host] = w.issue(testDomain, "Let's Encrypt")
		}
		sum := w.file(w.tls[host])
		got, err := w.revoke(request{certs: []string{sum}, apply: true})
		if err == nil || got[0].Action != actRefuse || !strings.Contains(got[0].Detail, "served now") {
			t.Errorf("%s: %+v, %v", host, got, err)
		}
		w.untouched()
	}
}

// Naming the release does not pass over its certificate that is being served.
func TestComposeStillServed(t *testing.T) {
	w := newWorld(t)
	sum, compose := w.fileVector("positive-staging-side-b")
	w.approval[compose] = "retired"
	if err := w.run.archive.load(); err != nil {
		t.Fatal(err)
	}
	c := w.run.archive.certs[sum]
	w.tls["appb-443s."+testBase] = c
	got, err := w.revoke(request{composes: []string{compose}, apply: true})
	if err == nil || len(got) != 1 || got[0].Action != actRefuse {
		t.Fatalf("%+v, %v", got, err)
	}
	w.untouched()
}

func TestRefusesOthersCertificates(t *testing.T) {
	for _, tc := range []struct{ names, org string }{
		{"0g.ai *.0g.ai", "Let's Encrypt"},
		{testDomain + " other.0g.ai", "Let's Encrypt"},
		{testDomain, "Google Trust Services"},
	} {
		w := newWorld(t)
		w.run.acceptUndecided = true
		got, err := w.revoke(request{certs: []string{w.file(w.issue(tc.names, tc.org))}, apply: true})
		if err == nil || got[0].Action != actRefuse {
			t.Errorf("%+v: %+v, %v", tc, got, err)
		}
		w.untouched()
	}
}

// One certificate that must not be revoked stops the run for all of them.
func TestOneRefusalStopsAll(t *testing.T) {
	w := newWorld(t)
	sum, compose := w.fileVector("positive-staging-side-b")
	w.approval[compose] = "retired"
	unknown := w.file(w.issue(testDomain, "Let's Encrypt")) // no evidence
	if _, err := w.revoke(request{certs: []string{sum, unknown}, apply: true}); err == nil {
		t.Fatal("no error")
	}
	w.untouched()

	w.run.acceptUndecided = true
	if _, err := w.revoke(request{certs: []string{sum, unknown}, apply: true}); err != nil {
		t.Fatal(err)
	}
	if len(w.revoked) != 2 {
		t.Errorf("revoked %d", len(w.revoked))
	}
}

func TestSkipsExpiredAndRevoked(t *testing.T) {
	w := newWorld(t)
	sum, compose := w.fileVector("positive-staging-side-b")
	w.approval[compose] = "retired"
	w.clr = evidence.RevocationRevoked
	got, err := w.revoke(request{certs: []string{sum}, apply: true})
	if err != nil || got[0].Action != actSkip {
		t.Fatalf("revoked: %+v, %v", got, err)
	}
	w.run.now = func() time.Time { return testNow.AddDate(1, 0, 0) }
	if got, err = w.revoke(request{certs: []string{sum}, apply: true}); err != nil || got[0].Detail != "expired" {
		t.Fatalf("expired: %+v, %v", got, err)
	}
	w.untouched()
}

// A side whose CVM is deleted keeps its DNS records; the live side has to answer.
func TestUnreachableSides(t *testing.T) {
	w := newWorld(t)
	sum, compose := w.fileVector("positive-staging-side-b")
	w.approval[compose] = "retired"
	delete(w.tls, "appb-443s."+testBase)
	if _, err := w.revoke(request{certs: []string{sum}}); err != nil {
		t.Errorf("standby gone: %v", err)
	}
	for _, host := range []string{testDomain, "appa-443s." + testBase} {
		saved := w.tls[host]
		delete(w.tls, host)
		if _, err := w.revoke(request{certs: []string{sum}, apply: true}); err == nil || !strings.Contains(err.Error(), "cannot tell") {
			t.Errorf("%s gone: %v", host, err)
		}
		w.tls[host] = saved
	}
	w.untouched()
}

// Issuance on another side means a deployment is using it.
func TestRefusesDuringADeployment(t *testing.T) {
	w := newWorld(t)
	sum, compose := w.fileVector("positive-staging-side-b")
	w.approval[compose] = "retired"
	n := w.run.names
	w.move(n.acmeSwitch(), n.acmeSide("b"))
	for _, apply := range []bool{false, true} {
		if _, err := w.revoke(request{certs: []string{sum}, apply: apply}); err == nil || !strings.Contains(err.Error(), "deployment") {
			t.Errorf("apply %v: %v", apply, err)
		}
	}
	w.untouched()
}

// However the challenge ends, the switch goes back and nothing is revoked.
func TestSwitchIsAlwaysGivenBack(t *testing.T) {
	for name, set := range map[string]func(w *world, cancel func()){
		"validation fails": func(w *world, _ func()) { w.refuseDNS = true },
		"cancelled":        func(w *world, cancel func()) { w.onAccept = cancel; w.refuseDNS = true },
		"never visible": func(w *world, _ func()) {
			w.run.visible = func(context.Context, string, string, string) error { return os.ErrDeadlineExceeded }
		},
		"write applied but answered with an error": func(w *world, _ func()) { w.failPut = 1 },
		"and so is the first one back":             func(w *world, _ func()) { w.failPut = 2 },
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			sum, compose := w.fileVector("positive-staging-side-b")
			w.approval[compose] = "retired"
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			set(w, cancel)
			_, err := w.run.revoke(ctx, request{certs: []string{sum}, apply: true})
			if err == nil || !strings.Contains(err.Error(), "nothing was revoked") {
				t.Errorf("error %v", err)
			}
			if len(w.revoked) > 0 {
				t.Error("revoked all the same")
			}
			w.settled()
			if w.authz != "deactivated" {
				t.Errorf("authorization left %s", w.authz)
			}
		})
	}
}

// Someone who moved the switch during the run meant to.
func TestSwitchMovedMeanwhileIsLeft(t *testing.T) {
	w := newWorld(t)
	sum, compose := w.fileVector("positive-staging-side-b")
	w.approval[compose] = "retired"
	n := w.run.names
	w.onAccept = func() {
		w.move(n.acmeSwitch(), n.acmeSide("b"))
	}
	if _, err := w.revoke(request{certs: []string{sum}, apply: true}); err == nil {
		t.Error("validated against a switch that was moved")
	}
	if got := w.at("CNAME", n.acmeSwitch()); got != n.acmeSide("b") {
		t.Errorf("switch on %s", got)
	}
}

// An authorization the account still holds needs no challenge, so no switch.
func TestReusesAnAuthorization(t *testing.T) {
	w := newWorld(t)
	sum, compose := w.fileVector("positive-staging-side-b")
	w.approval[compose] = "retired"
	w.authz = "valid"
	if _, err := w.revoke(request{certs: []string{sum}, apply: true}); err != nil {
		t.Fatal(err)
	}
	if want := []string{"order", "revoke " + sum, "deactivate"}; !slices.Equal(w.writes(), want) {
		t.Errorf("events %v", w.writes())
	}
}

func TestOneRevocationFails(t *testing.T) {
	w := newWorld(t)
	w.run.acceptUndecided = true
	x, y := w.file(w.issue(testDomain, "Let's Encrypt")), w.file(w.issue(testDomain, "Let's Encrypt"))
	w.refuseCert[x] = true
	got, err := w.revoke(request{certs: []string{x, y}, apply: true})
	if err == nil || got[0].Action != actFailed || got[0].RequestedAt != nil || got[1].Action != actRevoked {
		t.Fatalf("%+v %+v, %v", got[0], got[1], err)
	}
	w.settled()
}

func TestReportOnEverything(t *testing.T) {
	w := newWorld(t)
	sum, compose := w.fileVector("positive-staging-side-b")
	w.approval[compose] = "retired"
	served := w.file(w.tls[testDomain])
	w.file(w.issue("0g.ai *.0g.ai", "Let's Encrypt")) // not ours to report on
	got, err := w.revoke(request{})
	if err != nil || len(got) != 2 {
		t.Fatalf("%+v, %v", got, err)
	}
	for _, g := range got {
		if want := map[string]string{sum: actRevoke, served: actRefuse}[g.CertSHA256]; g.Action != want {
			t.Errorf("%s: %s, want %s", g.CertSHA256, g.Action, want)
		}
	}
	w.untouched()
}

func TestRestore(t *testing.T) {
	w := newWorld(t)
	if err := w.run.restore(context.Background()); err != nil {
		t.Fatal(err)
	}
	w.untouched()

	n := w.run.names
	w.move(n.acmeSwitch(), n.ops())
	w.put("TXT", n.ops(), `"left"`)
	if err := w.run.restore(context.Background()); err != nil {
		t.Fatal(err)
	}
	w.settled()
}

func TestSideClusters(t *testing.T) {
	n := names{baseSuffixes: []string{"phala.network"}}
	for in, want := range map[string]string{
		"_.in2.phala.network": "in2.phala.network", "_._.in2.phala.network": "", "in2.phala.network": "",
		"_.evil.example": "", "_.phala.network": "", "_.xphala.network": "",
	} {
		if got := n.publishedBase(in); got != want {
			t.Errorf("publishedBase(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWaitTXT(t *testing.T) {
	var asked atomic.Int32
	addr := dnsServer(t, func() string {
		if asked.Add(1) < 3 {
			return "old"
		}
		return "new"
	})
	if err := waitTXT(context.Background(), []string{addr}, "_acme-challenge.x.example", "new", time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if asked.Load() < 3 {
		t.Errorf("accepted an old answer")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := waitTXT(ctx, []string{addr}, "_acme-challenge.x.example", "never", time.Millisecond); err == nil {
		t.Error("accepted another value")
	}
}

// The certificate is checked for the domain, not for the platform host dialled.
func TestDialLeaf(t *testing.T) {
	w := newWorld(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := w.issue(testDomain, "x")
	tmpl := &x509.Certificate{SerialNumber: c.SerialNumber, DNSNames: c.DNSNames, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			conn.(*tls.Conn).Handshake()
			conn.Close()
		}
	}()
	self, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(self)
	for _, tc := range []struct {
		domain string
		roots  *x509.CertPool
		verify bool
		ok     bool
	}{
		{testDomain, roots, true, true},
		{"other.example", roots, true, false},
		{testDomain, x509.NewCertPool(), true, false},
		{"other.example", x509.NewCertPool(), false, true},
	} {
		got, err := dialLeaf(context.Background(), l.Addr().String(), "app-443s.x", tc.domain, tc.roots, tc.verify)
		if (err == nil) != tc.ok || (tc.ok && digest(got.Raw) != digest(der)) {
			t.Errorf("%+v: %v", tc, err)
		}
	}
}

func TestParseAccountKey(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sec1, _ := x509.MarshalECPrivateKey(key)
	p8, _ := x509.MarshalPKCS8PrivateKey(key)
	params := string(pem.EncodeToMemory(&pem.Block{Type: "EC PARAMETERS", Bytes: []byte{6, 0}}))
	for _, s := range []string{
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p8})),
		params + string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1})),
	} {
		if got, err := parseAccountKey(s); err != nil || !key.Equal(got) {
			t.Errorf("%v", err)
		}
	}
	for _, s := range []string{"", "x", params, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: sec1[:9]}))} {
		if _, err := parseAccountKey(s); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
}

// The checked-in env files are read as switch.sh reads them.
func TestEnvFile(t *testing.T) {
	f := filepath.Join(t.TempDir(), "x.env")
	if err := os.WriteFile(f, []byte("# c\nDOMAIN=a.example\nexport QUOTED='x y'\r\nEMPTY=\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DOMAIN", "from.environment")
	get, err := envFile(f)
	if err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]string{"DOMAIN": "from.environment", "QUOTED": "x y", "EMPTY": "default", "MISSING": "default"} {
		if got := get(k, "default"); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	for _, target := range []string{"staging", "mainnet"} {
		os.Unsetenv("DOMAIN")
		get, err := envFile("../../../deploy/phala/env/" + target + ".env")
		if err != nil {
			t.Fatal(err)
		}
		if get("DOMAIN", "") == "" || get("DELEGATION_ZONE", "") == "" || get("REGISTRY_ENV", "") != target {
			t.Errorf("%s.env lacks a setting this command reads", target)
		}
	}
}

func TestList(t *testing.T) {
	if got := list("AB:cd, ef\ngh"); !slices.Equal(got, []string{"abcd", "ef", "gh"}) {
		t.Errorf("%q", got)
	}
}

func TestUsageErrors(t *testing.T) {
	t.Setenv("CF_API_TOKEN", "t")
	const env = "-env-file=../../../deploy/phala/env/staging.env"
	h := strings.Repeat("a", 64)
	for _, args := range [][]string{
		{}, {"-nonsense"}, {env, "extra"}, {env, "-archive=.", "-cert=abc"},
		{env, "-archive=.", "-apply"}, {env, "-cert=" + h}, {env, "-archive=.", "-apply", "-cert=" + h},
	} {
		var out strings.Builder
		want := 2
		if got := command(context.Background(), &out, args); got != want {
			t.Errorf("%q: exit %d, want %d\n%s", args, got, want, out.String())
		}
	}
}

// A certificate and its precertificate are one certificate to the CA, so the digest of
// either gets the same answer.
func TestPrecertificate(t *testing.T) {
	w := newWorld(t)
	w.run.acceptUndecided = true
	cert, pre := w.issuePair(testDomain, "Let's Encrypt")
	w.tls["appb-443s."+testBase] = cert
	named := w.file(pre)
	got, err := w.revoke(request{certs: []string{named}, apply: true})
	if err == nil || got[0].Action != actRefuse || !strings.Contains(got[0].Detail, "served now") {
		t.Fatalf("served, only the precertificate on file: %+v, %v", got, err)
	}
	w.untouched()

	// Not served any more, and both on file: one certificate, listed once.
	w.tls["appb-443s."+testBase] = w.issue(testDomain, "Let's Encrypt")
	sum := w.file(cert)
	got, err = w.revoke(request{certs: []string{named, sum}, apply: true})
	if err != nil || len(got) != 1 || got[0].CertSHA256 != sum || len(w.revoked) != 1 {
		t.Fatalf("both on file: %+v, %v", got, err)
	}
}

// Where the registry decides nothing, a side that may be serving the certificate stops
// it, until someone says its CVM is deleted.
func TestSilentSide(t *testing.T) {
	for name, set := range map[string]func(w *world){
		"no answer": func(w *world) { delete(w.tls, "appb-443s."+testBase) },
		"someone else's certificate": func(w *world) {
			w.tls["appb-443s."+testBase] = w.issue("*.in2.phala.network", "Let's Encrypt")
		},
		"no cluster known": func(w *world) {
			for id, r := range w.records {
				if r.Name == w.run.names.aliasSide("b") {
					delete(w.records, id)
				}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.run.acceptUndecided = true
			set(w)
			sum := w.file(w.issue(testDomain, "Let's Encrypt"))
			got, err := w.revoke(request{certs: []string{sum}, apply: true})
			if err == nil || got[0].Action != actRefuse || !strings.Contains(got[0].Detail, "side b") {
				t.Fatalf("%+v, %v", got, err)
			}
			w.untouched()

			w.run.gone = []string{"a"}
			if _, err := w.revoke(request{certs: []string{sum}, apply: true}); err == nil || !strings.Contains(err.Error(), "live") {
				t.Errorf("-gone accepted the live side: %v", err)
			}
			w.run.gone = []string{"b"}
			if _, err := w.revoke(request{certs: []string{sum}, apply: true}); err != nil {
				t.Errorf("-gone b: %v", err)
			}
		})
	}
}

// An event log is as good as the OS image that wrote it.
func TestUnapprovedOSImageProvesNothing(t *testing.T) {
	w := newWorld(t)
	sum, compose := w.fileVector("positive-staging-side-b")
	w.approval[compose] = "retired"
	w.osImage = "revoked"
	// Named by its release, it is listed and refused rather than passed over.
	for _, req := range []request{{certs: []string{sum}, apply: true}, {composes: []string{compose}, apply: true}} {
		got, err := w.revoke(req)
		if err == nil || len(got) != 1 || got[0].Action != actRefuse || got[0].ComposeHash != "" {
			t.Errorf("%+v, %v", got, err)
		}
	}
	w.untouched()
}

// A run that found nothing under a release must not look like one that revoked it.
func TestComposeMatchesNothing(t *testing.T) {
	w := newWorld(t)
	_, compose := w.fileVector("positive-staging-side-b")
	w.approval[compose] = "retired"
	none := strings.Repeat("0", 64)
	for _, req := range []request{{composes: []string{none}}, {composes: []string{none, compose}, apply: true}} {
		if _, err := w.revoke(req); err == nil || !strings.Contains(err.Error(), none) {
			t.Errorf("%+v: %v", req, err)
		}
	}
	w.untouched()
}

// A release the registry's current deployment never took over was not retired.
func TestEarlierDeployment(t *testing.T) {
	for state, want := range map[string]string{"approved": actRefuse, "pending": actRefuse, "retired": actRevoke, "absent": actRefuse, "unknown": actRefuse} {
		w := newWorld(t)
		sum, compose := w.fileVector("positive-staging-side-b")
		w.earlier[compose] = append(w.earlier[compose], verdict(state))
		got, err := w.revoke(request{certs: []string{sum}})
		if len(got) != 1 || got[0].Action != want {
			t.Errorf("%s: %+v, %v; want %s", state, got, err, want)
		}
		w.run.acceptUndecided = true
		if state == "approved" { // a person may know it was left behind on purpose
			if got, err := w.revoke(request{certs: []string{sum}}); err != nil {
				t.Errorf("accepted: %+v, %v", got, err)
			}
		}
	}
}

// Someone else's revocation is not this run's.
func TestAlreadyRevokedAtTheCA(t *testing.T) {
	w := newWorld(t)
	w.run.acceptUndecided = true
	w.clr = evidence.RevocationUnknown
	x, y := w.file(w.issue(testDomain, "Let's Encrypt")), w.file(w.issue(testDomain, "Let's Encrypt"))
	w.already[x] = true
	got, err := w.revoke(request{certs: []string{x, y}, apply: true})
	if err != nil || got[0].Action != actSkip || got[0].RequestedAt != nil || got[0].Reason != "" || got[1].Action != actRevoked {
		t.Fatalf("%+v %+v, %v", got[0], got[1], err)
	}
}

// The CRL is asked about a certificate without evidence too, with the CA certificates
// other records carry.
func TestRevocationWithoutEvidence(t *testing.T) {
	w := newWorld(t)
	w.fileVector("positive-staging-side-b")
	sum := w.file(w.issue(testDomain, "Let's Encrypt"))
	w.run.verify.Revocation = func(leaf *x509.Certificate, chains [][]*x509.Certificate) evidence.RevocationCheck {
		if len(chains) == 0 || len(chains[0]) == 0 {
			t.Error("no CA certificates to check with")
		}
		if digest(leaf.Raw) != sum {
			return evidence.RevocationCheck{State: evidence.RevocationClear}
		}
		return evidence.RevocationCheck{State: evidence.RevocationRevoked, RevokedAt: testNow, Reason: "cessationOfOperation"}
	}
	got, err := w.revoke(request{certs: []string{sum}, apply: true})
	if err != nil || got[0].Action != actSkip {
		t.Fatalf("%+v, %v", got, err)
	}
	w.untouched()
}

func TestUnreadableRecord(t *testing.T) {
	w := newWorld(t)
	sum, compose := w.fileVector("positive-staging-side-b")
	w.approval[compose] = "retired"
	bad := strings.Repeat("b", 64)
	w.fsys["ct-history/"+testDomain+"/"+bad+"/cert.der"] = &fstest.MapFile{Data: []byte("x")}
	for _, req := range []request{{}, {composes: []string{compose}}} {
		w.out.Reset()
		got, err := w.revoke(req)
		if err != nil || len(got) != 1 || got[0].CertSHA256 != sum || !strings.Contains(w.out.String(), "warning: certificate "+bad) {
			t.Errorf("%+v, %v\n%s", got, err, w.out.String())
		}
	}
	if _, err := w.revoke(request{certs: []string{bad}}); err == nil {
		t.Error("named, it was passed over")
	}
}

// What someone set while the certificates were being checked is not overwritten.
func TestSwitchMovedBeforeItIsLent(t *testing.T) {
	n := newWorld(t).run.names
	for name, target := range map[string]string{n.acmeSwitch(): n.acmeSide("b"), n.addrSwitch(): n.addrSide("b")} {
		w := newWorld(t)
		sum, compose := w.fileVector("positive-staging-side-b")
		w.approval[compose] = "retired"
		check := w.run.registry
		w.run.registry = func(ctx context.Context, d [32]byte) []registry.Verdict {
			w.mu.Lock()
			defer w.mu.Unlock()
			w.move(name, target)
			return check(ctx, d)
		}
		if _, err := w.revoke(request{certs: []string{sum}, apply: true}); err == nil || !strings.Contains(err.Error(), "moved during this run") {
			t.Errorf("%s: %v", name, err)
		}
		if got := w.at("CNAME", name); got != target {
			t.Errorf("%s put on %s", name, got)
		}
		if len(w.revoked) > 0 || w.at("TXT", n.ops()) != "" {
			t.Error("went on, or left its record")
		}
	}
}

func TestCancelledWhileRevoking(t *testing.T) {
	w := newWorld(t)
	w.run.acceptUndecided = true
	var sums []string
	for range 3 {
		sums = append(sums, w.file(w.issue(testDomain, "Let's Encrypt")))
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w.onRevoke = cancel
	got, err := w.run.revoke(ctx, request{certs: sums, apply: true})
	if err == nil || len(w.revoked) != 1 {
		t.Fatalf("%d revoked, %v", len(w.revoked), err)
	}
	for _, g := range got[1:] {
		if g.Action != actRevoke || !strings.Contains(g.Detail, "not attempted") {
			t.Errorf("%+v", g)
		}
	}
	w.settled()
	if w.authz != "deactivated" {
		t.Errorf("authorization left %s", w.authz)
	}
}

// Several records can prove several releases. The certificate is retired only when all
// of them are, in whichever order they are read.
func TestSeveralReleases(t *testing.T) {
	x, y := strings.Repeat("1", 64), strings.Repeat("2", 64)
	record := func(compose string, outcome evidence.Outcome) evidence.RecordResult {
		rec := evidence.RecordResult{ComposeHash: compose}
		for i := range rec.Steps {
			rec.Steps[i].Outcome = outcome
		}
		return rec
	}
	pass, fail := evidence.Pass, evidence.Fail
	for name, c := range map[string]struct {
		other   evidence.RecordResult
		state   string // of the other's release; the first one's is retired
		earlier string
		want    standing
		compose string
	}{
		"both retired":               {record(y, pass), "retired", "", retired, x},
		"other never published":      {record(y, pass), "absent", "", undecided, y},
		"other approved":             {record(y, pass), "approved", "", blocked, y},
		"other pending":              {record(y, pass), "pending", "", blocked, y},
		"other unknown":              {record(y, pass), "unknown", "", blocked, y},
		"other not covered":          {record(y, pass), "not_covered", "", undecided, y},
		"other left behind":          {record(y, pass), "absent", "approved", undecided, y},
		"unproven other approved":    {record(y, fail), "approved", "", blocked, ""},
		"unproven other left behind": {record(y, fail), "absent", "approved", undecided, ""},
		"unproven other retired":     {record(y, fail), "retired", "", retired, x},
		"other names no release":     {record("", fail), "", "", undecided, ""},
	} {
		w := newWorld(t)
		w.approval[x], w.approval[y] = "retired", c.state
		if c.earlier != "" {
			w.earlier[y] = []registry.Verdict{verdict(c.earlier)}
		}
		first := record(x, pass)
		for _, recs := range [][]evidence.RecordResult{{first, c.other}, {c.other, first}} {
			got := w.run.release(context.Background(), evidence.CertResult{Records: recs})
			compose := got.compose
			if c.want == retired && compose == y { // either will do
				compose = x
			}
			if got.standing != c.want || compose != c.compose {
				t.Errorf("%s: standing %d, release %q (%s); want %d, %q", name, got.standing, got.compose, got.detail, c.want, c.compose)
			}
		}
	}
}

// The same through a whole run: two records of one certificate, one release retired and
// the other not known to be.
func TestSeveralReleasesRefused(t *testing.T) {
	w := newWorld(t)
	sum, compose := w.fileVector("positive-staging-side-b")
	w.approval[compose] = "retired"
	dir := "evidence/dstack/" + testDomain + "/" + sum + "/"
	w.fsys[dir+strings.Repeat("e", 64)+"/quote.json"] = &fstest.MapFile{Data: []byte("{}")}
	got, err := w.revoke(request{certs: []string{sum}, apply: true})
	if err == nil || got[0].Action != actRefuse {
		t.Fatalf("%+v, %v", got[0], err)
	}
	w.untouched()

	// Accepting it does not excuse a side that may be serving it.
	w.run.acceptUndecided = true
	delete(w.tls, "appb-443s."+testBase)
	if got, err = w.revoke(request{certs: []string{sum}, apply: true}); err == nil || !strings.Contains(got[0].Detail, "side b") {
		t.Fatalf("%+v, %v", got[0], err)
	}
	w.untouched()
}

// A standby can run a release that was never published. With no record of it and no
// answer from the side, nothing says the certificate is out of use.
func TestNeverPublishedAndSilentSide(t *testing.T) {
	w := newWorld(t)
	sum, compose := w.fileVector("positive-staging-side-b")
	w.approval[compose] = "absent"
	delete(w.tls, "appb-443s."+testBase)
	got, err := w.revoke(request{certs: []string{sum}, apply: true})
	if err == nil || got[0].Action != actRefuse || !strings.Contains(got[0].Detail, "-accept-undecided") {
		t.Fatalf("%+v, %v", got[0], err)
	}
	w.run.acceptUndecided = true
	got, err = w.revoke(request{certs: []string{sum}, apply: true})
	if err == nil || !strings.Contains(got[0].Detail, "side b") {
		t.Fatalf("accepted: %+v, %v", got[0], err)
	}
	w.untouched()
}

func TestBackoff(t *testing.T) {
	for _, c := range []struct {
		n     int
		after string
		want  time.Duration
	}{
		{1, "", time.Second}, {4, "", 8 * time.Second}, {5, "", 0},
		{1, "20", 20 * time.Second}, {4, "1", 8 * time.Second}, {1, "31", 0}, {5, "1", 0},
		{1, "0", time.Second}, {1, "soon", time.Second},
		{1, time.Now().Add(time.Hour).UTC().Format(http.TimeFormat), 0},
	} {
		res := &http.Response{Header: http.Header{}}
		if c.after != "" {
			res.Header.Set("Retry-After", c.after)
		}
		if got := backoff(c.n, nil, res); got != c.want {
			t.Errorf("answer %d, Retry-After %q: %s, want %s", c.n, c.after, got, c.want)
		}
	}
}

// failWith answers a request as a CA in trouble does.
func failWith(rw http.ResponseWriter, code int, kind, detail string) {
	rw.Header().Set("Content-Type", "application/problem+json")
	rw.WriteHeader(code)
	fmt.Fprintf(rw, `{"type":"urn:ietf:params:acme:error:%s","detail":%q}`, kind, detail)
}

// One certificate the CA keeps failing on ends with the CA's own error, and the others
// get their turn.
func TestCAKeepsFailing(t *testing.T) {
	w := newWorld(t)
	w.run.acceptUndecided = true
	w.run.perCert = time.Second
	var sums []string
	for range 5 {
		sums = append(sums, w.file(w.issue(testDomain, "Let's Encrypt")))
	}
	var mu sync.Mutex
	asked := map[string]int{}
	w.down = func(rw http.ResponseWriter, req *http.Request, sum string) bool {
		mu.Lock()
		asked[sum]++
		n := asked[sum]
		mu.Unlock()
		switch {
		case sum == sums[0]:
			failWith(rw, 503, "serverInternal", "down for maintenance")
		case sum == sums[1]:
			rw.Header().Set("Retry-After", "3600")
			failWith(rw, 429, "rateLimited", "too many revocations")
		case sum == sums[2] && n == 1:
			failWith(rw, 500, "serverInternal", "database is away")
		case sum == sums[2]: // and then no answer at all
			<-req.Context().Done()
		case sum == sums[3] && n == 1:
			failWith(rw, 500, "serverInternal", "a hiccup")
		default:
			return false
		}
		return true
	}
	got, err := w.revoke(request{certs: sums, apply: true})
	if err == nil || !strings.Contains(err.Error(), "3 failed and 0 were not attempted") {
		t.Errorf("error %v", err)
	}
	for i, c := range []struct {
		action, detail string
		asked          int
	}{
		{actFailed, "down for maintenance", 5},
		{actFailed, "too many revocations", 1},
		{actFailed, "database is away; it may be revoked", 2},
		{actRevoked, "", 2},
		{actRevoked, "", 1},
	} {
		if got[i].Action != c.action || !strings.Contains(got[i].Detail, c.detail) || asked[sums[i]] != c.asked {
			t.Errorf("certificate %d: %s %q after %d request(s); want %s %q after %d", i, got[i].Action, got[i].Detail, asked[sums[i]], c.action, c.detail, c.asked)
		}
		if strings.Contains(got[i].Detail, "cancelled") {
			t.Errorf("certificate %d: nobody cancelled anything: %s", i, got[i].Detail)
		}
	}
	w.settled()
}

// The run's own time running out is not a cancellation, and keeps what the CA said.
func TestRunOutOfTime(t *testing.T) {
	w := newWorld(t)
	n := 0
	w.down = func(rw http.ResponseWriter, req *http.Request, _ string) bool {
		if n++; n == 1 {
			failWith(rw, 500, "serverInternal", "database is away")
		} else {
			<-req.Context().Done()
		}
		return true
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	todo := []*target{{Action: actRevoke, der: []byte("x")}, {Action: actRevoke, der: []byte("y")}}
	if err := w.run.revokeAll(ctx, todo); err == nil {
		t.Error("no error")
	}
	if d := todo[0].Detail; todo[0].Action != actFailed || !strings.Contains(d, "out of time") || !strings.Contains(d, "database is away") {
		t.Errorf("%s %q", todo[0].Action, d)
	}
	if d := todo[1].Detail; todo[1].Action != actRevoke || d != "not attempted: the run was out of time" {
		t.Errorf("%s %q", todo[1].Action, d)
	}
}

// A quote whose mr_config_id carries the compose hash needs no event log, so V5 is
// skipped. That proves the release as well as a log that replays; a step that failed or
// could not be checked does not.
func TestSkippedStepProves(t *testing.T) {
	x := strings.Repeat("1", 64)
	w := newWorld(t)
	w.approval[x] = "retired"
	for outcome, want := range map[evidence.Outcome]standing{
		evidence.Pass: retired, evidence.Skipped: retired, evidence.Fail: unproven, evidence.Incomplete: unproven, "": unproven,
	} {
		rec := evidence.RecordResult{ComposeHash: x}
		for i := range rec.Steps {
			rec.Steps[i].Outcome = evidence.Pass
		}
		rec.Steps[evidence.StepEventLog].Outcome = outcome
		if got := w.run.release(context.Background(), evidence.CertResult{Records: []evidence.RecordResult{rec}}); got.standing != want {
			t.Errorf("V5 %q: standing %d (%s), want %d", outcome, got.standing, got.detail, want)
		}
	}
}

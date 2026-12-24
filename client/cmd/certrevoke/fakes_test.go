package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"golang.org/x/crypto/acme"

	"github.com/0gfoundation/0g-pc-e2ee/client/dcap"
	"github.com/0gfoundation/0g-pc-e2ee/client/evidence"
	"github.com/0gfoundation/0g-pc-e2ee/client/registry"
)

const (
	testDomain = "router-api-staging.0g.ai"
	testZone   = "integratenetwork.work"
	testBase   = "in2.phala.network"
	vectorDir  = "../../../protocol/testdata/gateway-evidence"
)

// testNow is while the evidence vectors' certificates are valid.
var testNow = time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)

// world is everything the command talks to: the delegation zone, the CA, the TLS
// endpoints and the registry. events is what happened, in order.
type world struct {
	t       *testing.T
	mu      sync.Mutex
	events  []string
	records map[string]dnsRecord // by id
	nextID  int
	fsys    fstest.MapFS

	tls      map[string]*x509.Certificate  // by host; absent: no answer
	approval map[string]string             // compose hash -> registry state
	earlier  map[string][]registry.Verdict // the same in earlier deployments
	osImage  string                        // state of every OS image record
	clr      evidence.RevocationState

	// What the CA does.
	authz      string // the authorization's status
	refuseDNS  bool   // validation fails
	refuseCert map[string]bool
	already    map[string]bool // revoked already
	onRevoke   func()
	// down answers for the CA when set and true: it is asked with each revocation.
	down    func(rw http.ResponseWriter, req *http.Request, sum string) bool
	revoked []*x509.Certificate
	token   string
	acct    *acme.Client

	// onAccept runs when the CA is asked to validate, onUpdate before a record update.
	onAccept func()
	failPut  int // this many updates are applied but answered with an error

	run *run
	out bytes.Buffer
}

func (w *world) event(format string, a ...any) {
	w.events = append(w.events, fmt.Sprintf(format, a...))
}

func (w *world) put(typ, name, content string) {
	w.nextID++
	id := fmt.Sprintf("r%d", w.nextID)
	w.records[id] = dnsRecord{ID: id, Type: typ, Name: name, Content: content, TTL: 60}
}

func (w *world) at(typ, name string) string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.atLocked(typ, name)
}

func (w *world) atLocked(typ, name string) string {
	for _, r := range w.records {
		if r.Type == typ && r.Name == name {
			return r.Content
		}
	}
	return ""
}

// newWorld is a deployment with a live and b a standby, both serving certificates of
// their own, and issuance on a.
func newWorld(t *testing.T) *world {
	w := &world{t: t, records: map[string]dnsRecord{}, fsys: fstest.MapFS{}, tls: map[string]*x509.Certificate{},
		approval: map[string]string{}, earlier: map[string][]registry.Verdict{}, osImage: "approved", clr: evidence.RevocationClear, authz: acme.StatusPending, refuseCert: map[string]bool{}, already: map[string]bool{}, token: "tok"}
	cf := httptest.NewServer(http.HandlerFunc(w.serveCloudflare))
	t.Cleanup(cf.Close)
	mux := http.NewServeMux()
	ca := httptest.NewServer(mux)
	t.Cleanup(ca.Close)
	w.serveACME(mux, ca.URL)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	w.acct = &acme.Client{Key: key, DirectoryURL: ca.URL + "/dir", RetryBackoff: func(n int, r *http.Request, res *http.Response) time.Duration {
		return min(backoff(n, r, res), time.Millisecond)
	}}
	n := names{domain: testDomain, zone: testZone, labels: []string{"a", "b", "c"}, txtPrefix: "_dstack-app-address",
		fallbackBase: map[string]string{}, baseSuffixes: []string{"phala.network"}}
	w.put("CNAME", n.addrSwitch(), n.addrSide("a"))
	w.put("CNAME", n.acmeSwitch(), n.acmeSide("a"))
	for _, l := range []string{"a", "b"} {
		w.put("TXT", n.addrSide(l), `"app`+l+`:443"`)
		w.put("CNAME", n.aliasSide(l), "_."+testBase)
		w.tls["app"+l+"-443s."+testBase] = w.issue(testDomain, "Let's Encrypt")
	}
	w.put("TXT", n.acmeSide("a"), `"side a's own"`)
	w.tls[testDomain] = w.tls["appa-443s."+testBase]
	w.fsys["evidence/dstack/"+testDomain+"/index.json"] = &fstest.MapFile{}
	w.fsys["ct-history/"+testDomain+"/index.json"] = &fstest.MapFile{}

	w.run = &run{
		perCert: 10 * time.Second,
		names:   n, archive: archive{fsys: w.fsys, domain: testDomain}, log: &w.out, acme: w.acct,
		cf:  &cloudflare{api: cf.URL, token: "t", zone: testZone, client: cf.Client()},
		now: func() time.Time { return testNow },
		sleep: func(ctx context.Context, d time.Duration) error {
			w.mu.Lock()
			w.event("sleep %s", d)
			w.mu.Unlock()
			return ctx.Err()
		},
		probe: func(_ context.Context, host string, _ bool) (*x509.Certificate, error) {
			if c := w.tls[host]; c != nil {
				return c, nil
			}
			return nil, errors.New("connection refused")
		},
		visible: func(_ context.Context, _, name, value string) error {
			if got := w.at("TXT", w.at("CNAME", name)); got != `"`+value+`"` {
				return fmt.Errorf("%s answers %q", name, got)
			}
			return nil
		},
		verify: evidence.ArchiveConfig{
			VerifyQuote: func(raw, capture []byte, floor time.Time) (time.Time, bool, error) {
				c, err := dcap.ParseCapture(capture)
				if err != nil {
					return time.Time{}, true, err
				}
				at, err := dcap.VerifyArchived(raw, c, floor)
				return at, errors.Is(err, dcap.ErrCannotVerify), err
			},
			// The vectors' timestamps are evidence's to test; the day they are from is enough.
			VerifyTimestamp: func([32]byte, []byte) (time.Time, string, error) {
				return time.Date(2026, 12, 7, 13, 39, 19, 0, time.UTC), "test", nil
			},
			Registry: func(kind uint8, d [32]byte, _ time.Time) registry.Verdict {
				if kind == registry.KindGateway {
					return verdict(w.approval[fmt.Sprintf("%x", d)])
				}
				return verdict(w.osImage)
			},
			LoadReleases: func() ([]evidence.ExpectedCompose, error) { return nil, errors.New("not read") },
			Revocation: func(*x509.Certificate, [][]*x509.Certificate) evidence.RevocationCheck {
				return evidence.RevocationCheck{State: w.clr, Reason: "cessationOfOperation", RevokedAt: testNow}
			},
		},
		registry: func(_ context.Context, d [32]byte) []registry.Verdict {
			h := fmt.Sprintf("%x", d)
			return append(slices.Clone(w.earlier[h]), verdict(w.approval[h]))
		},
	}
	return w
}

// verdict is a registry answer in the given state ("" is absent).
func verdict(state string) registry.Verdict {
	v := registry.Verdict{Outcome: registry.Rejected, Detail: "as the test says", Finalized: registry.Block{Number: 100}}
	switch state {
	case "", "absent":
	case "retired":
		v.Record = &registry.Record{Eff: 10, Ret: 50}
	case "revoked":
		v.Record = &registry.Record{Eff: 10, Rev: 50}
	case "compromised":
		v.Record = &registry.Record{Eff: 10, CompromisedFrom: 50}
	case "pending":
		v.Record = &registry.Record{Eff: 200}
	default:
		v.Outcome = registry.Outcome(state)
	}
	return v
}

// issue makes a certificate by a CA of that organization.
func (w *world) issue(domain, org string) *x509.Certificate {
	c, _ := w.issuePair(domain, org)
	return c
}

// issuePair is a certificate and its precertificate.
func (w *world) issuePair(domain, org string) (cert, pre *x509.Certificate) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		w.t.Fatal(err)
	}
	w.nextID++
	parent := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{Organization: []string{org}, CommonName: "E1"}}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(int64(1000 + w.nextID)), DNSNames: strings.Fields(domain),
		NotBefore: testNow.Add(-24 * time.Hour), NotAfter: testNow.Add(24 * time.Hour)}
	make := func() *x509.Certificate {
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), key)
		if err != nil {
			w.t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			w.t.Fatal(err)
		}
		return c
	}
	cert = make()
	tmpl.ExtraExtensions = []pkix.Extension{{Id: oidPoison, Critical: true, Value: []byte{5, 0}}}
	return cert, make()
}

// move points the switch-layer CNAME at name to target. The caller holds the lock or is
// alone.
func (w *world) move(name, target string) {
	for id, r := range w.records {
		if r.Name == name && r.Type == "CNAME" {
			r.Content = target
			w.records[id] = r
		}
	}
}

// file puts a certificate in the CT history, and returns its digest.
func (w *world) file(c *x509.Certificate) string {
	sum := digest(c.Raw)
	w.fsys[path.Join("ct-history", testDomain, sum, "cert.der")] = &fstest.MapFile{Data: c.Raw}
	return sum
}

// fileVector puts a real certificate and its evidence in the archive.
func (w *world) fileVector(name string) (sum, compose string) {
	w.t.Helper()
	b, err := os.ReadFile(filepath.Join(vectorDir, name+".json"))
	if err != nil {
		w.t.Fatal(err)
	}
	var v struct {
		CertSHA256 string `json:"cert_sha256"`
		Records    []struct {
			Files map[string]string `json:"files"`
			Dir   struct {
				Cert  string `json:"cert_sha256"`
				Quote string `json:"quote_sha256"`
			} `json:"dir"`
		} `json:"records"`
		AppCompose map[string]string `json:"app_compose"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		w.t.Fatal(err)
	}
	root := path.Join("evidence", "dstack", testDomain)
	add := func(name, val string) {
		h, ok := strings.CutPrefix(val, "sha256:")
		var data []byte
		if ok {
			data, err = os.ReadFile(filepath.Join(vectorDir, "blobs", h))
		} else {
			data, err = base64.StdEncoding.DecodeString(val)
		}
		if err != nil {
			w.t.Fatal(err)
		}
		w.fsys[name] = &fstest.MapFile{Data: data}
	}
	for _, r := range v.Records {
		for f, val := range r.Files {
			add(path.Join(root, r.Dir.Cert, r.Dir.Quote, f), val)
		}
	}
	for h, val := range v.AppCompose {
		add(path.Join(root, "app-compose", h+".json"), val)
		compose = h
	}
	return v.CertSHA256, compose
}

func (w *world) serveCloudflare(rw http.ResponseWriter, req *http.Request) {
	w.mu.Lock()
	defer w.mu.Unlock()
	answer := func(v any) { json.NewEncoder(rw).Encode(map[string]any{"success": true, "result": v}) }
	name := req.URL.Query().Get("name")
	id := path.Base(req.URL.Path)
	var in dnsRecord
	if req.Body != nil {
		json.NewDecoder(req.Body).Decode(&in)
	}
	switch {
	case req.URL.Path == "/zones":
		answer([]map[string]string{{"id": "z"}})
	case req.Method == http.MethodGet:
		recs := []dnsRecord{}
		for _, r := range w.records {
			if r.Name == name {
				recs = append(recs, r)
			}
		}
		answer(recs)
	case req.Method == http.MethodPost:
		w.put(in.Type, in.Name, in.Content)
		w.event("create %s %s", in.Type, in.Name)
		answer(w.records[fmt.Sprintf("r%d", w.nextID)])
	case req.Method == http.MethodPut:
		in.ID = id
		w.records[id] = in
		w.event("update %s -> %s", in.Name, in.Content)
		if w.failPut > 0 {
			w.failPut--
			json.NewEncoder(rw).Encode(map[string]any{"success": false, "errors": []string{"timeout"}})
			return
		}
		answer(in)
	case req.Method == http.MethodDelete:
		w.event("delete %s %s", w.records[id].Type, w.records[id].Name)
		delete(w.records, id)
		answer(nil)
	}
}

// serveACME is the part of RFC 8555 the command uses. The order's finalize URL fails
// the test: nothing may ever be issued.
func (w *world) serveACME(mux *http.ServeMux, base string) {
	reply := func(rw http.ResponseWriter, code int, v any) {
		rw.Header().Set("Replay-Nonce", "n")
		rw.Header().Set("Content-Type", "application/json")
		rw.WriteHeader(code)
		json.NewEncoder(rw).Encode(v)
	}
	problem := func(rw http.ResponseWriter, typ, detail string) {
		reply(rw, http.StatusForbidden, map[string]string{"type": "urn:ietf:params:acme:error:" + typ, "detail": detail})
	}
	handle := func(p string, f func(rw http.ResponseWriter, payload []byte)) {
		mux.HandleFunc(p, func(rw http.ResponseWriter, req *http.Request) {
			var jws struct{ Payload string }
			b, _ := io.ReadAll(req.Body)
			json.Unmarshal(b, &jws)
			payload, _ := base64.RawURLEncoding.DecodeString(jws.Payload)
			if p == "/revoke" && w.down != nil {
				var in struct{ Certificate string }
				json.Unmarshal(payload, &in)
				der, _ := base64.RawURLEncoding.DecodeString(in.Certificate)
				rw.Header().Set("Replay-Nonce", "n")
				if w.down(rw, req, digest(der)) {
					return
				}
			}
			w.mu.Lock()
			defer w.mu.Unlock()
			f(rw, payload)
		})
	}
	challenge := map[string]string{"type": "dns-01", "url": base + "/chall", "token": w.token, "status": "pending"}
	authz := func() map[string]any {
		return map[string]any{"status": w.authz, "identifier": map[string]string{"type": "dns", "value": testDomain},
			"challenges": []any{challenge}}
	}
	handle("/dir", func(rw http.ResponseWriter, _ []byte) {
		reply(rw, 200, map[string]string{"newNonce": base + "/nonce", "newAccount": base + "/acct", "newOrder": base + "/order",
			"revokeCert": base + "/revoke", "keyChange": base + "/key"})
	})
	handle("/nonce", func(rw http.ResponseWriter, _ []byte) { reply(rw, 200, nil) })
	handle("/acct", func(rw http.ResponseWriter, _ []byte) {
		rw.Header().Set("Location", base+"/acct/1")
		reply(rw, 200, map[string]string{"status": "valid"}) // 200, not 201: it exists already
	})
	handle("/order", func(rw http.ResponseWriter, _ []byte) {
		w.event("order")
		rw.Header().Set("Location", base+"/order/1")
		reply(rw, 201, map[string]any{"status": "pending", "authorizations": []string{base + "/authz"}, "finalize": base + "/finalize"})
	})
	handle("/authz", func(rw http.ResponseWriter, payload []byte) {
		if bytes.Contains(payload, []byte("deactivated")) {
			w.authz = "deactivated"
			w.event("deactivate")
		}
		reply(rw, 200, authz())
	})
	handle("/chall", func(rw http.ResponseWriter, _ []byte) {
		if w.onAccept != nil {
			w.onAccept()
		}
		want, err := w.acct.DNS01ChallengeRecord(w.token)
		if err != nil {
			w.t.Error(err)
		}
		n := w.run.names
		got := w.atLocked("TXT", w.atLocked("CNAME", n.acmeSwitch()))
		w.authz = acme.StatusValid
		if w.refuseDNS || got != `"`+want+`"` {
			w.authz = acme.StatusInvalid
		}
		w.event("validate %s", w.authz)
		reply(rw, 200, challenge)
	})
	handle("/revoke", func(rw http.ResponseWriter, payload []byte) {
		var in struct {
			Certificate string
			Reason      int
		}
		json.Unmarshal(payload, &in)
		der, _ := base64.RawURLEncoding.DecodeString(in.Certificate)
		c, err := x509.ParseCertificate(der)
		if err != nil {
			w.t.Errorf("revocation of something else than a certificate: %v", err)
			return
		}
		switch {
		case w.authz != acme.StatusValid:
			problem(rw, "unauthorized", "requester does not control all identifiers")
		case in.Reason != 5:
			problem(rw, "badRevocationReason", fmt.Sprint(in.Reason))
		case w.already[digest(der)]:
			problem(rw, "alreadyRevoked", "")
		case w.refuseCert[digest(der)]:
			problem(rw, "serverInternal", "no")
		default:
			w.revoked = append(w.revoked, c)
			w.event("revoke %s", digest(der))
			if w.onRevoke != nil {
				w.onRevoke()
			}
			reply(rw, 200, nil)
		}
	})
	handle("/finalize", func(rw http.ResponseWriter, _ []byte) { w.t.Error("the order was finalized") })
}

// writes are the events that changed something.
func (w *world) writes() []string {
	return slices.DeleteFunc(slices.Clone(w.events), func(e string) bool { return strings.HasPrefix(e, "sleep") })
}

// dnsServer answers every query the way the zone's own nameservers answer a TXT query
// for the lent switch: authoritative, not recursive, a CNAME and the TXT behind it.
func dnsServer(t *testing.T, value func() string) string {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q := buf[:n]
			end := 12
			for q[end] != 0 {
				end += int(q[end]) + 1
			}
			question := q[12 : end+5]
			res := append([]byte{q[0], q[1], 0x84, 0, 0, 1, 0, 2, 0, 0, 0, 0}, question...)
			target := append([]byte{3, 'o', 'p', 's'}, 0xc0, 12) // ops.<the name asked for>
			res = append(res, 0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, byte(len(target)))
			at := len(res)
			res = append(res, target...)
			txt := value()
			res = append(res, 0xc0, byte(at), 0, 16, 0, 1, 0, 0, 0, 60, 0, byte(len(txt)+1), byte(len(txt)))
			pc.WriteTo(append(res, txt...), from)
		}
	}()
	return pc.LocalAddr().String()
}

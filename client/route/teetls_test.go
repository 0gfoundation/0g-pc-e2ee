package route

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/chain"
	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/dcap"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/evidence"
	"github.com/0gfoundation/0g-pc-e2ee/client/sig"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/attest"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/crypto"
	lineproof "github.com/0gfoundation/0g-pc-e2ee/protocol/proof"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"golang.org/x/crypto/sha3"
)

const testTeeOrigin = "https://1111111111111111111111111111111111111111-3080.dstack-pha-usw8.phala.network"

func testLine(t *testing.T) teeLine {
	t.Helper()
	return teeLine{Address: "0x000000019ca703412a4823a3892cfaa63b20f9c9", Endpoint: testTeeOrigin}
}

// Route a valid public candidate to the in-process TLS fixture. No production
// network policy exception is needed for the tests.
type teeLocalTransport struct{ server *httptest.Server }

func (tr teeLocalTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if !teeOrigin.MatchString(r.URL.Scheme + "://" + r.URL.Host) {
		return nil, errors.New("unexpected destination")
	}
	req := r.Clone(r.Context())
	req.URL.Host = tr.server.Listener.Addr().String()
	return tr.server.Client().Transport.RoundTrip(req)
}

func testTeeRouter(t *testing.T, url string, lines *TeeLines) *Router {
	log := discardLogger()
	return New(url, WithTeeLines(lines), WithProviderEnforce(true), WithReleaseVerifier(fleetStub(), log), WithProviderRecords(teeRecords(prApproved), log), WithProviderOSRecords(&fakeOSRecords{answer: prApproved}, log))
}

func TestTeeLinePolicy(t *testing.T) {
	l := testLine(t)
	lines, _ := registryLine(t)
	router := testTeeRouter(t, teeCatalogServer(t, l.Endpoint, "").URL, lines)
	id := "alpha"
	p := previewProvider{Address: l.Address, Endpoint: l.Endpoint, ProviderIdentity: &id}
	for _, tc := range []struct {
		label  string
		mutate func(*previewProvider)
		n      int
	}{
		{"match", func(*previewProvider) {}, 1},
		{"uppercase", func(p *previewProvider) { p.Address = strings.ToUpper(p.Address) }, 1},
		{"ordinary", func(p *previewProvider) { p.Address = "0x" + strings.Repeat("2", 40) }, 1},
		{"standard", func(p *previewProvider) { p.Address = supplyLineAddressPrefix + strings.Repeat("1", 32) }, 0},
		{"wrong origin", func(p *previewProvider) { p.Endpoint += "/other" }, 0},
		{"malformed", func(p *previewProvider) { p.Address = teeLineAddressPrefix + "1234" }, 0},
		{"no default", func(p *previewProvider) { p.ProviderIdentity = nil }, 0},
		{"new vendor", func(p *previewProvider) { other := "beta"; p.ProviderIdentity = &other }, 1},
		{"malformed vendor", func(p *previewProvider) { bad := "bad:name"; p.ProviderIdentity = &bad }, 0},
	} {
		q := p
		tc.mutate(&q)
		got, _, _ := router.dropUnsealable(t.Context(), []previewProvider{q}, &endpoint.Chat)
		if len(got) != tc.n {
			t.Error(tc.label)
		}
	}
	if got, _, _ := (&Router{}).dropUnsealable(t.Context(), []previewProvider{p}, &endpoint.Chat); len(got) != 0 {
		t.Fatal("trusted preview without policy")
	}
	if New("", WithTeeLines(lines)).previewTeeLine(t.Context(), endpoint.Chat, p) != nil {
		t.Fatal("no provider enforcement")
	}
}

func TestTeeOrigin(t *testing.T) {
	for _, u := range []string{"http://example.org", "https://127.0.0.1", testTeeOrigin + "/", testTeeOrigin + "@evil.org", testTeeOrigin + ".evil.org", testTeeOrigin + "?x=1", testTeeOrigin + ":22"} {
		if teeOrigin.MatchString(u) {
			t.Fatal(u)
		}
	}
	for _, host := range []string{"127.0.0.1", "10.0.0.1", "169.254.169.254", "::1", "::ffff:192.168.1.1", "fc00::1", "100.64.0.1"} {
		if checkTeePeer("tcp", net.JoinHostPort(host, "443"), nil) == nil {
			t.Fatal(host)
		}
	}
	if checkTeePeer("tcp", "1.1.1.1:443", nil) != nil {
		t.Fatal("rejected public IP")
	}
}

func teeSign(t *testing.T, keyID byte, text string) (string, string) {
	t.Helper()
	key := secp256k1.PrivKeyFromBytes([]byte{keyID})
	h := sha3.NewLegacyKeccak256()
	fmt.Fprintf(h, "\x19Ethereum Signed Message:\n%d%s", len(text), text)
	c := ecdsa.SignCompact(key, h.Sum(nil), false)
	b := append(c[1:], c[0])
	addr, e := sig.Recover(text, b)
	if e != nil {
		t.Fatal(e)
	}
	return addr, "0x" + hex.EncodeToString(b)
}
func TestTeeLineSignatures(t *testing.T) {
	l := testLine(t)
	id := "alpha"

	_, pub, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	_, eph, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	req, err := wire.SealRequest(pub, wire.Request{"messages": json.RawMessage(`[{"role":"user","content":"hi"}]`)}, []string{"messages"}, l.Address, eph)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := wire.SealResponse(eph, wire.Response{"choices": json.RawMessage(`[{"message":{"content":"ok"}}]`)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := lineproof.SignedTextE2EE(req, resp)
	if err != nil {
		t.Fatal(err)
	}
	_, primary := teeSign(t, 1, signed)
	_, hashes, _ := strings.Cut(signed, ":")
	text := "zg-sig-v1/teetls-route:" + hashes + ":alpha"
	signer, rs := teeSign(t, 1, text)
	proof := fmt.Sprintf(`{"text":%q,"signature":%q,"signing_address":%q,"signing_algo":"ecdsa","routing_proof":{"text":%q,"signature":%q,"provider_identity":"alpha","provider_type":"centralized"}}`, signed, primary, signer, text, rs)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if "https://"+r.Host != testTeeOrigin || r.URL.Path != "/v1/signature/abc" || r.Header.Get("Authorization") != "" {
			t.Error("incorrect destination or credential")
		}
		fmt.Fprint(w, proof)
	}))
	defer srv.Close()

	lines, _ := registryLine(t)
	p := core.Provider{Address: l.Address, Endpoint: l.Endpoint, SignerAddr: signer, RouterProviderIdentity: &id, TeeRoute: &core.TeeRoutePolicy{Vendor: id}}
	lines.client.Transport = teeLocalTransport{srv}
	f := lines.SignatureFetcher()
	// Discovery changes while the first request is still running.
	lines.publish(map[string]string{l.Address: strings.Replace(testTeeOrigin, "1111", "2222", 1)})
	untrusted := p
	untrusted.TeeRoute = nil
	if _, err := f.FetchSignature(t.Context(), untrusted, "abc"); err == nil || !strings.Contains(err.Error(), "TeeTLS proof destination") {
		t.Fatal("missing route binding reached fallback", err)
	}
	if s, e := f.FetchSignature(t.Context(), p, "abc"); e != nil || s.Text != signed {
		t.Fatal(s, e)
	} else if err := s.VerifyE2EE(req, resp, signer, sig.Recover); err != nil {
		t.Fatal(err)
	}
	t.Run("interrupted proof resumes with the original signed response", func(t *testing.T) {
		transport := lines.client.Transport
		defer func() { lines.client.Transport = transport }()
		var gets atomic.Int32
		lines.client.Transport = teeRoundTrip(func(r *http.Request) (*http.Response, error) {
			if r.Method != http.MethodGet || r.URL.String() != l.Endpoint+"/v1/signature/abc" {
				t.Errorf("unexpected retry: %s %s", r.Method, r.URL)
			}
			if gets.Add(1) == 1 {
				return &http.Response{StatusCode: 200, Body: io.NopCloser(iotest.ErrReader(io.ErrUnexpectedEOF))}, nil
			}
			return transport.RoundTrip(r)
		})
		got, err := f.FetchSignature(t.Context(), p, "abc")
		if err != nil || gets.Load() != 2 || got.VerifyE2EE(req, resp, signer, sig.Recover) != nil {
			t.Fatalf("proof recovery failed after %d GETs: %v", gets.Load(), err)
		}
	})
	for _, bad := range []string{"{}", strings.Replace(proof, signed, signed+"x", 1), strings.Replace(proof, "alpha", "beta", 1), strings.Replace(proof, text, text+":"+strings.Repeat("b", 64), 1), strings.Replace(proof, rs, "0x00", 1)} {
		if _, e := decodeTeeProof([]byte(bad), p); e == nil {
			t.Fatal("accepted changed proof")
		}
	}
	// Even a valid signature from this enclave must use the routing scheme.
	for _, wrong := range []string{
		hashes + ":centralized:alpha",
		hashes + ":centralized:alpha:" + strings.Repeat("b", 64),
		"zg-sig-v2/teetls-route:" + hashes + ":alpha",
		"zg-sig-v1/e2ee-ct:" + hashes + ":alpha",
	} {
		_, wrongSig := teeSign(t, 1, wrong)
		bad := strings.NewReplacer(text, wrong, rs, wrongSig).Replace(proof)
		if _, err := decodeTeeProof([]byte(bad), p); err == nil {
			t.Fatalf("accepted unexpected routing scheme: %s", wrong)
		}
	}
	other := p
	other.TeeRoute = &core.TeeRoutePolicy{Vendor: "beta"}
	if _, e := decodeTeeProof([]byte(proof), other); e == nil {
		t.Fatal("accepted wrong sealed vendor")
	}
	other = p
	other.SignerAddr = qvSignerStr
	const fetched = `zg_gateway_signature_fetch_calls_total{outcome="ok"}`
	before := metricValue(t, fetched)
	if _, err := f.FetchSignature(t.Context(), other, "abc"); !errors.Is(err, core.ErrInvalidRoutingProof) {
		t.Fatal("accepted a route signed by a different enclave")
	}
	if metricValue(t, fetched) != before+1 {
		t.Fatal("invalid routing signature was counted as a transport failure")
	}
	p.Endpoint = "https://wrong.example"
	if _, e := f.FetchSignature(t.Context(), p, "abc"); e == nil {
		t.Error("wrong endpoint")
	}
}

// Replace only the DCAP parser. Exercise report_data decoding, the signed
// HTTP response, the measured compose hash, cache admission and key refresh.
func TestTeeLineComposeGate(t *testing.T) {
	line := testLine(t)
	for _, raw := range [][]byte{nil, []byte("different manifest")} {
		hash := sha256.Sum256([]byte("approved"))
		if raw == nil {
			// Even a matching digest must not admit an absent manifest.
			hash = sha256.Sum256(nil)
		}

		if err := line.checkQuote(quoteReply{appCompose: raw}, "", hash, true, [48]byte{}); err == nil || !strings.Contains(err.Error(), "manifest mismatch") {
			t.Fatalf("expected manifest rejection for %q, got %v", raw, err)
		}
	}
}

func TestTeeLineQuoteSigner(t *testing.T) {
	l := testLine(t)
	manifest := []byte("launch")
	hash := sha256.Sum256(manifest)
	compose := hex.EncodeToString(hash[:])
	m := qvMeasurement(1)
	var events []map[string]any
	var reg [48]byte
	add := func(event string, payload []byte) {
		d := evidence.EventDigest(1, event, payload)
		reg = sha512.Sum384(append(reg[:], d[:]...))
		events = append(events, map[string]any{"imr": 3, "event_type": 1, "event": event, "event_payload": hex.EncodeToString(payload)})
	}
	add("app-id", bytes.Repeat([]byte{0x11}, 20))
	add("compose-hash", hash[:])
	add("key-provider", []byte(`{"name":"kms","id":"ab"}`))
	add("system-ready", nil)
	m.RTMR3 = reg
	raw := pidQuote(t, m, pidMRConfigID(t, 1, compose))
	signer, _ := teeSign(t, 1, "address")
	rd := qvReportData(t)
	copy(rd[32:52], mustHex(t, signer[2:]))
	for _, tc := range []struct {
		name                                                                       string
		wrongSigner, wrongHash, missingSignature, missingBind, wrongBoot, wrongApp bool
		valid, stream                                                              bool
	}{
		{name: "valid", valid: true},
		{name: "valid stream", valid: true, stream: true},
		{name: "different Phala application", wrongApp: true},
		{name: "different boot measurement", wrongBoot: true},
		{name: "different attested key", wrongSigner: true},
		{name: "different measured compose", wrongHash: true},
		{name: "unsigned", missingSignature: true},
		{name: "no response binding", missingBind: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := raw
			if tc.wrongBoot {
				q = pidQuote(t, qvMeasurement(2), pidMRConfigID(t, 1, compose))
			}
			if tc.wrongHash {
				q = pidQuote(t, m, pidMRConfigID(t, 1, pidComposeHashHex))
			}
			data := rd
			if tc.wrongSigner {
				data = qvReportData(t)
			}
			features := []string{wire.FeatureResponseBind}
			if tc.missingBind {
				features = nil
			}
			type response struct {
				body              []byte
				signature, signer string
			}
			makeReply := func(keyID byte, rd [64]byte) response {
				t.Helper()
				raw := append([]byte(nil), q...)
				copy(raw[len(raw)-len(rd):], rd[:])
				addr, _ := teeSign(t, keyID, "address")
				body, err := json.Marshal(map[string]any{
					"quote": hex.EncodeToString(raw), "event_log": events, "tcb_info": `{"app_compose":"launch"}`,
					"e2ee_features": features, "signer_address": addr,
				})
				if err != nil {
					t.Fatal(err)
				}
				h := sha3.NewLegacyKeccak256()
				h.Write(body)
				_, signature := teeSign(t, keyID, string(h.Sum(nil)))
				return response{body, signature, addr}
			}
			first := makeReply(1, data)
			nextData := data
			priv, pub, err := crypto.GenerateRecipientKey()
			if err != nil {
				t.Fatal(err)
			}
			copy(nextData[:32], pub)
			// A Shell restart rotates only the encryption key. Also cover a
			// replacement that rotates both keys on the streaming path.
			nextSignerID := byte(1)
			if tc.stream {
				nextSignerID = 2
			}
			nextSigner, _ := teeSign(t, nextSignerID, "address")
			copy(nextData[32:52], mustHex(t, nextSigner[2:]))
			second := makeReply(nextSignerID, nextData)
			var hits atomic.Int32
			var fail atomic.Bool
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if fail.Load() {
					w.WriteHeader(503)
					return
				}
				reply := first
				if hits.Add(1) > 1 && tc.valid {
					reply = second
				}
				if !tc.missingSignature {
					w.Header().Set("ZG-Quote-Signature", reply.signature)
				}
				w.Write(reply.body)
			}))
			defer srv.Close()
			lines := NewTeeLines(dcap.Config{}, discardLogger())
			origin := testTeeOrigin
			if tc.wrongApp {
				origin = strings.Replace(testTeeOrigin, "1111", "2222", 1)
			}
			lines.client.Transport = teeLocalTransport{srv}
			lines.verifier = attest.New(attest.BootChainPolicy{Allowed: []attest.BootChain{attest.BootChainOf(m)}}, attest.WithMeasurementMode(attest.ModeEnforce), attest.WithQuoteParser(func(raw []byte) (attest.Measurement, [64]byte, error) {
				body, err := attest.ParseTDXQuoteBody(raw)
				if err != nil {
					return attest.Measurement{}, [64]byte{}, err
				}
				return body.Measurement, body.ReportData, nil
			}))
			router := testTeeRouter(t, teeCatalogServer(t, origin, "").URL, lines)
			if tc.name == "valid" {
				t.Run("app-id parser panic is isolated", func(t *testing.T) {
					saved := loggedAppID
					defer func() { loggedAppID = saved }()
					loggedAppID = func([]byte, [evidence.RTMRLen]byte) (string, error) { panic("test app-id parser") }
					router.WarmOnce(t.Context(), nil)
					if router.WarmState().Ready != 0 {
						t.Fatal("accepted quote after parser panic")
					}
					active := lines.snapshot()[l.Address]
					url, _ := deriveQuoteURL(active.Endpoint)
					if _, ok := active.verifier.quoteCache.get(url); ok {
						t.Fatal("cached failed quote")
					}
					if _, _, err := active.verifier.verifiedProviderCached(t.Context(), active.Endpoint); !errors.Is(err, errReaderFailed) {
						t.Fatalf("panic did not become a reader error: %v", err)
					}
					hits.Store(0)
				})
			}
			router.WarmOnce(t.Context(), nil)
			active := lines.snapshot()[l.Address]
			state := router.WarmState()
			if state.Total != 1 || (state.Ready == 1) != tc.valid || hits.Load() != 1 {
				t.Fatalf("unexpected offline warm state %+v, hits %d", state, hits.Load())
			}
			if chain, tee := router.ReadinessStates(); !chain.At.IsZero() || tee == nil || *tee != state {
				t.Fatalf("TeeTLS cannot supply chain readiness: chain=%+v tee=%+v", chain, tee)
			}
			vendor := "alpha"
			p, err := router.materializeLine(t.Context(), active, previewProvider{Address: l.Address, ProviderIdentity: &vendor}, "https://router.example", nil)
			if !tc.valid {
				if err == nil {
					t.Fatal("accepted invalid quote response")
				}
				return
			}
			if err != nil || p.TeeRoute == nil || p.TeeRoute.Vendor != vendor || hits.Load() != 1 || !strings.EqualFold(p.SignerAddr, signer) {
				t.Fatalf("attested signer %q: %v", p.SignerAddr, err)
			}
			testTeeLineRekey(t, lines, active, priv, tc.stream)
			next, err := router.materializeLine(t.Context(), active, previewProvider{Address: l.Address, ProviderIdentity: &vendor}, "https://router.example", nil)
			if hits.Load() != 2 || err != nil || next.SignerAddr != second.signer || p.SignerAddr != first.signer || !bytes.Equal(next.EncPubKey, pub) || p.EncPubKey[0] != rd[0] {
				t.Fatalf("key refresh did not preserve per-request identity: %v", err)
			}
			router.WarmOnce(t.Context(), nil)
			if hits.Load() != 3 {
				t.Fatalf("refresh did not bypass fresh cache: %d", hits.Load())
			}
			fail.Store(true)
			router.WarmOnce(t.Context(), nil)
			if router.WarmState().Ready != 0 {
				t.Fatal("failed refresh reported ready")
			}
			if _, err := router.materializeLine(t.Context(), active, previewProvider{Address: l.Address, ProviderIdentity: &vendor}, "https://router.example", nil); err == nil {
				t.Fatal("served cached identity after failed refresh")
			}
			// No client requests or full sweep should be needed to restore
			// the cleartext route and readiness after a transient failure.
			gate := router.CleartextProviders(discardLogger())
			before := router.WarmState()
			if slices.Contains(gate.Blocked(), l.Address) {
				t.Fatal("a transient failure blocked previously approved cleartext traffic")
			}
			fail.Store(false)
			router.recheckTeeLines(t.Context(), true)
			if after := router.WarmState(); after.Ready != 1 || after.At != before.At || after.Started != before.Started || slices.Contains(gate.Blocked(), l.Address) {
				t.Fatalf("partial recovery changed sweep age or did not restore readiness: %+v", after)
			}
			router.recheckTeeLines(t.Context(), true)
			if hits.Load() != 4 {
				t.Fatalf("healthy line fetched again: %d", hits.Load())
			}
			t.Run("cached quote cannot replace enforcement", func(t *testing.T) {
				router.providerEnforce = false
				defer func() { router.providerEnforce = true }()
				if ready, total := router.countReadyTeeLines(); ready != 0 || total != 1 {
					t.Fatalf("ready=%d total=%d without enforcement", ready, total)
				}
			})
			fail.Store(true)
			if !tc.stream {
				t.Run("mixed readiness", func(t *testing.T) {
					testMixedWarmRecovery(t, lines, &fail)
				})
			}
		})
	}
}

// Exercise both real sweep paths with a signed TeeTLS fixture and a chain
// provider. Neither source may satisfy the other when it fails or recovers.
func testMixedWarmRecovery(t *testing.T, lines *TeeLines, fail *atomic.Bool) {
	f := newCT(t, prTestnetProvider, "testnet-rehearsal-v0.5.4", true, admitted(prTestnetProvider), nil)
	f.r.providersURL = teeCatalogServer(t, testTeeOrigin, prTestnetProvider).URL + providersPath
	WithTeeLines(lines)(f.r)
	WithProviderRecords(&fakeTeeRecords{fakeRecords: f.recs, answer: prApproved}, discardLogger())(f.r)
	WithProviderOSRecords(&fakeOSRecords{answer: prApproved}, discardLogger())(f.r)
	check := func(wantChain, wantTee int) {
		t.Helper()
		f.r.WarmOnce(t.Context(), f.res)
		chain, tee := f.r.ReadinessStates()
		if chain.Total != 1 || chain.Ready != wantChain || tee == nil || tee.Total != 1 || tee.Ready != wantTee {
			t.Fatalf("want ready counts %d/%d: chain=%+v tee=%+v", wantChain, wantTee, chain, tee)
		}
	}
	check(1, 0)
	fail.Store(false)
	check(1, 1)
	f.res.err = errors.New("chain unavailable")
	check(0, 1)
	f.res.err = nil
	check(1, 1)
}

func TestTeeLineImageCandidates(t *testing.T) {
	line := testLine(t)
	vendor := "alpha"
	lines, _ := registryLine(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(previewResponse{Object: "routing.preview", ServiceType: "text-to-image", Providers: []previewProvider{{Address: line.Address, Endpoint: line.Endpoint, ProviderIdentity: &vendor, CanonicalID: "image"}}})
	}))
	defer srv.Close()
	strict := New(srv.URL, WithTeeLines(lines), WithProviderEnforce(true))
	candidates, err := strict.Resolve(t.Context(), endpoint.Image, wire.Request{"model": json.RawMessage([]byte("\"image\""))})
	if err != nil || len(candidates.(*routeCandidates).providers) != 0 {
		t.Fatalf("candidate without registry checkers under provider enforcement: %v", err)
	}
	for _, tc := range []struct {
		ep    endpoint.Endpoint
		allow *TeeLines
		want  int
	}{{endpoint.Image, lines, 1}, {endpoint.AsyncImage, lines, 0}, {endpoint.Image, nil, 0}} {
		r := testTeeRouter(t, srv.URL, tc.allow)
		c, err := r.Resolve(t.Context(), tc.ep, wire.Request{"model": json.RawMessage(`"image"`)})
		if err != nil {
			t.Fatal(err)
		}
		if got := len(c.(*routeCandidates).providers); got != tc.want {
			t.Errorf("%s got %d want %d", tc.ep.Path, got, tc.want)
		}
	}
}

func TestTeeExtraProfiles(t *testing.T) {
	line := testLine(t)
	vendor := "alpha"
	lines, _ := registryLine(t)
	for _, ep := range []endpoint.Endpoint{endpoint.Chat, endpoint.Anthropic, endpoint.AsyncImage, endpoint.Speech, endpoint.Embedding, endpoint.Decisions} {
		t.Run(ep.ServiceType, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				json.NewEncoder(w).Encode(previewResponse{Object: "routing.preview", ServiceType: ep.ServiceType, Providers: []previewProvider{{Address: line.Address, Endpoint: line.Endpoint, ProviderIdentity: &vendor, CanonicalID: "m"}}})
			}))
			defer srv.Close()
			for _, allowed := range []bool{false, true} {
				var active *TeeLines
				if allowed {
					active = lines
				}
				resolved, err := testTeeRouter(t, srv.URL, active).Resolve(t.Context(), ep, wire.Request{"model": json.RawMessage(`"m"`)})
				if err != nil {
					t.Fatal(err)
				}
				if (len(resolved.(*routeCandidates).providers) == 1) != (allowed && !ep.Async) {
					t.Fatal("wrong TeeTLS admission")
				}
			}
		})
	}
}

func TestTeeWarmerSchedulesWithoutChain(t *testing.T) {
	hits := make(chan struct{}, 4)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/quote" || r.Header.Get("Authorization") != "" {
			t.Error("unexpected request or credential")
		}
		select {
		case hits <- struct{}{}:
		default:
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	lines := NewTeeLines(dcap.Config{}, discardLogger())
	lines.client.Transport = teeLocalTransport{srv}
	r := testTeeRouter(t, teeCatalogServer(t, testTeeOrigin, "").URL, lines)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); r.RunWarmer(ctx, 20*time.Millisecond, nil) }()
	for range 2 {
		select {
		case <-hits:
		case <-time.After(3 * time.Second):
			t.Fatal("no periodic Quote fetch")
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("warmer did not stop")
	}
}

func TestTeeWarmerExtraToolsStayOutOfReadiness(t *testing.T) {
	lines, line := registryLine(t)
	var hits, status int32
	tool := warmerServer(t, &hits, nil, &status)
	res := &countingResolver{addrResolver: addrResolver{"0xT": tool.URL}, hits: map[string]int{}}
	catalog := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		q := req.URL.Query()
		if q.Get("service_type") == "tool" {
			if q.Get("canonical_id") != "web-search" {
				t.Error("missing tool filter")
			}
			// The catalog may return other rows even with the filter set.
			fmt.Fprintf(w, `{"data":[{"address":"0xT","canonical_id":"web-search"},{"address":"0xF","canonical_id":"web-fetch"},{"address":%q,"canonical_id":"web-search"}]}`, line.Address)
			return
		}
		fmt.Fprintf(w, `{"data":[{"address":"0xA"},{"address":%q}]}`, line.Address)
	}))
	defer catalog.Close()
	reg := &countingRegistry{signer: qvSignerStr, ack: true}
	r := New(catalog.URL, WithQuoteVerification(qvVerifier(t), discardLogger()),
		WithOnChainVerification(reg, true, discardLogger()), WithTeeLines(lines),
		WithWarmServiceTypes(DefaultServiceType), WithExtraWarmModels("tool", "web-search"))
	// Only the tool resolves. It must not cover a failed chain sweep or a cold TeeTLS sweep.
	r.warmChain(t.Context(), res)
	if atomic.LoadInt32(&hits) != 1 || res.count("0xT") != 1 || res.count("0xF") != 0 || res.count(line.Address) != 0 {
		t.Fatalf("unexpected tool warmup: quotes=%d lookups=%v", hits, res.hits)
	}
	if chain, tee := r.ReadinessStates(); chain.Total != 1 || chain.Ready != 0 || tee == nil || !tee.At.IsZero() {
		t.Fatalf("tool warmup affected readiness: chain=%+v tee=%+v", chain, tee)
	}
}

func TestTeeWarmerMixedSources(t *testing.T) {
	var chainHits, status int32
	l := testLine(t)
	var localHits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		localHits.Add(1)
		w.WriteHeader(503)
	}))
	defer srv.Close()

	lines, _ := registryLine(t)
	lines.client.Transport = teeLocalTransport{srv}
	catalog := warmerServer(t, &chainHits, []string{"0xA", strings.ToUpper(l.Address)}, &status)
	reg := &countingRegistry{signer: qvSignerStr, ack: true}
	r := New(catalog.URL, WithQuoteVerification(qvVerifier(t), discardLogger()), WithOnChainVerification(reg, true, discardLogger()), WithTeeLines(lines))
	r.providersURL = teeCatalogServer(t, testTeeOrigin, "0xA").URL + providersPath
	if _, tee := r.ReadinessStates(); tee == nil || !tee.At.IsZero() {
		t.Fatalf("enabled but cold TeeTLS sweep: %+v", tee)
	}
	r.WarmOnce(t.Context(), fakeResolver{url: catalog.URL})
	if state := r.WarmState(); state.Total != 1 || state.Ready != 1 || atomic.LoadInt32(&reg.n) != 1 || localHits.Load() != 1 {
		t.Fatalf("mixed sweep %+v, chain lookups %d, local fetches %d", state, reg.n, localHits.Load())
	}
	chain, tee := r.ReadinessStates()
	if chain != r.WarmState() || tee == nil || tee.At.IsZero() || tee.Started.IsZero() || tee.Total != 1 || tee.Ready != 0 {
		t.Fatalf("failed TeeTLS sweep must be visible separately: chain=%+v tee=%+v", chain, tee)
	}
	r.warmChain(t.Context(), fakeResolver{url: catalog.URL})
	if _, after := r.ReadinessStates(); after == nil || *after != *tee {
		t.Fatalf("chain sweep changed TeeTLS result: before=%+v after=%+v", tee, after)
	}
	r.providersURL = warmerServer(t, &chainHits, []string{"0xA"}, &status).URL + providersPath
	r.WarmOnce(t.Context(), fakeResolver{url: catalog.URL})
	if chain, tee := r.ReadinessStates(); chain.Ready != 1 || tee == nil || tee.Total != 0 || tee.Ready != 0 || tee.At.IsZero() {
		t.Fatalf("empty TeeTLS catalog: chain=%+v tee=%+v", chain, tee)
	}
}

// Exercise the actual preview, sealed request, stale-key response and re-seal.
// The first request uses the warmed quote. Only the second can be opened with
// the key from the replacement quote.
func testTeeLineRekey(t *testing.T, lines *TeeLines, line *teeLine, priv crypto.PrivateKey, stream bool) {
	t.Helper()
	vendor := "alpha"
	candidate := previewProvider{Address: line.Address, Endpoint: line.Endpoint, ProviderIdentity: &vendor, CanonicalID: "gpt-4o@alpha"}
	var attempts atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/routing/preview", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(previewResponse{Object: "routing.preview", ServiceType: "chatbot", Providers: []previewProvider{candidate}})
	})
	mux.HandleFunc("POST /v1/chat/completions", func(w http.ResponseWriter, r *http.Request) {
		var env wire.Request
		if err := json.NewDecoder(r.Body).Decode(&env); err != nil {
			t.Error(err)
			return
		}
		if env["messages"] != nil || env["_teetls_route"] != nil {
			t.Error("unsealed request")
			return
		}
		opened, err := wire.OpenRequestFor(wire.ProfileChat, priv, env)
		if attempts.Add(1) == 1 {
			if err == nil {
				t.Error("first request already used the new key")
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			fmt.Fprint(w, `{"error":{"type":"invalid_request_error","code":"e2ee_key_mismatch","message":"e2ee_key_mismatch: refresh the quote and re-seal the request","upstream_response_received":false}}`)
			return
		}
		if err != nil {
			t.Error(err)
			return
		}
		var policy core.TeeRoutePolicy
		if json.Unmarshal(opened["_teetls_route"], &policy) != nil || policy.Vendor != vendor || !strings.Contains(string(opened["messages"]), "the secret prompt") {
			t.Error("re-seal lost vendor or prompt")
			return
		}
		bind, _, err := wire.TakeResponseBind(wire.ProfileChat, opened)
		if err != nil {
			t.Error(err)
			return
		}
		meta, err := env.E2EE()
		if err != nil {
			t.Error(err)
			return
		}
		clientKey, err := base64.RawURLEncoding.DecodeString(meta.ClientEphPub)
		if err != nil {
			t.Error(err)
			return
		}
		rs, err := wire.NewBoundResponseSealerFor(wire.ProfileChat, clientKey, bind)
		if err != nil {
			t.Error(err)
			return
		}
		field := "message"
		if stream {
			field = "delta"
		}
		frame, err := rs.SealFrame(wire.Response{"choices": json.RawMessage(fmt.Sprintf(`[{"%s":{"content":"recovered"}}]`, field))}, nil, true)
		if err != nil {
			t.Error(err)
			return
		}
		if stream {
			w.Header().Set("Content-Type", "text/event-stream")
			data, err := json.Marshal(frame)
			if err != nil {
				t.Error(err)
				return
			}
			fmt.Fprintf(w, "data: %s\n\ndata: [DONE]\n\n", data)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(frame)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := core.NewWithResolver(testTeeRouter(t, srv.URL, lines))
	req := chatReq()
	var out wire.Response
	var err error
	if stream {
		req["stream"] = json.RawMessage("true")
		err = c.CompleteStream(t.Context(), req, func(f wire.Response) error { out = f; return nil })
	} else {
		out, err = c.Complete(t.Context(), req)
	}
	if err != nil || attempts.Load() != 2 || !strings.Contains(string(out["choices"]), "recovered") {
		t.Fatalf("rekey: attempts=%d response=%s err=%v", attempts.Load(), out["choices"], err)
	}
}

// A rejected line must not displace a later broker, and a pinned line must
// survive a second preview that looks past SPML. Neither needs a signer RPC.
func TestTeeLineMixedPreviews(t *testing.T) {
	l := testLine(t)

	lines, _ := registryLine(t)
	broker, spml, standard := slAddr("7", 1), slAddr("5", 1), slAddr("00000000", 1)
	for _, tc := range []struct {
		name     string
		ranked   []string
		origin   string
		want     []string
		previews int
	}{
		{"rank preserved", []string{standard, l.Address, spml, broker}, l.Endpoint, []string{l.Address, broker}, 2},
		{"wrong origin", []string{l.Address, standard, slAddr("00000000", 2), slAddr("00000000", 3), broker}, l.Endpoint + "/bad", []string{broker}, 2},
		{"second preview", append(slAddrs("5", 4), l.Address), l.Endpoint, []string{l.Address}, 2},
		{"unknown line", append(slAddrs("00000001", 4), broker), l.Endpoint, []string{broker}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &slRouter{ranked: tc.ranked, quotes: tc.origin, vendorAddress: l.Address}
			r := slNew(t, s)
			r.providersURL = teeCatalogServer(t, testTeeOrigin, "").URL + providersPath
			r.lines = lines
			r.providerEnforce = true
			WithProviderRecords(teeRecords(prApproved), discardLogger())(r)
			WithProviderOSRecords(&fakeOSRecords{answer: prApproved}, discardLogger())(r)
			WithReleaseVerifier(fleetStub(), discardLogger())(r)
			r.registry = teeTestChain{t: t}
			c, err := r.Resolve(t.Context(), endpoint.Chat, wire.Request{})
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, p := range c.(*routeCandidates).providers {
				got = append(got, p.Address)
			}
			if !slices.Equal(got, tc.want) || len(s.blocks) != tc.previews {
				t.Fatalf("got %v, blocks %v", got, s.blocks)
			}
			if r.NoneSealable(t.Context(), []string{l.Address}) {
				t.Fatal("address alone should not rule out pinned line")
			}
		})
	}
}

type teeTestChain struct {
	slChain
	t *testing.T
}

func (c teeTestChain) AcknowledgedSigner(ctx context.Context, a string) (chain.Signer, error) {
	if isTeeLineAddress(a) || isSupplyLine(a) {
		c.t.Errorf("unexpected chain lookup for %s", a)
	}
	return c.slChain.AcknowledgedSigner(ctx, a)
}

func TestTeeLineSlowWarmerDoesNotBlockChainOrCleartext(t *testing.T) {
	f := newCT(t, prTestnetProvider, "testnet-rehearsal-v0.5.4", false, admitted(prTestnetProvider), nil)
	f.r.providersURL = teeCatalogServer(t, testTeeOrigin, prTestnetProvider).URL + providersPath
	var hits atomic.Int32
	release := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer srv.Close()
	defer close(release)

	lines, _ := registryLine(t)
	lines.client.Transport = teeLocalTransport{srv}
	f.r.lines = lines
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stopped := make(chan struct{})
	go func() { defer close(stopped); f.r.RunWarmer(ctx, 50*time.Millisecond, f.res) }()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if hits.Load() > 0 && f.r.WarmState().Ready == 1 && f.gate.verdict(prTestnetProvider) == cleartextPass {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("warmer did not stop")
	}
	if s := f.r.WarmState(); s.Ready != 1 || s.Total != 1 || hits.Load() == 0 {
		t.Fatalf("warm state %+v; local hits %d", s, hits.Load())
	}
	if _, tee := f.r.ReadinessStates(); tee == nil || tee.Started.IsZero() || !tee.At.IsZero() {
		t.Fatalf("cancelled TeeTLS sweep should have started but not finished: %+v", tee)
	}
	f.want(t, "mixed", prTestnetProvider, cleartextPass)
}

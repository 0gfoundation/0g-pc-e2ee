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
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/chain"
	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/dcap"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/sig"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/attest"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/crypto"
	lineproof "github.com/0gfoundation/0g-pc-e2ee/protocol/proof"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"golang.org/x/crypto/sha3"
)

func testLine(t *testing.T) teeLine {
	t.Helper()
	return teeLine{Address: "0x000000019ca703412a4823a3892cfaa63b20f9c9", Endpoint: "https://line.example",
		MRTD: strings.Repeat("1", 96), RTMR1: strings.Repeat("2", 96), RTMR2: strings.Repeat("3", 96), Compose: strings.Repeat("4", 64), Vendors: map[string][]string{"alpha": {strings.Repeat("5", 64)}}}
}
func loadTestLines(t *testing.T, ls ...teeLine) (TeeLines, error) {
	t.Helper()
	path := t.TempDir() + "/lines.json"
	raw, err := json.Marshal(ls)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return LoadTeeLines(path, dcap.Config{}, slog.Default())
}
func TestTeeLinePolicy(t *testing.T) {
	l := testLine(t)
	lines, err := loadTestLines(t, l)
	if err != nil {
		t.Fatal(err)
	}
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
		{"unknown", func(p *previewProvider) { p.Address = teeLineAddressPrefix + strings.Repeat("2", 32) }, 0},
		{"no default", func(p *previewProvider) { p.ProviderIdentity = nil }, 0},
		{"unknown vendor", func(p *previewProvider) { other := "beta"; p.ProviderIdentity = &other }, 0},
	} {
		q := p
		tc.mutate(&q)
		got, _, _ := (&Router{lines: lines}).dropUnsealable(t.Context(), []previewProvider{q}, &endpoint.Chat)
		if len(got) != tc.n {
			t.Error(tc.label)
		}
	}
	if got, _, _ := (&Router{}).dropUnsealable(t.Context(), []previewProvider{p}, &endpoint.Chat); len(got) != 0 {
		t.Fatal("trusted preview without policy")
	}
	if _, e := loadTestLines(t, l, l); e == nil {
		t.Error("duplicate allowed")
	}
	for i, change := range []func(*teeLine){
		func(l *teeLine) { l.Endpoint = "http://insecure.example" },
		func(l *teeLine) { l.Endpoint += "?other" },
		func(l *teeLine) { l.Endpoint += "#" },
		func(l *teeLine) {
			l.DefaultVendor = "alpha"
			l.Vendors = map[string][]string{"alpha": l.Vendors["alpha"], "beta": l.Vendors["alpha"]}
		},
		func(l *teeLine) { l.Address = supplyLineAddressPrefix + strings.Repeat("1", 32) },
		func(l *teeLine) { l.RTMR2 = "" },
		func(l *teeLine) { l.MRTD = strings.Repeat("A", 96) },
		func(l *teeLine) { l.RTMR1 += " " },
		func(l *teeLine) {
			zero := strings.Repeat("0", 96)
			l.MRTD, l.RTMR1, l.RTMR2 = zero, zero, zero
		},
		func(l *teeLine) { l.DefaultVendor = "beta" },
		func(l *teeLine) { l.Vendors = map[string][]string{"alpha": {"bad"}} },
	} {
		q := l
		change(&q)
		if _, e := loadTestLines(t, q); e == nil {
			t.Errorf("invalid policy mutation %d admitted", i)
		}
	}
}
func TestTeeLineRejectsLegacyHTTPFlag(t *testing.T) {
	raw, err := json.Marshal([]teeLine{testLine(t)})
	if err != nil {
		t.Fatal(err)
	}
	path := t.TempDir() + "/policy.json"
	policy := strings.Replace(string(raw), "{", "{\"dev_http\":true,", 1)
	if err := os.WriteFile(path, []byte(policy), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTeeLines(path, dcap.Config{}, slog.Default()); err == nil {
		t.Fatal("accepted obsolete development policy")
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
	leaf := l.Vendors[id][0]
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
	text := hashes + ":centralized:alpha:" + leaf
	signer, rs := teeSign(t, 1, text)
	proof := fmt.Sprintf(`{"text":%q,"signature":%q,"signing_address":%q,"signing_algo":"ecdsa","routing_proof":{"text":%q,"signature":%q,"provider_identity":"alpha","provider_type":"centralized","tls_cert_fingerprint":%q}}`, signed, primary, signer, text, rs, leaf)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/signature/abc" || r.Header.Get("Authorization") != "" {
			t.Error("incorrect destination or credential")
		}
		fmt.Fprint(w, proof)
	}))
	defer srv.Close()
	l.Endpoint = srv.URL
	lines, e := loadTestLines(t, l)
	if e != nil {
		t.Fatal(e)
	}
	p := core.Provider{Address: l.Address, Endpoint: l.Endpoint, SignerAddr: signer, RouterProviderIdentity: &id}
	lines[l.Address].verifier.http.Transport = srv.Client().Transport
	f := lines.SignatureFetcher()
	untrusted := p
	untrusted.Address = teeLineAddressPrefix + strings.Repeat("2", 32)
	if _, err := f.FetchSignature(t.Context(), untrusted, "abc"); err == nil || !strings.Contains(err.Error(), "TeeTLS proof destination") {
		t.Fatal("unconfigured TeeTLS address reached fallback", err)
	}
	if s, e := f.FetchSignature(t.Context(), p, "abc"); e != nil || s.Text != signed {
		t.Fatal(s, e)
	} else if err := s.VerifyE2EE(req, resp, signer, sig.Recover); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"{}", strings.Replace(proof, signed, signed+"x", 1), strings.Replace(proof, "alpha", "beta", 1), strings.ReplaceAll(proof, leaf, strings.Repeat("b", 64)), strings.Replace(proof, rs, "0x00", 1)} {
		if _, e := l.decodeProof([]byte(bad), p); e == nil {
			t.Fatal("accepted changed proof")
		}
	}
	other := p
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
		line.Compose = hex.EncodeToString(hash[:])
		if err := line.checkQuote(quoteReply{appCompose: raw}, "", hash, true); err == nil || !strings.Contains(err.Error(), "manifest mismatch") {
			t.Fatalf("expected manifest rejection for %q, got %v", raw, err)
		}
	}
}

func TestTeeLineQuoteSigner(t *testing.T) {
	l := testLine(t)
	manifest := []byte("launch")
	hash := sha256.Sum256(manifest)
	l.Compose = hex.EncodeToString(hash[:])
	m := qvMeasurement(1)
	raw := pidQuote(t, m, pidMRConfigID(t, 1, l.Compose))
	signer, _ := teeSign(t, 1, "address")
	rd := qvReportData(t)
	copy(rd[32:52], mustHex(t, signer[2:]))
	for _, tc := range []struct {
		name                                                             string
		wrongSigner, wrongHash, missingSignature, missingBind, wrongBoot bool
		valid, stream                                                    bool
	}{
		{name: "valid", valid: true},
		{name: "valid stream", valid: true, stream: true},
		{name: "different boot measurement", wrongBoot: true},
		{name: "different attested key", wrongSigner: true},
		{name: "different measured compose", wrongHash: true},
		{name: "unsigned", missingSignature: true},
		{name: "no response binding", missingBind: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := raw
			if tc.wrongBoot {
				q = pidQuote(t, qvMeasurement(2), pidMRConfigID(t, 1, l.Compose))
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
					"quote": hex.EncodeToString(raw), "tcb_info": `{"app_compose":"launch"}`,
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
			line := l
			line.Endpoint = srv.URL
			lines, err := loadTestLines(t, line)
			if err != nil {
				t.Fatal(err)
			}
			active := lines[line.Address]
			active.verifier.http.Transport = srv.Client().Transport
			active.verifier.verifier = attest.New(attest.BootChainPolicy{Allowed: []attest.BootChain{attest.BootChainOf(m)}}, attest.WithMeasurementMode(attest.ModeEnforce), attest.WithQuoteParser(func(raw []byte) (attest.Measurement, [64]byte, error) {
				body, err := attest.ParseTDXQuoteBody(raw)
				if err != nil {
					return attest.Measurement{}, [64]byte{}, err
				}
				return body.Measurement, body.ReportData, nil
			}))
			router := New("https://unused.invalid", WithTeeLines(lines))
			router.WarmOnce(t.Context(), nil)
			state := router.WarmState()
			if state.Total != 1 || (state.Ready == 1) != tc.valid || hits.Load() != 1 {
				t.Fatalf("unexpected offline warm state %+v, hits %d", state, hits.Load())
			}
			vendor := "alpha"
			p, err := active.materialize(t.Context(), previewProvider{Address: l.Address, ProviderIdentity: &vendor}, "https://router.example", nil)
			if !tc.valid {
				if err == nil {
					t.Fatal("accepted invalid quote response")
				}
				return
			}
			if err != nil || p.TeeRoute == nil || p.TeeRoute.Vendor != vendor || len(p.TeeRoute.Pins) != 1 || p.TeeRoute.Pins[0] != l.Vendors[vendor][0] || hits.Load() != 1 || !strings.EqualFold(p.SignerAddr, signer) {
				t.Fatalf("attested signer %q: %v", p.SignerAddr, err)
			}
			testTeeLineRekey(t, lines, active, priv, tc.stream)
			next, err := active.materialize(t.Context(), previewProvider{Address: l.Address, ProviderIdentity: &vendor}, "https://router.example", nil)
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
			if _, err := active.materialize(t.Context(), previewProvider{Address: l.Address, ProviderIdentity: &vendor}, "https://router.example", nil); err == nil {
				t.Fatal("served cached identity after failed refresh")
			}
		})
	}
}

func TestTeeLineImageCandidates(t *testing.T) {
	line := testLine(t)
	line.DefaultVendor = "alpha"
	lines, e := loadTestLines(t, line)
	if e != nil {
		t.Fatal(e)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(previewResponse{Object: "routing.preview", ServiceType: "text-to-image", Providers: []previewProvider{{Address: line.Address, Endpoint: line.Endpoint, CanonicalID: "image"}}})
	}))
	defer srv.Close()
	strict := New(srv.URL, WithTeeLines(lines), WithProviderEnforce(true))
	candidates, err := strict.Resolve(t.Context(), endpoint.Image, wire.Request{"model": json.RawMessage([]byte("\"image\""))})
	if err != nil || len(candidates.(*routeCandidates).providers) != 0 {
		t.Fatalf("off-chain candidate under provider enforcement: %v", err)
	}
	for _, tc := range []struct {
		ep    endpoint.Endpoint
		allow TeeLines
		want  int
	}{{endpoint.Image, lines, 1}, {endpoint.AsyncImage, lines, 0}, {endpoint.Image, nil, 0}} {
		r := New(srv.URL, WithTeeLines(tc.allow))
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
	line.DefaultVendor = "alpha"
	lines, err := loadTestLines(t, line)
	if err != nil {
		t.Fatal(err)
	}
	for _, ep := range []endpoint.Endpoint{endpoint.Chat, endpoint.Anthropic, endpoint.AsyncImage, endpoint.Speech, endpoint.Embedding, endpoint.Decisions} {
		t.Run(ep.ServiceType, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				json.NewEncoder(w).Encode(previewResponse{Object: "routing.preview", ServiceType: ep.ServiceType, Providers: []previewProvider{{Address: line.Address, Endpoint: line.Endpoint, CanonicalID: "m", TEEAsyncImages: ep.Async}}})
			}))
			defer srv.Close()
			for _, allowed := range []bool{false, true} {
				var active TeeLines
				if allowed {
					active = lines
				}
				resolved, err := New(srv.URL, WithTeeLines(active)).Resolve(t.Context(), ep, wire.Request{"model": json.RawMessage(`"m"`)})
				if err != nil {
					t.Fatal(err)
				}
				if (len(resolved.(*routeCandidates).providers) == 1) != allowed {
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
	l := testLine(t)
	l.Endpoint = srv.URL
	lines, err := loadTestLines(t, l)
	if err != nil {
		t.Fatal(err)
	}
	lines[l.Address].verifier.http.Transport = srv.Client().Transport
	r := New("https://unused.invalid", WithTeeLines(lines))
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

func TestTeeWarmerMixedSources(t *testing.T) {
	var chainHits, status int32
	l := testLine(t)
	var localHits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		localHits.Add(1)
		w.WriteHeader(503)
	}))
	defer srv.Close()
	l.Endpoint = srv.URL
	lines, err := loadTestLines(t, l)
	if err != nil {
		t.Fatal(err)
	}
	lines[l.Address].verifier.http.Transport = srv.Client().Transport
	catalog := warmerServer(t, &chainHits, []string{"0xA", strings.ToUpper(l.Address)}, &status)
	reg := &countingRegistry{signer: qvSignerStr, ack: true}
	r := New(catalog.URL, WithQuoteVerification(qvVerifier(t), discardLogger()), WithOnChainVerification(reg, true, discardLogger()), WithTeeLines(lines))
	r.WarmOnce(t.Context(), fakeResolver{url: catalog.URL})
	if state := r.WarmState(); state.Total != 1 || state.Ready != 1 || atomic.LoadInt32(&reg.n) != 1 || localHits.Load() != 1 {
		t.Fatalf("mixed sweep %+v, chain lookups %d, local fetches %d", state, reg.n, localHits.Load())
	}
}

// Exercise the actual preview, sealed request, stale-key response and re-seal.
// The first request uses the warmed quote. Only the second can be opened with
// the key from the replacement quote.
func testTeeLineRekey(t *testing.T, lines TeeLines, line *teeLine, priv crypto.PrivateKey, stream bool) {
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
	c := core.NewWithResolver(New(srv.URL, WithTeeLines(lines)))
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
	l.DefaultVendor = "alpha"
	lines, err := loadTestLines(t, l)
	if err != nil {
		t.Fatal(err)
	}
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
			s := &slRouter{ranked: tc.ranked, quotes: tc.origin}
			r := slNew(t, s)
			r.lines = lines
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
	f.r.providersURL = perServiceTypeCatalog(t, map[string][]string{DefaultServiceType: {prTestnetProvider}, "": {prTestnetProvider}}, nil).URL + "/v1/providers"
	l := testLine(t)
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
	l.Endpoint = srv.URL
	lines, err := loadTestLines(t, l)
	if err != nil {
		t.Fatal(err)
	}
	lines[l.Address].verifier.http.Transport = srv.Client().Transport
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
	f.want(t, "mixed", prTestnetProvider, cleartextPass)
}

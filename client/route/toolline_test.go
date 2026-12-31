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
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/dcap"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/evidence"
	"github.com/0gfoundation/0g-pc-e2ee/client/metrics"
	"github.com/0gfoundation/0g-pc-e2ee/client/registry"
	"github.com/0gfoundation/0g-pc-e2ee/client/sig"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/attest"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/crypto"
	lineproof "github.com/0gfoundation/0g-pc-e2ee/protocol/proof"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
	"golang.org/x/crypto/sha3"
)

const (
	testToolLine   = "0x000000029ca703412a4823a3892cfaa63b20f9c9"
	testToolBroker = "0x3000000000000000000000000000000000000003"
	testToolSecret = "a search nobody else may read"
)

// kindRecords answers by record kind, as the registry's records do.
type kindRecords struct {
	*fakeRecords
	kinds map[uint8]registry.Verdict
}

func toolRecords(kinds map[uint8]registry.Verdict) *kindRecords {
	return &kindRecords{fakeRecords: admitted(), kinds: kinds}
}

func (f *kindRecords) set(kind uint8, v registry.Verdict) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.kinds[kind] = v
}

func (f *kindRecords) answer(kind uint8) registry.Verdict {
	f.calls.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	if v, ok := f.kinds[kind]; ok {
		return v
	}
	return prAbsent
}

func (f *kindRecords) CheckTeeTLSCompose(context.Context, [32]byte) registry.Verdict {
	return f.answer(registry.KindProviderTeeTLSCompose)
}

func (f *kindRecords) CheckToolCompose(context.Context, [32]byte) registry.Verdict {
	return f.answer(registry.KindProviderToolCompose)
}

// parseOnly reads a quote without verifying it: these tests have no TDX.
func parseOnly(raw []byte) (attest.Measurement, [64]byte, error) {
	body, err := attest.ParseTDXQuoteBody(raw)
	if err != nil {
		return attest.Measurement{}, [64]byte{}, err
	}
	return body.Measurement, body.ReportData, nil
}

func toolLinesAt(srv *httptest.Server) *TeeLines {
	lines := NewToolLines(dcap.Config{}, discardLogger())
	lines.client.Transport = teeLocalTransport{srv}
	lines.verifier = attest.New(attest.BootChainPolicy{}, attest.WithMeasurementMode(attest.ModeWarn), attest.WithQuoteParser(parseOnly))
	return lines
}

// toolMachine is a tool machine as the contract describes it: a quote, the sealed run and
// the signatures. Its quote is not Intel's.
type toolMachine struct {
	t       *testing.T
	appID   byte
	bind    bool     // advertises resp-bind
	offers  []string // other features it advertises, from the next boot
	encKey  crypto.PrivateKey
	reply   []byte
	sig     string
	mu      sync.Mutex
	proofs  map[string][]byte
	boots   int
	quotes  atomic.Int32
	fetched atomic.Int32
	// proof, when set, answers for the signature instead.
	proof http.HandlerFunc
	envs  []wire.Request
}

func newToolMachine(t *testing.T, appID byte, bind bool) *toolMachine {
	t.Helper()
	m := &toolMachine{t: t, appID: appID, bind: bind, proofs: map[string][]byte{}}
	m.boot(t)
	return m
}

// boot gives m a new encryption key and the quote of it, as each start of tool-shell does.
func (m *toolMachine) boot(t *testing.T) {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.boots++
	priv, pub, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	m.encKey = priv
	hash := sha256.Sum256([]byte("launch"))
	meas := qvMeasurement(1)
	var events []map[string]any
	var reg [48]byte
	for _, e := range []struct {
		name    string
		payload []byte
	}{{"app-id", bytes.Repeat([]byte{m.appID}, 20)}, {"compose-hash", hash[:]}, {"key-provider", []byte(`{"name":"kms","id":"ab"}`)}, {"system-ready", nil}} {
		d := evidence.EventDigest(1, e.name, e.payload)
		reg = sha512.Sum384(append(reg[:], d[:]...))
		events = append(events, map[string]any{"imr": 3, "event_type": 1, "event": e.name, "event_payload": hex.EncodeToString(e.payload)})
	}
	meas.RTMR3 = reg
	raw := pidQuote(t, meas, pidMRConfigID(t, 1, hex.EncodeToString(hash[:])))
	signer, _ := teeSign(t, 1, "address")
	rd := qvReportData(t)
	copy(rd[:32], pub)
	copy(rd[32:52], mustHex(t, signer[2:]))
	copy(raw[len(raw)-len(rd):], rd[:])
	features := append([]string{}, m.offers...)
	if m.bind {
		features = append(features, wire.FeatureResponseBind)
	}
	m.reply, err = json.Marshal(map[string]any{"quote": hex.EncodeToString(raw), "event_log": events,
		"tcb_info": `{"app_compose":"launch"}`, "e2ee_features": features})
	if err != nil {
		t.Fatal(err)
	}
	h := sha3.NewLegacyKeccak256()
	h.Write(m.reply)
	_, m.sig = teeSign(t, 1, string(h.Sum(nil)))
}

func (m *toolMachine) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	key, isProof := strings.CutPrefix(r.URL.Path, "/v1/signature/")
	switch {
	case r.URL.Path == "/v1/quote":
		m.quotes.Add(1)
		m.mu.Lock()
		w.Header().Set("ZG-Quote-Signature", m.sig)
		reply := m.reply
		m.mu.Unlock()
		w.Write(reply)
	case isProof && r.Method == http.MethodGet:
		m.fetched.Add(1)
		if r.Header.Get("Authorization") != "" {
			m.t.Error("a credential went to the tool machine's signature endpoint")
		}
		if m.proof != nil {
			m.proof(w, r)
			return
		}
		m.mu.Lock()
		p := m.proofs[key]
		m.mu.Unlock()
		if p == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Write(p)
	case r.URL.Path == "/v1/tools/run":
		m.run(w, r)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (m *toolMachine) run(w http.ResponseWriter, r *http.Request) {
	fail := func(why string, err error) {
		m.t.Errorf("tool machine: %s: %v", why, err)
		w.WriteHeader(http.StatusBadRequest)
	}
	var env wire.Request
	if err := json.NewDecoder(r.Body).Decode(&env); err != nil {
		fail("body", err)
		return
	}
	m.mu.Lock()
	m.envs = append(m.envs, env)
	encKey, boots := m.encKey, m.boots
	m.mu.Unlock()
	meta, err := env.E2EE()
	if err != nil {
		fail("envelope", err)
		return
	}
	opened, err := wire.OpenRequestFor(wire.ProfileTool, encKey, env)
	if err != nil {
		if boots > 1 {
			w.WriteHeader(http.StatusConflict)
			io.WriteString(w, `{"error":{"message":"e2ee_key_mismatch: the provider's encryption key has changed","type":"api_error","code":"e2ee_key_mismatch"}}`)
			return
		}
		fail("open", err)
		return
	}
	bind, opened, err := wire.TakeResponseBind(wire.ProfileTool, opened)
	if err != nil || bind == nil {
		fail("no response binding", err)
		return
	}
	if _, ok := opened["_teetls_route"]; ok {
		fail("a _teetls_route in the request", nil)
		return
	}
	replyTo, err := base64.RawURLEncoding.DecodeString(meta.ClientEphPub)
	if err != nil {
		fail("reply key", err)
		return
	}
	answer, err := wire.SealBoundResponseFor(wire.ProfileTool, replyTo, bind, wire.Response{"tool": opened["tool"],
		"usage":  json.RawMessage(`{"units":1}`),
		"output": json.RawMessage(`{"sent_query":"q","redactions":[],"results":[{"title":"t","url":"https://example.com/1","content":"found-by-the-tool"}]}`),
	}, []string{"output"}, "x_0g_trace")
	if err != nil {
		fail("seal", err)
		return
	}
	text, err := lineproof.SignedTextE2EE(env, answer)
	if err != nil {
		fail("sign", err)
		return
	}
	addr, signature := teeSign(m.t, 1, text)
	body, _ := json.Marshal(map[string]string{"text": text, "signature": signature, "signing_address": addr, "signing_algo": "ecdsa"})
	m.mu.Lock()
	key := fmt.Sprintf("key-%d", len(m.proofs))
	m.proofs[key] = body
	m.mu.Unlock()
	w.Header().Set("ZG-Res-Key", key)
	json.NewEncoder(w).Encode(answer)
}

// toolRouter is the 0G Router as far as a tool needs it, in the shapes of router #2724 and
// contract v3 §3.4. Everything that is not a tool's goes to next.
type toolRouter struct {
	t          *testing.T
	mu         sync.Mutex
	rows       []map[string]any
	candidates []map[string]any
	machine    string // where the tool requests go
	token      string
	next       http.Handler
	// catalog and preview, when set, answer for the tools instead.
	catalog, preview http.HandlerFunc
	runs             []http.Header
	catalogs         int
	previews         int
}

func toolRow(address, origin string) map[string]any {
	return map[string]any{"address": address, "endpoint": origin, "service_type": "tool", "model_id": "web-search",
		"canonical_id": "web-search", "trust_mode": "private", "verifiability": "TeeTool", "is_healthy": true, "tee_acknowledged": true,
		"data_sharing": "The search query, with personal information redacted, is sent to Exa."}
}

func toolCandidate(address, origin string) map[string]any {
	return map[string]any{"address": address, "endpoint": origin, "canonical_id": "web-search", "model_id": "web-search"}
}

func (f *toolRouter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if bytes.Contains(body, []byte(testToolSecret)) {
		f.t.Errorf("%s: the router saw the query", r.URL.Path)
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	var ask struct {
		ServiceType string `json:"service_type"`
	}
	_ = json.Unmarshal(body, &ask)
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case r.URL.Path == providersPath && r.URL.Query().Get("service_type") == "tool":
		f.catalogs++
		if f.catalog != nil {
			f.catalog(w, r)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"object": "list", "data": f.rows})
	case r.URL.Path == previewPath && ask.ServiceType == "tool":
		f.previews++
		if f.preview != nil {
			f.preview(w, r)
			return
		}
		blocked := strings.ToLower(r.Header.Get(ProviderBlockHeader))
		out := []map[string]any{}
		for _, c := range f.candidates {
			if !strings.Contains(blocked, strings.ToLower(c["address"].(string))) {
				out = append(out, c)
			}
		}
		if len(out) == 0 {
			w.WriteHeader(http.StatusServiceUnavailable)
			io.WriteString(w, `{"error":{"code":"no_available_provider"}}`)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"object": "routing.preview", "service_type": "tool", "providers": out})
	case r.URL.Path == "/v1/tools/run":
		f.runs = append(f.runs, r.Header.Clone())
		req, _ := http.NewRequest(http.MethodPost, f.machine+"/v1/tools/run", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+f.token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			f.t.Error(err)
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		var answer map[string]json.RawMessage
		if err := json.NewDecoder(resp.Body).Decode(&answer); err != nil {
			f.t.Error(err)
		}
		if resp.StatusCode == http.StatusOK {
			answer["x_0g_trace"] = json.RawMessage(`{"request_id":"tool-1","billing":{"currency":"usd","total_cost":"1000"}}`)
		}
		w.Header().Set("ZG-Res-Key", resp.Header.Get("ZG-Res-Key"))
		w.WriteHeader(resp.StatusCode)
		json.NewEncoder(w).Encode(answer)
	case f.next != nil:
		f.next.ServeHTTP(w, r)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

type toolFixture struct {
	machine *toolMachine
	router  *toolRouter
	lines   *TeeLines
	records *kindRecords
	os      *fakeOSRecords
	r       *Router
}

// newToolFixture is one approved tool machine, listed by the router and offered by its
// preview. Nothing else is on: not -teetls, -provider-enforce or -runtime-releases.
func newToolFixture(t *testing.T, opts ...Option) *toolFixture {
	t.Helper()
	f := &toolFixture{machine: newToolMachine(t, 0x11, true),
		records: toolRecords(map[uint8]registry.Verdict{registry.KindProviderToolCompose: prApproved}),
		os:      &fakeOSRecords{answer: prApproved}}
	plain, tls := httptest.NewServer(f.machine), httptest.NewTLSServer(f.machine)
	t.Cleanup(plain.Close)
	t.Cleanup(tls.Close)
	f.router = &toolRouter{t: t, machine: plain.URL, rows: []map[string]any{toolRow(testToolLine, testTeeOrigin)},
		candidates: []map[string]any{toolCandidate(testToolLine, testTeeOrigin)}}
	srv := httptest.NewServer(f.router)
	t.Cleanup(srv.Close)
	f.lines = toolLinesAt(tls)
	log := discardLogger()
	f.r = New(srv.URL, append([]Option{WithToolLines(f.lines), WithProviderRecords(f.records, log), WithProviderOSRecords(f.os, log)}, opts...)...)
	return f
}

func (f *toolFixture) client() *core.Client {
	return core.NewWithResolver(f.r, core.WithEndpoint(endpoint.WebSearch),
		core.WithResponseVerification((*TeeLines)(nil).SignatureFetcher().WithToolLines(f.lines), sig.Recover))
}

func (f *toolFixture) search(t *testing.T) (map[string]any, error) {
	t.Helper()
	in, _ := json.Marshal(map[string]string{"query": testToolSecret})
	out, err := f.client().Complete(core.WithCredential(t.Context(), "Bearer user"), wire.Request{"tool": json.RawMessage(`"web-search"`), "input": in})
	if err != nil {
		return nil, err
	}
	b, _ := json.Marshal(out)
	var m map[string]any
	return m, json.Unmarshal(b, &m)
}

// resolve is the providers a tool request could be sealed to.
func (f *toolFixture) resolve(t *testing.T) []core.Provider {
	t.Helper()
	c, err := f.r.Resolve(t.Context(), endpoint.WebSearch, wire.Request{"tool": json.RawMessage(`"web-search"`)})
	if err != nil {
		t.Fatal(err)
	}
	var out []core.Provider
	for i := range c.Len() {
		if p, err := c.Provider(t.Context(), i); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// A tool call goes to the approved machine and back, with every other switch off.
func TestToolLineCall(t *testing.T) {
	f := newToolFixture(t)
	got, err := f.search(t)
	if err != nil {
		t.Fatal(err)
	}
	if out, _ := got["output"].(map[string]any); out["sent_query"] != "q" {
		t.Fatalf("answer %v", got)
	}
	if len(f.router.runs) != 1 || len(f.machine.envs) != 1 || f.machine.fetched.Load() != 1 {
		t.Fatalf("runs %d, sealed %d, signatures %d", len(f.router.runs), len(f.machine.envs), f.machine.fetched.Load())
	}
	h, env := f.router.runs[0], f.machine.envs[0]
	if h.Get("X-0G-Provider-Address") != testToolLine || len(h.Values("X-0G-Provider-Identity")) != 0 {
		t.Errorf("pinned to %q, identity %q", h.Get("X-0G-Provider-Address"), h.Values("X-0G-Provider-Identity"))
	}
	if env["_teetls_route"] != nil || env["model"] != nil {
		t.Errorf("sealed request has members of an inference line: %v", env)
	}
	var meta struct {
		Fields []string `json:"fields"`
	}
	raw := string(env["_e2ee"])
	if _ = json.Unmarshal(env["_e2ee"], &meta); !strings.Contains(raw, "_bind") || strings.Contains(raw, "_teetls_route") {
		t.Errorf("sealed members: %s", raw)
	}
}

// A machine that restarted has another key. The first call sealed to the old one is refused,
// and sealed again to the key of a new quote.
func TestToolLineRestart(t *testing.T) {
	f := newToolFixture(t)
	if _, err := f.search(t); err != nil {
		t.Fatal(err)
	}
	f.machine.boot(t)
	if _, err := f.search(t); err != nil {
		t.Fatal(err)
	}
	if runs, quotes := len(f.router.runs), f.machine.quotes.Load(); runs != 3 || quotes != 2 {
		t.Fatalf("%d runs, %d quotes", runs, quotes)
	}
}

// An identity the caller forwarded is taken off a tool request, which the router refuses
// with one.
func TestToolLineDropsForwardedIdentity(t *testing.T) {
	f := newToolFixture(t)
	ctx := core.WithForwardedHeaders(t.Context(), http.Header{"X-0g-Provider-Identity": {"aliyun"}})
	if _, err := f.client().Complete(ctx, wire.Request{"tool": json.RawMessage(`"web-search"`), "input": json.RawMessage(`{"query":"q"}`)}); err != nil {
		t.Fatal(err)
	}
	if id := f.router.runs[0].Values("X-0G-Provider-Identity"); len(id) != 0 {
		t.Fatalf("identity %q", id)
	}
}

// What a tool line must pass, each failure alone. -provider-enforce is off throughout.
func TestToolLineTrust(t *testing.T) {
	kinds := func(k uint8, v registry.Verdict) map[uint8]registry.Verdict {
		return map[uint8]registry.Verdict{k: v}
	}
	good := kinds(registry.KindProviderToolCompose, prApproved)
	for _, tc := range []struct {
		name    string
		kinds   map[uint8]registry.Verdict
		os      registry.Verdict
		machine func(*testing.T) *toolMachine
		bare    bool // no registry at all
		ok      bool
	}{
		{name: "approved", kinds: good, os: prApproved, ok: true},
		{name: "no compose record", kinds: nil, os: prApproved},
		{name: "revoked compose", kinds: kinds(registry.KindProviderToolCompose, prRevoked), os: prApproved},
		{name: "only a TeeTLS record", kinds: kinds(registry.KindProviderTeeTLSCompose, prApproved), os: prApproved},
		{name: "compose never read", kinds: kinds(registry.KindProviderToolCompose, prUnreadable), os: prApproved},
		{name: "no OS record", kinds: good, os: prAbsent},
		{name: "revoked OS", kinds: good, os: prRevoked},
		{name: "OS never read", kinds: good, os: prUnreadable},
		{name: "no registry", kinds: good, os: prApproved, bare: true},
		{name: "quote of another app", kinds: good, os: prApproved, machine: func(t *testing.T) *toolMachine { return newToolMachine(t, 0x22, true) }},
		{name: "no resp-bind", kinds: good, os: prApproved, machine: func(t *testing.T) *toolMachine { return newToolMachine(t, 0x11, false) }},
		{name: "another app-compose", kinds: good, os: prApproved, machine: func(t *testing.T) *toolMachine {
			m := newToolMachine(t, 0x11, true)
			m.reply = bytes.Replace(m.reply, []byte(`\"launch\"`), []byte(`\"other\"`), 1)
			h := sha3.NewLegacyKeccak256()
			h.Write(m.reply)
			_, m.sig = teeSign(t, 1, string(h.Sum(nil)))
			return m
		}},
		{name: "quote not signed", kinds: good, os: prApproved, machine: func(t *testing.T) *toolMachine {
			m := newToolMachine(t, 0x11, true)
			m.sig = ""
			return m
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newToolFixture(t)
			f.records.mu.Lock()
			f.records.kinds = tc.kinds
			f.records.mu.Unlock()
			f.os.answer = tc.os
			if tc.machine != nil {
				m := tc.machine(t)
				srv := httptest.NewTLSServer(m)
				defer srv.Close()
				f.lines.client.Transport = teeLocalTransport{srv}
			}
			if tc.bare {
				f.r.records, f.r.osRecords = nil, nil
				if f.r.toolEnforced() {
					t.Error("counts as enforced")
				}
			}
			got := f.resolve(t)
			if (len(got) == 1) != tc.ok {
				t.Fatalf("providers %+v, want ok=%v", got, tc.ok)
			}
			f.r.WarmOnce(t.Context(), nil)
			if ready, total := f.r.countReady(f.lines); total != 1 || (ready == 1) != tc.ok {
				t.Fatalf("ready %d of %d", ready, total)
			}
			if tc.ok && (got[0].TeeRoute != nil || !got[0].BindResponse || !got[0].ToolLine) {
				t.Fatalf("provider %+v", got[0])
			}
		})
	}
}

// The records of the two kinds of line are kept apart in the judge's cache too: the same
// compose approved as one is not approved as the other.
func TestToolComposeKindIsolation(t *testing.T) {
	log := discardLogger()
	for _, tc := range []struct {
		kind      uint8
		tee, tool bool
	}{{registry.KindProviderTeeTLSCompose, true, false}, {registry.KindProviderToolCompose, false, true}} {
		teeLines, tee := registryLine(t)
		toolLines := NewToolLines(dcap.Config{}, log)
		toolLines.publish(map[string]string{testToolLine: testTeeOrigin})
		tool := toolLines.snapshot()[testToolLine]
		r := New("", WithTeeLines(teeLines), WithToolLines(toolLines), WithProviderEnforce(true), WithReleaseVerifier(fleetStub(), log),
			WithProviderRecords(toolRecords(map[uint8]registry.Verdict{tc.kind: prApproved}), log), WithProviderOSRecords(&fakeOSRecords{answer: prApproved}, log))
		facts := quoteFacts{record: recordFacts{have: true, hash: [32]byte{9}, os: osFacts{have: true, digest: [32]byte{7}}}}
		for range 2 { // the second time from the cache
			if err := r.approveLine(t.Context(), tee, facts); (err == nil) != tc.tee {
				t.Errorf("record kind %d: TeeTLS line: %v", tc.kind, err)
			}
			if err := r.approveLine(t.Context(), tool, facts); (err == nil) != tc.tool {
				t.Errorf("record kind %d: tool line: %v", tc.kind, err)
			}
			if r.refuseProvider(t.Context(), testToolBroker, facts) == nil {
				t.Errorf("record kind %d approved a provider on chain", tc.kind)
			}
		}
	}
	// A checker that knows no tool records approves no tool line.
	lines := NewToolLines(dcap.Config{}, log)
	lines.publish(map[string]string{testToolLine: testTeeOrigin})
	r := New("", WithToolLines(lines), WithProviderRecords(admitted(testToolLine), log), WithProviderOSRecords(&fakeOSRecords{answer: prApproved}, log))
	if r.approveLine(t.Context(), lines.snapshot()[testToolLine], quoteFacts{record: recordFacts{have: true, os: osFacts{have: true}}}) == nil {
		t.Error("a provider's own record approved a tool line")
	}
}

// Which candidates a tool request and an inference request may use.
func TestToolLineCandidates(t *testing.T) {
	const unlisted = "0x00000002ffffffffffffffffffffffffffffffff"
	addresses := func(ps []previewProvider) (out []string) {
		for _, p := range ps {
			out = append(out, strings.ToLower(p.Address))
		}
		return out
	}
	reg := &countingRegistry{signer: qvSignerStr, ack: true}
	f := newToolFixture(t, WithOnChainVerification(reg, true, discardLogger()))
	if err := f.r.refreshCatalog(t.Context(), f.lines, true); err != nil {
		t.Fatal(err)
	}
	all := func() []previewProvider {
		return []previewProvider{{Address: testToolBroker, Endpoint: "https://broker.example"}, {Address: unlisted, Endpoint: testTeeOrigin},
			{Address: strings.ToUpper(testToolLine[2:3]) + testToolLine[1:], Endpoint: testTeeOrigin}, {Address: testToolLine, Endpoint: testTeeOrigin}}
	}
	out, skipped, spml := f.r.dropUnsealable(t.Context(), all(), &endpoint.WebSearch)
	if got := addresses(out); !slices.Contains(got, testToolLine) || slices.Contains(got, testToolBroker) || slices.Contains(got, unlisted) || len(spml) != 0 {
		t.Errorf("tool request: %v", got)
	}
	if got := addresses(skipped); !slices.Contains(got, testToolBroker) || !slices.Contains(got, unlisted) {
		t.Errorf("tool request skipped %v", got)
	}
	if atomic.LoadInt32(&reg.n) != 0 {
		t.Error("the chain was read for a tool request")
	}
	for _, ep := range []*endpoint.Endpoint{&endpoint.Chat, &endpoint.Embedding, nil} {
		out, _, _ := f.r.dropUnsealable(t.Context(), all(), ep)
		if got := addresses(out); slices.Contains(got, testToolLine) || !slices.Contains(got, testToolBroker) {
			t.Errorf("inference request (%v): %v", ep, got)
		}
	}
	if !f.r.NoneSealable(t.Context(), []string{testToolLine}) {
		t.Error("a tool line counts as one an inference request can be sealed to")
	}
	// A request that is not sealed: the router is told to keep it off the line.
	if got := f.r.CleartextProviders(discardLogger()).Blocked(); !slices.Equal(got, []string{testToolLine}) {
		t.Errorf("blocked for cleartext: %v", got)
	}

	// With -provider-enforce, beside what that blocks, TeeTLS lines on or off.
	f.r.providerEnforce = true
	if got := f.r.CleartextProviders(discardLogger()).Blocked(); !slices.Contains(got, testToolLine) {
		t.Errorf("blocked under enforce: %v", got)
	}
	teeLines, tee := registryLine(t)
	f.r.lines = teeLines
	if got := f.r.CleartextProviders(discardLogger()).Blocked(); !slices.Contains(got, testToolLine) || !slices.Contains(got, tee.Address) {
		t.Errorf("blocked under enforce with TeeTLS: %v", got)
	}
	f.r.lines, f.r.providerEnforce = nil, false

	// The preview's endpoint is never dialled.
	moved := all()[3:]
	moved[0].Endpoint = strings.Replace(testTeeOrigin, "1111", "2222", 1)
	if out, _, _ := f.r.dropUnsealable(t.Context(), moved, &endpoint.WebSearch); len(out) != 0 {
		t.Errorf("an endpoint the catalog does not have: %v", out)
	}
}

// A catalog too old to use gives no line to a tool request, and still keeps its lines away
// from the others.
func TestToolLineCatalogExpires(t *testing.T) {
	f := newToolFixture(t)
	if len(f.resolve(t)) != 1 {
		t.Fatal("not usable")
	}
	f.router.mu.Lock()
	f.router.rows = nil // null: no catalog
	f.router.mu.Unlock()
	f.lines.mu.Lock()
	f.lines.updated = time.Now().Add(-teeDiscoveryTTL - time.Minute)
	f.lines.lastRefresh = time.Time{}
	f.lines.mu.Unlock()
	line := []previewProvider{{Address: testToolLine, Endpoint: testTeeOrigin}}
	for _, ep := range []*endpoint.Endpoint{&endpoint.WebSearch, &endpoint.Chat, nil} {
		if out, _, _ := f.r.dropUnsealable(t.Context(), slices.Clone(line), ep); len(out) != 0 {
			t.Errorf("%v: %v", ep, out)
		}
	}
	if got := f.r.CleartextProviders(discardLogger()).Blocked(); !slices.Equal(got, []string{testToolLine}) {
		t.Errorf("blocked %v", got)
	}
}

// What the log says of a line that cannot be used, and of a catalog that cannot be read.
func TestToolLineWarnings(t *testing.T) {
	const second = "0x00000002bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	for _, tc := range []struct {
		name string
		set  func(*toolFixture)
		want []string
	}{
		{"no endpoint, beside a good line", func(f *toolFixture) {
			f.router.rows = append(f.router.rows, map[string]any{"address": second, "service_type": "tool"})
		}, []string{"level=WARN", "endpoint in the catalog", second}},
		{"no endpoint", func(f *toolFixture) { delete(f.router.rows[0], "endpoint") }, []string{"endpoint in the catalog", testToolLine, "no tool line is usable"}},
		{"not approved", func(f *toolFixture) { f.records.set(registry.KindProviderToolCompose, prAbsent) },
			[]string{"level=WARN", "registry does not approve its compose", testToolLine}},
		{"no catalog", func(f *toolFixture) {
			f.router.rows = nil
			f.lines.publish(map[string]string{testToolLine: testTeeOrigin}) // read once, too long ago
			f.lines.mu.Lock()
			f.lines.updated = time.Now().Add(-teeDiscoveryTTL - time.Minute)
			f.lines.mu.Unlock()
		}, []string{"level=WARN", "tool line catalog unavailable"}},
	} {
		var logs lockedBuffer
		f := newToolFixture(t)
		f.lines.logger = slog.New(slog.NewTextHandler(&logs, nil))
		f.r.logger = f.lines.logger
		tc.set(f)
		f.r.warmToolLines(t.Context())
		for _, want := range tc.want {
			if !strings.Contains(logs.String(), want) {
				t.Errorf("%s: no %q in\n%s", tc.name, want, logs.String())
			}
		}
		if tc.name == "no catalog" && strings.Contains(logs.String(), "endpoint in the catalog") {
			t.Errorf("%s: blames the endpoint:\n%s", tc.name, logs.String())
		}
	}
}

// Checks made again just before a key or a signature is fetched.
func TestToolLineLastChecks(t *testing.T) {
	f := newToolFixture(t)
	p := f.resolve(t)[0]
	line := f.lines.snapshot()[testToolLine]
	c := &routeCandidates{router: f.r, providers: []previewProvider{{Address: testToolLine, Endpoint: "https://elsewhere.example", CanonicalID: "web-search", line: line}}}
	if got, err := c.Provider(t.Context(), 0); err == nil {
		t.Errorf("another endpoint than the line's: %+v", got)
	}
	fetch := (*TeeLines)(nil).SignatureFetcher().WithToolLines(f.lines)
	for _, bad := range []func(*core.Provider){func(p *core.Provider) { p.Endpoint = "https://elsewhere.example" }, func(p *core.Provider) { p.SignerAddr = "" }} {
		q := p
		bad(&q)
		if _, err := fetch.FetchSignature(t.Context(), q, "abc"); err == nil || !strings.Contains(err.Error(), "destination or signer") {
			t.Errorf("%v", err)
		}
	}
}

// Brokers ranked first do not hide the line, and with none left there is no provider,
// not a broker.
func TestToolRequestGetsPastBrokers(t *testing.T) {
	f := newToolFixture(t)
	f.router.candidates = []map[string]any{toolCandidate(testToolBroker, "https://broker.example")}
	if got := f.resolve(t); len(got) != 0 {
		t.Fatalf("a broker on chain was accepted: %+v", got)
	}
	if f.router.previews < 2 {
		t.Error("no other preview without the broker")
	}
	f.router.candidates = append(f.router.candidates, toolCandidate(testToolLine, testTeeOrigin))
	if got := f.resolve(t); len(got) != 1 || got[0].Address != testToolLine {
		t.Fatalf("%+v", got)
	}

	// Asked for and unusable: no line, and still no broker.
	f.r.tools = nil
	if out, _, _ := f.r.dropUnsealable(t.Context(), []previewProvider{{Address: testToolBroker}, {Address: testToolLine}}, &endpoint.WebSearch); len(out) != 0 {
		t.Fatalf("candidates left with the tool lines off: %+v", out)
	}
	if got := f.resolve(t); len(got) != 0 {
		t.Fatalf("tool lines off for want of a check: %+v", got)
	}
}

func TestToolOrigins(t *testing.T) {
	other := strings.Replace(testTeeOrigin, "1111", "2222", 1)
	list := func(rows ...string) (pl providerListResponse) {
		if err := json.Unmarshal([]byte(`{"data":[`+strings.Join(rows, ",")+`]}`), &pl); err != nil {
			t.Fatal(err)
		}
		return pl
	}
	row := func(address, service, origin string) string {
		return fmt.Sprintf(`{"address":%q,"service_type":%q,"endpoint":%q}`, address, service, origin)
	}
	for _, tc := range []struct {
		name string
		rows []string
		want map[string]string
	}{
		{"one", []string{row(testToolLine, "tool", testTeeOrigin)}, map[string]string{testToolLine: testTeeOrigin}},
		{"a row a tool", []string{row(testToolLine, "tool", testTeeOrigin), row(strings.ToUpper(testToolLine), "tool", testTeeOrigin)}, map[string]string{testToolLine: testTeeOrigin}},
		{"rows disagree", []string{row(testToolLine, "tool", testTeeOrigin), row(testToolLine, "tool", other), row(testToolLine, "tool", testTeeOrigin)}, map[string]string{testToolLine: ""}},
		{"another service", []string{row(testToolLine, "chatbot", testTeeOrigin)}, map[string]string{}},
		{"broker", []string{row(testToolBroker, "tool", testTeeOrigin)}, map[string]string{}},
		{"TeeTLS address", []string{row(testLine(t).Address, "tool", testTeeOrigin)}, map[string]string{}},
		{"malformed", []string{row("0x000000021234", "tool", testTeeOrigin)}, map[string]string{}},
	} {
		got, err := toolOrigins(list(tc.rows...))
		if err != nil || fmt.Sprint(got) != fmt.Sprint(tc.want) {
			t.Errorf("%s: %v %v", tc.name, got, err)
		}
	}
	var many []string
	for i := range 33 {
		many = append(many, row(fmt.Sprintf("0x00000002%032x", i), "tool", testTeeOrigin))
	}
	if _, err := toolOrigins(list(many...)); err == nil {
		t.Error("no bound on the lines")
	}
}

// core.ErrInvalidRoutingProof is a reply that is no signature or names another signer. A
// signature that did not come is an ordinary error, and so is one core finds not to be over
// this exchange.
func TestToolProofErrors(t *testing.T) {
	sayer := func(status int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status); io.WriteString(w, body) }
	}
	other, _ := teeSign(t, 2, "address")
	signer, _ := teeSign(t, 1, "address")
	for _, tc := range []struct {
		name    string
		proof   http.HandlerFunc
		invalid bool
		fetches int32
	}{
		{"not JSON", sayer(200, "<html>"), true, 1},
		{"no signature in it", sayer(200, "{}"), true, 1},
		{"another signer", sayer(200, fmt.Sprintf(`{"text":"t","signature":"0x","signing_address":%q}`, other)), true, 1},
		{"not found", sayer(404, "{}"), false, sigFetchAttempts},
		{"server error", sayer(503, ""), false, sigFetchAttempts},
		{"refused", sayer(403, ""), false, 1},
		{"too long", sayer(200, `{"signing_address":"`+signer+`","text":"`+strings.Repeat("x", maxSignatureBytes)+`"}`), false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newToolFixture(t)
			f.machine.proof = tc.proof
			p := f.resolve(t)[0]
			_, err := (*TeeLines)(nil).SignatureFetcher().WithToolLines(f.lines).FetchSignature(t.Context(), p, "abc")
			if err == nil || errors.Is(err, core.ErrInvalidRoutingProof) != tc.invalid || f.machine.fetched.Load() != tc.fetches {
				t.Fatalf("%v after %d fetches", err, f.machine.fetched.Load())
			}
			// And so through a whole call, which quotes nothing of the query.
			if _, err := f.search(t); err == nil || errors.Is(err, core.ErrInvalidRoutingProof) != tc.invalid || strings.Contains(err.Error(), testToolSecret) {
				t.Fatalf("call: %v", err)
			}
		})
	}
	t.Run("a signature of something else", func(t *testing.T) {
		f := newToolFixture(t)
		text := "zg-sig-v1/e2ee:" + strings.Repeat("ab", 32) + ":" + strings.Repeat("cd", 32)
		_, signature := teeSign(t, 1, text)
		f.machine.proof = sayer(200, fmt.Sprintf(`{"text":%q,"signature":%q,"signing_address":%q}`, text, signature, signer))
		if _, err := f.search(t); err == nil || errors.Is(err, core.ErrInvalidRoutingProof) || strings.Contains(err.Error(), "malformed") {
			t.Fatalf("%v", err)
		}
	})
	// Nor is a tool line's signature fetched by a client that has no tool lines.
	f := newToolFixture(t)
	if _, err := NewSignatureFetcher(nil).FetchSignature(t.Context(), f.resolve(t)[0], "abc"); err == nil || f.machine.fetched.Load() != 0 {
		t.Fatal("fetched without tool lines")
	}
}

// A registry that cannot be read: the last answers stand for an hour (compose) and a day
// (OS image), and then the line is refused. A revocation it can read ends them at once.
func TestToolLineRegistryOutage(t *testing.T) {
	for _, tc := range []struct {
		name  string
		grace time.Duration
		cut   func(*toolFixture)
	}{
		{"compose", recordGrace, func(f *toolFixture) { f.records.set(registry.KindProviderToolCompose, prUnreadable) }},
		{"OS", osRecordGrace, func(f *toolFixture) { f.os.mu.Lock(); f.os.answer = prUnreadable; f.os.mu.Unlock() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newToolFixture(t)
			if len(f.resolve(t)) != 1 {
				t.Fatal("not approved")
			}
			tc.cut(f)
			start := time.Now()
			at := func(d time.Duration) {
				now := func() time.Time { return start.Add(d) }
				if tc.name == "OS" {
					f.r.osRecords.mu.Lock()
					f.r.osRecords.now = now
					f.r.osRecords.mu.Unlock()
				} else {
					f.r.records.mu.Lock()
					f.r.records.now = now
					f.r.records.mu.Unlock()
				}
			}
			settle := func(want int) {
				t.Helper()
				for deadline := time.Now().Add(3 * time.Second); len(f.resolve(t)) != want; {
					if time.Now().After(deadline) {
						t.Fatalf("want %d providers", want)
					}
					time.Sleep(time.Millisecond)
				}
			}
			at(tc.grace - time.Minute)
			for range 20 {
				if len(f.resolve(t)) != 1 {
					t.Fatal("refused within the grace")
				}
				time.Sleep(time.Millisecond)
			}
			at(tc.grace + time.Minute)
			settle(0)
		})
	}
	t.Run("revoked", func(t *testing.T) {
		f := newToolFixture(t)
		if len(f.resolve(t)) != 1 {
			t.Fatal("not approved")
		}
		f.records.set(registry.KindProviderToolCompose, prRevoked)
		f.r.records.mu.Lock()
		f.r.records.now = func() time.Time { return time.Now().Add(recordRecheckPass) }
		f.r.records.mu.Unlock()
		for deadline := time.Now().Add(3 * time.Second); len(f.resolve(t)) != 0; {
			if time.Now().After(deadline) {
				t.Fatal("still used after the revocation")
			}
			time.Sleep(time.Millisecond)
		}
	})
}

// The warmer prepares the lines by the catalog alone, so the first call fetches nothing,
// and readiness does not see them, with TeeTLS on or off.
func TestToolLineWarmer(t *testing.T) {
	for _, teetls := range []bool{false, true} {
		var logs bytes.Buffer
		f := newToolFixture(t)
		if teetls {
			teeLines, _ := registryLine(t)
			WithTeeLines(teeLines)(f.r)
		}
		f.lines.logger = slog.New(slog.NewTextHandler(&logs, nil))
		f.r.warmToolLines(t.Context())
		if f.machine.quotes.Load() != 1 || f.router.previews != 0 || logs.Len() != 0 {
			t.Fatalf("quotes %d, previews %d, log %s", f.machine.quotes.Load(), f.router.previews, &logs)
		}
		if len(f.resolve(t)) != 1 || f.machine.quotes.Load() != 1 || f.router.catalogs != 1 {
			t.Fatalf("the first call was cold: quotes %d, catalogs %d", f.machine.quotes.Load(), f.router.catalogs)
		}
		chain, tee := f.r.ReadinessStates()
		if chain != (WarmState{}) || (tee != nil) != teetls || tee != nil && (tee.Ready != 0 || tee.Total != 1 || !tee.At.IsZero()) {
			t.Fatalf("readiness: chain %+v, TeeTLS %+v", chain, tee)
		}
		f.router.mu.Lock()
		f.router.rows = []map[string]any{}
		f.router.mu.Unlock()
		f.r.warmToolLines(t.Context())
		if !strings.Contains(logs.String(), "no tool line is usable") {
			t.Errorf("no warning for an empty catalog: %s", &logs)
		}
	}
}

type handlerTransport struct{ http.Handler }

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func (h handlerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	if r.Body == nil {
		r.Body = http.NoBody
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Result(), nil
}

func scraped(t *testing.T, name string) string {
	t.Helper()
	w := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	var out []string
	for _, l := range strings.Split(w.Body.String(), "\n") {
		if strings.HasPrefix(l, name) {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

// The warmer the gateway runs: the lines at once and every interval, one that failed again
// after 30 seconds, and the gauge as the only metric of the warmer's that follows them.
func TestRunWarmerWarmsToolLines(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		log := discardLogger()
		m := newToolMachine(t, 0x11, true)
		lines := NewToolLines(dcap.Config{}, log)
		lines.client.Transport = handlerTransport{m}
		lines.verifier = attest.New(attest.BootChainPolicy{}, attest.WithMeasurementMode(attest.ModeWarn), attest.WithQuoteParser(parseOnly))
		r := New("https://router.test", WithToolLines(lines), WithProviderOSRecords(&fakeOSRecords{answer: prApproved}, log),
			WithProviderRecords(toolRecords(map[uint8]registry.Verdict{registry.KindProviderToolCompose: prApproved}), log))
		r.http = &http.Client{Transport: handlerTransport{&toolRouter{t: t, rows: []map[string]any{toolRow(testToolLine, testTeeOrigin)}}}}
		const gauge, refreshes = "zg_gateway_warmer_ready_tool_lines ", "zg_gateway_warmer_provider_refreshes_total"
		before := scraped(t, refreshes)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { defer close(done); r.RunWarmer(ctx, 4*time.Minute, nil) }()
		at := func(d time.Duration, ready string, quotes int32) {
			t.Helper()
			time.Sleep(d)
			synctest.Wait()
			if got := scraped(t, gauge); got != gauge+ready || m.quotes.Load() != quotes {
				t.Fatalf("%q after %d quotes, want %s after %d", got, m.quotes.Load(), ready, quotes)
			}
		}
		at(time.Second, "1", 1)
		good := m.sig
		sign := func(sig string) { m.mu.Lock(); m.sig = sig; m.mu.Unlock() }
		sign("")
		at(4*time.Minute, "0", 2)
		sign(good)
		at(30*time.Second, "1", 3)
		if after := scraped(t, refreshes); after != before {
			t.Errorf("the warmer's provider counter moved:\n%s\n%s", before, after)
		}
		cancel()
		<-done
	})
}

// Before the tool catalog has been read, an inference request offered a tool line takes it
// for a provider on chain. Nothing is registered there, so -onchain-enforce refuses it.
func TestToolLineUnknownToInferenceIsRefusedByTheChain(t *testing.T) {
	for _, enforce := range []bool{true, false} {
		m := newToolMachine(t, 0x11, true)
		r := New("http://router.invalid", WithHTTPClient(&http.Client{Transport: handlerTransport{m}}), WithToolLines(NewToolLines(dcap.Config{}, discardLogger())),
			WithQuoteVerification(attest.New(attest.BootChainPolicy{}, attest.WithMeasurementMode(attest.ModeWarn), attest.WithQuoteParser(parseOnly)), discardLogger()),
			WithOnChainVerification(&countingRegistry{ack: false}, enforce, discardLogger()))
		c := &routeCandidates{router: r, upstreamURL: "http://router.invalid", providers: []previewProvider{{Address: testToolLine, Endpoint: testTeeOrigin, CanonicalID: "glm-5"}}}
		if p, err := c.Provider(t.Context(), 0); (err != nil) != enforce || m.quotes.Load() == 0 {
			t.Errorf("enforce %v: %+v %v after %d quotes", enforce, p, err, m.quotes.Load())
		}
	}
}

// With -content-proof as well: a tool line makes no content proof, whatever its quote
// offers, a tool call is what it was, and an inference request that asks for a proof does
// not go to a tool line, even one taken for a provider that makes them.
func TestToolLinesWithContentProofs(t *testing.T) {
	f := newToolFixture(t, WithContentProofs(), WithQuoteVerification(
		attest.New(attest.BootChainPolicy{}, attest.WithMeasurementMode(attest.ModeWarn), attest.WithQuoteParser(parseOnly)), discardLogger()))
	f.machine.offers = []string{wire.FeatureContentProof}
	f.machine.boot(t)
	f.r.warmToolLines(t.Context())
	if ps := f.resolve(t); len(ps) != 1 || !ps[0].ToolLine || ps[0].ContentProof || f.r.offersContentProof(testToolLine) {
		t.Fatalf("a tool line offers content proofs: %+v", ps)
	}
	if _, err := f.search(t); err != nil {
		t.Fatal(err)
	}
	if env := f.machine.envs[0]; strings.Contains(string(env["_e2ee"]), "_proof") {
		t.Errorf("a tool request asks for a content proof: %s", env["_e2ee"])
	}

	// Everything a request to the line would need is there: only the split keeps it away.
	f.r.contentProof.observe(testToolLine, true)
	quotes := f.machine.quotes.Load()
	direct := f.r.http
	f.r.http = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme+"://"+r.URL.Host == testTeeOrigin {
			return handlerTransport{f.machine}.RoundTrip(r)
		}
		return direct.Do(r)
	})}
	var previews, sent int
	f.router.next = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != previewPath {
			sent++
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		previews++
		json.NewEncoder(w).Encode(map[string]any{"object": "routing.preview", "providers": []any{
			map[string]any{"address": testToolLine, "endpoint": testTeeOrigin, "canonical_id": "glm-5"}}})
	})
	chat := core.NewWithResolver(f.r, core.WithEndpoint(endpoint.Chat),
		core.WithResponseVerification((*TeeLines)(nil).SignatureFetcher().WithToolLines(f.lines), sig.Recover))
	salt, err := wire.NewContentSalt()
	if err != nil {
		t.Fatal(err)
	}
	ctx := core.WithContentProof(core.WithCredential(t.Context(), "Bearer user"), salt)
	req := wire.Request{"model": json.RawMessage(`"glm-5"`), "messages": json.RawMessage(`[{"role":"user","content":"hi"}]`)}
	if _, err := chat.Complete(ctx, req); err == nil {
		t.Error("answered with only a tool line to go to")
	}
	if err := chat.CompleteStream(ctx, req, func(wire.Response) error { return nil }); err == nil {
		t.Error("streamed with only a tool line to go to")
	}
	if n := f.machine.quotes.Load() - quotes; previews == 0 || sent != 0 || n != 0 || len(f.machine.envs) != 1 {
		t.Errorf("%d previews, %d requests sent, %d quotes read, %d requests at the tool machine", previews, sent, n, len(f.machine.envs))
	}
}

// Without WithToolLines nothing changes: a tool's providers are those on chain, a tool
// line's address is any other address, and the catalog of tools is not read.
func TestToolLinesOff(t *testing.T) {
	r := New("http://router.invalid")
	in := []previewProvider{{Address: testToolBroker}, {Address: testToolLine}}
	for _, ep := range []*endpoint.Endpoint{&endpoint.WebSearch, &endpoint.Chat, nil} {
		if out, lines, spml := r.dropUnsealable(t.Context(), slices.Clone(in), ep); len(out) != 2 || len(lines)+len(spml) != 0 {
			t.Errorf("%v: %v %v %v", ep, out, lines, spml)
		}
	}
	if got := r.CleartextProviders(discardLogger()).Blocked(); len(got) != 0 {
		t.Errorf("blocked %v", got)
	}
}

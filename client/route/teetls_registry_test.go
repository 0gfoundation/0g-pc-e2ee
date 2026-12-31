package route

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/dcap"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/registry"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

func (d *TeeLines) publish(origins map[string]string) {
	d.publishCatalog(origins, nil)
}

func registryLine(t *testing.T) (*TeeLines, *teeLine) {
	t.Helper()
	l := testLine(t)
	lines := NewTeeLines(dcap.Config{}, discardLogger())
	lines.publish(map[string]string{l.Address: l.Endpoint})
	return lines, lines.snapshot()[l.Address]
}

type fakeTeeRecords struct {
	*fakeRecords
	answer registry.Verdict
}

func teeRecords(answer registry.Verdict) *fakeTeeRecords {
	return &fakeTeeRecords{fakeRecords: admitted(), answer: answer}
}

func (f *fakeTeeRecords) CheckTeeTLSCompose(_ context.Context, hash [32]byte) registry.Verdict {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls.Add(1)
	f.asked = append(f.asked, recordKey{kind: registry.KindProviderTeeTLSCompose, hash: hash})
	return f.answer
}

// The same hash must not share approvals across kinds, even if the
// provider address coincides with a Router address.
func TestTeeComposeScopeIsolation(t *testing.T) {
	lines, l := registryLine(t)
	log := discardLogger()
	facts := quoteFacts{record: recordFacts{have: true, hash: [32]byte{9}, os: osFacts{have: true, digest: [32]byte{7}}}}
	for _, tc := range []struct {
		name        string
		checker     ProviderRecordChecker
		tee, broker bool
	}{
		{"only scoped", &fakeTeeRecords{admitted(l.Address), prAbsent}, false, true},
		{"only global", teeRecords(prApproved), true, false},
		{"legacy checker", admitted(l.Address), false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := New("", WithTeeLines(lines), WithProviderEnforce(true), WithReleaseVerifier(fleetStub(), log), WithProviderRecords(tc.checker, log), WithProviderOSRecords(&fakeOSRecords{answer: prApproved}, log))
			if (r.refuseProvider(t.Context(), l.Address, facts) == nil) != tc.broker {
				t.Fatal("wrong broker verdict")
			}
			if (r.approveLine(t.Context(), l, facts) == nil) != tc.tee {
				t.Fatal("wrong TeeTLS verdict")
			}
			f := facts.record
			f.kind = registry.KindProviderTeeTLSCompose
			id := registry.RecordID(4, registry.PlatformDstack, f.hash, nil)
			for _, addr := range []string{l.Address, slAddr("00000001", 99)} {
				v := r.judgeRecord(addr, f, false)
				if v.recordID != "0x"+hex.EncodeToString(id[:]) || v.pending || (v.verdict == VerdictPass) != tc.tee {
					t.Fatalf("wrong global result: %+v", v)
				}
			}
			f.hash[0]++
			if r.judgeRecord(l.Address, f, false).verdict == VerdictPass {
				t.Fatal("new compose reused cached approval")
			}
		})
	}
}

// Only measured digests select the TeeTLS registry records.
func TestTeeRegistryEnforce(t *testing.T) {
	for _, tc := range []struct {
		name              string
		os, compose       registry.Verdict
		badRuntime, allow bool
	}{
		{"both approved", prApproved, prApproved, false, true},
		{"no OS", prAbsent, prApproved, false, false},
		{"revoked OS", prRevoked, prApproved, false, false},
		{"unavailable OS", prUnreadable, prApproved, false, false},
		{"no compose", prApproved, prAbsent, false, false},
		{"no deployment", prApproved, prNotCovered, false, false},
		{"revoked compose", prApproved, prRevoked, false, false},
		{"unavailable compose", prApproved, prUnreadable, false, false},
		{"invalid runtime", prApproved, prApproved, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lines, l := registryLine(t)
			log := discardLogger()
			os := &fakeOSRecords{answer: tc.os}
			rec := teeRecords(tc.compose)
			r := New("", WithTeeLines(lines), WithProviderEnforce(true), WithReleaseVerifier(fleetStub(), log), WithProviderRecords(rec, log), WithProviderOSRecords(os, log))
			gate := r.CleartextProviders(log)
			if !slices.Equal(gate.Blocked(), []string{l.Address}) {
				t.Fatal("cold cleartext gate")
			}
			u, _ := deriveQuoteURL(l.Endpoint)
			q := quoteResult{facts: quoteFacts{record: recordFacts{have: true, hash: [32]byte{42}, os: osFacts{have: true, digest: [32]byte{77}}}}}
			if tc.badRuntime {
				q.facts.runtime.err = errors.New("invalid event log")
			}
			l.verifier.quoteCache.put(u, q)
			vendor := "alpha"
			for range 2 {
				_, err := r.materializeLine(t.Context(), l, previewProvider{Address: l.Address, ProviderIdentity: &vendor}, "https://router.example", nil)
				if (err == nil) != tc.allow || (len(gate.Blocked()) == 0) != tc.allow {
					t.Fatalf("allow=%v err=%v blocked=%v", tc.allow, err, gate.Blocked())
				}
			}
			if os.calls.Load() != 1 || os.asked[0] != q.facts.record.os.digest {
				t.Fatalf("OS keys %x", os.asked)
			}
			if tc.os.Outcome == registry.Approved {

				if rec.calls.Load() != 1 || rec.asked[0] != (recordKey{kind: registry.KindProviderTeeTLSCompose, hash: q.facts.record.hash}) {
					t.Fatalf("compose keys %v", rec.asked)
				}
			}
			l.verifier.quoteCache.del(u)
			if !slices.Equal(gate.Blocked(), []string{l.Address}) {
				t.Fatal("evicted quote allowed cleartext")
			}
		})
	}
}

func TestTeeRegistryRechecksWarmQuote(t *testing.T) {
	lines, l := registryLine(t)
	log := discardLogger()
	rec := teeRecords(prAbsent)
	os := &fakeOSRecords{answer: prApproved}
	r := New("", WithTeeLines(lines), WithProviderEnforce(true), WithReleaseVerifier(fleetStub(), log), WithProviderRecords(rec, log), WithProviderOSRecords(os, log))
	gate := r.CleartextProviders(log)
	u, _ := deriveQuoteURL(l.Endpoint)
	q := quoteResult{facts: quoteFacts{record: recordFacts{have: true, hash: [32]byte{1}, os: osFacts{have: true, digest: [32]byte{2}}}}}
	l.verifier.quoteCache.put(u, q)
	if r.approveLine(t.Context(), l, q.facts) == nil {
		t.Fatal("missing record accepted")
	}
	for i, answer := range []registry.Verdict{prApproved, prRevoked} {
		rec.mu.Lock()
		rec.answer = answer
		rec.mu.Unlock()
		r.records.mu.Lock()
		r.records.now = func() time.Time { return time.Now().Add(time.Duration(i+1) * 6 * time.Minute) }
		r.records.mu.Unlock()
		want := answer.Outcome == registry.Approved
		deadline := time.Now().Add(3 * time.Second)
		for (len(gate.Blocked()) == 0) != want && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if (len(gate.Blocked()) == 0) != want || (r.approveLine(t.Context(), l, q.facts) == nil) != want {
			t.Fatalf("step %d: cached quote ignored change", i)
		}
	}
}

func teeCatalogServer(t *testing.T, origin, broker string) *httptest.Server {
	t.Helper()
	addr := testLine(t).Address
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != providersPath || r.Method != "GET" || r.Header.Get("Authorization") != "" {
			t.Error("expected public catalog only")
		}
		rows := []map[string]string{{"address": addr, "endpoint": origin, "service_type": "chatbot", "provider_identity": "alpha"}, {"address": strings.ToUpper(addr), "endpoint": origin}}
		if broker != "" {
			rows = append(rows, map[string]string{"address": broker, "endpoint": "https://ignored.invalid"})
		}
		json.NewEncoder(w).Encode(map[string]any{"data": rows})
	}))
	t.Cleanup(srv.Close)
	return srv
}

// Discovery is independent of preview. In-flight requests keep the original
// destination after the next public catalog sweep switches the same address.
func TestTeeCatalogCutover(t *testing.T) {
	line := testLine(t)
	next := strings.Replace(testTeeOrigin, "1111", "2222", 1)
	var mu sync.Mutex
	origin := line.Endpoint
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path == providersPath && r.Method == "GET" {
			if r.Header.Get("Authorization") != "" || r.Header.Get("X-0G-Provider-Address") != "" {
				t.Error("credential or routing header leaked")
			}
			json.NewEncoder(w).Encode(map[string]any{"data": []map[string]string{{"address": line.Address, "endpoint": origin}}})
			return
		}
		if r.URL.Path != previewPath || r.Method != "POST" || r.Header.Get("Authorization") != "Bearer test" {
			t.Error("expected authenticated preview")
		}
		vendor := "alpha"
		json.NewEncoder(w).Encode(previewResponse{Object: "routing.preview", ServiceType: "chatbot", Providers: []previewProvider{{Address: line.Address, ProviderIdentity: &vendor, CanonicalID: "m"}}})
	}))
	defer server.Close()
	lines := NewTeeLines(dcap.Config{}, discardLogger())
	r := testTeeRouter(t, server.URL, lines)
	gate := r.CleartextProviders(discardLogger())
	ctx := core.WithCredential(t.Context(), "Bearer test")
	if err := r.refreshTeeCatalog(ctx, true); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(gate.Blocked(), []string{line.Address}) {
		t.Fatal("catalog alone trusted")
	}
	preview := func() *routeCandidates {
		c, err := r.Resolve(ctx, endpoint.Chat, wire.Request{})
		if err != nil || c.Len() != 1 {
			t.Fatalf("preview %v", err)
		}
		return c.(*routeCandidates)
	}
	put := func(l *teeLine, signer string) {
		u, _ := deriveQuoteURL(l.Endpoint)
		l.verifier.quoteCache.put(u, quoteResult{signer: signer, facts: quoteFacts{record: recordFacts{have: true, hash: [32]byte{42}, os: osFacts{have: true, digest: [32]byte{77}}}}})
	}
	old := preview()
	first := old.providers[0].line
	put(first, "old")
	if _, err := old.Provider(t.Context(), 0); err != nil || len(gate.Blocked()) != 0 {
		t.Fatal("approved old instance", err)
	}
	mu.Lock()
	origin = next
	mu.Unlock()
	if err := r.refreshTeeCatalog(ctx, true); err != nil {
		t.Fatal(err)
	}
	fresh := preview()
	second := fresh.providers[0].line
	if first == second || first.verifier == second.verifier || second.Endpoint != next || len(gate.Blocked()) != 1 {
		t.Fatal("new origin inherited prior approval")
	}
	put(second, "new")
	for c, want := range map[*routeCandidates]string{old: "old", fresh: "new"} {
		p, err := c.Provider(t.Context(), 0)
		if err != nil || p.SignerAddr != want || p.Endpoint != c.providers[0].Endpoint {
			t.Fatalf("%s candidate %+v %v", want, p, err)
		}
	}
	if lines.snapshot()[line.Address] != second {
		t.Fatal("late request reverted discovery")
	}
	lines.updated = time.Now().Add(-time.Hour)
	if lines.snapshot()[line.Address] != nil || len(gate.Blocked()) != 1 {
		t.Fatal("expired endpoint still active")
	}
}

func (r *Router) previewTeeLine(ctx context.Context, ep endpoint.Endpoint, p previewProvider) *teeLine {
	kept, _ := r.previewLines(ctx, r.lines, ep, []previewProvider{p}, nil)
	if len(kept) == 0 {
		return nil
	}
	return kept[0].line
}

func TestTeeCatalogMixedServices(t *testing.T) {
	l := testLine(t)
	type row = map[string]string
	chat := row{"address": l.Address, "service_type": "chatbot", "trust_mode": "verified", "endpoint": l.Endpoint}
	tts := row{"address": l.Address, "service_type": "text-to-speech", "trust_mode": "standard"}
	edit := row{"address": l.Address, "service_type": "image-editing", "trust_mode": "standard"}
	missing := row{"address": l.Address, "service_type": "speech-to-text", "trust_mode": "verified"}
	conflict := row{"address": l.Address, "service_type": "embedding", "trust_mode": "verified", "endpoint": strings.Replace(l.Endpoint, "1111", "2222", 1)}
	for _, tc := range []struct {
		name   string
		rows   []row
		usable bool
	}{
		{"chat then TTS", []row{chat, tts}, true},
		{"non-sealed first", []row{tts, edit, chat}, true},
		{"missing transcription origin", []row{chat, tts, missing}, false},
		{"missing chat origin despite standard tag", []row{chat, {"address": l.Address, "service_type": "chatbot", "trust_mode": "standard"}}, false},
		{"missing service type", []row{chat, {"address": l.Address, "trust_mode": "standard"}}, false},
		{"conflicting sealed origins", []row{chat, conflict, edit, chat}, false},
		{"standard only", []row{tts, edit}, false},
		{"standard cannot establish origin", []row{{"address": l.Address, "service_type": "text-to-speech", "trust_mode": "standard", "endpoint": l.Endpoint}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				json.NewEncoder(w).Encode(map[string]any{"data": tc.rows})
			}))
			defer srv.Close()
			lines, old := registryLine(t)
			r := testTeeRouter(t, srv.URL, lines)
			gate := r.CleartextProviders(discardLogger())
			u, _ := deriveQuoteURL(l.Endpoint)
			facts := quoteFacts{record: recordFacts{have: true, hash: [32]byte{1}, os: osFacts{have: true, digest: [32]byte{2}}}}
			old.verifier.quoteCache.put(u, quoteResult{facts: facts})
			if err := r.approveLine(t.Context(), old, facts); err != nil {
				t.Fatal(err)
			}
			if err := r.refreshTeeCatalog(t.Context(), true); err != nil {
				t.Fatal(err)
			}
			vendor := "alpha"
			got := r.previewTeeLine(t.Context(), endpoint.Chat, previewProvider{Address: l.Address, ProviderIdentity: &vendor})
			if (got != nil) != tc.usable || (got != nil && got != old) {
				t.Fatalf("chat candidate %v, want usable=%t with original quote cache", got, tc.usable)
			}
			if blocked := gate.Blocked(); slices.Contains(blocked, l.Address) == tc.usable {
				t.Fatalf("blocked=%v, want usable=%t", blocked, tc.usable)
			}
		})
	}
}

func TestTeeCatalogCannotBeOverriddenByPreview(t *testing.T) {
	l := testLine(t)
	vendor := "alpha"
	candidate := previewProvider{Address: l.Address, Endpoint: l.Endpoint, ProviderIdentity: &vendor}
	valid := map[string]string{"address": l.Address, "endpoint": l.Endpoint}
	for _, tc := range []struct {
		name string
		rows []map[string]string
	}{
		{"not listed", []map[string]string{}},
		{"old router", []map[string]string{{"address": l.Address}}},
		{"insecure", []map[string]string{{"address": l.Address, "endpoint": "http://localhost"}}},
		{"conflicting models", []map[string]string{valid, {"address": l.Address, "endpoint": strings.Replace(l.Endpoint, "1111", "2222", 1)}}},
		{"missing on one model", []map[string]string{valid, {"address": l.Address}}},
		{"standard", []map[string]string{{"address": supplyLineAddressPrefix + strings.Repeat("a", 32), "endpoint": l.Endpoint}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var gets atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gets.Add(1)
				if r.URL.Path != providersPath || r.Method != "GET" || r.Header.Get("Authorization") != "" || r.Header.Get("X-0G-Provider-Address") != "" {
					t.Error("catalog must be public")
				}
				json.NewEncoder(w).Encode(map[string]any{"data": tc.rows})
			}))
			defer srv.Close()
			lines, _ := registryLine(t)
			router := testTeeRouter(t, srv.URL, lines)
			ctx := core.WithCredential(t.Context(), "Bearer test")
			ctx = core.WithForwardedHeaders(ctx, http.Header{"X-0g-Provider-Address": []string{l.Address}})
			if err := router.refreshTeeCatalog(ctx, true); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				if router.previewTeeLine(ctx, endpoint.Chat, candidate) != nil {
					t.Fatal("preview authorized a missing or ambiguous endpoint")
				}
			}
			if gets.Load() != 1 {
				t.Fatal("unbounded catalog lookups")
			}
		})
	}
}

func TestTeeCatalogRefreshFailure(t *testing.T) {
	l := testLine(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) }))
	defer srv.Close()
	lines, old := registryLine(t)
	router := testTeeRouter(t, srv.URL, lines)
	if router.refreshTeeCatalog(t.Context(), true) == nil || lines.snapshot()[l.Address] != old {
		t.Fatal("transient error discarded the last snapshot")
	}
	lines.updated = time.Now().Add(-time.Hour)
	if lines.snapshot()[l.Address] != nil {
		t.Fatal("expired origin retained")
	}
}

func TestTeeCatalogChangeHint(t *testing.T) {
	l := testLine(t)
	next := strings.Replace(l.Endpoint, "1111", "2222", 1)
	lines, old := registryLine(t)
	catalog := teeCatalogServer(t, next, "")
	router := testTeeRouter(t, catalog.URL, lines)
	vendor := "alpha"
	p := previewProvider{Address: l.Address, ProviderIdentity: &vendor, Endpoint: next}
	got := router.previewTeeLine(t.Context(), endpoint.Chat, p)
	if got == nil || got == old || got.Endpoint != next {
		t.Fatal("did not refresh from the public catalog")
	}
	p.Endpoint = l.Endpoint
	if router.previewTeeLine(t.Context(), endpoint.Chat, p) != nil || lines.snapshot()[l.Address] != got {
		t.Fatal("preview overrode catalog")
	}
	p.Endpoint = ""
	if router.previewTeeLine(t.Context(), endpoint.Chat, p) != got {
		t.Fatal("required a preview endpoint")
	}
}

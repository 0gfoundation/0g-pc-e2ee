package route

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/dcap"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/registry"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

func registryLine(t *testing.T) (*TeeLines, *teeLine) {
	t.Helper()
	l := testLine(t)
	lines := NewTeeLines(dcap.Config{}, discardLogger())
	return lines, lines.discover(l.Address, l.Endpoint)
}

// Inject a verified quote at the cache boundary. Only its measured digests
// and the previewed synthetic address may select registry records.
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
			rec := newFakeRecords(map[string]registry.Verdict{l.Address: tc.compose})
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
				a, _ := parseProviderAddress(l.Address)
				if rec.calls.Load() != 1 || rec.asked[0] != (recordKey{provider: a, hash: q.facts.record.hash}) {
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
	rec := admitted()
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
		rec.set(l.Address, answer)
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

// Discovery is per preview, even for two deployments that share one address.
// Neither a delayed selection nor a stale-key refresh can move discovery back.
func TestTeePreviewCutover(t *testing.T) {
	line := testLine(t)
	next := strings.Replace(testTeeOrigin, "1111", "2222", 1)
	var calls int
	var mu sync.Mutex
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/routing/preview" || r.Method != "POST" {
			t.Error("unexpected discovery request")
		}
		mu.Lock()
		defer mu.Unlock()
		calls++
		origin := line.Endpoint
		if calls > 1 {
			origin = next
		}
		vendor := "alpha"
		json.NewEncoder(w).Encode(previewResponse{Object: "routing.preview", ServiceType: "chatbot", Providers: []previewProvider{{Address: line.Address, Endpoint: origin, ProviderIdentity: &vendor, CanonicalID: "m"}}})
	}))
	defer server.Close()
	lines := NewTeeLines(dcap.Config{}, discardLogger())
	r := testTeeRouter(t, server.URL, lines)
	gate := r.CleartextProviders(discardLogger())
	lines.discover(line.Address, "")
	if !slices.Equal(gate.Blocked(), []string{line.Address}) {
		t.Fatal("catalog alone trusted")
	}
	preview := func() *routeCandidates {
		c, err := r.Resolve(t.Context(), endpoint.Chat, wire.Request{})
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
	entry := lines.current[line.Address]
	entry.previewed = time.Now().Add(-time.Hour)
	lines.current[line.Address] = entry
	if lines.snapshot()[line.Address] != nil || len(gate.Blocked()) != 1 {
		t.Fatal("retired endpoint still active")
	}
	entry = lines.current[line.Address]
	entry.listed = time.Now().Add(-time.Hour)
	lines.current[line.Address] = entry
	if len(lines.snapshot()) != 0 {
		t.Fatal("retired address kept")
	}
}

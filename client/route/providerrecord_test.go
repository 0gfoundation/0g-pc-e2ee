package route

import (
	"context"
	"encoding/hex"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/registry"
)

// Two providers of the live vectors, by the addresses they are registered under.
const (
	prTestnetProvider = "0x1cB95Eb66Cc67C62d4DE0CC96726C5A5d82e7C85"
	prCN20Provider    = "0x4870CbC4D07d6Ac2EE5aA865588e5985FE77a4E9"
)

// fakeRecords is a registry: each provider address it names answers its verdict, any
// other one has no record. With gate set, a read waits for it (or for its context).
type fakeRecords struct {
	mu      sync.Mutex
	answers map[[20]byte]registry.Verdict
	asked   []recordKey
	gate    chan struct{}
	calls   atomic.Int32
}

func newFakeRecords(answers map[string]registry.Verdict) *fakeRecords {
	f := &fakeRecords{answers: map[[20]byte]registry.Verdict{}}
	for addr, v := range answers {
		f.set(addr, v)
	}
	return f
}

func (f *fakeRecords) set(address string, v registry.Verdict) {
	a, err := parseProviderAddress(address)
	if err != nil {
		panic(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.answers[a] = v
}

func (f *fakeRecords) CheckProvider(ctx context.Context, hash [32]byte, provider [20]byte) registry.Verdict {
	f.calls.Add(1)
	if f.gate != nil {
		select {
		case <-f.gate:
		case <-ctx.Done():
			return registry.Verdict{Outcome: registry.Unknown, Detail: ctx.Err().Error()}
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, recordKey{provider: provider, hash: hash})
	if v, ok := f.answers[provider]; ok {
		return v
	}
	return prAbsent
}

// The registry's answers, as registry.Check gives them.
var (
	prApproved   = registry.Verdict{Outcome: registry.Approved, Detail: "record in force", Record: &registry.Record{}}
	prAbsent     = registry.Verdict{Outcome: registry.Rejected, Detail: "record is not in the registry"}
	prRevoked    = registry.Verdict{Outcome: registry.Rejected, Detail: "record was revoked", Record: &registry.Record{}}
	prNotCovered = registry.Verdict{Outcome: registry.NotCovered, Detail: "no deployment"}
	prUnreadable = registry.Verdict{Outcome: registry.Unknown, Detail: "eth_call: connection refused"}
)

// prSettled reads address's record once the registry has answered for it, or fails after
// a few seconds.
func prSettled(t *testing.T, r *Router, address string) ProviderIdentity {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		id, ok := r.ProviderIdentity(address)
		if ok {
			if v := r.judgeRecord(address, id.record, false); !v.pending && id.record.have {
				id, _ = r.ProviderIdentity(address) // the answer may have landed since id was read
				return id
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no registry answer for %s (record held: %v)", address, ok)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// What the registry answers is what the record reports, and it is asked about the compose
// hash the verified quote binds, under the provider's own address.
func TestProviderRecord_Verdicts(t *testing.T) {
	for _, tc := range []struct {
		name   string
		answer registry.Verdict
		want   Verdict
	}{
		{"in force", prApproved, VerdictPass},
		{"revoked", prRevoked, VerdictNoMatch},
		{"no record", prAbsent, VerdictNoBaseline},
		{"no registry deployed", prNotCovered, VerdictNoBaseline},
		{"unreadable", prUnreadable, VerdictUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			recs := newFakeRecords(map[string]registry.Verdict{prTestnetProvider: tc.answer})
			r, _ := rtRouterAt(t, prTestnetProvider, rtVector(t, "testnet-rehearsal-v0.5.4", nil), fleetStub(),
				WithProviderRecords(recs, discardLogger()))
			if err := rtServe(r); err != nil {
				t.Fatal(err)
			}
			id := prSettled(t, r, prTestnetProvider)
			if id.ProviderRecord != tc.want {
				t.Fatalf("provider_record = %q, want %q", id.ProviderRecord, tc.want)
			}
			recs.mu.Lock()
			asked := append([]recordKey(nil), recs.asked...)
			recs.mu.Unlock()
			if len(asked) != 1 {
				t.Fatalf("the registry was asked %d times, want 1", len(asked))
			}
			want, _ := parseProviderAddress(prTestnetProvider)
			if asked[0].provider != want || asked[0].hash != id.record.hash || !id.record.have {
				t.Fatalf("asked about %x / %x, want %x / the quote's compose hash %x", asked[0].provider,
					asked[0].hash, want, id.record.hash)
			}
			rid := registry.RecordID(registry.KindProviderCompose, registry.PlatformDstack, id.record.hash,
				registry.ProviderScope(want))
			if id.ProviderRecordID != "0x"+hex.EncodeToString(rid[:]) {
				t.Fatalf("provider_record_id = %q, want 0x%x", id.ProviderRecordID, rid)
			}
		})
	}
}

// Without a registry the check is reported as not made, and no id is computed.
func TestProviderRecord_NotConfigured(t *testing.T) {
	r, _ := rtRouterAt(t, prTestnetProvider, rtVector(t, "testnet-rehearsal-v0.5.4", nil), fleetStub())
	if err := rtServe(r); err != nil {
		t.Fatal(err)
	}
	id, ok := r.ProviderIdentity(prTestnetProvider)
	if !ok || id.ProviderRecord != VerdictNotChecked || id.ProviderRecordID != "" {
		t.Fatalf("got %q / %q", id.ProviderRecord, id.ProviderRecordID)
	}
}

// The registry is read once per verification, not once per request, and the outcome is
// logged once — the first request is not held up by the read.
func TestProviderRecord_ObservedOncePerVerification(t *testing.T) {
	recs := newFakeRecords(map[string]registry.Verdict{prTestnetProvider: prRevoked})
	recs.gate = make(chan struct{})
	logs := &logCounter{n: map[string]int{}}
	r, _ := rtRouterAt(t, prTestnetProvider, rtVector(t, "testnet-rehearsal-v0.5.4", nil), fleetStub(),
		WithProviderRecords(recs, discardLogger()), func(r *Router) { r.logger = slog.New(logs) })
	for i := 0; i < 3; i++ {
		if err := rtServe(r); err != nil {
			t.Fatalf("request %d, with the registry read still in flight: %v", i, err)
		}
	}
	close(recs.gate)
	if id := prSettled(t, r, prTestnetProvider); id.ProviderRecord != VerdictNoMatch {
		t.Fatalf("provider_record = %q", id.ProviderRecord)
	}
	const msg = "provider's compose has a registry record that is not in force"
	deadline := time.Now().Add(5 * time.Second)
	for logs.count(msg) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	if got := logs.count(msg); got != 1 {
		t.Fatalf("logged %d times, want once", got)
	}
	if got := recs.calls.Load(); got != 1 {
		t.Fatalf("the registry was read %d times, want once", got)
	}
}

// A pass is read again every recordRecheckPass, so a revocation is seen; anything else
// every recordRecheck, so a new record is. A read that fails keeps the last answer for
// recordGrace, then is reported.
func TestProviderRecord_RechecksAndGrace(t *testing.T) {
	recs := newFakeRecords(map[string]registry.Verdict{prTestnetProvider: prApproved})
	j := newRecordJudge(recs, discardLogger())
	now := time.Unix(1_800_000_000, 0)
	j.now = func() time.Time { return now }
	p, _ := parseProviderAddress(prTestnetProvider)
	k := recordKey{provider: p}
	settle := func() registry.Verdict {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		j.held(k, true)
		j.wait(ctx, k)
		for {
			j.mu.Lock()
			running := j.m[k].running
			j.mu.Unlock()
			if !running {
				break
			}
			time.Sleep(time.Millisecond)
		}
		v, _ := j.held(k, false)
		return v
	}
	if v := settle(); v.Outcome != registry.Approved {
		t.Fatalf("first read: %v", v.Outcome)
	}

	// Not due yet: no read.
	now = now.Add(recordRecheckPass - time.Second)
	j.held(k, true)
	if got := recs.calls.Load(); got != 1 {
		t.Fatalf("read %d times before the pass was due", got)
	}

	// Due, and the registry cannot be read: the pass stands.
	recs.set(prTestnetProvider, prUnreadable)
	now = now.Add(2 * time.Second)
	if v := settle(); v.Outcome != registry.Approved || recs.calls.Load() != 2 {
		t.Fatalf("a failed read within grace replaced the pass: %v after %d reads", v.Outcome, recs.calls.Load())
	}

	// Past grace since the last answer, the failure is reported.
	now = now.Add(recordGrace)
	if v := settle(); v.Outcome != registry.Unknown {
		t.Fatalf("past grace: %v", v.Outcome)
	}

	// The registry answers again, revoked: rechecked within recordRecheck, not the pass cadence.
	recs.set(prTestnetProvider, prRevoked)
	now = now.Add(recordRecheck)
	if v := settle(); v.Outcome != registry.Rejected {
		t.Fatalf("revocation: %v", v.Outcome)
	}
	calls := recs.calls.Load()
	now = now.Add(recordRecheck)
	settle()
	if recs.calls.Load() != calls+1 {
		t.Fatal("a rejection was not read again after recordRecheck")
	}
}

// logCounter is a slog.Handler counting records, at every level, by message.
type logCounter struct {
	mu sync.Mutex
	n  map[string]int
}

func (c *logCounter) Enabled(context.Context, slog.Level) bool { return true }
func (c *logCounter) Handle(_ context.Context, rec slog.Record) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.n[rec.Message]++
	return nil
}
func (c *logCounter) WithAttrs([]slog.Attr) slog.Handler { return c }
func (c *logCounter) WithGroup(string) slog.Handler      { return c }

func (c *logCounter) count(prefix string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for m, k := range c.n {
		if strings.HasPrefix(m, prefix) {
			n += k
		}
	}
	return n
}

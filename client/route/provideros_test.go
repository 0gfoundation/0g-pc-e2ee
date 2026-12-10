package route

import (
	"context"
	"encoding/hex"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/registry"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/attest"
)

// fakeOSRecords is a registry answering one verdict for every OS image, and keeping the
// digests it was asked about. With gate set, a read waits for it (or for its context).
type fakeOSRecords struct {
	mu     sync.Mutex
	answer registry.Verdict
	asked  [][32]byte
	gate   chan struct{}
	calls  atomic.Int32
}

func (f *fakeOSRecords) CheckProviderOS(ctx context.Context, digest [32]byte) registry.Verdict {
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
	f.asked = append(f.asked, digest)
	return f.answer
}

// osSettled reads address's record once the registry has answered for its OS image, or
// fails after a few seconds.
func osSettled(t *testing.T, r *Router, address string) ProviderIdentity {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if id, ok := r.ProviderIdentity(address); ok && !r.judgeOSRecord(id.record.os, false).pending {
			id, _ = r.ProviderIdentity(address)
			return id
		}
		if time.Now().After(deadline) {
			t.Fatalf("no registry answer for %s's OS image", address)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// What the registry answers is what the record reports, and it is asked about the digest
// of the verified quote's boot chain, under the PROVIDER_OS_IMAGE kind with no scope.
// The allowlist's verdict is untouched: it still decides.
func TestProviderOSRecord_Verdicts(t *testing.T) {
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
			recs := &fakeOSRecords{answer: tc.answer}
			r, _ := rtRouterAt(t, prTestnetProvider, rtVector(t, "testnet-rehearsal-v0.5.4", nil), fleetStub(),
				WithProviderOSRecords(recs, discardLogger()))
			if err := rtServe(r); err != nil {
				t.Fatal(err)
			}
			id := osSettled(t, r, prTestnetProvider)
			if id.ProviderOSRecord != tc.want {
				t.Fatalf("provider_os_record = %q, want %q", id.ProviderOSRecord, tc.want)
			}
			if !id.record.os.have || id.record.os.digest == ([32]byte{}) {
				t.Fatal("the verification recorded no boot chain digest")
			}
			if id.record.os.list != id.Measurement {
				t.Fatalf("the allowlist's verdict kept beside it is %q, the record's measurement %q",
					id.record.os.list, id.Measurement)
			}
			recs.mu.Lock()
			asked := append([][32]byte(nil), recs.asked...)
			recs.mu.Unlock()
			if len(asked) != 1 || asked[0] != id.record.os.digest {
				t.Fatalf("asked about %x, want the quote's boot chain digest %x once", asked, id.record.os.digest)
			}
			rid := registry.RecordID(registry.KindProviderOSImage, registry.PlatformDstack, id.record.os.digest, nil)
			if id.ProviderOSRecordID != "0x"+hex.EncodeToString(rid[:]) {
				t.Fatalf("provider_os_record_id = %q, want 0x%x", id.ProviderOSRecordID, rid)
			}
		})
	}
}

// Without a registry the check is reported as not made, and no id is computed.
func TestProviderOSRecord_NotConfigured(t *testing.T) {
	r, _ := rtRouterAt(t, prTestnetProvider, rtVector(t, "testnet-rehearsal-v0.5.4", nil), fleetStub())
	if err := rtServe(r); err != nil {
		t.Fatal(err)
	}
	id, ok := r.ProviderIdentity(prTestnetProvider)
	if !ok || id.ProviderOSRecord != VerdictNotChecked || id.ProviderOSRecordID != "" {
		t.Fatalf("got %q / %q", id.ProviderOSRecord, id.ProviderOSRecordID)
	}
}

// The registry is read once per verification, off the request path, and a disagreement
// with the allowlist is logged once. Whatever the registry says, the request is served:
// the check only observes.
func TestProviderOSRecord_DisagreementLoggedOnceNeverRefuses(t *testing.T) {
	for _, answer := range []registry.Verdict{prApproved, prRevoked} {
		recs := &fakeOSRecords{answer: answer, gate: make(chan struct{})}
		logs := &logCounter{n: map[string]int{}}
		r, _ := rtRouterAt(t, prTestnetProvider, rtVector(t, "testnet-rehearsal-v0.5.4", nil), fleetStub(),
			WithProviderOSRecords(recs, discardLogger()), func(r *Router) { r.logger = slog.New(logs) })
		for i := 0; i < 3; i++ {
			if err := rtServe(r); err != nil {
				t.Fatalf("%s: request %d, with the registry read in flight: %v", answer.Detail, i, err)
			}
		}
		close(recs.gate)
		id := osSettled(t, r, prTestnetProvider)
		if err := rtServe(r); err != nil {
			t.Fatalf("%s: served no more once the registry answered: %v", answer.Detail, err)
		}
		const msg = "provider's OS image: the registry and the built-in allowlist disagree (the allowlist decides)"
		want := 0
		if (id.ProviderOSRecord == VerdictPass) != (id.Measurement == VerdictPass) {
			want = 1
		}
		deadline := time.Now().Add(5 * time.Second)
		for want > 0 && logs.count(msg) == 0 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		time.Sleep(50 * time.Millisecond)
		if got := logs.count(msg); got != want {
			t.Fatalf("%s (allowlist %q, registry %q): logged %d times, want %d", answer.Detail, id.Measurement,
				id.ProviderOSRecord, got, want)
		}
		if got := recs.calls.Load(); got != 1 {
			t.Fatalf("%s: the registry was read %d times, want once", answer.Detail, got)
		}
	}
}

// unlistedVerifier verifies reply's quote with an allowlist that does NOT list its boot
// chain, in warn mode: how the gateway builds the verifier where the registry decides
// hop 3, so the list can be told apart from the decision.
func unlistedVerifier(t *testing.T, reply []byte) Option {
	t.Helper()
	raw, err := attest.DecodeQuoteResponse(reply)
	if err != nil {
		t.Fatal(err)
	}
	qb, err := attest.ParseTDXQuoteBody(raw)
	if err != nil {
		t.Fatal(err)
	}
	other := attest.BootChain{MRTD: [48]byte{1}}
	v := attest.New(attest.BootChainPolicy{Allowed: []attest.BootChain{other}},
		attest.WithQuoteParser(qvParser(qb.Measurement, qb.ReportData)), attest.WithMeasurementMode(attest.ModeWarn))
	return WithQuoteVerification(v, discardLogger())
}

// Where the registry decides, its answer is hop 3's verdict, whatever the allowlist says:
// under enforce a provider is served only on an image the registry approves, and refused —
// as this gateway's own refusal, never a reason to send in the clear — on anything else,
// a registry that cannot be read included. Without enforce it is served and reported.
func TestProviderOSDecides(t *testing.T) {
	reply := rtVector(t, "testnet-rehearsal-v0.5.4", nil)
	for _, tc := range []struct {
		name    string
		answer  registry.Verdict
		enforce bool
		listed  bool
		served  bool
		want    Verdict
	}{
		{"approved, not in the allowlist", prApproved, true, false, true, VerdictPass},
		{"approved, in the allowlist", prApproved, true, true, true, VerdictPass},
		{"revoked", prRevoked, true, false, false, ""},
		{"no record, though the allowlist lists it", prAbsent, true, true, false, ""},
		{"unreadable", prUnreadable, true, false, false, ""},
		{"revoked, warn", prRevoked, false, false, true, VerdictNoMatch},
		{"no record, warn", prAbsent, false, true, true, VerdictNoMatch},
		{"unreadable, warn", prUnreadable, false, false, true, VerdictUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := []Option{WithProviderOSRecords(&fakeOSRecords{answer: tc.answer}, discardLogger()),
				WithProviderOSDecides(tc.enforce)}
			if !tc.listed {
				opts = append(opts, unlistedVerifier(t, reply))
			}
			r, _ := rtRouterAt(t, prTestnetProvider, reply, fleetStub(), opts...)
			err := rtServe(r)
			if !tc.served {
				if err == nil {
					t.Fatal("served a provider the registry does not approve, under enforce")
				}
				if !errors.Is(err, core.ErrProviderRefused) {
					t.Fatalf("refused, but not as this gateway's own refusal: %v", err)
				}
				if _, ok := r.ProviderIdentity(prTestnetProvider); ok {
					t.Fatal("a provider refused at quote verification has a record")
				}
				return
			}
			if err != nil {
				t.Fatalf("not served: %v", err)
			}
			id, ok := r.ProviderIdentity(prTestnetProvider)
			if !ok {
				t.Fatal("no record")
			}
			if id.Measurement != tc.want {
				t.Fatalf("measurement = %q, want %q", id.Measurement, tc.want)
			}
			wantList := VerdictNoMatch
			if tc.listed {
				wantList = VerdictPass
			}
			if id.record.os.list != wantList {
				t.Fatalf("the allowlist's own verdict kept beside it = %q, want %q", id.record.os.list, wantList)
			}
			if tc.want != VerdictPass && id.OSImage != "" {
				t.Fatalf("names image %q beside a %q", id.OSImage, tc.want)
			}
		})
	}
}

// An image seen for the first time is waited for, not refused for being new; one the
// registry does not answer for within the bound is refused, and the read carries on so
// the next request finds the answer.
func TestProviderOSDecides_WaitsForAFirstRead(t *testing.T) {
	reply := rtVector(t, "testnet-rehearsal-v0.5.4", nil)

	recs := &fakeOSRecords{answer: prApproved, gate: make(chan struct{})}
	r, _ := rtRouterAt(t, prTestnetProvider, reply, fleetStub(), unlistedVerifier(t, reply),
		WithProviderOSRecords(recs, discardLogger()), WithProviderOSDecides(true))
	go func() { time.Sleep(100 * time.Millisecond); close(recs.gate) }()
	if err := rtServe(r); err != nil {
		t.Fatalf("a first read that answers within the bound refused the provider: %v", err)
	}

	recs = &fakeOSRecords{answer: prApproved, gate: make(chan struct{})}
	r, _ = rtRouterAt(t, prTestnetProvider, reply, fleetStub(), unlistedVerifier(t, reply),
		WithProviderOSRecords(recs, discardLogger()), WithProviderOSDecides(true),
		func(r *Router) { r.providerEnforceWaitTO = 50 * time.Millisecond })
	if err := rtServe(r); !errors.Is(err, core.ErrProviderRefused) {
		t.Fatalf("no answer within the bound: got %v, want a refusal", err)
	}
	close(recs.gate)
	deadline := time.Now().Add(5 * time.Second)
	for {
		if err := rtServe(r); err == nil {
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("still refused after the registry answered: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// An OS image's answer outlives failed reads for osRecordGrace — far longer than the
// compose check's hour — and is reported as a failure only past it.
func TestOSRecordJudge_HoldsAnAnswerThroughAnOutage(t *testing.T) {
	recs := &fakeOSRecords{answer: prApproved}
	j := newOSRecordJudge(recs, discardLogger())
	now := time.Unix(1_800_000_000, 0)
	j.now = func() time.Time { return now }
	key := [32]byte{7}
	read := func() registry.Verdict {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, ok := j.held(key, false); ok {
			j.held(key, true) // due: start a read, and wait for it below
		}
		j.wait(ctx, key)
		j.mu.Lock()
		e := j.m[key]
		running := e.running
		done := e.done
		j.mu.Unlock()
		if running {
			<-done
		}
		v, _ := j.held(key, false)
		return v
	}
	if v := read(); v.Outcome != registry.Approved {
		t.Fatalf("first read = %v", v.Outcome)
	}
	recs.mu.Lock()
	recs.answer = prUnreadable
	recs.mu.Unlock()
	for _, after := range []time.Duration{2 * time.Hour, osRecordGrace - time.Minute} {
		now = time.Unix(1_800_000_000, 0).Add(after)
		if v := read(); v.Outcome != registry.Approved {
			t.Fatalf("%v after the last read, with the registry unreadable: %v, want the held approval", after, v.Outcome)
		}
	}
	now = time.Unix(1_800_000_000, 0).Add(osRecordGrace + time.Minute)
	if v := read(); v.Outcome != registry.Unknown {
		t.Fatalf("past the grace: %v, want the failure reported", v.Outcome)
	}
}

package route

import (
	"log/slog"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/client/evidence"
)

// A provider whose event log makes the reader panic — no input is known to, so the panic
// is injected — is served, and reported as not checked. The reader runs inside the quote
// singleflight, which re-panics on its caller's goroutine: without the boundary this test
// does not fail, it takes the test binary down, as it would the gateway.
func TestReaders_APanicIsACheckThatDidNotRun(t *testing.T) {
	saved := readRuntimeState
	t.Cleanup(func() { readRuntimeState = saved })
	readRuntimeState = func([]byte, [evidence.RTMRLen]byte) (evidence.RuntimeState, error) {
		var m map[string]int
		m["x"]++ // assignment to entry in nil map
		return evidence.RuntimeState{}, nil
	}

	logs := &logCounter{n: map[string]int{}}
	r, _ := rtRouterAt(t, prTestnetProvider, rtVector(t, "testnet-rehearsal-v0.5.4", nil), fleetStub(),
		func(r *Router) { r.logger = slog.New(logs) })
	for i := 0; i < 2; i++ {
		if err := rtServe(r); err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
	}
	id, ok := r.ProviderIdentity(prTestnetProvider)
	if !ok {
		t.Fatal("no record")
	}
	if id.RuntimeRelease != VerdictUnavailable {
		t.Fatalf("runtime_release %q, want unavailable", id.RuntimeRelease)
	}
	if got := logs.count("a reader of provider input panicked"); got != 1 {
		t.Fatalf("%d reader panics logged for one verification, want 1", got)
	}
}

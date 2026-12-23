//go:build registryrecord

package registry

import (
	"encoding/json"
	"net/http"
	"os"
	"testing"
)

// TestRecord runs every case against the live anvil that testdata/record.sh set up,
// checks it, and writes the traffic to testdata/rpc.json.
func TestRecord(t *testing.T) {
	url := os.Getenv("REGISTRY_RECORD_RPC")
	if url == "" {
		t.Skip("REGISTRY_RECORD_RPC not set; run testdata/record.sh")
	}
	s := loadScenario(t)
	rec := &recorder{tape: map[string]json.RawMessage{}}
	hc := &http.Client{Transport: rec}
	for _, c := range checkCases {
		c.assert(t, s, c.run(s, url, hc))
	}
	if t.Failed() {
		return
	}
	if err := rec.write("testdata/rpc.json"); err != nil {
		t.Fatal(err)
	}
}

// Only "absent" is a record to propose; a rejected record that exists says why.
func TestVerdictState(t *testing.T) {
	fin := Block{Number: 100}
	rec := func(r Record) *Record { return &r }
	for _, tc := range []struct {
		v    Verdict
		want string
	}{
		{Verdict{Outcome: Approved, Record: rec(Record{Eff: 10})}, "approved"},
		{Verdict{Outcome: NotCovered}, "not_covered"},
		{Verdict{Outcome: Unknown, Record: rec(Record{})}, "unknown"},
		{Verdict{Outcome: Rejected, Finalized: fin}, "absent"},
		{Verdict{Outcome: Rejected, Finalized: fin, Record: rec(Record{Eff: 101})}, "pending"},
		{Verdict{Outcome: Rejected, Finalized: fin, Record: rec(Record{Eff: 10, Rev: 50})}, "revoked"},
		{Verdict{Outcome: Rejected, Finalized: fin, Record: rec(Record{Eff: 10, Rev: 50, CompromisedFrom: 20})}, "compromised"},
		{Verdict{Outcome: Rejected, Finalized: fin, Record: rec(Record{Eff: 10, Ret: 50})}, "retired"},
		// Compromise and revocation outrank "not in force yet", as in Check.
		{Verdict{Outcome: Rejected, Finalized: fin, Record: rec(Record{Eff: 101, Rev: 90})}, "revoked"},
	} {
		if got := tc.v.State(); got != tc.want {
			t.Errorf("State() of %+v = %q, want %q", tc.v, got, tc.want)
		}
	}
}

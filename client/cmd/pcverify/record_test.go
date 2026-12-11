package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/registry"
)

func TestRecord(t *testing.T) {
	dir := t.TempDir()
	// Byte for byte: no trailing newline, keys in the platform's order. The digest
	// must be of exactly these bytes, not of a re-encoding.
	compose := []byte(`{"name":"","allowed_envs":["B","A"],"runner":"docker-compose"}`)
	file := filepath.Join(dir, "app-compose.json")
	if err := os.WriteFile(file, compose, 0o644); err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(compose)
	notJSON := filepath.Join(dir, "docker-compose.yml")
	if err := os.WriteFile(notJSON, []byte("services: {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name    string
		args    []string
		outcome registry.Outcome
		err     error
		rc      int
		has     string
	}{
		{"approved", []string{"-environment", "staging", "-json", file}, registry.Approved, nil, 0, `"outcome": "approved"`},
		{"rejected", []string{"-environment", "staging", "-json", file}, registry.Rejected, nil, 1, `"state": "absent"`},
		{"unreadable chain", []string{"-environment", "staging", file}, registry.Unknown, nil, 3, "outcome:   unknown (unknown)"},
		{"not deployed", []string{"-environment", "mainnet", "-json", file}, registry.NotCovered, nil, 3, `"outcome": "not_covered"`},
		{"unknown environment", []string{"-environment", "nowhere", file}, "", os.ErrNotExist, 2, "pcverify record:"},
		{"no environment", []string{file}, "", nil, 2, "-environment and one app-compose file are required"},
		{"two files", []string{"-environment", "staging", file, file}, "", nil, 2, "-environment and one app-compose file are required"},
		{"not app-compose", []string{"-environment", "staging", notJSON}, "", nil, 2, "is not an app-compose.json"},
		{"other kind", []string{"-environment", "staging", "-kind", "os-image", file}, "", nil, 2, "only gateway"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var asked *[32]byte
			old := recordCheck
			recordCheck = func(_ context.Context, env, _ string, d [32]byte, _ time.Time) (registry.Verdict, error) {
				asked = &d
				if tc.err != nil {
					return registry.Verdict{}, tc.err
				}
				return registry.Verdict{Env: env, Outcome: tc.outcome, Detail: "because"}, nil
			}
			defer func() { recordCheck = old }()

			var out bytes.Buffer
			rc := runRecord(context.Background(), &out, tc.args)
			if rc != tc.rc {
				t.Fatalf("rc = %d, want %d\n%s", rc, tc.rc, out.String())
			}
			if !strings.Contains(out.String(), tc.has) {
				t.Fatalf("output lacks %q:\n%s", tc.has, out.String())
			}
			if tc.outcome != "" && (asked == nil || *asked != want) {
				t.Fatalf("looked up %v, want the SHA-256 of the file's bytes %x", asked, want)
			}
			if rc < 2 && strings.Contains(strings.Join(tc.args, " "), "-json") {
				var doc recordAnswer
				if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
					t.Fatalf("-json output is not one document: %v\n%s", err, out.String())
				}
				if doc.Digest != hex.EncodeToString(want[:]) {
					t.Fatalf("digest %s, want %x", doc.Digest, want)
				}
			}
		})
	}
}

// Only "absent" is a record to propose; a rejected record that exists says why.
func TestRecordState(t *testing.T) {
	fin := registry.Block{Number: 100}
	rec := func(r registry.Record) *registry.Record { return &r }
	for _, tc := range []struct {
		v    registry.Verdict
		want string
	}{
		{registry.Verdict{Outcome: registry.Approved, Record: rec(registry.Record{Eff: 10})}, "approved"},
		{registry.Verdict{Outcome: registry.NotCovered}, "not_covered"},
		{registry.Verdict{Outcome: registry.Unknown, Record: rec(registry.Record{})}, "unknown"},
		{registry.Verdict{Outcome: registry.Rejected, Finalized: fin}, "absent"},
		{registry.Verdict{Outcome: registry.Rejected, Finalized: fin, Record: rec(registry.Record{Eff: 101})}, "pending"},
		{registry.Verdict{Outcome: registry.Rejected, Finalized: fin, Record: rec(registry.Record{Eff: 10, Rev: 50})}, "revoked"},
		{registry.Verdict{Outcome: registry.Rejected, Finalized: fin, Record: rec(registry.Record{Eff: 10, Rev: 50, CompromisedFrom: 20})}, "compromised"},
		{registry.Verdict{Outcome: registry.Rejected, Finalized: fin, Record: rec(registry.Record{Eff: 10, Ret: 50})}, "retired"},
		// Compromise and revocation outrank "not in force yet", as in Check.
		{registry.Verdict{Outcome: registry.Rejected, Finalized: fin, Record: rec(registry.Record{Eff: 101, Rev: 90})}, "revoked"},
	} {
		if got := recordState(tc.v); got != tc.want {
			t.Errorf("recordState(%+v) = %q, want %q", tc.v, got, tc.want)
		}
	}
}

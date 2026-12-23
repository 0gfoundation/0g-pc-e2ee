package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/client/certcheck"
	"github.com/0gfoundation/0g-pc-e2ee/client/evidence"
)

func TestCertArg(t *testing.T) {
	der := []byte("not really DER, but certArg only hashes it")
	sum := sha256.Sum256(der)
	want := hex.EncodeToString(sum[:])
	dir := t.TempDir()
	pemPath := filepath.Join(dir, "leaf.pem")
	if err := os.WriteFile(pemPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	derPath := filepath.Join(dir, "leaf.der")
	if err := os.WriteFile(derPath, der, 0o600); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct{ arg, want string }{
		{want, want},
		{strings.ToUpper(want), want},
		{pemPath, want},
		{derPath, want},
	} {
		if got, err := certArg(c.arg); err != nil || got != c.want {
			t.Errorf("certArg(%q) = %q, %v; want %q", c.arg, got, err, c.want)
		}
	}
	for _, bad := range []string{keyPath, filepath.Join(dir, "missing"), want[:63]} {
		if _, err := certArg(bad); err == nil {
			t.Errorf("certArg(%q) accepted", bad)
		}
	}
}

// A failure outranks an incomplete certificate, which outranks an attested one.
func TestWorse(t *testing.T) {
	for _, c := range []struct{ a, b, want int }{
		{0, 0, 0}, {0, 3, 3}, {3, 0, 3}, {3, 1, 1}, {1, 3, 1}, {1, 0, 1}, {0, 1, 1},
	} {
		if got := worse(c.a, c.b); got != c.want {
			t.Errorf("worse(%d, %d) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestWorstStatus(t *testing.T) {
	rep := func(s ...string) []certcheck.Report {
		var r []certcheck.Report
		for _, x := range s {
			r = append(r, certcheck.Report{Status: x})
		}
		return r
	}
	for _, tc := range []struct {
		in   []certcheck.Report
		want string
	}{
		{rep("attested", "attested"), "attested"},
		{rep("attested", "attestation_incomplete"), "attestation_incomplete"},
		{rep("attestation_incomplete", "no_record", "attestation_failed"), "no_record"},
		{rep("attestation_failed", "attestation_incomplete"), "attestation_failed"},
	} {
		if got := worstStatus(tc.in); got != tc.want {
			t.Errorf("%v: %s, want %s", tc.in, got, tc.want)
		}
	}
}

// With -json, stdout is the document or nothing: a caller mistake goes to stderr.
func TestCertJSONKeepsStdoutClean(t *testing.T) {
	var stderr bytes.Buffer
	old := certStderr
	certStderr = &stderr
	t.Cleanup(func() { certStderr = old })
	var stdout bytes.Buffer
	code := runCert(context.Background(), &stdout, []string{"-json", "-domain", "router-api.0g.ai", "-archive", t.TempDir(), "-all"})
	if code != 2 {
		t.Fatalf("exit %d, want 2", code)
	}
	if stdout.Len() != 0 {
		t.Errorf("stdout carries %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "is not a directory") {
		t.Errorf("stderr %q", stderr.String())
	}
}

// A revoked certificate fails the run; an attested one whose revocation could not be
// decided makes it incomplete; an expired one, which no CRL covers, does not.
func TestCertCode(t *testing.T) {
	rc := func(s evidence.RevocationState) *evidence.RevocationCheck { return &evidence.RevocationCheck{State: s} }
	for _, tc := range []struct {
		res  evidence.CertResult
		want int
	}{
		{evidence.CertResult{Status: evidence.Attested}, 0},
		{evidence.CertResult{Status: evidence.Attested, Revocation: rc(evidence.RevocationClear)}, 0},
		{evidence.CertResult{Status: evidence.Attested, Revocation: rc(evidence.RevocationExpired)}, 0},
		{evidence.CertResult{Status: evidence.Attested, Revocation: rc(evidence.RevocationUnknown)}, 3},
		{evidence.CertResult{Status: evidence.Revoked, Revocation: rc(evidence.RevocationRevoked)}, 1},
		{evidence.CertResult{Status: evidence.AttestationFailed, Revocation: rc(evidence.RevocationUnknown)}, 1},
		{evidence.CertResult{Status: evidence.AttestationIncomplete, Revocation: rc(evidence.RevocationClear)}, 3},
	} {
		if got := certCode(tc.res); got != tc.want {
			t.Errorf("%s with %+v: %d, want %d", tc.res.Status, tc.res.Revocation, got, tc.want)
		}
	}
	if got := worstStatus([]certcheck.Report{{Status: "attestation_incomplete"}, {Status: "revoked"}}); got != "revoked" {
		t.Errorf("worst of incomplete and revoked: %s", got)
	}
}

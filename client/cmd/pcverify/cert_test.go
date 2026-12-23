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
		{rep("attestation_incomplete", "revoked", "attested"), "revoked"},
		{rep("revoked", "attestation_failed"), "attestation_failed"},
		{rep("attestation_failed", "revoked"), "attestation_failed"},
		{rep("revoked", "no_record"), "no_record"},
		{[]certcheck.Report{{Status: "revoked"}, {Status: "attestation_incomplete",
			Revocation: &certcheck.RevocationReport{State: "revoked"}}}, "attestation_failed"},
	} {
		if got := worstStatus(tc.in); got != tc.want {
			t.Errorf("%v: %s, want %s", tc.in, got, tc.want)
		}
	}
}

// The document's status and the exit code are read by different consumers and must not
// disagree, whatever pair of certificates a run holds.
func TestWorstStatusAgreesWithExitCode(t *testing.T) {
	var all []evidence.CertResult
	for _, s := range []evidence.Status{evidence.Attested, evidence.AttestationIncomplete,
		evidence.AttestationFailed, evidence.NoRecord, evidence.Revoked} {
		all = append(all, evidence.CertResult{Status: s})
		for _, r := range []evidence.RevocationState{evidence.RevocationClear, evidence.RevocationExpired,
			evidence.RevocationUnknown, evidence.RevocationSkipped, evidence.RevocationRevoked} {
			if s == evidence.Attested && (r.Undecided() || r == evidence.RevocationRevoked) {
				continue // VerifyArchivedCert does not leave such a certificate attested
			}
			all = append(all, evidence.CertResult{Status: s, Revocation: &evidence.RevocationCheck{State: r}})
		}
	}
	for _, a := range all {
		for _, b := range all {
			code := worse(certCode(a), certCode(b))
			status := worstStatus([]certcheck.Report{certcheck.NewReport(a), certcheck.NewReport(b)})
			if got := statusCode(evidence.Status(status)); got != code {
				t.Errorf("%s %+v beside %s %+v: status %s means exit %d, the run exits %d",
					a.Status, a.Revocation, b.Status, b.Revocation, status, got, code)
			}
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

// The exit code follows the status, except that a revoked certificate always fails.
func TestStatusCode(t *testing.T) {
	for s, want := range map[evidence.Status]int{
		evidence.Attested: 0, evidence.AttestationIncomplete: 3,
		evidence.Revoked: 1, evidence.AttestationFailed: 1, evidence.NoRecord: 1,
	} {
		if got := statusCode(s); got != want {
			t.Errorf("%s: %d, want %d", s, got, want)
		}
	}
	revoked := &evidence.RevocationCheck{State: evidence.RevocationRevoked}
	for _, s := range []evidence.Status{evidence.Revoked, evidence.AttestationFailed, evidence.AttestationIncomplete} {
		if got := certCode(evidence.CertResult{Status: s, Revocation: revoked}); got != 1 {
			t.Errorf("%s and revoked: %d, want 1", s, got)
		}
	}
	if got := certCode(evidence.CertResult{Status: evidence.AttestationIncomplete, Revocation: &evidence.RevocationCheck{State: evidence.RevocationUnknown}}); got != 3 {
		t.Errorf("incomplete with revocation unknown: %d, want 3", got)
	}
}

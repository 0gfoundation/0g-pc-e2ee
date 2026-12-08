package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

func TestRegistryConfigDefaults(t *testing.T) {
	for _, c := range []struct {
		domain, want string
	}{
		{"router-api.0g.ai", `chain 16661`},
		{"router-api-staging.0g.ai", `chain 16602`},
	} {
		var out strings.Builder
		var cfg evidence.ArchiveConfig
		if err := registryConfig(&out, &cfg, c.domain, 0, "", "", time.Second); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), c.want) || cfg.Registry == nil {
			t.Errorf("%s: %q, want %s", c.domain, out.String(), c.want)
		}
	}
	var cfg evidence.ArchiveConfig
	if err := registryConfig(io.Discard, &cfg, "x", 31337, "", "", time.Second); err == nil {
		t.Error("an unknown chain with no -rpc-url was accepted")
	}
}

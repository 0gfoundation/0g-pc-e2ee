package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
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

func TestRegistryConfigEnvironment(t *testing.T) {
	for _, c := range []struct {
		domain, env, want, err string
	}{
		{"router-api.0g.ai", "", "mainnet", ""},
		{"router-api-staging.0g.ai", "", "staging", ""},
		{"router-api-staging.0g.ai", "staging", "staging", ""},
		{"gateway.example", "staging", "staging", ""},
		{"gateway.example", "", "", "pass -environment"},
		{"router-api.0g.ai", "staging", "", "belongs to the mainnet registry"},
		{"router-api-staging.0g.ai", "mainnet", "", "belongs to the staging registry"},
		{"gateway.example", "mainnet", "", "only router-api.0g.ai"},
		{"gateway.example", "devnet", "", "names no environment"},
		{"gateway.example", "testnet", "", "names no environment"},
	} {
		var out strings.Builder
		var cfg evidence.ArchiveConfig
		err := registryConfig(&out, &cfg, c.domain, c.env, "", time.Second)
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%s -environment %q: err %v, want %q", c.domain, c.env, err, c.err)
			}
			continue
		}
		// "<env>:" when the environment has no deployment, "<env>, chain …" when it does.
		head := "registry           " + c.want
		if err != nil || cfg.Registry == nil || !(strings.HasPrefix(out.String(), head+":") || strings.HasPrefix(out.String(), head+",")) {
			t.Errorf("%s -environment %q: %q, %v; want %s", c.domain, c.env, out.String(), err, c.want)
		}
	}
}

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/evidence"
	"github.com/0gfoundation/0g-pc-e2ee/client/registry"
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
		err := registryConfig(context.Background(), &out, &cfg, c.domain, c.env, "")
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

// Registry reads share the run's deadline (-timeout is overall), and a node that does
// not answer is waited on once, not once per record.
func TestRegistryReadsShareTheRunDeadline(t *testing.T) {
	var mu sync.Mutex
	requests := 0
	stop := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests++
		mu.Unlock()
		_, _ = io.Copy(io.Discard, r.Body) // lets the server notice the client hang up
		select {                           // never answers
		case <-r.Context().Done():
		case <-stop:
		}
	}))
	defer srv.Close()
	defer close(stop)

	const deadline = 300 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), deadline)
	defer cancel()
	var out strings.Builder
	var cfg evidence.ArchiveConfig
	if err := registryConfig(ctx, &out, &cfg, "router-api-staging.0g.ai", "", srv.URL); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	issued := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 6; i++ { // three certificates' V6 and V7
		if v := cfg.Registry(uint8(i%2), [32]byte{1}, issued); v.Outcome != registry.Unknown {
			t.Fatalf("read %d: %s %q, want unknown", i, v.Outcome, v.Detail)
		}
	}
	if took := time.Since(start); took > deadline+2*time.Second {
		t.Errorf("six reads took %s with a %s deadline", took, deadline)
	}
	mu.Lock()
	defer mu.Unlock()
	if requests != 1 {
		t.Errorf("%d requests to a node that never answers, want 1", requests)
	}
}

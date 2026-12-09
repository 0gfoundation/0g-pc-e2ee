package certcheck

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/registry"
)

func TestConfigEnvironment(t *testing.T) {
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
		cfg, err := Config(context.Background(), Options{Domain: c.domain, Environment: c.env, Timeout: time.Second, Log: &out})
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
	cfg, err := Config(ctx, Options{Domain: "router-api-staging.0g.ai", RPCURL: srv.URL, Timeout: time.Minute})
	if err != nil {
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

// The release list is read when the stand-in first needs it, once per run, and not at
// all before: a run the registry decides makes no GitHub request (in a browser, the
// unauthenticated API allows 60 an hour, and the list costs one per release).
func TestReleasesReadOnceWhenNeeded(t *testing.T) {
	var mu sync.Mutex
	listings := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if strings.HasSuffix(r.URL.Path, "/releases") {
			listings++
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode([]any{})
	}))
	defer srv.Close()

	var log strings.Builder
	cfg, err := Config(context.Background(), Options{Domain: "router-api.0g.ai", ReleaseAPI: srv.URL, Timeout: 10 * time.Second, Log: &log})
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	before := listings
	mu.Unlock()
	if before != 0 || cfg.Releases != nil || cfg.LoadReleases == nil || len(cfg.OSImages) == 0 {
		t.Fatalf("after Config: %d listings, releases %v, loader set %v, %d OS images; want 0, nil, true, some",
			before, cfg.Releases, cfg.LoadReleases != nil, len(cfg.OSImages))
	}
	for i := 0; i < 3; i++ {
		_, _ = cfg.LoadReleases()
	}
	mu.Lock()
	defer mu.Unlock()
	if listings != 1 {
		t.Errorf("%d listings for three loads, want 1", listings)
	}
	if strings.Count(log.String(), "releases ") != 1 {
		t.Errorf("log %q: want one releases line", log.String())
	}
}

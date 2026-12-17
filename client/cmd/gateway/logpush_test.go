package main

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/client/dstack"
)

func TestStartLogPushNeedsBoth(t *testing.T) {
	var ref atomic.Pointer[identityCache]
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	p, err := startLogPush("", "", dstack.Info{}, &ref, logger)
	if p != nil || err != nil {
		t.Fatalf("neither set: got (%v, %v), want (nil, nil)", p, err)
	}
	const token = "s3cret-token-value"
	for _, tc := range []struct{ url, token string }{
		{"https://logs.example/v1/logs", ""},
		{"", token},
	} {
		p, err := startLogPush(tc.url, tc.token, dstack.Info{}, &ref, logger)
		if err == nil {
			stopLogPush(p)
			t.Errorf("url=%q token set=%v: started, want a refusal", tc.url, tc.token != "")
			continue
		}
		if strings.Contains(err.Error(), token) {
			t.Errorf("error %q carries the token", err)
		}
	}
}

// The batch names its CVM from the identity it was started with, and picks up the
// release tag once the identity lookup matched one — after startup, which is when
// it settles in production.
func TestLogPushSourceCarriesIdentityAndRelease(t *testing.T) {
	var (
		mu      sync.Mutex
		sources []map[string]string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Source  map[string]string `json:"source"`
			Entries []json.RawMessage `json:"entries"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode: %v", err)
		}
		mu.Lock()
		sources = append(sources, body.Source)
		mu.Unlock()
		_, _ = io.WriteString(w, `{"accepted":1,"dropped":0}`)
	}))
	defer srv.Close()

	var ref atomic.Pointer[identityCache]
	info := dstack.Info{AppID: "app-blue", InstanceID: "inst-1"} // AppName empty, as on Phala
	base := slog.New(slog.NewTextHandler(io.Discard, nil))
	p, err := startLogPush(srv.URL+"/v1/logs", "tok", info, &ref, base)
	if err != nil || p == nil {
		t.Fatalf("startLogPush: (%v, %v)", p, err)
	}

	c := &identityCache{}
	c.store(buildResult{doc: identityDoc{MatchedRelease: &releaseRef{Tag: "release-2026.12.17.1"}}})
	ref.Store(c)

	slog.New(p.Handler(base.Handler())).Info("hello")
	stopLogPush(p)

	mu.Lock()
	defer mu.Unlock()
	if len(sources) != 1 {
		t.Fatalf("got %d batches, want 1", len(sources))
	}
	want := map[string]string{"app_id": "app-blue", "instance_id": "inst-1", "release": "release-2026.12.17.1"}
	got := sources[0]
	if len(got) != len(want) {
		t.Errorf("source = %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("source[%s] = %q, want %q (source %v)", k, got[k], v, got)
		}
	}
}

func TestIdentityReleaseSurvivesFailedLookup(t *testing.T) {
	c := &identityCache{}
	if r := c.Release(); r != "" {
		t.Fatalf("empty cache: Release() = %q", r)
	}
	c.store(buildResult{doc: identityDoc{MatchedRelease: &releaseRef{Tag: "release-a"}}})
	c.store(buildResult{doc: identityDoc{}, pending: []string{"releases: lookup failed"}})
	if r := c.Release(); r != "release-a" {
		t.Errorf("after a failed later lookup: Release() = %q, want release-a", r)
	}
}

// The receiver's URL is a deployment secret: neither a refusal to start nor the
// startup line may name it.
func TestStartLogPushNamesNoReceiver(t *testing.T) {
	const host = "gwlog-secret.example"
	var ref atomic.Pointer[identityCache]
	var out strings.Builder
	logger := slog.New(slog.NewTextHandler(&out, nil))

	if p, err := startLogPush("http://"+host+"/v1/logs", "tok", dstack.Info{}, &ref, logger); err == nil {
		stopLogPush(p)
		t.Fatal("plain http to a remote host was accepted")
	} else if strings.Contains(err.Error(), host) {
		t.Errorf("refusal names the receiver: %v", err)
	}

	p, err := startLogPush("https://"+host+"/v1/logs", "tok", dstack.Info{}, &ref, logger)
	if err != nil {
		t.Fatal(err)
	}
	stopLogPush(p)
	if !strings.Contains(out.String(), "log push enabled") {
		t.Errorf("no startup line:\n%s", out.String())
	}
	if strings.Contains(out.String(), host) {
		t.Errorf("startup line names the receiver:\n%s", out.String())
	}
}

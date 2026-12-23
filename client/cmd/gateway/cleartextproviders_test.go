package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/client/route"
)

const (
	cpRefused = "0x00000000000000000000000000000000000000aa"
	cpServed  = "0x00000000000000000000000000000000000000BB"
	cpCallers = "0x00000000000000000000000000000000000000cc"
)

// fakeProviders refuses blocked and records what was served.
type fakeProviders struct {
	blocked []string

	mu     sync.Mutex
	served []string
}

func (f *fakeProviders) Blocked() []string { return f.blocked }
func (f *fakeProviders) Served(a string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.served = append(f.served, a)
}

// Every request that leaves unsealed and can reach a provider names the refused ones to
// the router, beside what the caller excluded, and the provider that answered is counted.
// A read does neither.
func TestCleartextRequestsNameRefusedProviders(t *testing.T) {
	var mu sync.Mutex
	var got []string
	router := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = append(got, r.Method+" "+r.URL.Path+" "+strings.Join(r.Header.Values(route.ProviderBlockHeader), ","))
		mu.Unlock()
		w.Header().Set("X-Provider", cpServed)
		_, _ = io.WriteString(w, `{"object":"list","data":[]}`)
	}))
	t.Cleanup(router.Close)

	for _, tc := range []struct {
		name, method, path, body, caller string
		blocked                          []string
		want                             string
		served                           bool
	}{
		{"model not sealed", "POST", "/v1/chat/completions", `{"model":"qwen","messages":[]}`, "",
			[]string{cpRefused}, cpRefused, true},
		{"the caller's own list is kept", "POST", "/v1/chat/completions", `{"model":"qwen","messages":[]}`, cpCallers,
			[]string{cpRefused}, cpRefused + "," + cpCallers, true},
		{"surface nothing seals", "POST", "/v1/responses", `{"model":"qwen"}`, "", []string{cpRefused}, cpRefused, true},
		{"none refused, or not enforced", "POST", "/v1/chat/completions", `{"model":"qwen","messages":[]}`, "", nil, "", true},
		{"a read", "GET", "/v1/providers", "", "", []string{cpRefused}, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mu.Lock()
			got = nil
			mu.Unlock()
			p := &fakeProviders{blocked: tc.blocked}
			gw := catalogGateway(t, router, entryPolicy{sealModels: mustSealModels(t, sealedModel), providers: p})
			req, _ := http.NewRequest(tc.method, gw.URL+tc.path, strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer sk-user-key")
			if tc.caller != "" {
				req.Header.Set(route.ProviderBlockHeader, tc.caller)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			mu.Lock()
			defer mu.Unlock()
			if want := []string{tc.method + " " + tc.path + " " + tc.want}; !slices.Equal(got, want) {
				t.Errorf("router got %q, want %q", got, want)
			}
			if served := slices.Equal(p.served, []string{cpServed}); served != tc.served {
				t.Errorf("counted %v, want counted=%v", p.served, tc.served)
			}
		})
	}
}

// "0g/auto" must not choose a model whose only providers are refused, so the preview
// that chooses names them too; and the request itself names them once.
func TestAutoPreviewNamesRefusedProviders(t *testing.T) {
	f := &fakeAutoRouter{task: "software.debugging", chosen: "deepseek-v4-pro"}
	inner := f.server(t)
	var mu sync.Mutex
	seen := map[string][]string{}
	router := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.URL.Path] = append(seen[r.URL.Path], strings.Join(r.Header.Values(route.ProviderBlockHeader), ","))
		mu.Unlock()
		inner.Config.Handler.ServeHTTP(w, r)
	}))
	t.Cleanup(router.Close)
	gw := catalogGateway(t, router, entryPolicy{sealModels: mustSealModels(t, sealedModel),
		providers: &fakeProviders{blocked: []string{cpRefused}}})
	for _, caller := range []string{"", cpCallers} {
		headers, want := map[string]string{}, cpRefused
		if caller != "" {
			headers[route.ProviderBlockHeader], want = caller, cpRefused+","+caller
		}
		mu.Lock()
		clear(seen)
		mu.Unlock()
		if resp, body := postAuto(t, gw.URL, autoBody, headers); resp.StatusCode != http.StatusOK {
			t.Fatalf("status %d: %s", resp.StatusCode, body)
		}
		mu.Lock()
		for _, path := range []string{"/v1/routing/preview", "/v1/chat/completions"} {
			if len(seen[path]) == 0 {
				t.Errorf("caller %q: %s was not called", caller, path)
			}
			for _, got := range seen[path] {
				if got != want {
					t.Errorf("caller %q: %s got %q, want %q", caller, path, got, want)
				}
			}
		}
		mu.Unlock()
	}
}

// The same for a caller that sent no routing header at all.
func TestAutoPreviewNamesRefusedProvidersWithoutCallerHeaders(t *testing.T) {
	previewed := make(chan string, 1)
	router := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/routing/preview" {
			select {
			case previewed <- strings.Join(r.Header.Values(route.ProviderBlockHeader), ","):
			default:
			}
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(router.Close)
	gw := catalogGateway(t, router, entryPolicy{sealModels: mustSealModels(t, sealedModel),
		providers: &fakeProviders{blocked: []string{cpRefused}}})
	req, _ := http.NewRequest(http.MethodPost, gw.URL+"/v1/chat/completions", strings.NewReader(autoBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer sk-user-key")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	select {
	case got := <-previewed:
		if got != cpRefused {
			t.Errorf("preview got %q, want %q", got, cpRefused)
		}
	default:
		t.Fatal("no preview was sent")
	}
}

// The router takes at most 100 entries, so what the caller lists already is not repeated;
// every entry that says something ours does not is kept as sent.
func TestBlockProvidersMergesTheCallersList(t *testing.T) {
	upper := "0x00000000000000000000000000000000000000AA"
	for _, tc := range []struct {
		name   string
		caller []string
		want   string
	}{
		{"none", nil, cpRefused},
		{"the same provider, another spelling", []string{upper}, cpRefused},
		{"one upstream behind it", []string{cpRefused + "/zhipu"}, cpRefused},
		{"others, over two headers", []string{cpCallers + ", " + upper, "*/zhipu,"}, cpRefused + "," + cpCallers + ",*/zhipu"},
		{"malformed is the router's to refuse", []string{cpRefused + "/", "nonsense"}, cpRefused + "," + cpRefused + "/,nonsense"},
	} {
		h := http.Header{}
		for _, v := range tc.caller {
			h.Add(route.ProviderBlockHeader, v)
		}
		blockProviders(h, &fakeProviders{blocked: []string{cpRefused}})
		if got := strings.Join(h.Values(route.ProviderBlockHeader), ","); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// A WebSocket session starts with a GET and runs on a provider.
func TestUpgradeNamesRefusedProviders(t *testing.T) {
	blocked := make(chan string, 1)
	router := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		blocked <- r.Header.Get(route.ProviderBlockHeader)
		c, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nX-Provider: " + cpServed + "\r\n\r\n")
		_ = rw.Flush()
	}))
	t.Cleanup(router.Close)
	p := &fakeProviders{blocked: []string{cpRefused}}
	gw := catalogGateway(t, router, entryPolicy{sealModels: mustSealModels(t, sealedModel), providers: p})
	req, _ := http.NewRequest(http.MethodGet, gw.URL+"/v1/realtime?model=m", nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status %d, want 101", resp.StatusCode)
	}
	if got := <-blocked; got != cpRefused {
		t.Errorf("router got %q, want %q", got, cpRefused)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !slices.Equal(p.served, []string{cpServed}) {
		t.Errorf("counted %v, want the session's provider", p.served)
	}
}

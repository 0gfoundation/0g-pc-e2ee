package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/client/openaiproxy"
)

// The browser allowlist these tests drive newHandler with, kept independent of the
// shipped default so a change to that list cannot quietly change what is asserted.
var corsTestOrigins = openaiproxy.ParseOrigins("https://app.example.com,https://*.wild.example.com")

// TestGatewayPreflightAnsweredLocally pins the middleware ORDER, which is the
// whole reason CORS wraps the mux rather than a route. A preflight carries no
// credential and no body, so:
//   - if it reached the sealed route's credential gate it would 401, and the
//     browser would report a CORS failure with no way to see why;
//   - if it fell through the catch-all it would be answered by the ROUTER's
//     allowlist instead of this gateway's.
//
// The router URL here is a spy: any request that reaches it is a failure.
func TestGatewayPreflightAnsweredLocally(t *testing.T) {
	var routerHits int
	router := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		routerHits++
		w.WriteHeader(http.StatusOK)
	}))
	defer router.Close()

	gw := httptest.NewServer(newHandler(sealedClients(routeClient(), nil), mustURL(t, router.URL), corsTestOrigins, "", "", noInFlightCap, nil, nil, nil, discardLogger()))
	defer gw.Close()

	// One preflight per path class: the sealed route (behind the credential gate)
	// and a catch-all path (proxied to the router on the real request).
	for _, path := range []string{"/v1/chat/completions", "/v1/models"} {
		req, err := http.NewRequest(http.MethodOptions, gw.URL+path, nil)
		if err != nil {
			t.Fatalf("build preflight: %v", err)
		}
		req.Header.Set("Origin", "https://app.example.com")
		req.Header.Set("Access-Control-Request-Method", "POST")
		req.Header.Set("Access-Control-Request-Headers", "authorization,content-type")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("preflight %s: %v", path, err)
		}
		resp.Body.Close()

		if resp.StatusCode != http.StatusNoContent {
			t.Errorf("preflight %s: got %d, want 204 (401 = the credential gate ran first)", path, resp.StatusCode)
		}
		if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "https://app.example.com" {
			t.Errorf("preflight %s: Allow-Origin = %q, want the origin echoed", path, got)
		}
	}
	if routerHits != 0 {
		t.Errorf("router saw %d preflight(s); the gateway must answer them from its own allowlist", routerHits)
	}
}

// TestGatewayCatchAllStripsUpstreamCORS covers the duplicate-header trap: the
// router runs its own CORS middleware, and the catch-all copies upstream headers
// verbatim, so without the strip in newRouterProxy a browser would receive two
// Access-Control-Allow-Origin values — which browsers reject outright — or the
// router's verdict where the two allowlists disagree.
func TestGatewayCatchAllStripsUpstreamCORS(t *testing.T) {
	router := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// What the router's own gin-cors middleware would emit.
		w.Header().Set("Access-Control-Allow-Origin", "https://router-allowlist.example")
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		w.Header().Set("Access-Control-Expose-Headers", "X-Router-Only")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"object":"list"}`))
	}))
	defer router.Close()

	gw := httptest.NewServer(newHandler(sealedClients(routeClient(), nil), mustURL(t, router.URL), corsTestOrigins, "", "", noInFlightCap, nil, nil, nil, discardLogger()))
	defer gw.Close()

	req, err := http.NewRequest(http.MethodGet, gw.URL+"/v1/models", nil)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Header.Set("Origin", "https://sub.wild.example.com")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("get /v1/models: %v", err)
	}
	defer resp.Body.Close()

	got := resp.Header.Values("Access-Control-Allow-Origin")
	if len(got) != 1 {
		t.Fatalf("Allow-Origin values = %v, want exactly one (a browser rejects multiple)", got)
	}
	if got[0] != "https://sub.wild.example.com" {
		t.Errorf("Allow-Origin = %q, want the gateway's own verdict, not the router's", got[0])
	}
	// Allow-Credentials is the gateway's OWN answer now (a named allowlist means
	// ambient credentials are on), so "unset" is no longer the assertion — but
	// "exactly one value" still is, and it is the one that matters. The upstream
	// sends this header too, and ReverseProxy copies upstream headers with Add, so
	// a missed strip appends rather than overwrites and the browser sees
	// "true, true" — which it rejects exactly as it rejects two Allow-Origins.
	// Same defect as the Allow-Origin case above, and invisible to a Get().
	creds := resp.Header.Values("Access-Control-Allow-Credentials")
	if len(creds) != 1 || creds[0] != "true" {
		t.Errorf("Allow-Credentials values = %v, want exactly [\"true\"] — the gateway's own, with "+
			"the upstream's stripped rather than appended", creds)
	}
	if v := resp.Header.Get("Access-Control-Expose-Headers"); v == "X-Router-Only" {
		t.Error("the router's Expose-Headers survived; the gateway's own list must govern")
	}
}

// A request the gateway forwards in cleartext comes back with the router's
// parameter notices on it, and the gateway's own Expose-Headers names them, so
// fetch() in a browser can read which parameters were rewritten or dropped.
// Covers the inference route (the caller asked for encrypted_transit=off) and the
// catch-all.
func TestGatewayCleartextExposesRouterParamNotices(t *testing.T) {
	router := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Expose-Headers", "X-0G-Params-Rewritten") // the router's own; stripped
		w.Header().Set("X-0G-Params-Rewritten", "reasoning_effort")
		w.Header().Set("X-0G-Params-Dropped", "temperature")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"object":"chat.completion"}`))
	}))
	defer router.Close()

	gw := httptest.NewServer(newHandler(sealedClients(routeClient(), nil), mustURL(t, router.URL), corsTestOrigins, "", "", noInFlightCap, nil, nil, nil, discardLogger()))
	defer gw.Close()

	for _, path := range []string{"/v1/chat/completions", "/v1/responses"} {
		req, err := http.NewRequest(http.MethodPost, gw.URL+path, strings.NewReader(`{"model":"m","messages":[{"role":"user","content":"hi"}]}`))
		if err != nil {
			t.Fatalf("build request: %v", err)
		}
		req.Header.Set("Origin", "https://sub.wild.example.com")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer sk-test")
		req.Header.Set(openaiproxy.HeaderEncryptedTransit, "off")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("post %s: %v", path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: status %d, want the router's 200 relayed", path, resp.StatusCode)
		}
		if got := resp.Header.Get("X-0G-Params-Rewritten"); got != "reasoning_effort" {
			t.Errorf("%s: X-0G-Params-Rewritten = %q, want the router's value relayed", path, got)
		}
		if got := resp.Header.Get("X-0G-Params-Dropped"); got != "temperature" {
			t.Errorf("%s: X-0G-Params-Dropped = %q, want the router's value relayed", path, got)
		}
		expose := resp.Header.Values("Access-Control-Expose-Headers")
		if len(expose) != 1 {
			t.Fatalf("%s: Expose-Headers values = %v, want exactly the gateway's own", path, expose)
		}
		for _, name := range []string{"X-0G-Params-Rewritten", "X-0G-Params-Dropped"} {
			if !strings.Contains(expose[0], name) {
				t.Errorf("%s: Expose-Headers %q is missing %s", path, expose[0], name)
			}
		}
	}
}

// composePath is the deployed compose manifest, relative to this package. It sits
// outside the client module, which is fine for a test that only reads it.
const composePath = "../../../deploy/phala/docker-compose.yml"

// composeAllowedOrigins matches the fallback of the compose's
// ZG_GATEWAY_ALLOWED_ORIGINS entry — the value that applies when the encrypted
// environment supplies no override.
var composeAllowedOrigins = regexp.MustCompile(
	`ZG_GATEWAY_ALLOWED_ORIGINS=\$\{ZG_GATEWAY_ALLOWED_ORIGINS:-([^}]*)\}`)

// TestComposeAllowedOriginsAreASubsetOfTheDefault keeps the deployed allowlist from
// drifting WIDER than the shipped constant. The compose spells the allowlist out
// instead of inheriting it, because that block is measured into compose_hash and
// app_id should commit to which web origins may drive sealed inference through the
// enclave — and, since a named allowlist is also what admits the router's session
// cookie, to which origins may act as a logged-in visitor.
//
// It is a SUBSET check rather than equality, and the asymmetry is the point. An
// origin in the compose but not in the constant is drift in the dangerous direction:
// the deployed enclave would grant something the code never documents, silently.
// Narrower is a legitimate deployment choice and deploy/phala makes it — the
// constant's two localhost entries are a convenience for a local `go run`, and on a
// public deployment they would extend the session to whatever a developer serves on
// those ports.
//
// Deliberately compared against the shipped constant, not corsTestOrigins — this is
// the one test whose subject IS the default list.
func TestComposeAllowedOriginsAreASubsetOfTheDefault(t *testing.T) {
	compose, err := os.ReadFile(composePath)
	if err != nil {
		t.Fatalf("read %s: %v", composePath, err)
	}
	m := composeAllowedOrigins.FindSubmatch(compose)
	if m == nil {
		t.Fatalf("no ZG_GATEWAY_ALLOWED_ORIGINS=${...:-<default>} entry in %s; if the entry was "+
			"reshaped deliberately, update this test rather than dropping it", composePath)
	}
	known := make(map[string]bool)
	for _, o := range openaiproxy.ParseOrigins(openaiproxy.DefaultAllowedOriginsCSV) {
		known[o] = true
	}
	deployed := openaiproxy.ParseOrigins(string(m[1]))
	if len(deployed) == 0 {
		t.Fatalf("the compose allowlist is empty, which turns browser access off entirely; if that "+
			"is deliberate, say so here rather than leaving it to look like a typo (%q)", m[1])
	}
	for _, o := range deployed {
		if !known[o] {
			t.Errorf("compose allows origin %q, which is not in DefaultAllowedOriginsCSV (%q).\n"+
				"The deployed enclave would grant it ambient credentials with nothing in the code "+
				"to say so — add it to the constant if it is meant, or drop it from the compose",
				o, openaiproxy.DefaultAllowedOriginsCSV)
		}
	}
}

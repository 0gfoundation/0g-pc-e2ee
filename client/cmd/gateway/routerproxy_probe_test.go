package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/client/openaiproxy"
)

func TestGatewayRejectsSourceFileProbesBeforeRouter(t *testing.T) {
	for _, tc := range []struct {
		method string
		path   string
		block  bool
	}{
		{http.MethodGet, "/.git/HEAD", true},
		{http.MethodHead, "/backup/%2eGiT/config", true},
		{http.MethodGet, "/v1/.env", true},
		{http.MethodPost, "/.env", true},
		{http.MethodGet, "/v1/chat/completions/.env", true},
		{http.MethodGet, "/app/.ENV.local", true},
		{http.MethodGet, "/.git-credentials", true},
		{http.MethodGet, "/.github/workflows/check.yml", true},
		{http.MethodGet, "/.gitlab-ci.yml", true},
		// Credential files from the 2026-12-01 windows (Router #4732, #4736): the
		// gateway forwarded these to the Router, which answered each with a 404.
		{http.MethodGet, "/gcp-credentials.json", true},
		{http.MethodGet, "/application_default_credentials.json", true},
		{http.MethodGet, "/.config/gcloud/application_default_credentials.json", true},
		{http.MethodGet, "/.aws/config", true},
		{http.MethodGet, "/bedrock/credentials.json", true},
		{http.MethodGet, "/config/gcp.json", true},
		{http.MethodGet, "/service-account-key.json", true},
		{http.MethodGet, "/config/secrets.yml", true},
		{http.MethodGet, "/backup/.env.bak", true},
		{http.MethodGet, "/adminer.php", true},
		{http.MethodGet, "/config.php", true},
		{http.MethodGet, "/robots.txt", true},
		// A file this gateway or the Router publishes under its own name is one; the
		// names are the catalog allowlist's.
		{http.MethodGet, "/tkx-usage.json", false},
		{http.MethodGet, "/swagger/doc.json", false},
		// A name inside a dot-directory is a file even without an extension.
		{http.MethodGet, "/.config/gcloud/credentials", true},
		// A control byte decoded out of the escape is still a file name: fail closed,
		// or appending "%00" would walk straight past this guard.
		{http.MethodGet, "/.aws/credentials%00", true},
		{http.MethodGet, "/.s3cfg%0a", true},
		{http.MethodGet, "/gcp-credentials.json%00", true},
		{http.MethodGet, "/config.php%20", true},
		{http.MethodGet, "/config/secrets.yml;", true},
		{http.MethodGet, "/gcp-credentials.json.", true},
		// The /v1 exemption covers files there too; the Router answers them.
		{http.MethodGet, "/v1/gcp-credentials.json", false},
		{http.MethodGet, "/s3/boundary-check", false},
		{http.MethodGet, "/v1/models?filter=.env", false},
		{http.MethodGet, "/v1/models/vendor.git", false},
		{http.MethodGet, "/v1/account/usage/history", false},
		// The Router's own paths keep theirs, including dotted ones.
		{http.MethodGet, "/v1/models/gpt-4o", false},
		{http.MethodGet, "/v1/chat/completions", false},
		{http.MethodGet, "/v1/messages/count_tokens", false},
		{http.MethodGet, "/v1/account/balance", false},
		{http.MethodGet, "/status/blockchain", false},
		{http.MethodGet, "/v1/providers", false},
		// A request for an API path that is not a file is the Router's to answer.
		{http.MethodGet, "/api/v1/auto_login", false},
		{http.MethodGet, "/", false},
	} {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			router := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("X-Test-Router", "reached")
				w.WriteHeader(http.StatusOK)
			}))
			defer router.Close()

			gateway := newHandler(sealedClients(routeClient(), nil), mustURL(t, router.URL), testOrigins(), "", "", noInFlightCap, nil, nil, nil, discardLogger())
			req := httptest.NewRequest(tc.method, tc.path, nil)
			res := httptest.NewRecorder()
			gateway.ServeHTTP(res, req)

			if tc.block {
				if got := res.Header().Get("X-Test-Router"); got != "" || res.Code != http.StatusNotFound {
					t.Fatalf("status = %d, upstream reached = %q, want local 404", res.Code, got)
				}
				if got := res.Header().Get("Cache-Control"); got != "no-store" {
					t.Errorf("Cache-Control = %q, want no-store", got)
				}
				if got := res.Header().Get(openaiproxy.HeaderE2EE); got != openaiproxy.E2EEValueNone {
					t.Errorf("X-0G-E2EE = %q, want none", got)
				}
			} else if got := res.Header().Get("X-Test-Router"); got != "reached" || res.Code != http.StatusOK {
				t.Fatalf("status = %d, upstream reached = %q, want upstream 200", res.Code, got)
			}
		})
	}
}

package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/openaiproxy"
	"github.com/0gfoundation/0g-pc-e2ee/client/route"
	"github.com/0gfoundation/0g-pc-e2ee/client/sig"
)

const toolSecret = "zebra-7731-marker"

// toolsGateway is the real handler whose sealed clients and cleartext proxy both
// reach rr, so rr sees everything that leaves the gateway.
func toolsGateway(t *testing.T, rr *recordingRouter, policy entryPolicy, logger *slog.Logger) *httptest.Server {
	return toolsGatewayFor(t, rr, policy, logger, endpoint.All)
}

// toolsGatewayFor is toolsGateway built with a client for rows only.
func toolsGatewayFor(t *testing.T, rr *recordingRouter, policy entryPolicy, logger *slog.Logger, rows []endpoint.Endpoint) *httptest.Server {
	t.Helper()
	router := rr.server(nil)
	t.Cleanup(router.Close)
	clients := map[string]*core.Client{}
	for _, ep := range rows {
		opts := []core.Option{core.WithEndpoint(ep)}
		if ep.Tool != "" { // a tool surface is served only by a client that verifies
			opts = append(opts, core.WithResponseVerification(route.NewSignatureFetcher(nil), sig.Recover))
		}
		clients[ep.Path] = core.NewWithResolver(route.New(router.URL), opts...)
	}
	gw := httptest.NewServer(newHandler(clients, mustURL(t, router.URL), testOrigins(), "", "",
		noInFlightCap, nil, nil, nil, logger, withEntryPolicy(policy)))
	t.Cleanup(gw.Close)
	return gw
}

func toolCall(t *testing.T, method, url, body, transit string) (*http.Response, map[string]any, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer sk-user-key")
	if transit != "" {
		req.Header.Set(openaiproxy.HeaderEncryptedTransit, transit)
	}
	resp, err := http.DefaultTransport.RoundTrip(req) // no redirects
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var env struct {
		Error map[string]any `json:"error"`
	}
	_ = json.Unmarshal(raw, &env)
	return resp, env.Error, string(raw)
}

func wantNothingSent(t *testing.T, rr *recordingRouter) {
	t.Helper()
	if paths, _, _ := rr.snapshot(); len(paths) != 0 {
		t.Errorf("the router saw %v, want nothing", paths)
	}
}

// A deployment that does not seal tools refuses them; the caller's header does
// not change that, nor does naming the tool as if it were a model.
func TestToolsRefusedUnlessSealed(t *testing.T) {
	for _, csv := range []string{"", "0gm-1.0-35b-a3b", "web-search", "embedding:*,web-search"} {
		for _, transit := range []string{"", "off", "preferred"} {
			rr := &recordingRouter{}
			gw := toolsGateway(t, rr, entryPolicy{sealModels: mustSealModels(t, csv)}, discardLogger())
			for _, body := range []string{`{"query":"` + toolSecret + `"}`, `{"model":"other","query":"` + toolSecret + `"}`} {
				resp, e, raw := toolCall(t, http.MethodPost, gw.URL+endpoint.WebSearch.Path, body, transit)
				if resp.StatusCode != http.StatusNotImplemented || e["code"] != "tools_not_enabled" {
					t.Errorf("seal-models %q, transit %q: status %d: %s", csv, transit, resp.StatusCode, raw)
				}
			}
			wantNothingSent(t, rr)
		}
	}
}

// A build without a client for the tool refuses it the same way, sealing or not.
func TestToolsRefusedWithoutAClient(t *testing.T) {
	for _, csv := range []string{"*", "tool:*", ""} {
		rr := &recordingRouter{}
		gw := toolsGatewayFor(t, rr, entryPolicy{sealModels: mustSealModels(t, csv)}, discardLogger(), inferenceRows())
		for _, p := range []string{endpoint.WebSearch.Path, endpoint.WebSearch.Path + "/"} {
			resp, e, raw := toolCall(t, http.MethodPost, gw.URL+p, `{"query":"`+toolSecret+`"}`, "")
			if resp.StatusCode != http.StatusNotImplemented || e["code"] != "tools_not_enabled" {
				t.Errorf("seal-models %q, %s: status %d: %s", csv, p, resp.StatusCode, raw)
			}
		}
		wantNothingSent(t, rr)
	}
}

// Sealed, a tool request reaches the router only as a preview without its
// arguments, whatever the body or the header says. The one candidate has no key
// to seal to, the case `preferred` turns into plaintext on other surfaces.
func TestToolsAreNeverSentInTheClear(t *testing.T) {
	for _, csv := range []string{"*", "tool:*", "0gm-1.0-35b-a3b,tool:*"} {
		for _, transit := range []string{"", "off", "preferred", "required"} {
			rr := &recordingRouter{reply: `{"providers":[{"address":"0x` + strings.Repeat("a", 40) +
				`","canonical_id":"web-search","endpoint":"http://127.0.0.1:1"}]}`}
			gw := toolsGateway(t, rr, entryPolicy{sealModels: mustSealModels(t, csv)}, discardLogger())
			resp, _, raw := toolCall(t, http.MethodPost, gw.URL+endpoint.WebSearch.Path, `{"query":"`+toolSecret+`"}`, transit)
			if resp.StatusCode != http.StatusBadGateway {
				t.Errorf("seal-models %q, transit %q: status %d: %s", csv, transit, resp.StatusCode, raw)
			}
			if strings.Contains(raw, "preferred") {
				t.Errorf("the refusal suggests plaintext: %s", raw)
			}
			if got := resp.Header.Get(openaiproxy.HeaderE2EE); got != openaiproxy.E2EEValueSealed {
				t.Errorf("%s = %q, want sealed", openaiproxy.HeaderE2EE, got)
			}
			paths, _, bodies := rr.snapshot()
			if len(paths) != 1 || paths[0] != "POST /v1/routing/preview" {
				t.Errorf("the router saw %v, want one preview", paths)
			}
			if strings.Contains(strings.Join(bodies, ""), toolSecret) {
				t.Errorf("the query reached the router: %v", bodies)
			}
		}
	}
}

// Every path in the namespace that is no tool's, in any spelling, is a 404 here,
// under every seal policy.
func TestUnknownToolPathsAreNotForwarded(t *testing.T) {
	for _, csv := range []string{"", "0gm-1.0-35b-a3b", "tool:*", "*"} {
		rr := &recordingRouter{}
		gw := toolsGateway(t, rr, entryPolicy{sealModels: mustSealModels(t, csv)}, discardLogger())
		for _, p := range []string{
			"/v1/tools", "/v1/tools/", "/v1/tools/web-crawl", "/v1/tools/run", "/v1/tools/web-search/sub",
			"/V1/Tools/web-crawl", "/v1/tools%2Fweb-crawl", "/v1%2Ftools%2Fweb-crawl", "/v1%2F/tools/web-crawl",
			"/v1/x%2F..%2Ftools/web-crawl", "//v1/tools/web-crawl", "/v1/tools/web-crawl%2F",
		} {
			for _, method := range []string{http.MethodPost, http.MethodGet, http.MethodPut} {
				resp, e, raw := toolCall(t, method, gw.URL+p+"?query="+toolSecret, `{"query":"`+toolSecret+`"}`, "off")
				if resp.StatusCode != http.StatusNotFound || e["code"] != "unknown_tool" || e["type"] != "invalid_request_error" {
					t.Errorf("seal-models %q: %s %s: status %d: %s", csv, method, p, resp.StatusCode, raw)
				}
			}
		}
		wantNothingSent(t, rr)
	}
}

// A tool's own path in another spelling is that tool, and on another method is
// refused rather than proxied with its query string.
func TestToolPathSpellingsAndMethods(t *testing.T) {
	rr := &recordingRouter{}
	gw := toolsGateway(t, rr, entryPolicy{sealModels: mustSealModels(t, "tool:*")}, discardLogger())
	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
		resp, _, raw := toolCall(t, method, gw.URL+endpoint.WebSearch.Path+"?query="+toolSecret, "", "")
		if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != http.MethodPost {
			t.Errorf("%s: status %d: %s", method, resp.StatusCode, raw)
		}
	}
	wantNothingSent(t, rr)
	for _, p := range []string{"/v1/tools/web-search/", "/V1/TOOLS/Web-Search", "/v1/tools%2Fweb-search", "/v1/tools/web-search%2F"} {
		resp, _, raw := toolCall(t, http.MethodPost, gw.URL+p, `{"query":"`+toolSecret+`"}`, "off")
		if resp.Header.Get(openaiproxy.HeaderE2EE) != openaiproxy.E2EEValueSealed || resp.StatusCode != http.StatusServiceUnavailable {
			t.Errorf("%s: status %d: %s", p, resp.StatusCode, raw)
		}
	}
	if _, _, bodies := rr.snapshot(); strings.Contains(strings.Join(bodies, ""), toolSecret) {
		t.Errorf("the query reached the router: %v", bodies)
	}
}

// Neighbours of the namespace are the router's, as before.
func TestToolsNamespaceIsNoWider(t *testing.T) {
	rr := &recordingRouter{}
	gw := toolsGateway(t, rr, entryPolicy{}, discardLogger())
	for _, p := range []string{"/v1/toolset", "/v1/web/search", "/v1/tool"} {
		if resp, _, raw := toolCall(t, http.MethodPost, gw.URL+p, `{}`, ""); resp.StatusCode != http.StatusOK {
			t.Errorf("%s: status %d: %s", p, resp.StatusCode, raw)
		}
	}
}

// The log names the tool and never the caller's text: not a `model` field, nor a
// path that puts the input after the tool's name.
func TestToolRequestsLogNoContent(t *testing.T) {
	var buf bytes.Buffer
	gw := toolsGateway(t, &recordingRouter{}, entryPolicy{}, slog.New(slog.NewJSONHandler(&buf, nil)))
	toolCall(t, http.MethodPost, gw.URL+endpoint.WebSearch.Path, `{"query":"`+toolSecret+`"}`, "")
	toolCall(t, http.MethodPost, gw.URL+endpoint.WebSearch.Path, `{"query":"x","model":"`+toolSecret+`"}`, "")
	for _, p := range []string{"/v1/tools/web-search/" + toolSecret, "/V1/tools/web-fetch/" + toolSecret, "/v1/tools/web-search/" + toolSecret + "/.."} {
		toolCall(t, http.MethodPost, gw.URL+p+"?q="+toolSecret, `{}`, "")
	}
	gw.Close() // flushes the log line of the last request
	// Three are served (the `/..` spelling is web-search), and none is logged with the text.
	if log := buf.String(); strings.Contains(log, toolSecret) || strings.Count(log, `"model":"web-search"`) != 3 {
		t.Errorf("log: %s", log)
	}
}

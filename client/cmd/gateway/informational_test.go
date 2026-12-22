package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"strings"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/openaiproxy"
)

// sendExpect sends a request as curl does one with a large body: with Expect:
// 100-continue, the body sent once the gateway says to. early counts the 1xx
// that came back, by code.
func sendExpect(t *testing.T, method, url, body string) (resp *http.Response, got string, early map[int]int) {
	t.Helper()
	early = map[int]int{}
	req, _ := http.NewRequest(method, url, strings.NewReader(body))
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		Got1xxResponse: func(code int, _ textproto.MIMEHeader) error { early[code]++; return nil }}))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer sk-user-key")
	req.Header.Set("Origin", testOrigins()[0])
	req.Header.Set("Expect", "100-continue")
	c := &http.Client{Transport: &http.Transport{ExpectContinueTimeout: 10 * time.Second, DisableKeepAlives: true}}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b), early
}

// Whatever 1xx the router sends before its answer — the 100 a server sends on
// reading the body of a request that expects one, a 103 of its own — the caller
// gets the answer's status with the gateway's headers, on every route that goes
// to the router in the clear, and the access log says the same.
func TestRouterInformationalKeepsTheAnswer(t *testing.T) {
	big := strings.Repeat("x", 1<<20)
	for _, tc := range []struct {
		name, method, path, model, seal string
	}{
		{"model in the clear", http.MethodPost, endpoint.Chat.Path, clearModel, sealedModel},
		{"0g/auto", http.MethodPost, endpoint.Chat.Path, "0g/auto", sealedModel},
		{"sealing off", http.MethodPost, endpoint.Chat.Path, clearModel, ""},
		{"sub-resource", http.MethodPost, endpoint.Anthropic.Path + "/count_tokens", clearModel, sealedModel},
		{"catch-all", http.MethodPost, "/v1/files", clearModel, sealedModel},
		{"cached catalog", http.MethodGet, "/v1/models", clearModel, sealedModel},
		{"keyless poll", http.MethodGet, "/v1/async/jobs/abc", clearModel, sealedModel},
	} {
		t.Run(tc.name, func(t *testing.T) {
			asked := 0
			router := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1/routing/preview" {
					_, _ = io.WriteString(w, `{"providers":[{"address":"0xp"}],"auto":{"enabled":true,"model":"`+clearModel+`"}}`)
					return
				}
				asked++
				if r.Header.Get("Expect") == "" {
					t.Error("no Expect reached the router")
				}
				w.Header().Set("Link", "</early>; rel=preload")
				w.WriteHeader(http.StatusEarlyHints)
				w.Header().Del("Link")
				_, _ = io.Copy(io.Discard, r.Body)
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("X-Request-ID", "rid-router")
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, `{"error":{"message":"no"}}`)
			}))
			defer router.Close()
			var logs bytes.Buffer
			gw := httptest.NewServer(newHandler(allSealedClients(), mustURL(t, router.URL), testOrigins(), "", "",
				noInFlightCap, nil, nil, nil, slog.New(slog.NewJSONHandler(&logs, nil)),
				withEntryPolicy(entryPolicy{sealModels: mustSealModels(t, tc.seal)})))
			defer gw.Close()
			resp, body, early := sendExpect(t, tc.method, gw.URL+tc.path, `{"model":"`+tc.model+`","messages":[{"role":"user","content":"`+big+`"}]}`)
			if resp.StatusCode != http.StatusUnauthorized || body != `{"error":{"message":"no"}}` || asked != 1 {
				t.Errorf("status %d, body %.200s, router asked %d times; want its 401", resp.StatusCode, body, asked)
			}
			if early[100] != 1 || len(early) != 1 {
				t.Errorf("1xx to the caller: %v, want this server's one 100", early)
			}
			if g := resp.Header.Values(openaiproxy.HeaderE2EE); len(g) != 1 || g[0] != openaiproxy.E2EEValueNone {
				t.Errorf("%s = %q, want none", openaiproxy.HeaderE2EE, g)
			}
			if g := resp.Header.Values("Access-Control-Allow-Origin"); len(g) != 1 {
				t.Errorf("Access-Control-Allow-Origin = %q", g)
			}
			// The gateway's id, then the router's, as without a 1xx.
			if g := resp.Header.Values("X-Request-ID"); len(g) != 2 || g[1] != "rid-router" {
				t.Errorf("X-Request-ID = %q", g)
			}
			if g := resp.Header.Get("Link"); g != "" {
				t.Errorf("Link = %q, the 103's", g)
			}
			gw.Close() // the access-log line is written once the handler returned
			var line map[string]any
			if err := json.Unmarshal(logs.Bytes(), &line); err != nil {
				t.Fatalf("log %q: %v", logs.String(), err)
			}
			if line["status"] != float64(http.StatusUnauthorized) {
				t.Errorf("logged status %v, want 401", line["status"])
			}
		})
	}
}

// A large curl request that is refused is retried like any other.
func TestAutoRetryAfterExpectContinue(t *testing.T) {
	rr := &retryRouter{first: clearModel, retry: clearToo, answers: map[string]answer{clearModel: {status: http.StatusBadRequest, body: refusedTooLong}}}
	gw := retryGateway(t, rr, nil)
	resp, body, _ := sendExpect(t, http.MethodPost, gw.URL+endpoint.Chat.Path, strings.Replace(retryBody, "a very long conversation", strings.Repeat("x", 1<<20), 1))
	if resp.StatusCode != http.StatusOK || rr.retries != 1 || resp.Header.Get(openaiproxy.HeaderAutoModel) != clearToo {
		t.Errorf("status %d, %d retry previews, model %q, body %.200s; want the retry's answer", resp.StatusCode, rr.retries, resp.Header.Get(openaiproxy.HeaderAutoModel), body)
	}
}

// A 101 is a final answer: the connection is still handed over.
func TestRouterUpgradeStillPasses(t *testing.T) {
	router := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		// A 103 first must not cost the 101 the gateway's headers either.
		_, _ = fmt.Fprint(rw, "HTTP/1.1 103 Early Hints\r\nLink: </early>\r\n\r\nHTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
		_ = rw.Flush()
		line, _ := rw.ReadString('\n')
		_, _ = rw.WriteString("echo " + line)
		_ = rw.Flush()
	}))
	defer router.Close()
	gw := httptest.NewServer(newHandler(allSealedClients(), mustURL(t, router.URL), testOrigins(), "", "",
		noInFlightCap, nil, nil, nil, discardLogger(), withEntryPolicy(entryPolicy{sealModels: mustSealModels(t, sealedModel)})))
	defer gw.Close()
	c, err := net.Dial("tcp", strings.TrimPrefix(gw.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = fmt.Fprint(c, "GET /v1/ws HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("response %v, err %v; want 101", resp, err)
	}
	if g := resp.Header.Get(openaiproxy.HeaderE2EE); g != openaiproxy.E2EEValueNone || resp.Header.Get("X-Request-ID") == "" || resp.Header.Get("Link") != "" {
		t.Errorf("headers on the 101: %v", resp.Header)
	}
	_, _ = fmt.Fprint(c, "hi\n")
	if got, _ := br.ReadString('\n'); got != "echo hi\n" {
		t.Errorf("got %q over the upgraded connection", got)
	}
}

// Errors the proxy itself answers with: an upgrade that cannot be handed over
// (the catalog's writer has no connection to give) has the gateway's headers
// once, with or without a 1xx first, and a router that cannot be reached is
// logged as an upstream failure.
func TestRouterProxyOwnErrors(t *testing.T) {
	run := func(t *testing.T, routerURL, path string, h http.Header) (*http.Response, map[string]any) {
		var logs bytes.Buffer
		gw := httptest.NewServer(newHandler(allSealedClients(), mustURL(t, routerURL), testOrigins(), "", "",
			noInFlightCap, nil, nil, nil, slog.New(slog.NewJSONHandler(&logs, nil)), withEntryPolicy(entryPolicy{sealModels: mustSealModels(t, sealedModel)})))
		defer gw.Close()
		req, _ := http.NewRequest(http.MethodGet, gw.URL+path, nil)
		req.Header = h
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		gw.Close()
		lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
		var line map[string]any
		if err := json.Unmarshal([]byte(lines[len(lines)-1]), &line); err != nil {
			t.Fatal(err)
		}
		return resp, line
	}
	for _, early := range []string{"", "HTTP/1.1 103 Early Hints\r\nLink: </early>\r\n\r\n"} {
		router := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c, rw, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			defer c.Close()
			_, _ = fmt.Fprint(rw, early+"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
			_ = rw.Flush()
		}))
		resp, _ := run(t, router.URL, "/v1/models", http.Header{"Connection": {"Upgrade"}, "Upgrade": {"echo"}})
		router.Close()
		if g := resp.Header.Values(openaiproxy.HeaderE2EE); resp.StatusCode != http.StatusBadGateway || len(g) != 1 {
			t.Errorf("early %q: status %d, %s = %q; want 502 and one", early, resp.StatusCode, openaiproxy.HeaderE2EE, g)
		}
	}
	resp, line := run(t, "http://127.0.0.1:1", "/v1/files", http.Header{})
	if resp.StatusCode != http.StatusBadGateway || line["error_source"] != "upstream" {
		t.Errorf("status %d, logged %v; want 502 with error_source upstream", resp.StatusCode, line)
	}
}

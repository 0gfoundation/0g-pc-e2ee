package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func scriptedServer(t *testing.T, plaintext bool) *httptest.Server {
	t.Helper()
	cfg := testConfig()
	cfg.Plaintext = plaintext
	s, err := newServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.handler())
	t.Cleanup(srv.Close)
	return srv
}

func postMock(t *testing.T, url, body string, h map[string]string) (*http.Response, []byte) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range h {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, b
}

// With -plaintext an unsealed request on a router path is answered in the
// clear, echoing what came in; a provider's path still refuses it, and so does
// the router path without the flag.
func TestScriptedPlaintext(t *testing.T) {
	body := `{"model":"plain-model","messages":[{"role":"user","content":"hi"}]}`
	on := scriptedServer(t, true)
	resp, raw := postMock(t, on.URL+"/v1/chat/completions", body, map[string]string{"X-0G-Thing": "v"})
	var got struct {
		Received struct {
			Body    json.RawMessage     `json:"body"`
			Headers map[string][]string `json:"headers"`
		} `json:"x_mock_received"`
	}
	if resp.StatusCode != http.StatusOK || json.Unmarshal(raw, &got) != nil ||
		!bytes.Equal(got.Received.Body, []byte(body)) || got.Received.Headers["X-0g-Thing"][0] != "v" ||
		resp.Header.Get("X-Request-ID") == "" {
		t.Fatalf("plaintext: %d %s", resp.StatusCode, raw)
	}
	if resp, raw := postMock(t, on.URL+"/v1/proxy/chat/completions", body, nil); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("provider path: %d %s", resp.StatusCode, raw)
	}
	if resp, raw := postMock(t, scriptedServer(t, false).URL+"/v1/chat/completions", body, nil); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("without -plaintext: %d %s", resp.StatusCode, raw)
	}
}

func TestScriptedStatus(t *testing.T) {
	srv := scriptedServer(t, false)
	resp, raw := postMock(t, srv.URL+"/v1/embeddings", `{"model":"m","input":"x"}`, map[string]string{headerMockStatus: "429"})
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") != "7" ||
		!strings.Contains(string(raw), `"code":"mock_429"`) {
		t.Errorf("429: %d %v %s", resp.StatusCode, resp.Header, raw)
	}
	if resp, _ := postMock(t, srv.URL+"/v1/embeddings", `{}`, map[string]string{headerMockStatus: "200"}); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("a status that is not an error: %d", resp.StatusCode)
	}
}

// A key-expired token answers its first sealed request 409 and rotates the
// served key; a request sealed to the old key still opens.
func TestScriptedKeyExpired(t *testing.T) {
	cfg := testConfig()
	s, err := newServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.handler())
	defer srv.Close()
	before := string(s.keys.body())
	sealedBody := `{"model":"m","_e2ee":{}}`
	h := map[string]string{headerMockKeyExpired: "t1"}
	resp, raw := postMock(t, srv.URL+"/v1/chat/completions", sealedBody, h)
	if resp.StatusCode != http.StatusConflict || !strings.Contains(string(raw), "e2ee_key_mismatch") {
		t.Fatalf("first: %d %s", resp.StatusCode, raw)
	}
	if string(s.keys.body()) == before {
		t.Error("the key was not rotated")
	}
	if resp, _ := postMock(t, srv.URL+"/v1/chat/completions", sealedBody, h); resp.StatusCode == http.StatusConflict {
		t.Error("the token answered 409 twice")
	}
	if len(s.keys.privs) != 2 {
		t.Errorf("keys = %d, want both kept", len(s.keys.privs))
	}
}

// A drop token answers its first request 200 with the stream's headers and
// then cuts the connection before any frame; the next is served. "always"
// drops every one.
func TestScriptedDrop(t *testing.T) {
	srv := scriptedServer(t, true)
	plain := `{"model":"plain-model","stream":true,"messages":[{"role":"user","content":"hi"}]}`
	get := func(tok string) (int, string, error) {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/chat/completions", strings.NewReader(plain))
		req.Header.Set(headerMockDrop, tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0, "", err
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		return resp.StatusCode, resp.Header.Get("Content-Type"), func() error {
			if err == nil && len(b) > 0 {
				return nil
			}
			return err
		}()
	}
	for _, tok := range []string{"t1", "always", "always"} {
		status, ct, err := get(tok)
		if status != http.StatusOK || ct != "text/event-stream" || err == nil {
			t.Errorf("%s: %d %q, read err %v; want a 200 stream cut off", tok, status, ct, err)
		}
	}
	if status, _, err := get("t1"); status != http.StatusOK || err != nil {
		t.Errorf("t1 again: %d, %v; want it served", status, err)
	}
}

// X-0G-Mock-Answer answers a 200 a gateway cannot use, of the kind asked:
// every time, or once per token.
func TestScriptedUnusableAnswer(t *testing.T) {
	srv := scriptedServer(t, true)
	plain := `{"model":"plain-model","messages":[{"role":"user","content":"hi"}]}`
	get := func(v string) (int, string, string) {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/chat/completions", strings.NewReader(plain))
		req.Header.Set(headerMockAnswer, v)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, resp.Header.Get("Content-Type"), string(b)
	}
	for kind, body := range unusableAnswers {
		for i := 0; i < 2; i++ {
			if status, ct, got := get(kind); status != http.StatusOK || ct != "application/json" || got != body {
				t.Errorf("%s: %d %q %q", kind, status, ct, got)
			}
		}
		if _, _, got := get(kind + "/tok-" + kind); got != body {
			t.Errorf("%s once, first: %q", kind, got)
		}
		if status, _, got := get(kind + "/tok-" + kind); status != http.StatusOK || got == body || !strings.Contains(got, "plain answer") {
			t.Errorf("%s once, again: %d %q, want it served", kind, status, got)
		}
	}
	if status, _, _ := get("nonsense"); status != http.StatusBadRequest {
		t.Errorf("an unknown kind: %d", status)
	}
}

// A key-expired token is a sealed request's script only: a request in the
// clear with it is served, and no key is rotated.
func TestScriptedKeyExpiredNotInTheClear(t *testing.T) {
	cfg := testConfig()
	cfg.Plaintext = true
	s, err := newServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.handler())
	defer srv.Close()
	before := string(s.keys.body())
	resp, raw := postMock(t, srv.URL+"/v1/chat/completions", `{"model":"plain-model","messages":[{"role":"user","content":"hi"}]}`,
		map[string]string{headerMockKeyExpired: "t1", headerMockTrace: "tr"})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), "plain answer") {
		t.Errorf("in the clear: %d %s, want it served", resp.StatusCode, raw)
	}
	if string(s.keys.body()) != before {
		t.Error("the key was rotated for a request in the clear")
	}
	if got := firedFor(t, srv.URL, "tr"); len(got) != 0 {
		t.Errorf("fired %v, want nothing", got)
	}
}

// firedFor is what the fixture says fired for trace.
func firedFor(t *testing.T, url, trace string) []string {
	t.Helper()
	resp, err := http.Get(url + "/v1/mock/fired?trace=" + trace)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var got struct {
		Fired []string `json:"fired"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	return got.Fired
}

// Each script records under its trace that it fired, and only when it did.
func TestScriptedTrace(t *testing.T) {
	cfg := testConfig()
	cfg.Plaintext = true
	s, err := newServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.handler())
	defer srv.Close()
	plain := `{"model":"plain-model","messages":[{"role":"user","content":"hi"}]}`
	post := func(h map[string]string) {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/chat/completions", strings.NewReader(plain))
		for k, v := range h {
			req.Header.Set(k, v)
		}
		if resp, err := http.DefaultClient.Do(req); err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
	}
	post(map[string]string{headerMockStatus: "502", headerMockTrace: "a"})
	post(map[string]string{headerMockDrop: "d1", headerMockTrace: "b"})
	post(map[string]string{headerMockDrop: "d1", headerMockTrace: "b"})
	post(map[string]string{headerMockAnswer: "undecodable", headerMockTrace: "c"})
	post(map[string]string{headerMockKeyExpired: "k", headerMockTrace: "s"})
	sealed := `{"model":"m","_e2ee":{}}`
	if resp, _ := postMock(t, srv.URL+"/v1/chat/completions", sealed, map[string]string{headerMockKeyExpired: "k", headerMockTrace: "e"}); resp.StatusCode != http.StatusConflict {
		t.Fatalf("key-expired: %d", resp.StatusCode)
	}
	post(map[string]string{headerMockTrace: "n"})
	for trace, want := range map[string]string{"a": "status", "b": "drop", "c": "answer", "e": "key-expired", "s": "", "n": "", "unknown": ""} {
		got := strings.Join(firedFor(t, srv.URL, trace), ",")
		if got != want {
			t.Errorf("trace %s: fired %q, want %q", trace, got, want)
		}
	}
}

// With -plaintext the catalogs echo the request they got; without it they are
// not served.
func TestScriptedCatalogEcho(t *testing.T) {
	srv := scriptedServer(t, true)
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/v1/tools"}, {http.MethodHead, "/v1/tools"}, {http.MethodGet, "/v1/models"},
	} {
		req, _ := http.NewRequest(tc.method, srv.URL+tc.path+"?q=1", nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || resp.Header.Get(headerMockEcho) != tc.method+" "+tc.path {
			t.Errorf("%s %s: %d, echo %q", tc.method, tc.path, resp.StatusCode, resp.Header.Get(headerMockEcho))
		}
		if tc.method == http.MethodGet {
			var got struct {
				Data     []any `json:"data"`
				Received struct {
					Method, Path, Query string
				} `json:"x_mock_received"`
			}
			if json.Unmarshal(raw, &got) != nil || got.Data == nil || got.Received.Method != tc.method || got.Received.Path != tc.path || got.Received.Query != "q=1" {
				t.Errorf("%s %s: %s", tc.method, tc.path, raw)
			}
		}
	}
	// The rest of /v1/tools, and paths that only start like it: 404, echoed.
	for _, tc := range []struct{ method, path string }{{http.MethodPost, "/v1/tools"}, {http.MethodGet, "/v1/tools/run"}, {http.MethodGet, "/v1/toolsx"}} {
		req, _ := http.NewRequest(tc.method, srv.URL+tc.path, nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound || resp.Header.Get(headerMockEcho) != tc.method+" "+tc.path ||
			!strings.Contains(string(raw), `"code":"mock_no_route"`) || !strings.Contains(string(raw), `"path":"`+tc.path+`"`) {
			t.Errorf("%s %s: %d %q %s", tc.method, tc.path, resp.StatusCode, resp.Header.Get(headerMockEcho), raw)
		}
	}
	// The echo is of the path as sent, escapes kept.
	resp, err := http.Get(srv.URL + "/v1/tools%20")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if echo := resp.Header.Get(headerMockEcho); echo != "GET /v1/tools%20" {
		t.Errorf("GET /v1/tools%%20: echo %q", echo)
	}
	// Anything else is not echoed.
	req, _ := http.NewRequest(http.MethodHead, srv.URL+"/v1/models", nil)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.Header.Get(headerMockEcho) != "" {
		t.Error("HEAD /v1/models echoed")
	}
	req, _ = http.NewRequest(http.MethodGet, scriptedServer(t, false).URL+"/v1/tools", nil)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.Header.Get(headerMockEcho) != "" {
		t.Error("echoed without -plaintext")
	}
}

// A preview for unsealable-model offers a provider whose key cannot be read;
// one for any other model, providers whose key can. None has a supply line's
// address, which a gateway drops without asking for its key.
func TestUnsealableModel(t *testing.T) {
	s, err := newServer(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.handler())
	defer srv.Close()
	for model, want := range map[string]int{unsealableModel: http.StatusNotFound, "mock-model": http.StatusOK} {
		resp, err := http.Post(srv.URL+"/v1/routing/preview", "application/json", strings.NewReader(`{"model":"`+model+`","service_type":"chatbot"}`))
		if err != nil {
			t.Fatal(err)
		}
		var out struct {
			Providers []struct {
				Address  string `json:"address"`
				Endpoint string `json:"endpoint"`
			} `json:"providers"`
		}
		err = json.NewDecoder(resp.Body).Decode(&out)
		resp.Body.Close()
		if err != nil || len(out.Providers) == 0 {
			t.Fatalf("%s: %+v (%v)", model, out, err)
		}
		if a := out.Providers[0].Address; strings.HasPrefix(a, "0x00000000") {
			t.Errorf("%s: its provider's address %s is a supply line's", model, a)
		}
		key, err := http.Get(out.Providers[0].Endpoint + "/v1/e2ee/pubkey")
		if err != nil {
			t.Fatal(err)
		}
		key.Body.Close()
		if key.StatusCode != want {
			t.Errorf("%s: its provider's key is answered %d, want %d", model, key.StatusCode, want)
		}
	}
}

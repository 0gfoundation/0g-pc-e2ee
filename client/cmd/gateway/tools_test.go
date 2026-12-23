package main

import (
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/cmd/internal/proxycli"
	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/route"
)

// withImplementedTools has the build implement the named tool rows for the
// test's length (implementedTools, design v3 K1a).
func withImplementedTools(t *testing.T, rows ...string) {
	t.Helper()
	saved := implementedTools
	implementedTools = map[string]bool{}
	for _, r := range rows {
		implementedTools[r] = true
	}
	t.Cleanup(func() { implementedTools = saved })
}

var allToolRows = []string{endpoint.WebSearch.Tool, endpoint.WebFetch.Tool, endpoint.FileParse.Tool}

// In this build no tool runs, so every `tool:` entry fails startup, whatever
// stands beside it (design v3 K1a), and a name no tool has is refused as
// unknown rather than taken for a model (K1).
func TestSealModelsToolEntriesThisBuild(t *testing.T) {
	for _, csv := range []string{
		"tool:web_search", "*,tool:web_search", "glm-5,tool:web_fetch", "glm-5, TOOL:File_Parse",
		"tool:*", "*,tool:*", "chatbot:*,tool:web_search",
	} {
		_, err := parseSealModels(csv)
		if err == nil || !strings.Contains(err.Error(), "cannot run") {
			t.Errorf("parseSealModels(%q) = %v, want refused as a tool this build cannot run", csv, err)
		}
	}
	for _, csv := range []string{"tool:web_serch", "*,tool:web-search", "glm-5,tool:", "tool:websearch"} {
		_, err := parseSealModels(csv)
		if err == nil || !strings.Contains(err.Error(), "unknown tool") {
			t.Errorf("parseSealModels(%q) = %v, want refused as an unknown tool", csv, err)
		}
	}
}

// Once a tool runs, a `tool:` entry turns on that tool and nothing else: it
// is not a model, `*` beside it still seals every model, and `*` alone turns
// on no tool (design v3 K1). Refused: `*` beside a model, as on main, and
// `tool:` entries beside nothing that seals chat or messages.
func TestSealModelsToolEntries(t *testing.T) {
	withImplementedTools(t, allToolRows...)
	for _, tc := range []struct {
		csv   string
		tools []string
		all   bool
	}{
		{"*", nil, true},
		{"glm-5", nil, false},
		{"*,tool:web_search", []string{"web-search"}, true},
		{"tool:web_search, *", []string{"web-search"}, true},
		{"glm-5,TOOL:Web_Search", []string{"web-search"}, false},
		{"glm-5,tool:web_search,tool:web_search", []string{"web-search"}, false},
		{"glm-5,tool:*", allToolRows, false},
		{"glm-5,tool:web_fetch,tool:file_parse,tool:web_search", allToolRows, false},
		{"chatbot:*,tool:web_fetch", []string{"web-fetch"}, false},
		{"embedding:*,glm-5,tool:web_search", []string{"web-search"}, false},
	} {
		s, err := parseSealModels(tc.csv)
		if err != nil {
			t.Errorf("parseSealModels(%q): %v", tc.csv, err)
			continue
		}
		want := slices.Clone(tc.tools)
		slices.Sort(want)
		if got := s.toolNames(); !slices.Equal(got, want) || s.toolsOn() != (len(want) > 0) {
			t.Errorf("%q: tools %v (on %v), want %v", tc.csv, got, s.toolsOn(), want)
		}
		if s.all() != tc.all || s.off {
			t.Errorf("%q: all %v off %v, want all %v", tc.csv, s.all(), s.off, tc.all)
		}
		for _, entry := range strings.Split(tc.csv, ",") {
			if e := strings.TrimSpace(entry); strings.HasPrefix(strings.ToLower(e), toolPrefix) && !tc.all && s.seals(e) {
				t.Errorf("%q: %q is sealed as a model", tc.csv, e)
			}
		}
		if s.label("tool:web_search") != "other" {
			t.Errorf("%q: a tool entry is a metric label", tc.csv)
		}
	}
	for _, csv := range []string{
		"*,glm-5,tool:web_search", "*,glm-5",
		"tool:web_search", "tool:*", " tool:web_search , ",
		"embedding:*,tool:web_search", "text-to-image:*,embedding:*,tool:*",
	} {
		if s, err := parseSealModels(csv); err == nil {
			t.Errorf("parseSealModels(%q) = %+v, want refused", csv, s)
		}
	}
}

// `tool:*` turns on all three only when all three run; a tool not built is
// refused by name (K1a).
func TestSealModelsToolsNotYetBuilt(t *testing.T) {
	withImplementedTools(t, endpoint.WebSearch.Tool)
	if s, err := parseSealModels("*,tool:web_search"); err != nil || !slices.Equal(s.toolNames(), []string{"web-search"}) {
		t.Errorf("*,tool:web_search = %+v, %v", s, err)
	}
	for _, csv := range []string{"*,tool:*", "*,tool:web_fetch", "*,tool:web_search,tool:file_parse"} {
		if _, err := parseSealModels(csv); err == nil || !strings.Contains(err.Error(), "cannot run") {
			t.Errorf("parseSealModels(%q) = %v, want refused", csv, err)
		}
	}
}

// A list with no `tool:` entry turns no tool on, whatever it seals.
func TestSealModelsWithoutToolEntriesTurnsNoToolOn(t *testing.T) {
	withImplementedTools(t, allToolRows...)
	for _, csv := range []string{"*", "", "glm-5", "chatbot:*", "embedding:*,glm-5", "off", "tool"} {
		if s := mustSealModels(t, csv); s.toolsOn() || s.tools != nil {
			t.Errorf("%q turns tools on: %v", csv, s.toolNames())
		}
	}
}

// The tool rows are built only for the tools turned on, and only when
// responses are verified (design v3 K2, K3); with no tool on there is no tool
// client, and in every case one client per surface (endpoint.All). The tools
// are set on sealModels directly: in this build parseSealModels refuses every
// tool: entry (K1a).
func TestGatewayBuildsToolClientsWhenToolsAreOn(t *testing.T) {
	for _, tc := range []struct {
		name   string
		tools  map[string]bool
		args   []string
		want   []string
		verify bool
	}{
		{"no tool on", nil, []string{"-attest", "-verify-responses"}, nil, true},
		{"web search on", map[string]bool{"web-search": true}, []string{"-attest", "-verify-responses"}, []string{"web-search"}, true},
		{"all on", map[string]bool{"web-search": true, "web-fetch": true, "file-parse": true}, []string{"-attest", "-verify-responses"}, allToolRows, true},
		{"on, unverified", map[string]bool{"web-search": true}, nil, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs := flag.NewFlagSet("t", flag.ContinueOnError)
			f := proxycli.RegisterFlags(fs, "ZG_TEST", ":0", route.DefaultRouterURL)
			if err := fs.Parse(tc.args); err != nil {
				t.Fatal(err)
			}
			if f.VerifiesResponses() != tc.verify {
				t.Fatalf("VerifiesResponses = %v", f.VerifiesResponses())
			}
			built := f.Build("test", discardLogger(), gatewayBuildOptions(sealModels{tools: tc.tools}, f.VerifiesResponses())...)
			var got []string
			for name, c := range built.ToolClients {
				if c == nil {
					t.Errorf("no %s client", name)
				}
				got = append(got, name)
			}
			slices.Sort(got)
			want := slices.Clone(tc.want)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Errorf("tool clients %v, want %v", got, want)
			}
			if len(built.Clients) != len(endpoint.All) {
				t.Errorf("%d surface clients, want %d", len(built.Clients), len(endpoint.All))
			}
		})
	}
}

// The tools namespace (design v3 K10, contract v2 §4.3): exactly GET and HEAD
// /v1/tools go to the router, as on main; every other method, spelling and
// path under it is 404 here, its body unread and nothing forwarded, whether or
// not anything is sealed.
func TestToolsNamespace(t *testing.T) {
	var mu sync.Mutex
	var reached []string
	router := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		reached = append(reached, r.Method+" "+r.URL.RequestURI())
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"object":"list","data":[]}`)
	}))
	defer router.Close()
	for _, policy := range []struct {
		name string
		p    entryPolicy
	}{
		{"everything sealed", entryPolicy{}},
		{"nothing sealed", entryPolicy{sealModels: sealModels{off: true}}},
	} {
		t.Run(policy.name, func(t *testing.T) {
			gw := httptest.NewServer(newHandler(map[string]*core.Client{endpoint.Chat.Path: routeClient()}, mustURL(t, router.URL),
				testOrigins(), "", "", noInFlightCap, nil, nil, nil, discardLogger(), withEntryPolicy(policy.p)))
			defer gw.Close()
			for _, tc := range []struct {
				method, path string
				forwarded    string // what the router sees, "" when refused
			}{
				{http.MethodGet, "/v1/tools", "GET /v1/tools"},
				{http.MethodGet, "/v1/tools?format=x", "GET /v1/tools?format=x"},
				{http.MethodHead, "/v1/tools", "HEAD /v1/tools"},
				{http.MethodGet, "/v1/tool", "GET /v1/tool"},
				{http.MethodGet, "/v1/models", "GET /v1/models"},
				{http.MethodGet, "/v1/toolsx", "GET /v1/toolsx"},
				{http.MethodPost, "/v1/tools2", "POST /v1/tools2"},
				{http.MethodGet, "/v1/tools_x", "GET /v1/tools_x"},
				{http.MethodGet, "/V1/TOOLSX/run", "GET /V1/TOOLSX/run"},
				// Not /v1/tools nor under /v1/tools/: forwarded as sent, as on main.
				{http.MethodGet, "/v1/tools-x", "GET /v1/tools-x"},
				{http.MethodPost, "/v1/tools-x/run", "POST /v1/tools-x/run"},
				{http.MethodGet, "/v1/tools%20", "GET /v1/tools%20"},
				{http.MethodGet, "/v1/tools;x/run", "GET /v1/tools;x/run"},
				{http.MethodPost, "/v1/tools;x/run", "POST /v1/tools;x/run"},
				{http.MethodGet, "/v1/tools.", "GET /v1/tools."},
				{http.MethodPost, "/v1/tools.", "POST /v1/tools."},
				{http.MethodGet, "/V1/TOOLS%20/run", "GET /V1/TOOLS%20/run"},
				{http.MethodPost, "/v1/tools", ""},
				{http.MethodPut, "/v1/tools", ""},
				{http.MethodDelete, "/v1/tools", ""},
				{http.MethodOptions, "/v1/tools/run", ""},
				{http.MethodGet, "/v1/tools/", ""},
				{http.MethodGet, "/v1/tools/web-search", ""},
				{http.MethodPost, "/v1/tools/run", ""},
				{http.MethodPost, "/v1/tools/web-search", ""},
				{http.MethodGet, "/V1/tools", ""},
				{http.MethodGet, "/v1/TOOLS", ""},
				{http.MethodPost, "/V1/Tools/run", ""},
				{http.MethodGet, "//v1/tools", ""},
				{http.MethodGet, "/v1//tools", ""},
				{http.MethodGet, "/./v1/tools", ""},
				{http.MethodGet, "/v1/tools/.", ""},
				{http.MethodGet, "/v1/x/../tools", ""},
				{http.MethodPost, "/v1%2Ftools", ""},
				{http.MethodGet, "/v1%2Ftools", ""},
				{http.MethodGet, "/v1/tool%73", ""},
				{http.MethodGet, "/v1/tools%2Frun", ""},
				{http.MethodPost, "/v1/tools/run/", ""},
			} {
				mu.Lock()
				reached = nil
				mu.Unlock()
				req, err := http.NewRequest(tc.method, gw.URL+tc.path, strings.NewReader(`{"tool":"web-search","input":{"query":"secret"}}`))
				if err != nil {
					t.Fatal(err)
				}
				// Send the path as written, uncleaned by the client.
				req.URL.Opaque = "//" + req.URL.Host + strings.SplitN(tc.path, "?", 2)[0]
				req.Header.Set("Authorization", "Bearer sk-user-key")
				resp, err := http.DefaultTransport.RoundTrip(req)
				if err != nil {
					t.Fatalf("%s %s: %v", tc.method, tc.path, err)
				}
				body, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				mu.Lock()
				got := slices.Clone(reached)
				mu.Unlock()
				if tc.forwarded != "" {
					if resp.StatusCode != http.StatusOK || !slices.Equal(got, []string{tc.forwarded}) {
						t.Errorf("%s %s: %d, router saw %v, want it forwarded as %q", tc.method, tc.path, resp.StatusCode, got, tc.forwarded)
					}
					continue
				}
				if resp.StatusCode != http.StatusNotFound || len(got) != 0 {
					t.Errorf("%s %s: %d, router saw %v, want 404 and nothing forwarded", tc.method, tc.path, resp.StatusCode, got)
					continue
				}
				if !resp.Close {
					t.Errorf("%s %s: the refusal does not close the connection, with a body unread", tc.method, tc.path)
				}
				var env struct {
					Error struct{ Type, Code, Message string }
					ZeroG struct{ Source string } `json:"_0g"`
				}
				if err := json.Unmarshal(body, &env); err != nil || env.Error.Code != "not_found" ||
					env.Error.Type != "invalid_request_error" || env.ZeroG.Source != "gateway" {
					t.Errorf("%s %s: body %s", tc.method, tc.path, body)
				}
				// It promises no way to run a tool: through this gateway a sealed
				// request listing one is the router's to refuse until the loop runs it.
				if strings.Contains(env.Error.Message, "0g:") || strings.Contains(env.Error.Message, "listing") {
					t.Errorf("%s %s: the refusal says how to run a tool: %s", tc.method, tc.path, env.Error.Message)
				}
				if strings.Contains(string(body), "secret") || (tc.path != "/v1/tools" && strings.Contains(string(body), tc.path)) {
					t.Errorf("%s %s: the refusal echoes the request: %s", tc.method, tc.path, body)
				}
			}
		})
	}
}

// The new settings (design v3 K20): 0 is no cap or no cache, a negative value
// or one that does not parse fails startup.
func TestToolLoopSettings(t *testing.T) {
	if l, err := parseToolLoopLimits(defaultToolLoopMaxInFlight, defaultToolLoopMaxPDF); err != nil || l != (toolLoopLimits{8, 4}) {
		t.Errorf("defaults: %+v, %v", l, err)
	}
	if _, err := parseToolLoopLimits(0, 0); err != nil {
		t.Errorf("0, 0: %v", err)
	}
	for _, bad := range [][2]int{{-1, 4}, {8, -1}} {
		if _, err := parseToolLoopLimits(bad[0], bad[1]); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	if c, err := parseFileCacheConfig(defaultFileCacheTTL.String(), defaultFileCacheBytes); err != nil ||
		c.ttl.String() != "1h0m0s" || c.bytes != 268435456 {
		t.Errorf("defaults: %+v, %v", c, err)
	}
	if _, err := parseFileCacheConfig("0", 0); err != nil {
		t.Errorf("0, 0: %v", err)
	}
	for _, bad := range []struct {
		ttl   string
		bytes int64
	}{{"-1s", 1}, {"1h", -1}, {"an hour", 1}, {"", 1}} {
		if _, err := parseFileCacheConfig(bad.ttl, bad.bytes); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
	t.Setenv("ZG_TEST_EMPTY", "  ")
	if v := envOrNonEmpty("ZG_TEST_EMPTY", "1h0m0s"); v != "1h0m0s" {
		t.Errorf("an empty env value is %q, want the default", v)
	}
}

// composeEnvDefault reads `KEY=${KEY:-default}` out of a compose file.
func composeEnvDefault(t *testing.T, compose []byte, key string) (string, bool) {
	t.Helper()
	m := regexp.MustCompile(`(?m)^\s*- "` + key + `=\$\{` + key + `:-([^}]*)\}"\s*$`).FindSubmatch(compose)
	if m == nil {
		return "", false
	}
	return string(m[1]), true
}

// Both deploy targets pass the tool loop's settings into the container, with
// the binary's own defaults (design v3 K4, D6, K22), so that turning a tool on
// is a change of env file alone; none of them turns a tool on.
func TestComposeToolLoopDefaults(t *testing.T) {
	want := map[string]string{
		"ZG_GATEWAY_TOOL_LOOP_MAX_INFLIGHT":     "8",
		"ZG_GATEWAY_TOOL_LOOP_MAX_PDF_INFLIGHT": "4",
		"ZG_GATEWAY_FILE_CACHE_TTL":             "1h0m0s",
		"ZG_GATEWAY_FILE_CACHE_BYTES":           "268435456",
	}
	// The binary's defaults are the compose's.
	binary := map[string]string{
		"ZG_GATEWAY_TOOL_LOOP_MAX_INFLIGHT":     "8",
		"ZG_GATEWAY_TOOL_LOOP_MAX_PDF_INFLIGHT": "4",
		"ZG_GATEWAY_FILE_CACHE_TTL":             defaultFileCacheTTL.String(),
		"ZG_GATEWAY_FILE_CACHE_BYTES":           "268435456",
	}
	if defaultToolLoopMaxInFlight != 8 || defaultToolLoopMaxPDF != 4 || defaultFileCacheBytes != 268435456 {
		t.Errorf("the binary's defaults moved: update the compose files and this test together")
	}
	for k, v := range want {
		if binary[k] != v {
			t.Errorf("%s: binary %q, compose %q", k, binary[k], v)
		}
	}
	for _, target := range []string{"phala", "tapp"} {
		p := filepath.Join("../../../deploy", target, "docker-compose.yml")
		compose, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		for k, v := range want {
			got, ok := composeEnvDefault(t, compose, k)
			if !ok || got != v {
				t.Errorf("%s: %s = %q (present %v), want ${%s:-%s}", p, k, got, ok, k, v)
			}
		}
	}
}

// No deploy target turns a tool on in this build: a `tool:` entry would fail
// its startup (K1a), and the first one is added to Phala staging alone, by
// the PR that builds Web Search (design v3 K4).
func TestDeployedSealListsTurnNoToolOn(t *testing.T) {
	var envs []string
	for _, target := range []string{"phala", "tapp"} {
		m, _ := filepath.Glob(filepath.Join("../../../deploy", target, "env", "*.env"))
		envs = append(envs, m...)
	}
	if len(envs) == 0 {
		t.Fatal("no deploy env file found")
	}
	for _, p := range envs {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		// Every deploy env file sets the seal list: one the pattern does not
		// find is one this test would pass unread.
		m := deployEnvSealModels.FindSubmatch(b)
		if m == nil {
			t.Errorf("%s: no seal list found", p)
			continue
		}
		if strings.Contains(strings.ToLower(string(m[1])), toolPrefix) {
			t.Errorf("%s: the seal list %q has a tool: entry", p, m[1])
		}
	}
	compose, err := os.ReadFile(composePath)
	if err != nil {
		t.Fatal(err)
	}
	if m := composeSealModels.FindSubmatch(compose); m == nil || strings.Contains(strings.ToLower(string(m[2])), toolPrefix) {
		t.Errorf("the compose seal list default turns a tool on, or is missing")
	}
}

// main refuses to start on a tool loop setting it cannot read, flag or
// environment variable alike: the process exits non-zero, naming it, before it
// listens. A valid setting starts (TestGatewayMainProcess's own wiring).
func TestToolLoopSettingsFailStartup(t *testing.T) {
	for _, tc := range []struct {
		name      string
		env, args []string
		log       string
	}{
		{"negative -tool-loop-max-inflight", nil, []string{"-tool-loop-max-inflight", "-1"}, "invalid tool loop limit"},
		{"negative -tool-loop-max-pdf-inflight", nil, []string{"-tool-loop-max-pdf-inflight", "-2"}, "invalid tool loop limit"},
		{"bad -file-cache-ttl", nil, []string{"-file-cache-ttl", "soon"}, "invalid file cache setting"},
		{"negative -file-cache-ttl", nil, []string{"-file-cache-ttl", "-1h"}, "invalid file cache setting"},
		{"negative -file-cache-bytes", nil, []string{"-file-cache-bytes", "-1"}, "invalid file cache setting"},
		{"negative env limit", []string{"ZG_GATEWAY_TOOL_LOOP_MAX_INFLIGHT=-1"}, nil, "invalid tool loop limit"},
		{"bad env ttl", []string{"ZG_GATEWAY_FILE_CACHE_TTL=soon"}, nil, "invalid file cache setting"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"-listen", "127.0.0.1:0", "-router-url", "http://127.0.0.1:1", "-seal-models", sealedModel}, tc.args...)
			cmd := exec.Command(os.Args[0], "-test.run=^TestGatewayMainProcess$")
			for _, kv := range os.Environ() {
				k, _, _ := strings.Cut(kv, "=")
				if strings.HasPrefix(k, "ZG_") || strings.HasSuffix(strings.ToLower(k), "_proxy") {
					continue
				}
				cmd.Env = append(cmd.Env, kv)
			}
			cmd.Env = append(append(cmd.Env, tc.env...), mainArgsEnv+"="+strings.Join(args, " "))
			done := make(chan struct{})
			var out []byte
			var err error
			go func() { out, err = cmd.CombinedOutput(); close(done) }()
			select {
			case <-done:
			case <-time.After(30 * time.Second):
				_ = cmd.Process.Kill()
				<-done
				t.Fatalf("still running after 30s: it started\n%s", out)
			}
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() == 0 {
				t.Fatalf("exit: %v, want non-zero\n%s", err, out)
			}
			if !strings.Contains(string(out), tc.log) {
				t.Errorf("output does not say %q:\n%s", tc.log, out)
			}
		})
	}
}

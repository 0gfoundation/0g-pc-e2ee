package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/cmd/internal/proxycli"
	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/openaiproxy"
	"github.com/0gfoundation/0g-pc-e2ee/client/route"
	"github.com/0gfoundation/0g-pc-e2ee/client/toolloop"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/proof"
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

// allTools are the tools of `tool:*`, as sealModels.tools names them: datetime
// and file_ocr have no row.
var allTools = append(slices.Clone(allToolRows), toolloop.ToolDatetime, toolloop.ToolFileOCR)

// This build runs every tool: their entries turn them on beside a model or
// `chatbot:*`, `tool:*` all of them, whatever stands beside it (design v3 K1a); a name no tool has is
// refused as unknown rather than taken for a model (K1).
func TestSealModelsToolEntriesThisBuild(t *testing.T) {
	for _, csv := range []string{"*,tool:web_search", "glm-5,tool:web_search", "chatbot:*, TOOL:Web_Search"} {
		s, err := parseSealModels(csv)
		if err != nil || !slices.Equal(s.toolNames(), []string{endpoint.WebSearch.Tool}) {
			t.Errorf("parseSealModels(%q) = %v, %v, want Web Search on", csv, s.toolNames(), err)
		}
	}
	if s, err := parseSealModels("glm-5,tool:datetime,tool:web_search"); err != nil || !slices.Equal(s.toolNames(), []string{toolloop.ToolDatetime, endpoint.WebSearch.Tool}) ||
		!slices.Equal(s.toolRows(), []string{endpoint.WebSearch.Tool}) {
		t.Errorf("datetime and web_search = %v, rows %v, %v", s.toolNames(), s.toolRows(), err)
	}
	for csv, want := range map[string][]string{
		"*,tool:web_search,tool:web_fetch":    {endpoint.WebFetch.Tool, endpoint.WebSearch.Tool},
		"glm-5, TOOL:File_Parse":              {endpoint.FileParse.Tool},
		"*,tool:*":                            {toolloop.ToolDatetime, toolloop.ToolFileOCR, endpoint.FileParse.Tool, endpoint.WebFetch.Tool, endpoint.WebSearch.Tool},
		"glm-5,tool:file_ocr,tool:file_parse": {toolloop.ToolFileOCR, endpoint.FileParse.Tool},
	} {
		if s, err := parseSealModels(csv); err != nil || !slices.Equal(s.toolNames(), want) {
			t.Errorf("parseSealModels(%q) = %v, %v, want %v", csv, s.toolNames(), err, want)
		}
	}
	if s, _ := parseSealModels("*,tool:*"); !slices.Equal(s.toolRows(), []string{endpoint.FileParse.Tool, endpoint.WebFetch.Tool, endpoint.WebSearch.Tool}) {
		t.Errorf("rows of tool:* %v", s.toolRows())
	}
	// file_ocr reads pages of what file_parse parses.
	for _, csv := range []string{"*,tool:file_ocr", "glm-5,tool:web_search,tool:file_ocr"} {
		if _, err := parseSealModels(csv); err == nil || !strings.Contains(err.Error(), "tool:file_parse") {
			t.Errorf("parseSealModels(%q) = %v, want file_parse asked for", csv, err)
		}
	}
	// Alone they seal no model, so none would run.
	if _, err := parseSealModels("tool:*"); err == nil {
		t.Error("tool:* alone is taken")
	}
	for _, csv := range []string{"tool:web_serch", "*,tool:web-search", "glm-5,tool:", "tool:websearch"} {
		_, err := parseSealModels(csv)
		if err == nil || !strings.Contains(err.Error(), "unknown tool") {
			t.Errorf("parseSealModels(%q) = %v, want refused as an unknown tool", csv, err)
		}
	}
}

// K3, K19: the loop is configured only when a tool is on, and says what keeps
// it from running: responses or quotes not verified, no router, a client
// missing.
func TestToolLoopFor(t *testing.T) {
	on := sealModels{tools: map[string]bool{endpoint.WebSearch.Tool: true}}
	clients := map[string]*core.Client{endpoint.WebSearch.Tool: core.New(core.Provider{}, core.WithEndpoint(endpoint.WebSearch),
		core.WithResponseVerification(noSignatures{}, func(string, []byte) (string, error) { return "", errors.New("none") }))}
	limits := toolLoopLimits{requests: 3}
	if l, why := toolLoopFor(sealModels{}, true, true, true, clients, limits, fileCacheConfig{}); l != nil || why != "" {
		t.Errorf("no tool on: %+v %q", l, why)
	}
	for _, tc := range []struct {
		name                       string
		verify, attest, routerMode bool
		clients                    map[string]*core.Client
		want                       string
	}{
		{"ok", true, true, true, clients, ""},
		{"no verify", false, true, true, clients, "-verify-responses"},
		{"no attest", true, false, true, clients, "-attest"},
		{"direct broker", true, true, false, nil, "direct-broker"},
		{"no client", true, true, true, nil, "no client for the tool web_search"},
	} {
		l, why := toolLoopFor(on, tc.verify, tc.attest, tc.routerMode, tc.clients, limits, fileCacheConfig{})
		if l == nil || !l.On["web_search"] || len(l.On) != 1 || l.MaxInFlight != 3 ||
			(tc.want == "") != (why == "") || !strings.Contains(why, tc.want) {
			t.Errorf("%s: %+v %q", tc.name, l, why)
		}
	}
	// A reason only the loop checks is the one named too (M-d): a negative
	// cap, which parseToolLoopLimits refuses before this.
	if l, _ := toolLoopFor(on, true, true, true, clients, toolLoopLimits{requests: 7, perCaller: 3}, fileCacheConfig{}); l == nil || l.MaxInFlight != 7 || l.MaxPerCaller != 3 {
		t.Errorf("the limits do not reach the loop: %+v", l)
	}
	if l, _ := toolLoopFor(on, true, true, true, clients, toolLoopLimits{pdfs: 5, pdfsPerCaller: 3}, fileCacheConfig{ttl: time.Minute, bytes: 77}); l == nil ||
		l.MaxPDFInFlight != 5 || l.MaxPDFPerCaller != 3 || l.FileCacheTTL != time.Minute || l.FileCacheBytes != 77 {
		t.Errorf("the PDF limit or the cache's do not reach the loop: %+v", l)
	}
	if l, why := toolLoopFor(on, true, true, true, clients, toolLoopLimits{ocrPages: 9}, fileCacheConfig{}); l == nil || why != "" || l.MaxOCRInFlight != 9 {
		t.Errorf("the limit of pages does not reach the loop: %+v %q", l, why)
	}
	if _, why := toolLoopFor(on, true, true, true, clients, toolLoopLimits{ocrPages: -1}, fileCacheConfig{}); !strings.Contains(why, "scanned pages") {
		t.Errorf("negative limit of pages: %q", why)
	}
	if l, why := toolLoopFor(on, true, true, true, clients, toolLoopLimits{requests: -1}, fileCacheConfig{}); l == nil || !strings.Contains(why, "negative") {
		t.Errorf("negative cap: %+v %q", l, why)
	}
	// And so is one only the loop sees: a tool client that does not verify
	// responses (main's are built to, with -verify-responses).
	unverified := map[string]*core.Client{endpoint.WebSearch.Tool: core.New(core.Provider{}, core.WithEndpoint(endpoint.WebSearch))}
	if _, why := toolLoopFor(on, true, true, true, unverified, limits, fileCacheConfig{}); !strings.Contains(why, "does not verify responses") {
		t.Errorf("unverified tool client: %q", why)
	}
	// datetime needs no client; the preconditions of the loop itself are its too.
	clock := sealModels{tools: map[string]bool{toolloop.ToolDatetime: true}}
	if l, why := toolLoopFor(clock, true, true, true, nil, limits, fileCacheConfig{}); l == nil || !l.On["datetime"] || why != "" {
		t.Errorf("datetime alone: %+v %q", l, why)
	}
	if _, why := toolLoopFor(clock, true, true, false, nil, limits, fileCacheConfig{}); !strings.Contains(why, "direct-broker") {
		t.Errorf("datetime alone, direct broker: %q", why)
	}
	if got := toolLoopNames(&openaiproxy.ToolLoop{On: map[string]bool{"web_search": true, "web_fetch": false}}); !slices.Equal(got, []string{"web_search"}) {
		t.Errorf("names %v", got)
	}
}

// noSignatures is a signature fetcher that finds none.
type noSignatures struct{}

func (noSignatures) FetchSignature(context.Context, core.Provider, string) (proof.ChatSignature, error) {
	return proof.ChatSignature{}, errors.New("none")
}

// Once a tool runs, a `tool:` entry turns on that tool and nothing else: it
// is not a model, `*` beside it still seals every model, and `*` alone turns
// on no tool (design v3 K1). Refused: `*` beside a model, as on main, and
// `tool:` entries beside nothing that seals chat or messages.
func TestSealModelsToolEntries(t *testing.T) {
	withImplementedTools(t, allTools...)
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
		{"glm-5,tool:*", allTools, false},
		{"glm-5,tool:datetime", []string{"datetime"}, false},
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

// `tool:*` turns on every tool only when every one runs; a tool not built is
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
	withImplementedTools(t, allTools...)
	for _, csv := range []string{"*", "", "glm-5", "chatbot:*", "embedding:*,glm-5", "off", "tool"} {
		if s := mustSealModels(t, csv); s.toolsOn() || s.tools != nil {
			t.Errorf("%q turns tools on: %v", csv, s.toolNames())
		}
	}
}

// The tool rows are built only for the tools turned on, and only when
// responses are verified (design v3 K2, K3); with no tool on there is no tool
// client, and in every case one client per surface (endpoint.All). The tools
// are set on sealModels directly.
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
		{"datetime on", map[string]bool{"datetime": true}, []string{"-attest", "-verify-responses"}, nil, true},
		{"all on", map[string]bool{"web-search": true, "web-fetch": true, "file-parse": true, "datetime": true}, []string{"-attest", "-verify-responses"}, allToolRows, true},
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
	if l, err := parseToolLoopLimits(toolLoopLimits{defaultToolLoopMaxInFlight, defaultToolLoopMaxPerCaller, defaultToolLoopMaxPDF, defaultToolLoopMaxPDFPerCaller, defaultToolLoopMaxOCR}); err != nil || l != (toolLoopLimits{64, 16, 4, 2, 24}) {
		t.Errorf("defaults: %+v, %v", l, err)
	}
	if _, err := parseToolLoopLimits(toolLoopLimits{}); err != nil {
		t.Errorf("0, 0, 0: %v", err)
	}
	for _, bad := range []toolLoopLimits{{-1, 2, 4, 2, 24}, {8, -1, 4, 2, 24}, {8, 2, -1, 2, 24}, {8, 2, 4, -1, 24}, {8, 2, 4, 2, -1}} {
		if _, err := parseToolLoopLimits(bad); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	for l, want := range map[toolLoopLimits]bool{
		{64, 16, 4, 2, 1}: false, {64, 16, 4, 4, 1}: true, {64, 16, 4, 0, 1}: true, {64, 0, 4, 0, 1}: true,
		{64, 3, 4, 0, 1}: false, {64, 16, 0, 0, 1}: false, {64, 16, 1, 1, 1}: true,
	} {
		if got := l.oneCallerTakesAllPDFs(); got != want {
			t.Errorf("%+v: one caller takes all PDF slots: %v", l, got)
		}
	}
	for _, tc := range []struct {
		loop, all int
		want      bool
	}{{64, 256, false}, {31, 32, false}, {32, 32, true}, {64, 32, true}, {0, 32, true}, {64, 0, false}} {
		if got := (toolLoopLimits{requests: tc.loop}).sharesAll(tc.all); got != tc.want {
			t.Errorf("a loop cap of %d under -max-inflight %d takes every slot: %v, want %v", tc.loop, tc.all, got, tc.want)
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
	for c, small := range map[fileCacheConfig]bool{{time.Hour, 256}: true, {time.Hour, 200_000}: true, {time.Hour, defaultFileCacheBytes}: false, {time.Hour, 0}: false, {0, 256}: false} {
		if c.tooSmall(false) != small {
			t.Errorf("%+v is too small: %v", c, !small)
		}
	}
	// With scanned pages it has their pictures to keep too.
	for c, small := range map[fileCacheConfig]bool{{time.Hour, 5 << 20}: true, {time.Hour, toolloop.MaxScannedFile}: false, {time.Hour, 0}: false, {0, 256}: false} {
		if c.tooSmall(true) != small {
			t.Errorf("%+v is too small with OCR: %v", c, !small)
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
		"ZG_GATEWAY_TOOL_LOOP_MAX_INFLIGHT":       "64",
		"ZG_GATEWAY_TOOL_LOOP_MAX_PER_CALLER":     "16",
		"ZG_GATEWAY_TOOL_LOOP_MAX_PDF_INFLIGHT":   "4",
		"ZG_GATEWAY_TOOL_LOOP_MAX_PDF_PER_CALLER": "2",
		"ZG_GATEWAY_TOOL_LOOP_MAX_OCR_INFLIGHT":   "24",
		"ZG_GATEWAY_FILE_CACHE_TTL":               "1h0m0s",
		"ZG_GATEWAY_FILE_CACHE_BYTES":             "268435456",
	}
	// The binary's defaults are the compose's.
	binary := map[string]string{
		"ZG_GATEWAY_TOOL_LOOP_MAX_INFLIGHT":       "64",
		"ZG_GATEWAY_TOOL_LOOP_MAX_PER_CALLER":     "16",
		"ZG_GATEWAY_TOOL_LOOP_MAX_PDF_INFLIGHT":   "4",
		"ZG_GATEWAY_TOOL_LOOP_MAX_PDF_PER_CALLER": "2",
		"ZG_GATEWAY_TOOL_LOOP_MAX_OCR_INFLIGHT":   "24",
		"ZG_GATEWAY_FILE_CACHE_TTL":               defaultFileCacheTTL.String(),
		"ZG_GATEWAY_FILE_CACHE_BYTES":             "268435456",
	}
	if defaultToolLoopMaxInFlight != 64 || defaultToolLoopMaxPerCaller != 16 || defaultToolLoopMaxPDF != 4 || defaultToolLoopMaxPDFPerCaller != 2 || defaultToolLoopMaxOCR != 24 || defaultFileCacheBytes != 268435456 {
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

// The first deploy to turn a tool on is Phala staging, with Web Search and
// datetime;
// mainnet and tapp turn none on until staging has been checked (design v3
// K4). Every `tool:` entry of each deploy env file is listed.
func TestDeployedSealListsTurnToolsOnOnlyOnStaging(t *testing.T) {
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
		var tools []string
		for _, e := range strings.Split(strings.ToLower(string(m[1])), ",") {
			if e = strings.TrimSpace(e); strings.HasPrefix(e, toolPrefix) {
				tools = append(tools, e)
			}
		}
		want := []string(nil)
		if filepath.ToSlash(p) == "../../../deploy/phala/env/staging.env" {
			want = []string{"tool:web_search", "tool:datetime"}
		}
		if !slices.Equal(tools, want) {
			t.Errorf("%s: the seal list's tool entries are %v, want %v", p, tools, want)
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
		{"negative -tool-loop-max-pdf-per-caller", nil, []string{"-tool-loop-max-pdf-per-caller", "-2"}, "invalid tool loop limit"},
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

// newHandler mounts the tool loop on chat and messages, streamed or not
// (withToolLoop): with Web Search on and the loop unavailable (K19), a sealed
// request listing it is the gateway's 501, sent nowhere; without the option,
// the same request is sealed as before (here: the router, a stub answering
// 503, is tried).
func TestHandlerMountsTheToolLoop(t *testing.T) {
	var hits atomic.Int32
	router := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(router.Close)
	clients := map[string]*core.Client{
		endpoint.Chat.Path:      core.NewWithResolver(route.New(router.URL), core.WithEndpoint(endpoint.Chat)),
		endpoint.Anthropic.Path: core.NewWithResolver(route.New(router.URL), core.WithEndpoint(endpoint.Anthropic)),
	}
	on := sealModels{tools: map[string]bool{endpoint.WebSearch.Tool: true}}
	loop, why := toolLoopFor(on, false, false, true, nil, toolLoopLimits{}, fileCacheConfig{})
	if loop == nil || why == "" {
		t.Fatalf("loop %+v %q", loop, why)
	}
	for _, tc := range []struct {
		path, body string
	}{
		{endpoint.Chat.Path, `{"model":"m","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"0g:web_search"}]}`},
		{endpoint.Anthropic.Path, `{"model":"m","max_tokens":8,"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"0g:web_search"}]}`},
		{endpoint.Chat.Path, `{"model":"m","stream":true,"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"0g:web_search"}]}`},
		{endpoint.Anthropic.Path, `{"model":"m","stream":true,"max_tokens":8,"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"0g:web_search"}]}`},
	} {
		for _, withLoop := range []bool{true, false} {
			opts := []handlerOption{}
			if withLoop {
				opts = append(opts, withToolLoop(loop))
			}
			gw := httptest.NewServer(newHandler(clients, mustURL(t, router.URL), testOrigins(), "", "", noInFlightCap, nil, nil, nil,
				discardLogger(), opts...))
			hits.Store(0)
			req, _ := http.NewRequest(http.MethodPost, gw.URL+tc.path, strings.NewReader(tc.body))
			req.Header.Set("Authorization", "Bearer sk-user-key")
			req.Header.Set("Content-Type", "application/json")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			gw.Close()
			if withLoop && (resp.StatusCode != http.StatusNotImplemented || !strings.Contains(string(b), "tools_not_enabled") || hits.Load() != 0) {
				t.Errorf("%s with the loop: %d %s, %d router calls", tc.path, resp.StatusCode, b, hits.Load())
			}
			if !withLoop && (resp.StatusCode == http.StatusNotImplemented || hits.Load() == 0) {
				t.Errorf("%s without the loop: %d %s, %d router calls", tc.path, resp.StatusCode, b, hits.Load())
			}
		}
	}
}

// main wires the tool loop it configures (toolLoopFor) into the handler
// (withToolLoop): started with Web Search on and no -verify-responses, a
// sealed request listing 0g:web_search is the loop's 501, sent nowhere, and
// the loop's cap reports 0 whatever -tool-loop-max-inflight says, since the
// loop cannot run (L7).
func TestGatewayMainMountsTheToolLoop(t *testing.T) {
	var chats atomic.Int32
	router := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == endpoint.Chat.Path || r.URL.Path == "/v1/routing/preview" {
			chats.Add(1)
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(router.Close)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	metricsAddr := l.Addr().String()
	l.Close()
	gw := startGatewayMain(t, router.URL, nil, []string{"-seal-models", sealedModel + ",tool:web_search",
		"-tool-loop-max-inflight", "7", "-metrics-listen", metricsAddr})
	req, _ := http.NewRequest(http.MethodPost, gw+endpoint.Chat.Path,
		strings.NewReader(`{"model":"`+sealedModel+`","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"0g:web_search"}]}`))
	req.Header.Set("Authorization", "Bearer sk-user-key")
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotImplemented || !strings.Contains(string(b), "tools_not_enabled") || chats.Load() != 0 {
		t.Errorf("%d %s, %d sent to the router", resp.StatusCode, b, chats.Load())
	}
	mresp, err := http.Get("http://" + metricsAddr + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	mb, _ := io.ReadAll(mresp.Body)
	mresp.Body.Close()
	// The loop cannot run here (no -verify-responses): no cap is reported,
	// whatever -tool-loop-max-inflight says (L7).
	if !regexp.MustCompile(`(?m)^zg_gateway_tool_loop_inflight_limit 0$`).Match(mb) {
		t.Errorf("the loop's cap is not 0:\n%s", regexp.MustCompile(`(?m)^.*tool_loop_inflight.*$`).FindAll(mb, -1))
	}
}

// main wires -tool-loop-max-inflight into the loop: with every precondition
// main checks met (-verify-responses, -attest, router mode), the loop's cap is
// the one given.
func TestGatewayMainWiresTheToolLoopCap(t *testing.T) {
	router := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(router.Close)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	metricsAddr := l.Addr().String()
	l.Close()
	_, logs := startGatewayMainLog(t, router.URL, nil, []string{"-seal-models", sealedModel + ",tool:web_search,tool:datetime",
		"-attest", "-verify-responses", "-tool-loop-max-inflight", "7", "-metrics-listen", metricsAddr})
	if out := logs(); strings.Contains(out, "cannot run") || !strings.Contains(out, `tools="[datetime web_search]"`) {
		t.Fatalf("the loop cannot run, or other tools are on:\n%s", out)
	}
	mresp, err := http.Get("http://" + metricsAddr + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	mb, _ := io.ReadAll(mresp.Body)
	mresp.Body.Close()
	if !regexp.MustCompile(`(?m)^zg_gateway_tool_loop_inflight_limit 7$`).Match(mb) {
		t.Errorf("the loop's cap is not 7:\n%s", regexp.MustCompile(`(?m)^.*tool_loop_inflight.*$`).FindAll(mb, -1))
	}
}

// The PDF limit and the file cache's settings reach the loop, as main logs what
// the loop has; and a cache too small for a PDF's text is warned of.
func TestGatewayMainWiresTheFileSettings(t *testing.T) {
	router := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(router.Close)
	_, logs := startGatewayMainLog(t, router.URL, nil, []string{"-seal-models", sealedModel + ",tool:file_parse",
		"-attest", "-verify-responses", "-tool-loop-max-pdf-inflight", "3", "-tool-loop-max-pdf-per-caller", "5", "-file-cache-ttl", "7m", "-file-cache-bytes", "4096"})
	out := logs()
	on := regexp.MustCompile(`(?m)^.*msg="tool loop: tools on".*$`).FindString(out)
	if !strings.Contains(on, "max_pdf_inflight=3 max_pdf_per_caller=5 max_ocr_inflight=24 file_cache_ttl=7m0s file_cache_bytes=4096") || !strings.Contains(out, "the file cache cannot keep every PDF's text (with file_ocr") ||
		!strings.Contains(out, "one API key may take every PDF slot") {
		t.Errorf("startup:\n%s", out)
	}
	// By their environment variables, as the compose files set them.
	_, logs = startGatewayMainLog(t, router.URL, []string{"ZG_GATEWAY_TOOL_LOOP_MAX_PDF_INFLIGHT=6", "ZG_GATEWAY_TOOL_LOOP_MAX_PDF_PER_CALLER=1",
		"ZG_GATEWAY_FILE_CACHE_TTL=9m", "ZG_GATEWAY_FILE_CACHE_BYTES=8192"}, []string{"-seal-models", sealedModel + ",tool:file_parse", "-attest", "-verify-responses"})
	if out := logs(); !strings.Contains(out, "max_pdf_inflight=6 max_pdf_per_caller=1 max_ocr_inflight=24 file_cache_ttl=9m0s file_cache_bytes=8192") {
		t.Errorf("startup, from the environment:\n%s", out)
	}
	// file_ocr has the chat surface's client, and the cache its pictures to keep.
	_, logs = startGatewayMainLog(t, router.URL, []string{"ZG_GATEWAY_TOOL_LOOP_MAX_OCR_INFLIGHT=5", "ZG_GATEWAY_FILE_CACHE_BYTES=4194304"},
		[]string{"-seal-models", sealedModel + ",tool:file_parse,tool:file_ocr", "-attest", "-verify-responses"})
	if out := logs(); !strings.Contains(out, "tools=\"[file_ocr file_parse]\"") || !strings.Contains(out, "max_ocr_inflight=5") ||
		strings.Contains(out, "cannot run") || !strings.Contains(out, "the file cache cannot keep every PDF's text (with file_ocr") {
		t.Errorf("startup with file_ocr:\n%s", out)
	}
}

// K19, through main: without -verify-responses the loop cannot run, and main
// says why at startup (the tools on, then that reason, not a consequence of
// it such as the tool's client missing); a request listing the tool is 501,
// sent nowhere. A file is the loop's only with file_parse on (K7), and the
// warning says so, and that without it one is served as before. (-verify-responses without
// -attest does not start in router mode at all.)
func TestGatewayMainSaysWhyTheLoopCannotRun(t *testing.T) {
	var sent atomic.Int32
	router := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == endpoint.Chat.Path || r.URL.Path == "/v1/routing/preview" || r.URL.Path == "/v1/tools/run" {
			sent.Add(1)
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(router.Close)
	gw, logs := startGatewayMainLog(t, router.URL, nil, []string{"-seal-models", sealedModel + ",tool:web_search"})
	req, _ := http.NewRequest(http.MethodPost, gw+endpoint.Chat.Path,
		strings.NewReader(`{"model":"`+sealedModel+`","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"0g:web_search"}]}`))
	req.Header.Set("Authorization", "Bearer sk-user-key")
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotImplemented || !strings.Contains(string(b), "tools_not_enabled") || sent.Load() != 0 {
		t.Errorf("%d %s, %d sent to the router", resp.StatusCode, b, sent.Load())
	}
	out := logs()
	on := regexp.MustCompile(`(?m)^.*msg="tool loop: tools on".*$`).FindString(out)
	warn := regexp.MustCompile(`(?m)^.*msg="tool loop: cannot run.*$`).FindString(out)
	if !strings.Contains(on, `tools=[web_search]`) || !strings.Contains(warn, `missing="-verify-responses is off"`) ||
		!strings.Contains(warn, "with file_parse on attaching a file") {
		t.Errorf("startup lines:\n%s\n%s", on, warn)
	}
}

// main says at startup when the loop may take every sealed-inference slot, and
// when one API key may take every slot of the loop; and says neither when not.
func TestGatewayMainWarnsOfLoopLimits(t *testing.T) {
	router := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(router.Close)
	for _, tc := range []struct {
		all, loop, perCaller string
		takesAll, oneCaller  bool
	}{{"8", "7", "6", false, false}, {"7", "7", "6", true, false}, {"8", "7", "7", false, true}} {
		_, logs := startGatewayMainLog(t, router.URL, nil, []string{"-seal-models", sealedModel + ",tool:*", "-attest", "-verify-responses",
			"-max-inflight", tc.all, "-tool-loop-max-inflight", tc.loop, "-tool-loop-max-per-caller", tc.perCaller})
		out := logs()
		if got := strings.Contains(out, "the tool loop may take every sealed-inference slot"); got != tc.takesAll {
			t.Errorf("%+v: every slot %v\n%s", tc, got, out)
		}
		if got := strings.Contains(out, "one API key may take every tool loop slot"); got != tc.oneCaller {
			t.Errorf("%+v: one caller %v\n%s", tc, got, out)
		}
	}
}

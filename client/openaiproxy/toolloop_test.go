package openaiproxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/metrics"
	"github.com/0gfoundation/0g-pc-e2ee/client/toolloop"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/proof"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

func TestNIsOne(t *testing.T) {
	for raw, want := range map[string]bool{"": true, "null": true, "1": true, "1.0": true, "2": false, "0": false, `"1"`: false, "-1": false} {
		if got := nIsOne(json.RawMessage(raw)); got != want {
			t.Errorf("n %q: %v", raw, got)
		}
	}
}

func TestRouterShapedError(t *testing.T) {
	for body, want := range map[string]bool{
		`{"error":{"message":"x"}}`: true,
		`{"error":"x"}`:             false,
		`<html>502</html>`:          false,
		`{}`:                        false,
	} {
		if got := routerShapedError(body); got != want {
			t.Errorf("%s: %v", body, got)
		}
	}
}

// S6: the pin matches the address in any case and the identity exactly, and
// a provider with an identity is not the one without.
func TestRoundPin(t *testing.T) {
	id, other := "aliyun", "zhipu"
	p := roundPin{address: "0xAbC", identity: &id}
	for _, tc := range []struct {
		c    core.Provider
		want bool
	}{
		{core.Provider{Address: "0xabc", RouterProviderIdentity: &id}, true},
		{core.Provider{Address: "0xabd", RouterProviderIdentity: &id}, false},
		{core.Provider{Address: "0xabc", RouterProviderIdentity: &other}, false},
		{core.Provider{Address: "0xabc"}, false},
	} {
		if got := p.matches(tc.c); got != tc.want {
			t.Errorf("%+v: %v", tc.c, got)
		}
	}
	none := roundPin{address: "0xabc"}
	if !none.matches(core.Provider{Address: "0xABC"}) || none.matches(core.Provider{Address: "0xabc", RouterProviderIdentity: &id}) {
		t.Error("a pin without identity")
	}
	h := p.headers(http.Header{"X-0g-Provider-Identity": {"caller"}, "Authorization": {"k"}})
	if h.Get(headerProviderAddress) != "0xAbC" || h.Get(headerProviderIdentity) != "aliyun" || h.Get("Authorization") != "k" {
		t.Errorf("pin headers %v", h)
	}
	// A pin without identity leaves the caller's, as round 1 was sent.
	if h := none.headers(http.Header{"X-0g-Provider-Identity": {"caller"}}); h.Get(headerProviderIdentity) != "caller" ||
		h.Get(headerProviderAddress) != "0xabc" {
		t.Errorf("a pin without identity: %v", h)
	}
	if h := none.headers(nil); len(h.Values(headerProviderIdentity)) != 0 {
		t.Errorf("a pin without identity named one: %v", h)
	}
	if hasAddress(core.Provider{}) || !hasAddress(core.Provider{Address: "0x1"}) {
		t.Error("hasAddress")
	}
}

// A tool call carries no provider directive of the caller's and not its
// encrypted transit.
func TestToolHeaders(t *testing.T) {
	h := toolHeaders(http.Header{
		"X-0g-Provider-Identity": {"a"}, "X-0g-Provider-Address": {"b"}, "X-0g-Provider-Sort": {"price"},
		"X-0g-Encrypted-Transit": {"required"}, "Authorization": {"k"}, "X-0g-Other": {"o"},
	})
	if len(h) != 2 || h.Get("Authorization") != "k" || h.Get("X-0g-Other") != "o" {
		t.Errorf("%v", h)
	}
}

func TestClassifyRound(t *testing.T) {
	bg := context.Background()
	gone, cancel := context.WithCancel(bg)
	cancel()
	late, cancel2 := context.WithCancelCause(bg)
	cancel2(errLoopDeadline)
	answer := func(status int, body string) error {
		return &core.Error{Status: status, Answer: true, Body: body}
	}
	unusable := &core.Error{Status: 200, Unusable: true}
	for _, tc := range []struct {
		name           string
		caller, run    context.Context
		err            error
		sent, streamed bool
		usage          bool
		state          toolloop.State
		answered       bool
	}{
		{"ok", bg, bg, nil, true, false, false, toolloop.SM4, true},
		{"streamed with usage", bg, bg, nil, true, true, true, toolloop.SM4, true},
		// A stream that ended with no usage chunk may have been charged and
		// cannot be accounted for (H1).
		{"streamed without usage", bg, bg, nil, true, true, false, toolloop.SM7, true},
		{"gone", gone, bg, errors.New("x"), true, false, false, toolloop.SM9, false},
		{"deadline", bg, late, errors.New("x"), true, false, false, toolloop.SM8, false},
		{"not sent", bg, bg, answer(503, `{"error":{}}`), false, false, false, toolloop.SM1, false},
		{"unusable", bg, bg, unusable, true, false, false, toolloop.SM7, true},
		{"unusable after usage", bg, bg, unusable, true, true, true, toolloop.SM5, true},
		{"4xx", bg, bg, answer(400, `{"error":{}}`), true, false, false, toolloop.SM3, true},
		{"router 5xx", bg, bg, answer(502, `{"error":{"message":"x"}}`), true, false, false, toolloop.SM3, true},
		{"bare 5xx", bg, bg, answer(502, `<html>`), true, false, false, toolloop.SM3a, true},
		{"bare 5xx streamed", bg, bg, answer(502, `<html>`), true, true, false, toolloop.SM3, true},
		{"no answer", bg, bg, errors.New("reset"), true, false, false, toolloop.SM6, false},
		// T2: an answer read whole decides, whatever the caller or the
		// deadline did meanwhile; without one they decide.
		{"4xx, caller gone", gone, bg, answer(400, `{"error":{}}`), true, false, false, toolloop.SM3, true},
		{"bare 5xx, deadline", bg, late, answer(502, `<html>`), true, false, false, toolloop.SM3a, true},
		{"unusable, caller gone", gone, bg, unusable, true, false, false, toolloop.SM7, true},
		{"unusable after usage, deadline", bg, late, unusable, true, true, true, toolloop.SM5, true},
		{"unsent answer, caller gone", gone, bg, answer(503, `{"error":{}}`), false, false, false, toolloop.SM9, false},
	} {
		c := classifyRound(tc.caller, tc.run, tc.err, tc.sent, &core.ResponseMeta{}, tc.streamed, tc.usage)
		if c.State != tc.state || c.Answered != tc.answered || c.Sent != tc.sent {
			t.Errorf("%s: %+v", tc.name, c)
		}
	}
}

func TestClassifyTool(t *testing.T) {
	bg := context.Background()
	req := wire.Request{"tool": json.RawMessage(`"web-search"`), "input": json.RawMessage(`{"query":"q"}`)}
	ok := func(tool, output, units string) wire.Response {
		return wire.Response{"tool": json.RawMessage(tool), "output": json.RawMessage(output), "usage": json.RawMessage(`{"units":` + units + `}`)}
	}
	deadline, c1 := context.WithCancelCause(bg)
	c1(errToolCallDeadline)
	answer := func(status int, body string) error { return &core.Error{Status: status, Answer: true, Body: body} }
	for _, tc := range []struct {
		name  string
		call  context.Context
		resp  wire.Response
		err   error
		sent  bool
		state toolloop.State
	}{
		{"ok", bg, ok(`"web-search"`, `{"results":[]}`, "1"), nil, true, toolloop.ST5},
		{"zero units", bg, ok(`"web-search"`, `{}`, "0"), nil, true, toolloop.ST5},
		{"wrong tool", bg, ok(`"web-fetch"`, `{}`, "1"), nil, true, toolloop.ST6},
		{"two units", bg, ok(`"web-search"`, `{}`, "2"), nil, true, toolloop.ST6},
		{"negative units", bg, ok(`"web-search"`, `{}`, "-1"), nil, true, toolloop.ST6},
		{"fraction units", bg, ok(`"web-search"`, `{}`, "0.5"), nil, true, toolloop.ST6},
		{"string units", bg, ok(`"web-search"`, `{}`, `"1"`), nil, true, toolloop.ST6},
		{"null units", bg, ok(`"web-search"`, `{}`, `null`), nil, true, toolloop.ST6},
		{"output not object", bg, ok(`"web-search"`, `[]`, "1"), nil, true, toolloop.ST6},
		{"output null", bg, ok(`"web-search"`, `null`, "1"), nil, true, toolloop.ST6},
		{"not sent", bg, nil, errors.New("no provider"), false, toolloop.ST2},
		{"deadline unsent", deadline, nil, errors.New("x"), false, toolloop.ST8a},
		{"deadline sent", deadline, nil, errors.New("x"), true, toolloop.ST8},
		{"members", bg, nil, &core.Error{Status: 200, Unusable: true, Err: core.ErrToolResponseMembers}, true, toolloop.ST7},
		{"unusable", bg, nil, &core.Error{Status: 200, Unusable: true}, true, toolloop.ST6},
		{"429", bg, nil, answer(429, `{"error":{"code":"tool_busy"}}`), true, toolloop.ST3},
		{"400", bg, nil, answer(400, `{"error":{"code":"invalid_tool_input"}}`), true, toolloop.ST3},
		{"coded 503", bg, nil, answer(503, `{"error":{"code":"upstream_error"}}`), true, toolloop.ST3},
		{"uncoded 500", bg, nil, answer(500, `{"message":"x"}`), true, toolloop.ST4},
		{"billing 500", bg, nil, answer(500, `{"error":{"code":"billing_error"}}`), true, toolloop.ST4},
		{"no answer", bg, nil, errors.New("reset"), true, toolloop.ST8},
	} {
		_, c, err := classifyTool(bg, bg, tc.call, toolloop.ToolWebSearch, req, tc.resp, tc.err, tc.sent, &core.ResponseMeta{})
		if c.State != tc.state || (c.State == toolloop.ST5) != (err == nil) {
			t.Errorf("%s: %s %v", tc.name, c.State, err)
		}
		if c.State == toolloop.ST5 && !c.Answered {
			t.Errorf("%s: %+v", tc.name, c)
		}
	}
	// T2: the caller gone, and the loop's deadline, outrank the call's own.
	gone, cancel := context.WithCancel(bg)
	cancel()
	if _, c, _ := classifyTool(gone, bg, deadline, toolloop.ToolWebSearch, req, nil, errors.New("x"), true, &core.ResponseMeta{}); c.State != toolloop.ST9 {
		t.Errorf("gone: %s", c.State)
	}
	late, c3 := context.WithCancelCause(bg)
	c3(errLoopDeadline)
	if _, c, _ := classifyTool(bg, late, deadline, toolloop.ToolWebSearch, req, nil, errors.New("x"), true, &core.ResponseMeta{}); c.State != toolloop.ST9 {
		t.Errorf("loop deadline: %s", c.State)
	}
	// T2: an answer read whole decides before any of them.
	busy := answer(429, `{"error":{"code":"tool_busy"}}`)
	bad := &core.Error{Status: 200, Unusable: true}
	for _, tc := range []struct {
		name                 string
		caller, run, callCtx context.Context
		err                  error
		state                toolloop.State
	}{
		{"429, caller gone", gone, bg, bg, busy, toolloop.ST3},
		{"429, loop deadline", bg, late, bg, busy, toolloop.ST3},
		{"429, call deadline", bg, bg, deadline, busy, toolloop.ST3},
		{"unusable, caller gone", gone, bg, bg, bad, toolloop.ST6},
		{"unusable, loop deadline", bg, late, bg, bad, toolloop.ST6},
		{"uncoded 500, caller gone", gone, bg, bg, answer(500, ``), toolloop.ST4},
	} {
		if _, c, _ := classifyTool(tc.caller, tc.run, tc.callCtx, toolloop.ToolWebSearch, req, nil, tc.err, true, &core.ResponseMeta{}); c.State != tc.state || !c.Answered {
			t.Errorf("%s: %s", tc.name, c.State)
		}
	}
}

// loopResults is the sum of every tool_loop_results_total series, and the
// value of the one whose labels end in series ("" for none).
func loopResults(t *testing.T, series string) (all, one float64) {
	t.Helper()
	rec := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	for _, line := range strings.Split(rec.Body.String(), "\n") {
		name, value, ok := strings.Cut(line, " ")
		if !ok || !strings.Contains(name, "tool_loop_results_total{") {
			continue
		}
		v, _ := strconv.ParseFloat(value, 64)
		all += v
		if series != "" && strings.HasSuffix(name, series) {
			one += v
		}
	}
	return all, one
}

// postTo sends body to path on mux, as Register's handler gets it.
func postTo(mux http.Handler, w http.ResponseWriter, path, body string) {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer sk-test")
	mux.ServeHTTP(w, r)
}

const loopChatBody = `{"model":"m","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"0g:web_search"}]}`

// K2, K21, through Register: the loop is unavailable (501, sent nowhere)
// unless every tool on has a verifying client of its own row, and on a
// surface whose model client does not verify; with no tool on it is not
// there at all; otherwise it serves the request.
func TestToolLoopConfig(t *testing.T) {
	unverified := core.New(core.Provider{}, core.WithEndpoint(endpoint.WebSearch))
	verified := core.New(core.Provider{}, core.WithEndpoint(endpoint.WebSearch),
		core.WithResponseVerification(noSigs{}, noRecover))
	chatVerified := core.New(core.Provider{}, core.WithEndpoint(endpoint.Chat), core.WithResponseVerification(noSigs{}, noRecover))
	chatUnverified := core.New(core.Provider{}, core.WithEndpoint(endpoint.Chat))
	on := map[string]bool{toolloop.NameWebSearch: true}
	for _, tc := range []struct {
		name  string
		cfg   *ToolLoop
		model *core.Client
		want  string // "": served by the loop; "none": no loop
	}{
		{"none on", &ToolLoop{}, chatVerified, "none"},
		{"nil", nil, chatVerified, "none"},
		{"ok", &ToolLoop{On: on, Tools: map[string]*core.Client{endpoint.WebSearch.Tool: verified}}, chatVerified, ""},
		{"no client", &ToolLoop{On: on}, chatVerified, "unavailable"},
		{"unverified", &ToolLoop{On: on, Tools: map[string]*core.Client{endpoint.WebSearch.Tool: unverified}}, chatVerified, "unavailable"},
		{"wrong row", &ToolLoop{On: on, Tools: map[string]*core.Client{endpoint.WebSearch.Tool: chatVerified}}, chatVerified, "unavailable"},
		{"not built", &ToolLoop{On: map[string]bool{toolloop.NameWebFetch: true}}, chatVerified, "unavailable"},
		{"said so", &ToolLoop{On: on, Tools: map[string]*core.Client{endpoint.WebSearch.Tool: verified}, Unavailable: "no attest"}, chatVerified, "unavailable"},
		{"unverified surface", &ToolLoop{On: on, Tools: map[string]*core.Client{endpoint.WebSearch.Tool: verified}}, chatUnverified, "unavailable"},
	} {
		mux := http.NewServeMux()
		Register(mux, endpoint.Chat, tc.model, WithToolLoop(tc.cfg))
		misconfigured := `failure="E8",format="chat",result="misconfigured",round="0",stream="false"}`
		allBefore, before := loopResults(t, misconfigured)
		w := httptest.NewRecorder()
		body := loopChatBody
		if tc.name == "not built" {
			body = strings.Replace(body, "0g:web_search", "0g:web_fetch", 1)
		}
		postTo(mux, w, endpoint.Chat.Path, body)
		all, after := loopResults(t, misconfigured)
		refused := w.Code == http.StatusNotImplemented && strings.Contains(w.Body.String(), codeToolsNotEnabled)
		switch tc.want {
		case "none":
			if refused || all != allBefore {
				t.Errorf("%s: %d %s, loop counted %v", tc.name, w.Code, w.Body, all-allBefore)
			}
		case "":
			if refused || all-allBefore != 1 {
				t.Errorf("%s: %d %s, loop counted %v", tc.name, w.Code, w.Body, all-allBefore)
			}
		default:
			if !refused || after-before != 1 || w.Header().Get(headerShouldRetry) != "false" {
				t.Errorf("%s: %d %v %s", tc.name, w.Code, w.Header(), w.Body)
			}
		}
	}
}

// A tool that cannot run (no client of its row) is refused alone, and named at
// startup: a request that does not list it is served. A caller that sent
// preferred gets no 501, and one the tool is added for by a tool_addition does.
// datetime needs no client.
func TestToolLoopOneToolCannotRun(t *testing.T) {
	model := func(ep endpoint.Endpoint) *core.Client {
		return core.New(core.Provider{}, core.WithEndpoint(ep), core.WithResponseVerification(noSigs{}, noRecover))
	}
	fetch := core.New(core.Provider{}, core.WithEndpoint(endpoint.WebFetch), core.WithResponseVerification(noSigs{}, noRecover))
	cfg := &ToolLoop{On: map[string]bool{toolloop.NameWebSearch: true, toolloop.NameWebFetch: true, toolloop.NameDatetime: true},
		Tools: map[string]*core.Client{endpoint.WebFetch.Tool: fetch}}
	if got := cfg.Reason(); got != "no client for the tool web_search" {
		t.Errorf("reason %q", got)
	}
	if got := (&ToolLoop{On: map[string]bool{toolloop.NameDatetime: true}}).Reason(); got != "" {
		t.Errorf("datetime alone: reason %q", got)
	}
	if none := (&ToolLoop{On: map[string]bool{toolloop.NameWebSearch: true, toolloop.NameWebFetch: true}}); none.Runs() || !cfg.Runs() ||
		none.Reason() != "no client for the tool web_fetch; no client for the tool web_search" {
		t.Errorf("runs %v and %v, reason %q", none.Runs(), cfg.Runs(), none.Reason())
	}
	// The cap is reported while any tool can run, and 0 when none can.
	for want, on := range map[string]map[string]bool{
		"5": {toolloop.NameWebSearch: true, toolloop.NameDatetime: true},
		"0": {toolloop.NameWebSearch: true, toolloop.NameWebFetch: true},
	} {
		(&ToolLoop{On: on, MaxInFlight: 5}).Reason()
		rec := httptest.NewRecorder()
		metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		if !strings.Contains(rec.Body.String(), "\nzg_gateway_tool_loop_inflight_limit "+want+"\n") {
			t.Errorf("%v: the cap reported is not %s", on, want)
		}
	}
	mux := http.NewServeMux()
	Register(mux, endpoint.Chat, model(endpoint.Chat), WithToolLoop(cfg))
	Register(mux, endpoint.Anthropic, model(endpoint.Anthropic), WithToolLoop(cfg))
	const user = `{"model":"m","max_tokens":9,"messages":[{"role":"user","content":"hi"}],"tools":[`
	for _, tc := range []struct {
		name, path, body, transit string
		served, refused           bool // by the loop
	}{
		{"datetime", endpoint.Chat.Path, user + `{"type":"0g:datetime"}]}`, "", true, false},
		{"web_fetch", endpoint.Chat.Path, user + `{"type":"0g:web_fetch"},{"type":"0g:datetime"}]}`, "", true, false},
		{"web_search", endpoint.Chat.Path, user + `{"type":"0g:web_search"}]}`, "", false, true},
		{"both", endpoint.Chat.Path, user + `{"type":"0g:datetime"},{"type":"0g:web_search"}]}`, "", false, true},
		{"preferred", endpoint.Chat.Path, user + `{"type":"0g:datetime"},{"type":"0g:web_search"}]}`, "preferred", false, false},
		{"added", endpoint.Anthropic.Path, addsWebSearch, "", false, true},
		{"added, preferred", endpoint.Anthropic.Path, addsWebSearch, "preferred", false, false},
	} {
		format := map[string]string{endpoint.Chat.Path: "chat", endpoint.Anthropic.Path: "messages"}[tc.path]
		misconfigured := `failure="E8",format="` + format + `",result="misconfigured",round="0",stream="false"}`
		allBefore, before := loopResults(t, misconfigured)
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer sk-test")
		if tc.transit != "" {
			r.Header.Set(HeaderEncryptedTransit, tc.transit)
		}
		mux.ServeHTTP(w, r)
		all, after := loopResults(t, misconfigured)
		refused := w.Code == http.StatusNotImplemented && strings.Contains(w.Body.String(), codeToolsNotEnabled) && w.Header().Get(headerShouldRetry) == "false" &&
			strings.Contains(w.Body.String(), `encrypted requests: web_search"`)
		if refused != tc.refused || (after-before == 1) != tc.refused || (all-allBefore == 1) != (tc.served || tc.refused) {
			t.Errorf("%s: %d %s, loop counted %v, misconfigured %v", tc.name, w.Code, w.Body, all-allBefore, after-before)
		}
	}
}

// addsWebSearch lists datetime, and web_search by a tool_addition.
const addsWebSearch = `{"model":"m","max_tokens":9,"tools":[{"type":"0g:datetime"}],"messages":[{"role":"user","content":[{"type":"text","text":"hi"},` +
	`{"type":"tool_addition","tool":{"type":"tool_definition","definition":{"type":"0g:web_search","name":"web_search_x"}}}]}]}`

// The loop is the chat and messages surfaces' alone: on any other, a body
// listing a 0g tool is that surface's request as before, never the loop's
// (here, a loop that could only refuse).
func TestToolLoopOnlyOnChatAndMessages(t *testing.T) {
	verified := core.New(core.Provider{}, core.WithEndpoint(endpoint.WebSearch),
		core.WithResponseVerification(noSigs{}, noRecover))
	cfg := &ToolLoop{On: map[string]bool{toolloop.NameWebSearch: true}, Tools: map[string]*core.Client{endpoint.WebSearch.Tool: verified},
		Unavailable: "refuse"}
	for _, ep := range endpoint.All {
		if ep.Async {
			continue
		}
		mux := http.NewServeMux()
		Register(mux, ep, core.New(core.Provider{}, core.WithEndpoint(ep), core.WithResponseVerification(noSigs{}, noRecover)), WithToolLoop(cfg))
		allBefore, _ := loopResults(t, "")
		w := httptest.NewRecorder()
		postTo(mux, w, ep.Path, `{"model":"m","messages":[{"role":"user","content":"hi"}],"input":"x","prompt":"p","tools":[{"type":"0g:web_search"}]}`)
		all, _ := loopResults(t, "")
		_, loop := loopFormat(ep)
		refused := w.Code == http.StatusNotImplemented && strings.Contains(w.Body.String(), codeToolsNotEnabled)
		if refused != loop || (all-allBefore == 1) != loop {
			t.Errorf("%s: %d %s, loop counted %v", ep.Path, w.Code, w.Body, all-allBefore)
		}
	}
}

// E19, P2, through Register: a streaming loop request to a writer that
// cannot flush is a 500 before anything is sent, counted as E19, and its
// slot is given back: the next one is not shed.
func TestServeLoopWithoutFlusher(t *testing.T) {
	verified := core.New(core.Provider{}, core.WithEndpoint(endpoint.WebSearch),
		core.WithResponseVerification(noSigs{}, noRecover))
	chatVerified := core.New(core.Provider{}, core.WithEndpoint(endpoint.Chat), core.WithResponseVerification(noSigs{}, noRecover))
	mux := http.NewServeMux()
	Register(mux, endpoint.Chat, chatVerified, WithToolLoop(&ToolLoop{On: map[string]bool{toolloop.NameWebSearch: true},
		Tools: map[string]*core.Client{endpoint.WebSearch.Tool: verified}, MaxInFlight: 1}))
	series := `failure="E19",format="chat",result="failed",round="0",stream="true"}`
	_, before := loopResults(t, series)
	for i := range 2 {
		w := &noFlush{h: http.Header{}}
		postTo(mux, w, endpoint.Chat.Path, strings.Replace(loopChatBody, `"model"`, `"stream":true,"model"`, 1))
		if w.status != http.StatusInternalServerError || !strings.Contains(w.body.String(), "streaming not supported") {
			t.Errorf("request %d: %d %s", i+1, w.status, w.body.String())
		}
	}
	if _, after := loopResults(t, series); after-before != 2 {
		t.Errorf("E19 counted %v times, want 2", after-before)
	}
}

type noSigs struct{}

func (noSigs) FetchSignature(context.Context, core.Provider, string) (proof.ChatSignature, error) {
	return proof.ChatSignature{}, errors.New("none")
}

func noRecover(string, []byte) (string, error) { return "", errors.New("none") }

type noFlush struct {
	h      http.Header
	status int
	body   strings.Builder
}

func (n *noFlush) Header() http.Header         { return n.h }
func (n *noFlush) WriteHeader(s int)           { n.status = s }
func (n *noFlush) Write(b []byte) (int, error) { return n.body.Write(b) }

// E18 and E17 for a failure of the loop's own (Internal): the round it was
// in, the 500 unless the caller is gone.
func TestClassifyInternal(t *testing.T) {
	bg := context.Background()
	lf := classifyLoopFailure(bg, &toolloop.Internal{Round: 2, Err: errors.New("x")}, nil, nil)
	if lf.code != "E18" || lf.round != 2 || lf.status != http.StatusInternalServerError {
		t.Errorf("%+v", lf)
	}
	gone, cancel := context.WithCancel(bg)
	cancel()
	if lf := classifyLoopFailure(gone, &toolloop.Internal{Round: 2}, nil, nil); lf.code != "E17" || !lf.clientGone || lf.round != 2 {
		t.Errorf("gone: %+v", lf)
	}
}

// L7: a billed call whose total_cost is a decimal past float64's range is a
// call of unknown cost, not one that cost 0.
func TestFailedCostPastFloatRangeIsUnknown(t *testing.T) {
	metric := func(series string) float64 {
		rec := httptest.NewRecorder()
		metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		for _, line := range strings.Split(rec.Body.String(), "\n") {
			if name, value, ok := strings.Cut(line, " "); ok && strings.HasSuffix(name, series) {
				v, _ := strconv.ParseFloat(value, 64)
				return v
			}
		}
		return 0
	}
	unknown := `tool_loop_failed_cost_unknown_calls_total{kind="web-search"}`
	before := metric(unknown)
	lr := &loopRun{format: metrics.ToolFormatChat, result: metrics.ToolLoopFailedResult, failure: "E14", round: 1,
		calls: []toolloop.Call{{Kind: toolloop.ToolWebSearch, Round: 1, State: toolloop.ST6, Sent: true, Answered: true,
			Billed: true, Currency: "0g", TotalCost: "1" + strings.Repeat("0", 400)}}}
	lr.count()
	if got := metric(unknown) - before; got != 1 {
		t.Errorf("unknown cost counted %v times, want 1", got)
	}
	// A trace with no billing: a search that cost nothing, but a model round the
	// router could not price.
	unknownModel := `tool_loop_failed_cost_unknown_calls_total{kind="model"}`
	before, beforeModel := metric(unknown), metric(unknownModel)
	lr.calls = []toolloop.Call{
		{Kind: toolloop.ToolWebSearch, State: toolloop.ST6, Sent: true, Answered: true, Trace: true, NoBilling: true},
		{Kind: toolloop.KindModel, State: toolloop.SM4, Sent: true, Answered: true, Trace: true, NoBilling: true},
	}
	lr.count()
	if s, m := metric(unknown)-before, metric(unknownModel)-beforeModel; s != 0 || m != 1 {
		t.Errorf("with no billing: search unknown +%v, model unknown +%v, want 0 and 1", s, m)
	}
}

// E20, L4: of two calls of one round that could not be used, the request
// ends with, and names, the one that ended it, not the first of its state.
func TestClassifyLoopFailureNamesTheDecisiveCall(t *testing.T) {
	first := toolloop.Call{Kind: toolloop.ToolWebSearch, Round: 1, State: toolloop.ST6, Sent: true, Answered: true, Status: 200, RequestID: "r-first", AnswerID: "h-first"}
	second := first
	second.RequestID, second.AnswerID = "r-second", "h-second"
	calls := []toolloop.Call{{Kind: toolloop.KindModel, Round: 1, State: toolloop.SM4}, first, second}
	lf := classifyLoopFailure(context.Background(), &toolloop.ToolFailure{Round: 1, Tool: toolloop.ToolWebSearch, State: toolloop.ST6, Call: second}, nil, calls)
	if lf.code != "E14" || lf.requestID != "h-second" || lf.call == nil || lf.call.RequestID != "r-second" {
		t.Errorf("%+v", lf)
	}
}

// T2, E17: with the caller gone, a failure that came with an answer is
// still not written: E17, the call it ended with kept for the log.
func TestClassifyLoopFailureCallerGone(t *testing.T) {
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	bad := toolloop.Call{Kind: toolloop.ToolWebSearch, Round: 2, State: toolloop.ST6, Sent: true, Answered: true, RequestID: "r"}
	for _, err := range []error{
		&toolloop.ToolFailure{Round: 2, Tool: toolloop.ToolWebSearch, State: toolloop.ST6, Call: bad},
		&toolloop.RoundFailure{Round: 2, State: toolloop.SM3},
		&toolloop.RoundFailure{Round: 2, State: toolloop.SM7},
	} {
		lf := classifyLoopFailure(gone, err, &core.Error{Status: 400, Answer: true}, []toolloop.Call{bad})
		if lf.code != "E17" || !lf.clientGone || lf.round != 2 {
			t.Errorf("%v: %+v", err, lf)
		}
	}
	if lf := classifyLoopFailure(gone, &toolloop.ToolFailure{Round: 2, Tool: toolloop.ToolWebSearch, State: toolloop.ST6, Call: bad}, nil, nil); lf.call == nil || lf.call.RequestID != "r" {
		t.Errorf("the call is not kept: %+v", lf)
	}
}

// K19, K21: what the ToolLoop finds itself is its Reason, for the startup
// log; Unavailable, when given, comes first; a negative cap is one.
func TestToolLoopReason(t *testing.T) {
	verified := core.New(core.Provider{}, core.WithEndpoint(endpoint.WebSearch), core.WithResponseVerification(noSigs{}, noRecover))
	unverified := core.New(core.Provider{}, core.WithEndpoint(endpoint.WebSearch))
	on := map[string]bool{toolloop.NameWebSearch: true}
	for _, tc := range []struct {
		cfg  *ToolLoop
		want string
	}{
		{nil, ""},
		{&ToolLoop{}, ""},
		{&ToolLoop{On: on, Tools: map[string]*core.Client{endpoint.WebSearch.Tool: verified}}, ""},
		{&ToolLoop{On: on, Tools: map[string]*core.Client{endpoint.WebSearch.Tool: unverified}}, "does not verify responses"},
		{&ToolLoop{On: on, Tools: map[string]*core.Client{endpoint.WebSearch.Tool: unverified}, Unavailable: "-attest is off"}, "-attest is off"},
		{&ToolLoop{On: on, Tools: map[string]*core.Client{endpoint.WebSearch.Tool: verified}, MaxInFlight: -1}, "negative"},
		{&ToolLoop{On: on, Tools: map[string]*core.Client{endpoint.WebSearch.Tool: verified}, MaxPerCaller: -1}, "per caller"},
		{&ToolLoop{On: on, Tools: map[string]*core.Client{endpoint.WebSearch.Tool: verified}, MaxPDFInFlight: -1}, "negative"},
		{&ToolLoop{On: on, Tools: map[string]*core.Client{endpoint.WebSearch.Tool: verified}, MaxPDFPerCaller: -1}, "calls per caller"},
	} {
		got := tc.cfg.Reason()
		if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
			t.Errorf("%+v: %q, want %q", tc.cfg, got, tc.want)
		}
	}
	// A negative cap refuses the loop's requests (501), as any reason does.
	chatVerified := core.New(core.Provider{}, core.WithEndpoint(endpoint.Chat), core.WithResponseVerification(noSigs{}, noRecover))
	mux := http.NewServeMux()
	Register(mux, endpoint.Chat, chatVerified, WithToolLoop(&ToolLoop{On: on, Tools: map[string]*core.Client{endpoint.WebSearch.Tool: verified}, MaxInFlight: -1}))
	w := httptest.NewRecorder()
	postTo(mux, w, endpoint.Chat.Path, loopChatBody)
	if w.Code != http.StatusNotImplemented {
		t.Errorf("negative cap: %d %s", w.Code, w.Body)
	}
}

// L4: only the ids of calls the router answered are logged, never one of a
// call that got no answer.
func TestNoteLoopOutcomeLogsListedCallsOnly(t *testing.T) {
	r, rl := withRequestLog(httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil))
	calls := []toolloop.Call{
		{Kind: toolloop.KindModel, Round: 1, State: toolloop.SM4, Sent: true, Answered: true, RequestID: "listed"},
		{Kind: toolloop.ToolWebSearch, Round: 1, State: toolloop.ST8, Sent: true, RequestID: "unanswered"},
	}
	noteLoopOutcome(r.Context(), &calls[1], calls)
	if strings.Join(rl.toolRequestIDs, ",") != "listed" {
		t.Errorf("logged %v", rl.toolRequestIDs)
	}
	// Set, not added to, when the outcome is noted again.
	noteLoopOutcome(r.Context(), &calls[1], calls)
	line := func() string { return fmt.Sprint(rl.appendAttrs(nil, r, http.Header{})) }
	if !strings.Contains(line(), "tool_calls_without_id=1") {
		t.Errorf("line %s", line())
	}
	// One answered with no id counts, and one that panicked (not marked sent);
	// one never sent, or refused, does not.
	noteLoopOutcome(r.Context(), &calls[0], []toolloop.Call{calls[0],
		{Kind: toolloop.ToolWebSearch, State: toolloop.ST4, Sent: true, Answered: true},
		{Kind: toolloop.ToolWebSearch, State: toolloop.ST8},
		{Kind: toolloop.ToolWebSearch, State: toolloop.ST2},
		{Kind: toolloop.ToolWebSearch, State: toolloop.ST8a},
		{Kind: toolloop.ToolWebSearch, State: toolloop.ST3, Sent: true, Answered: true}})
	if !strings.Contains(line(), "tool_calls_without_id=2") {
		t.Errorf("line %s", line())
	}
	noteLoopOutcome(r.Context(), &calls[0], calls[:1])
	if strings.Contains(line(), "tool_calls_without_id") {
		t.Errorf("line %s", line())
	}
}

// P2a: each write to the caller is given 30 seconds in production.
func TestLoopWriteTimeout(t *testing.T) {
	if got := loopWriteTimeout.get(); got != 30*time.Second {
		t.Errorf("loopWriteTimeout %v, want 30s", got)
	}
}

// T2 (S3): a 200 the caller's context cut before it was read or verified
// whole (core.Error.Unfinished) is no answer to judge: a round is what cut it
// (SM8 for the loop's deadline, SM9 for the caller), a tool call ST8 (ST9 for
// the caller), listed either way.
func TestClassifyUnfinished(t *testing.T) {
	bg := context.Background()
	gone, cancel := context.WithCancel(bg)
	cancel()
	late, c2 := context.WithCancelCause(bg)
	c2(errLoopDeadline)
	callLate, c3 := context.WithCancelCause(bg)
	c3(errToolCallDeadline)
	cut := &core.Error{Unfinished: true}
	cutVerify := &core.Error{Unfinished: true, Unusable: true}
	for _, tc := range []struct {
		name        string
		caller, run context.Context
		err         error
		state       toolloop.State
	}{
		{"body, deadline", bg, late, cut, toolloop.SM8},
		{"verify, deadline", bg, late, cutVerify, toolloop.SM8},
		{"verify, caller gone", gone, bg, cutVerify, toolloop.SM9},
		{"verify, neither", bg, bg, cutVerify, toolloop.SM6},
	} {
		c := classifyRound(tc.caller, tc.run, tc.err, true, &core.ResponseMeta{}, false, false)
		if c.State != tc.state || !c.Answered || c.Status != 200 {
			t.Errorf("round %s: %+v", tc.name, c)
		}
	}
	req := wire.Request{"tool": json.RawMessage(`"web-search"`), "input": json.RawMessage(`{"query":"q"}`)}
	for _, tc := range []struct {
		name                 string
		caller, run, callCtx context.Context
		err                  error
		state                toolloop.State
	}{
		{"body, call deadline", bg, bg, callLate, cut, toolloop.ST8},
		{"verify, call deadline", bg, bg, callLate, cutVerify, toolloop.ST8},
		{"body, loop deadline", bg, late, bg, cut, toolloop.ST8},
		{"verify, caller gone", gone, bg, callLate, cutVerify, toolloop.ST9},
	} {
		_, c, _ := classifyTool(tc.caller, tc.run, tc.callCtx, toolloop.ToolWebSearch, req, nil, tc.err, true, &core.ResponseMeta{})
		if c.State != tc.state || !c.Listed() || c.Status != 200 {
			t.Errorf("tool %s: %+v", tc.name, c)
		}
	}
	// A PDF's parse: the request's own time is E13, not a parser that did not
	// answer, however much of the answer came.
	for _, tc := range []struct {
		cause error
		state toolloop.State
	}{{errLoopDeadline, toolloop.ST9}, {errFileParseDeadline, toolloop.SF8}, {errors.New("other"), toolloop.SF10}} {
		ctx, cancel := context.WithCancelCause(bg)
		cancel(tc.cause)
		_, c, err := classifyTool(bg, bg, ctx, toolloop.ToolFileParse, req, nil, cut, true, &core.ResponseMeta{})
		if c = fileParseState(ctx, c, err); c.State != tc.state || c.Charge() != toolloop.ChargeMaybe {
			t.Errorf("file-parse cut by %v: %+v", tc.cause, c)
		}
	}
	// Only a 400 is the file refused; the same code on a fault may be charged.
	for _, tc := range []struct {
		status int
		code   string
		state  toolloop.State
	}{{400, "file_parse_failed", toolloop.SF5}, {400, "unsupported_file_type", toolloop.SF5}, {400, "other", toolloop.SF9b},
		{422, "file_parse_failed", toolloop.SF9b}, {429, "tool_busy", toolloop.SF4}, {429, "other", toolloop.SF9b},
		{503, "tool_busy", toolloop.SF9b}, {500, "billing_error", toolloop.SF9c}, {500, "", toolloop.SF9c}} {
		e := &core.Error{Status: tc.status, Answer: true, Body: `{"error":{"message":"m","code":"` + tc.code + `"}}`}
		_, c, err := classifyTool(bg, bg, bg, toolloop.ToolFileParse, req, nil, e, true, &core.ResponseMeta{})
		if c = fileParseState(bg, c, err); c.State != tc.state {
			t.Errorf("file-parse %d %q: %+v, want %s", tc.status, tc.code, c, tc.state)
		}
	}
	// Not sent, it is not listed, as before.
	if _, c, _ := classifyTool(bg, bg, callLate, toolloop.ToolWebSearch, req, nil, cut, false, &core.ResponseMeta{}); c.Listed() || c.State != toolloop.ST8a {
		t.Errorf("unsent: %+v", c)
	}
}

// K6a: a tool mapped to false in On is not on; the ToolLoop keeps no hold of
// the caller's map; a Tools key that is no tool row is said at startup.
func TestToolLoopOnAndToolsKeys(t *testing.T) {
	verified := core.New(core.Provider{}, core.WithEndpoint(endpoint.WebSearch), core.WithResponseVerification(noSigs{}, noRecover))
	chatVerified := core.New(core.Provider{}, core.WithEndpoint(endpoint.Chat), core.WithResponseVerification(noSigs{}, noRecover))
	off := &ToolLoop{On: map[string]bool{toolloop.NameWebSearch: false}, Tools: map[string]*core.Client{endpoint.WebSearch.Tool: verified}}
	mux := http.NewServeMux()
	Register(mux, endpoint.Chat, chatVerified, WithToolLoop(off))
	allBefore, _ := loopResults(t, "")
	w := httptest.NewRecorder()
	postTo(mux, w, endpoint.Chat.Path, loopChatBody)
	if all, _ := loopResults(t, ""); all != allBefore || off.Reason() != "" {
		t.Errorf("a tool mapped to false ran the loop (%d %s), reason %q", w.Code, w.Body, off.Reason())
	}
	on := map[string]bool{toolloop.NameWebSearch: true}
	cfg := &ToolLoop{On: on, Tools: map[string]*core.Client{endpoint.WebSearch.Tool: verified}}
	if cfg.Reason() != "" {
		t.Fatalf("reason %q", cfg.Reason())
	}
	on[toolloop.NameWebFetch] = true
	if cfg.config().on[toolloop.NameWebFetch] {
		t.Error("the ToolLoop shares the caller's map")
	}
	mixed := &ToolLoop{On: map[string]bool{toolloop.NameWebSearch: true},
		Tools: map[string]*core.Client{endpoint.WebSearch.Tool: verified, toolloop.NameWebSearch: verified}}
	if r := mixed.Reason(); !strings.Contains(r, `"web_search"`) || !strings.Contains(r, "no tool row") {
		t.Errorf("a Tools key of On's spelling: %q", r)
	}
}

// L7: tool_loop_inflight_limit is the cap requests meet: the configured one,
// none where the loop cannot run.
func TestToolLoopInflightLimitGauge(t *testing.T) {
	gauge := func() float64 {
		rec := httptest.NewRecorder()
		metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		for _, line := range strings.Split(rec.Body.String(), "\n") {
			if name, value, ok := strings.Cut(line, " "); ok && strings.HasSuffix(name, "tool_loop_inflight_limit") {
				v, _ := strconv.ParseFloat(value, 64)
				return v
			}
		}
		return -1
	}
	verified := core.New(core.Provider{}, core.WithEndpoint(endpoint.WebSearch), core.WithResponseVerification(noSigs{}, noRecover))
	on := map[string]bool{toolloop.NameWebSearch: true}
	(&ToolLoop{On: on, Tools: map[string]*core.Client{endpoint.WebSearch.Tool: verified}, MaxInFlight: 7}).Reason()
	if g := gauge(); g != 7 {
		t.Errorf("available: %v, want 7", g)
	}
	(&ToolLoop{On: on, Tools: map[string]*core.Client{endpoint.WebSearch.Tool: verified}, MaxInFlight: 9, Unavailable: "no attest"}).Reason()
	if g := gauge(); g != 0 {
		t.Errorf("unavailable: %v, want 0", g)
	}
}

// A ping interval that is not positive would spin: the test hook refuses it.
func TestSetPingIntervalForTestRefusesZero(t *testing.T) {
	for _, d := range []time.Duration{0, -time.Second} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%v accepted", d)
				}
			}()
			SetPingIntervalForTest(d)()
		}()
	}
	SetPingIntervalForTest(time.Second)()
}

// A buffered round's answer is decoded with its reasoning_details as the
// provider encoded them (design v3 L5): sent back and passed on as bytes.
func TestDecodeKeepsAnswersReasoningDetails(t *testing.T) {
	details := `[{"z":"last first","a":1.50}]`
	resp, err := toolloop.Decode([]byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":"x","reasoning_details":` + details + `}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	msg := resp["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)
	if raw, ok := msg["reasoning_details"].(json.RawMessage); !ok || string(raw) != details {
		t.Errorf("reasoning_details %T %v", msg["reasoning_details"], msg["reasoning_details"])
	}
}

package toolloop

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

func fetchCall(u string) string {
	b, _ := json.Marshal(map[string]string{"url": u})
	return "web_fetch " + string(b)
}

// pages is a Tool that answers web-fetch, and gives searches to fakeTools.
type pages struct {
	fakeTools
	mu     sync.Mutex
	inputs []map[string]any
	out    map[string]string // by url
	end    map[string]Call   // by url: the call ends so
}

func (p *pages) call(ctx context.Context, round int, tool string, input map[string]any) (json.RawMessage, Call, error) {
	if tool != ToolWebFetch {
		return p.fakeTools.call(ctx, round, tool, input)
	}
	u, _ := input["url"].(string)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.inputs = append(p.inputs, input)
	if c, ok := p.end[u]; ok {
		return nil, c, fmt.Errorf("fetch failed")
	}
	out, ok := p.out[u]
	if !ok {
		b, _ := json.Marshal(map[string]any{"url": u, "title": "T\nline", "text": "page of " + u, "truncated": false})
		out = string(b)
	}
	return json.RawMessage(out), Call{Sent: true, Answered: true, State: ST5, RequestID: "f"}, nil
}

func (p *pages) urls() []string {
	var out []string
	for _, in := range p.inputs {
		u, _ := in["url"].(string)
		out = append(out, u)
	}
	slices.Sort(out)
	return out
}

type observed struct {
	mu   sync.Mutex
	seen []string
}

func (o *observed) observe(tool, outcome string, round int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.seen = append(o.seen, fmt.Sprintf("%s/%s/%d", tool, outcome, round))
}

func fetchRequest(text, options, more string) string {
	b, _ := json.Marshal(text)
	return `{"model":"m","messages":[{"role":"user","content":` + string(b) + `}],"tools":[{"type":"0g:web_fetch"` + options + `}` + more + `]}`
}

func runFetch(t *testing.T, m *fakeModel, p *pages, req string) (*Result, *observed, error) {
	t.Helper()
	o := &observed{}
	l := &Loop{Format: FormatChat, Model: m.round, Tool: p.call, Observe: o.observe}
	res, err := l.Run(context.Background(), request(t, req))
	return res, o, err
}

// A user's link is fetched, with the page length the caller chose, and the
// page goes back to the model under the gateway's own words.
func TestRunFetch(t *testing.T) {
	m := &fakeModel{answers: []string{chatCalls(fetchCall("https://A.example:443/x#frag")), chatAnswer}}
	p := &pages{}
	res, o, err := runFetch(t, m, p, fetchRequest("read https://a.example/x.", `,"max_content_tokens":100`, ""))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.inputs) != 1 || p.inputs[0]["url"] != "https://a.example/x" || p.inputs[0]["max_chars"] != 400 || len(p.inputs[0]) != 2 {
		t.Errorf("sent %v", p.inputs)
	}
	if got := toolMessages(m); len(got) != 1 || got[0] != "URL: https://a.example/x\nTitle: T line\n\npage of https://a.example/x" {
		t.Errorf("model saw %q", got)
	}
	if kinds(res.Calls) != "model/1/SM4 web-fetch/1/ST5 model/2/SM4" {
		t.Errorf("calls %s", kinds(res.Calls))
	}
	if len(res.Annotations) != 0 {
		t.Errorf("a fetched page is cited: %v", res.Annotations)
	}
	if !slices.Equal(o.seen, []string{"web-fetch/success/1"}) {
		t.Errorf("observed %v", o.seen)
	}
	tools, _ := json.Marshal(m.reqs[0]["tools"])
	if !strings.Contains(string(tools), `"name":"web_fetch"`) || !strings.Contains(string(tools), "Fetch a web page by URL") || !strings.Contains(string(tools), `"url":{`) || !strings.Contains(string(tools), `"required":["url"]`) || strings.Contains(string(tools), "linked from a page") || strings.Contains(string(tools), "web_search") {
		t.Errorf("tools declared: %s", tools)
	}
}

// K15: what may be fetched is the user's links and this request's search
// results, the latter from the round after the search.
func TestRunFetchLinkSources(t *testing.T) {
	const page = "https://found.example/q"
	m := &fakeModel{answers: []string{
		chatCalls(search("q"), fetchCall(page), fetchCall("https://assistant.example/x")),
		chatCalls(fetchCall(page), fetchCall("https://linked.example/x"), fetchCall("https://a.example/x?leak=1")),
		chatCalls(fetchCall("https://linked.example/x")),
		chatAnswer}}
	p := &pages{out: map[string]string{page: `{"text":"go to https://linked.example/x"}`}}
	req := `{"messages":[{"role":"user","content":"https://a.example/x"},{"role":"assistant","content":"https://assistant.example/x"},{"role":"user","content":"go"}],
		"tools":[{"type":"0g:web_fetch"},{"type":"0g:web_search"}]}`
	_, o, err := runFetch(t, m, p, req)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.urls(); !slices.Equal(got, []string{page}) {
		t.Errorf("fetched %v", got)
	}
	refused := 0
	for _, s := range toolMessages(m) {
		if s == resultLinkNotAllowed {
			refused++
		}
	}
	if refused != 5 {
		t.Errorf("%d links refused to the model, want 5: %q", refused, toolMessages(m))
	}
	n := 0
	for _, s := range o.seen {
		if strings.HasPrefix(s, "web-fetch/link_refused/") {
			n++
		}
	}
	if n != 5 {
		t.Errorf("observed %v", o.seen)
	}
}

// Contract v2 §5.4: a site's root is one link with its "/" and without, as the
// user and a search result write it and as the model asks for it.
func TestRunFetchRootWithoutASlash(t *testing.T) {
	m := &fakeModel{answers: []string{
		chatCalls(search("q"), fetchCall("https://a.example/")),
		chatCalls(fetchCall("https://a.example"), fetchCall("https://found.example")),
		chatAnswer}}
	p := &pages{}
	p.output = map[string]string{"q": `{"results":[{"title":"T","url":"https://found.example","content":"c"}],"sent_query":"q","redactions":[]}`}
	req := `{"messages":[{"role":"user","content":"read https://a.example, then search"}],
		"tools":[{"type":"0g:web_fetch"},{"type":"0g:web_search"}]}`
	if _, _, err := runFetch(t, m, p, req); err != nil {
		t.Fatal(err)
	}
	if got := p.urls(); !slices.Equal(got, []string{"https://a.example/", "https://found.example/"}) {
		t.Errorf("fetched %v", got)
	}
	for _, s := range toolMessages(m) {
		if s == resultLinkNotAllowed {
			t.Errorf("a link was refused: %q", toolMessages(m))
		}
	}
}

// S8: a page asked for many times is in the conversation once, as the provider
// is sent it: each copy could be 64 KiB, at no charge. A short error is each
// call's own.
func TestRunFetchGivesAPageOnce(t *testing.T) {
	const big, gone = "https://a.example/big", "https://a.example/gone"
	page, _ := json.Marshal(map[string]string{"text": "PAGE<" + strings.Repeat("&", maxResultBytes)})
	many := []string{fetchCall(gone), fetchCall(gone)}
	for range MaxRoundToolCalls - 2 {
		many = append(many, fetchCall(big))
	}
	for _, format := range []Format{FormatChat, FormatAnthropic} {
		m := &fakeModel{answers: []string{chatCalls(many...), chatCalls(fetchCall(big)), chatAnswer}}
		if format == FormatAnthropic {
			call := func(id int, u string) string {
				return fmt.Sprintf(`{"type":"tool_use","id":"t%d","name":"web_fetch","input":{"url":%q}}`, id, u)
			}
			blocks := []string{call(0, gone), call(1, gone)}
			for i := range MaxRoundToolCalls - 2 {
				blocks = append(blocks, call(i+2, big))
			}
			m.answers = []string{`{"role":"assistant","content":[` + strings.Join(blocks, ",") + `]}`, `{"role":"assistant","content":[` + call(99, big) + `]}`,
				`{"role":"assistant","content":[{"type":"text","text":"done"}]}`}
		}
		p := &pages{out: map[string]string{big: string(page), gone: `{"text":"","fetch_error":"x"}`}}
		var last json.RawMessage
		l := &Loop{Format: format, Tool: p.call, Model: func(ctx context.Context, round int, final bool, req wire.Request) (map[string]any, Call, error) {
			last = req["messages"]
			return m.round(ctx, round, final, req)
		}}
		if _, err := l.Run(context.Background(), request(t, fetchRequest(big+" "+gone, "", ""))); err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(string(last), "PAGE<"); n != 1 || len(last) > maxResultBytes+64<<10 {
			t.Errorf("%v: the page is there %d times, in %d bytes", format, n, len(last))
		}
		if a, r, e := strings.Count(string(last), resultPageAbove), strings.Index(string(last), "PAGE<"), strings.Count(string(last), resultPageUnread); a != MaxRoundToolCalls-2 || r > strings.Index(string(last), resultPageAbove) || e != 2 {
			t.Errorf("%v: %d said to be above, %d unread", format, a, e)
		}
		if len(p.inputs) != 2 {
			t.Errorf("%v: %d fetches", format, len(p.inputs))
		}
	}
}

// S8: a page is fetched once a request, whether asked for twice in a round, in
// another spelling, or in a later round, and takes one of max_uses.
func TestRunFetchesAPageOnce(t *testing.T) {
	m := &fakeModel{answers: []string{
		chatCalls(fetchCall("https://a.example/x"), fetchCall("HTTPS://a.example:443/x#2")),
		chatCalls(fetchCall("https://a.example/x"), fetchCall("https://b.example/y"), fetchCall("https://c.example/z")),
		chatAnswer}}
	p := &pages{out: map[string]string{"https://a.example/x": `{"url":"https://a.example/x","title":"","text":"","fetch_error":"page_unavailable"}`}}
	res, _, err := runFetch(t, m, p, fetchRequest("https://a.example/x https://b.example/y https://c.example/z", `,"max_uses":2`, ""))
	if err != nil {
		t.Fatal(err)
	}
	if got := p.urls(); !slices.Equal(got, []string{"https://a.example/x", "https://b.example/y"}) {
		t.Errorf("fetched %v", got)
	}
	want := []string{resultPageUnread, resultPageUnread, resultPageUnread, "URL: https://b.example/y\nTitle: T line\n\npage of https://b.example/y", resultFetchLimit}
	if got := toolMessages(m); !slices.Equal(got, want) {
		t.Errorf("model saw %q", got)
	}
	fetches := 0
	for _, c := range res.Calls {
		if c.Kind == ToolWebFetch {
			fetches++
		}
	}
	if fetches != 2 {
		t.Errorf("%d fetches recorded", fetches)
	}
}

// A call that fails is the model's error result, and may be tried again.
func TestRunFetchFailures(t *testing.T) {
	const u = "https://a.example/x"
	for _, tc := range []struct {
		c    Call
		want string
	}{
		{Call{State: ST2}, resultNoProvider},
		{Call{State: ST3, Sent: true, Answered: true, Status: 429}, resultFetchBusy},
		{Call{State: ST3, Sent: true, Answered: true, Status: 503}, resultFetchError},
		{Call{State: ST3, Sent: true, Answered: true, Status: 400}, resultFetchError}, // not about the link
		{Call{State: ST4, Sent: true, Answered: true, Status: 500}, resultFetchError},
		{Call{State: ST8, Sent: true}, resultNotInTime},
		{Call{State: ST8a}, resultNotInTime},
	} {
		m := &fakeModel{answers: []string{chatCalls(fetchCall(u)), chatCalls(fetchCall(u)), chatAnswer}}
		p := &pages{end: map[string]Call{u: tc.c}}
		if _, _, err := runFetch(t, m, p, fetchRequest(u, "", "")); err != nil {
			t.Errorf("%s: %v", tc.c.State, err)
		}
		if got := toolMessages(m); !slices.Equal(got, []string{tc.want, tc.want}) || len(p.inputs) != 2 {
			t.Errorf("%s/%d: model saw %q, %d sent", tc.c.State, tc.c.Status, got, len(p.inputs))
		}
	}
}

// A link the tool refuses as input stays refused: not sent again.
func TestRunFetchRefusedAsInput(t *testing.T) {
	const u = "https://a.example/x"
	m := &fakeModel{answers: []string{chatCalls(fetchCall(u)), chatCalls(fetchCall(u)), chatAnswer}}
	p := &pages{end: map[string]Call{u: {State: ST3, Sent: true, Answered: true, Status: 400, InputRefused: true}}}
	_, o, err := runFetch(t, m, p, fetchRequest(u, "", ""))
	if got := toolMessages(m); err != nil || !slices.Equal(got, []string{resultPageUnread, resultPageUnread}) || len(p.inputs) != 1 {
		t.Errorf("%v: model saw %q, %d sent", err, got, len(p.inputs))
	}
	if !slices.Equal(o.seen, []string{"web-fetch/tool_error/1"}) {
		t.Errorf("observed %v", o.seen)
	}
}

// A page that could not be read is an error result, on messages marked so, and
// is counted apart from a page read; the answer need not have a text.
func TestRunFetchPageUnread(t *testing.T) {
	const u = "https://a.example/x"
	for _, out := range []string{`{"text":"","fetch_error":"page_unavailable"}`, `{"fetch_error":"page_unavailable"}`} {
		m := &fakeModel{answers: []string{
			`{"type":"message","role":"assistant","stop_reason":"tool_use","content":[{"type":"tool_use","id":"t1","name":"web_fetch","input":{"url":"` + u + `"}}]}`,
			`{"type":"message","role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":"done"}]}`}}
		p, o := &pages{out: map[string]string{u: out}}, &observed{}
		l := &Loop{Format: FormatAnthropic, Model: m.round, Tool: p.call, Observe: o.observe}
		res, err := l.Run(context.Background(), request(t, fetchRequest(u, "", "")))
		if err != nil {
			t.Fatalf("%s: %v", out, err)
		}
		if sent, _ := json.Marshal(m.reqs[1]["messages"]); !strings.Contains(string(sent), `"is_error":true`) || !strings.Contains(string(sent), resultPageUnread) {
			t.Errorf("%s: model saw %s", out, sent)
		}
		if !slices.Equal(o.seen, []string{"web-fetch/page_unread/1"}) || !res.Calls[1].PageUnread {
			t.Errorf("%s: observed %v, calls %+v", out, o.seen, res.Calls)
		}
	}
}

// Four pages asked for in one round are fetched together, and all kept: with
// -race, that they do not write over each other.
func TestRunFetchPagesTogether(t *testing.T) {
	links := []string{"https://a.example/1", "https://a.example/2", "https://a.example/3", "https://a.example/4"}
	var calls []string
	for _, u := range links {
		calls = append(calls, fetchCall(u))
	}
	var all sync.WaitGroup
	all.Add(len(links))
	p := &pages{}
	m := &fakeModel{answers: []string{chatCalls(calls...), chatCalls(calls...), chatAnswer}}
	l := &Loop{Format: FormatChat, Model: m.round, Tool: func(ctx context.Context, round int, tool string, input map[string]any) (json.RawMessage, Call, error) {
		all.Done()
		inFlight := make(chan struct{})
		go func() { all.Wait(); close(inFlight) }()
		select {
		case <-inFlight: // all four
		case <-time.After(20 * time.Second):
			t.Error("not all four fetches ran together")
		}
		return p.call(ctx, round, tool, input)
	}}
	if _, err := l.Run(context.Background(), request(t, fetchRequest(strings.Join(links, " "), "", ""))); err != nil {
		t.Fatal(err)
	}
	got := toolMessages(m)
	if len(got) != 8 || len(p.inputs) != 4 {
		t.Fatalf("%d results, %d sent", len(got), len(p.inputs))
	}
	for i, u := range links {
		if !strings.HasPrefix(got[i], "URL: "+u+"\n") || got[4+i] != resultPageAbove {
			t.Errorf("%s: %q, then %q", u, got[i], got[4+i])
		}
	}
}

// A link the user did not give, looked for and refused, may still be fetched once
// a search finds it.
func TestRunFetchAfterASearchFindsTheLink(t *testing.T) {
	const page = "https://found.example/q"
	m := &fakeModel{answers: []string{chatCalls(fetchCall(page), search("q")), chatCalls(fetchCall(page)), chatAnswer}}
	p := &pages{}
	if _, _, err := runFetch(t, m, p, fetchRequest("hi", "", `,{"type":"0g:web_search"}`)); err != nil {
		t.Fatal(err)
	}
	if got := p.urls(); !slices.Equal(got, []string{page}) {
		t.Errorf("fetched %v", got)
	}
}

// The user's text is not read again for a link it does not have: were it, the
// text put there after the first look would be found.
func TestPlanDoesNotLookAgain(t *testing.T) {
	const u = "https://a.example/x"
	st := &state{l: &Loop{}, spec: spec{fetch: &fetchSpec{maxUses: 5}}, fetchLeft: 5, allowed: map[string]bool{},
		notUsers: map[string]bool{}, pages: map[string]result{}, messages: json.RawMessage(`[]`)}
	calls := []call{{name: webFetchFunction, arg: u}}
	for range 2 {
		if jobs := st.plan(context.Background(), 1, calls, make([]result, 1)); len(jobs) != 0 {
			t.Error("looked again")
		}
		st.messages = json.RawMessage(`[{"role":"user","content":"` + u + `"}]`)
	}
	// A link too long to be sent is neither looked for nor kept.
	long := []call{{name: webFetchFunction, arg: u + strings.Repeat("y", webFetchMaxURLChars)}}
	if st.plan(context.Background(), 1, long, make([]result, 1)); len(st.notUsers) != 1 {
		t.Errorf("kept %d links", len(st.notUsers))
	}
	// Cut short by the request's end, a look says nothing of the link.
	st.notUsers = map[string]bool{}
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	o := &observed{}
	st.l.Observe = o.observe
	if st.plan(ended, 1, calls, make([]result, 1)); len(o.seen) != 0 {
		t.Errorf("a link not looked for to the end is counted: %v", o.seen)
	}
	if jobs := st.plan(context.Background(), 1, calls, make([]result, 1)); len(jobs) != 1 {
		t.Error("a look cut short was taken for an answer")
	}
}

// A result with no content is cited, and may be fetched, as any other.
func TestCiteAllowsAResultWithoutContent(t *testing.T) {
	st := &state{seen: map[string]bool{}, allowed: map[string]bool{}}
	st.cite([]searchResult{{URL: "https://A.example/x"}})
	if !st.allowed["https://a.example/x"] || len(st.cites) != 1 {
		t.Errorf("allowed %v, cites %v", st.allowed, st.cites)
	}
}

// A fetch that panics ends the request, kept as a fetch that may have been charged.
func TestRunFetchPanics(t *testing.T) {
	const u = "https://a.example/x"
	m := &fakeModel{answers: []string{chatCalls(fetchCall(u))}}
	l := &Loop{Format: FormatChat, Model: m.round, Tool: func(context.Context, int, string, map[string]any) (json.RawMessage, Call, error) { panic("boom") }}
	res, err := l.Run(context.Background(), request(t, fetchRequest(u, "", "")))
	var in *Internal
	if !errors.As(err, &in) || kinds(res.Calls) != "model/1/SM4 web-fetch/1/ST8" {
		t.Errorf("%v, calls %s", err, kinds(res.Calls))
	}
}

// The page is headed by the link asked for, whatever the tool says it is.
func TestFetchOutputNamesTheLinkAskedFor(t *testing.T) {
	r, why := parseFetchOutput(json.RawMessage(`{"url":"https://other.example/","title":"T","text":"x"}`), "https://a.example/x")
	if why != "" || !strings.HasPrefix(r.text, "URL: https://a.example/x\n") || strings.Contains(r.text, "other.example") {
		t.Errorf("%q %q", r.text, why)
	}
}

// ST7: a verified answer that is not a page ends the request, charged.
func TestRunFetchBadOutput(t *testing.T) {
	const u = "https://a.example/x"
	for _, out := range []string{`{}`, `{"text":null}`, `{"text":7}`, `{"text":"x","title":[]}`, `{"text":"x","fetch_error":{}}`, `{"text":"x","url":1}`} {
		m := &fakeModel{answers: []string{chatCalls(fetchCall(u)), chatAnswer}}
		p := &pages{out: map[string]string{u: out}}
		var refused []string
		l := &Loop{Format: FormatChat, Model: m.round, Tool: p.call, Refused: func(tool, why string) { refused = append(refused, tool+"/"+why) }}
		res, err := l.Run(context.Background(), request(t, fetchRequest(u, "", "")))
		tf, ok := err.(*ToolFailure)
		if !ok || tf.State != ST7 || tf.Tool != ToolWebFetch || ChargeOf(res.Calls) != ChargeCharged || !slices.Equal(refused, []string{"web-fetch/invalid_output"}) {
			t.Errorf("%s: %v, refused %v", out, err, refused)
		}
	}
}

// K16: a page is cut for the model at 64 KiB.
func TestRunFetchCapsThePage(t *testing.T) {
	const u = "https://a.example/x"
	b, _ := json.Marshal(map[string]string{"text": strings.Repeat("界", maxResultBytes)})
	m := &fakeModel{answers: []string{chatCalls(fetchCall(u)), chatAnswer}}
	if _, _, err := runFetch(t, m, &pages{out: map[string]string{u: string(b)}}, fetchRequest(u, "", "")); err != nil {
		t.Fatal(err)
	}
	if got := toolMessages(m); len(got) != 1 || len(got[0]) > maxResultBytes || len(got[0]) < maxResultBytes-3 {
		t.Errorf("the model got %.200q", got)
	}
}

// A call with no url is told so, and is no refused link.
func TestRunFetchWithoutAURL(t *testing.T) {
	m := &fakeModel{answers: []string{chatCalls(`web_fetch {}`, `web_fetch {"url":7}`, fetchCall("  ")), chatAnswer}}
	_, o, err := runFetch(t, m, &pages{}, fetchRequest("hi", "", ""))
	if got := toolMessages(m); err != nil || !slices.Equal(got, []string{resultNoURL, resultNoURL, resultNoURL}) || len(o.seen) != 0 {
		t.Errorf("%v: %q, observed %v", err, got, o.seen)
	}
}

// With only one of the tools listed, a call of the other's name is the
// caller's own.
func TestRunFetchOnlyLeavesOtherNamesToTheCaller(t *testing.T) {
	m := &fakeModel{answers: []string{chatCalls(search("q"))}}
	res, _, err := runFetch(t, m, &pages{}, fetchRequest("hi", "", `,{"type":"function","function":{"name":"web_search"}}`))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(res.Response)
	if !strings.Contains(string(b), `"web_search"`) || res.Rounds != 1 {
		t.Errorf("the caller's call was taken: %s", b)
	}
	// And the other way round.
	m = &fakeModel{answers: []string{chatCalls(fetchCall("https://a.example/x"))}}
	res, _, err = runFetch(t, m, &pages{}, `{"messages":[{"role":"user","content":"https://a.example/x"}],"tools":[{"type":"0g:web_search"},{"type":"function","function":{"name":"web_fetch"}}]}`)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := json.Marshal(res.Response); !strings.Contains(string(b), `"web_fetch"`) || res.Rounds != 1 {
		t.Errorf("the caller's web_fetch was taken: %s", b)
	}
}

// F0: the turn told to answer has neither function tool of the loop's.
func TestRunFetchFinalTurn(t *testing.T) {
	m := &fakeModel{answers: []string{chatCalls(fetchCall("https://a.example/x"))}}
	res, _, err := runFetch(t, m, &pages{}, fetchRequest("https://a.example/x", "", `,{"type":"0g:web_search"},{"type":"function","function":{"name":"mine"}}`))
	if err != nil {
		t.Fatal(err)
	}
	last := m.reqs[len(m.reqs)-1]
	tools, _ := json.Marshal(last["tools"])
	if len(m.reqs) != MaxToolRounds+1 || strings.Contains(string(tools), "web_") || !strings.Contains(string(tools), "mine") || last["tool_choice"] != "none" {
		t.Errorf("%d rounds, final tools %s, tool_choice %v", len(m.reqs), tools, last["tool_choice"])
	}
	if b, _ := json.Marshal(res.Response); strings.Contains(string(b), "web_fetch") {
		t.Errorf("the caller got the loop's call: %s", b)
	}
}

// K11, K18: the options are the router's, in either place, the last entry's.
func TestFetchOptions(t *testing.T) {
	for tools, want := range map[string]fetchSpec{
		`{"type":"0g:web_fetch"}`: {maxUses: 5, maxChars: 20000},
		`{"type":"0g:web_fetch","max_uses":99,"max_content_tokens":999999}`: {maxUses: 20, maxChars: 100000},
		`{"type":"0g:web_fetch","max_uses":0,"max_content_tokens":-7}`:      {maxUses: 1, maxChars: 4},
		`{"type":"0g:web_fetch","max_uses":1e30,"max_content_tokens":2.9}`:  {maxUses: 20, maxChars: 8},
		`{"type":"0g:web_fetch","max_uses":"3"}`:                            {maxUses: 3, maxChars: 20000},
		`{"type":"0g:web_fetch","max_uses":"x"}`:                            {maxUses: 5, maxChars: 20000},
		`{"type":"0g:web_fetch","max_uses":null}`:                           {maxUses: 5, maxChars: 20000},
		`{"type":"openrouter:web_fetch","max_uses":2,"parameters":{"max_uses":3,"allowed_domains":["A.example"," .b.example.","","MÜNCHEN.de"],"blocked_domains":["c.example"]}}`: {
			maxUses: 3, maxChars: 20000, allowed: []string{"a.example", "b.example", "xn--mnchen-3ya.de"}, blocked: []string{"c.example"}},
		`{"type":"0g:web_fetch","max_uses":2,"parameters":7}`:    {maxUses: 5, maxChars: 20000},
		`{"type":"0g:web_fetch","max_uses":2,"parameters":null}`: {maxUses: 5, maxChars: 20000},
		// A malformed option does not take the others with it.
		`{"type":"0g:web_fetch","max_uses":"x","max_content_tokens":true,"allowed_domains":["a.example",7],"blocked_domains":["c.example"]}`: {
			maxUses: 5, maxChars: 20000, allowed: []string{"a.example"}, blocked: []string{"c.example"}},
		`{"type":"0g:web_fetch","max_uses":2},{"type":"0g:web_fetch","max_content_tokens":10}`: {maxUses: 5, maxChars: 40},
	} {
		conv, err := newConversation(request(t, `{"tools":[`+tools+`]}`))
		if err != nil {
			t.Fatal(err)
		}
		s, err := conv.extractTools()
		if err != nil || s.fetch == nil || s.search != nil {
			t.Errorf("%s: %+v, %v", tools, s, err)
			continue
		}
		if got := *s.fetch; got.maxUses != want.maxUses || got.maxChars != want.maxChars ||
			!slices.Equal(got.allowed, want.allowed) || !slices.Equal(got.blocked, want.blocked) {
			t.Errorf("%s: %+v, want %+v", tools, got, want)
		}
	}
}

// K16a, K17: the length is in characters; a domain is compared in one form.
func TestCheckURL(t *testing.T) {
	const base = "https://a.example/"
	none, allow, block := &fetchSpec{}, &fetchSpec{allowed: normalizeDomains([]string{"a.example", "münchen.de"})},
		&fetchSpec{blocked: normalizeDomains([]string{"a.example", "münchen.de"})}
	both := &fetchSpec{allowed: normalizeDomains([]string{"a.example"}), blocked: normalizeDomains([]string{"b.a.example"})}
	for _, tc := range []struct {
		s    *fetchSpec
		url  string
		want string // part of the refusal; "" for none
	}{
		{none, base + strings.Repeat("界", 2048-len(base)), ""},
		{none, base + strings.Repeat("界", 2049-len(base)), "longer than 2048 characters"},
		{none, base + strings.Repeat("a", 2048-len(base)), ""},
		{none, base + strings.Repeat("a", 2049-len(base)), "longer than 2048 characters"},
		// As it is sent: with the "/" of an empty path, without the fragment.
		{none, "https://a.example?" + strings.Repeat("q", 2048-len("https://a.example/?")), ""},
		{none, "https://a.example?" + strings.Repeat("q", 2049-len("https://a.example/?")), "longer than 2048 characters"},
		{none, "https://a.example/#" + strings.Repeat("f", 3000), ""},
		{none, "https://a.example/100%", "the url is not valid"},
		{none, "ftp://a.example/", "not an http"},
		{none, "a.example", "not an http"},
		{none, "https://", "not an http"},
		{allow, "https://sub.A.example./x", ""},
		{allow, "https://xn--mnchen-3ya.de/x", ""},
		{allow, "https://a.example:8443/x", ""},
		{allow, "https://b.example/", "not in the allowed"},
		{allow, "https://a.example@b.example/", "not in the allowed"},
		{allow, "https://nota.example.b.example/", "not in the allowed"},
		{allow, "https://xn--a.example/", "not in the allowed"},
		{both, "https://a.example/", ""},
		{both, "https://b.a.example/", "blocked"},
		{both, "https://b.example/", "not in the allowed"},
		{block, "https://b.example/", ""},
		{block, "https://nota.example/", ""},
		{block, "https://sub.A.example./x", "blocked"},
		{block, "https://a.example:8443/x", "blocked"},
		{block, "https://b.example@a.example/x", "blocked"},
		{block, "https://ａ.example/x", "blocked"},
		{block, "https://MÜNCHEN.de/x", "blocked"},
		{block, "https://xn--a.example/", "blocked"}, // cannot be told from a blocked one
	} {
		if got := tc.s.checkURL(tc.url); (got == "") != (tc.want == "") || !strings.Contains(got, tc.want) {
			t.Errorf("checkURL(%.60q) = %q, want %q", tc.url, got, tc.want)
		}
	}
	// An allow list of a name with no form does not allow everything.
	odd := &fetchSpec{allowed: normalizeDomains([]string{"xn--a.example"})}
	if odd.checkURL("https://b.example/") == "" {
		t.Error("an unreadable allow list allows everything")
	}
}

// K12: which caller names conflict follows from the tools listed; Check and
// Run answer alike.
func TestFetchNameConflict(t *testing.T) {
	for _, tc := range []struct{ tools, taken string }{
		{`{"type":"0g:web_fetch"},{"type":"function","function":{"name":"web_fetch"}}`, "web_fetch"},
		{`{"type":"0g:web_fetch"},{"name":"web_fetch"}`, "web_fetch"},
		{`{"type":"0g:web_fetch"},{"name":"web_fetch","function":"x"}`, "web_fetch"},
		{`{"type":"0g:web_fetch"},{"name":"web_search"}`, ""},
		{`{"type":"0g:web_search"},{"name":"web_fetch"}`, ""},
		{`{"type":"0g:web_fetch"},{"type":"0g:web_search"},{"name":"web_search"}`, "web_search"},
		{`{"name":"web_fetch"},{"type":"openrouter:web_fetch"},{"type":"0g:web_search"}`, "web_fetch"},
		// An entry its struct does not read: named for both tools with web_fetch
		// listed, for none with web_search alone.
		{`{"type":"0g:web_fetch"},{"type":"0g:web_search"},{"name":"web_search","function":"x"}`, "web_search"},
		{`{"type":"0g:web_search"},{"name":"web_search","function":"x"}`, ""},
	} {
		req := request(t, `{"messages":[],"tools":[`+tc.tools+`]}`)
		conv, _ := newConversation(req)
		_, run := conv.extractTools()
		for name, err := range map[string]error{"Check": Check(req), "Run": run} {
			ref, _ := err.(*Refusal)
			if (ref != nil) != (tc.taken != "") || ref != nil && (ref.Code != "tool_name_conflict" || !strings.Contains(ref.Message, `"`+tc.taken+`"`)) {
				t.Errorf("%s of %s = %v, want %q taken", name, tc.tools, err, tc.taken)
			}
		}
	}
}

// S8: a page fetched once is pointed to in a later round, without another fetch,
// charged and counted against max_uses.
func TestRunFetchReusesAPage(t *testing.T) {
	const u = "https://a.example/x"
	m := &fakeModel{answers: []string{chatCalls(fetchCall(u)), chatCalls(fetchCall(u)), chatAnswer}}
	p := &pages{}
	if _, _, err := runFetch(t, m, p, fetchRequest(u, `,"max_uses":1`, "")); err != nil {
		t.Fatal(err)
	}
	page := "URL: " + u + "\nTitle: T line\n\npage of " + u
	if got := toolMessages(m); len(p.inputs) != 1 || !slices.Equal(got, []string{page, resultPageAbove}) {
		t.Errorf("%d fetched, model saw %q", len(p.inputs), got)
	}
}

// ST1: a link the caller's own domain lists refuse is counted as refused.
func TestRunFetchCountsABlockedDomain(t *testing.T) {
	const u = "https://a.example/x"
	m := &fakeModel{answers: []string{chatCalls(fetchCall(u)), chatAnswer}}
	p := &pages{}
	_, o, err := runFetch(t, m, p, fetchRequest(u, `,"blocked_domains":["a.example"]`, ""))
	if err != nil || len(p.inputs) != 0 || !slices.Contains(o.seen, "web-fetch/link_refused/1") {
		t.Errorf("%v, %d fetched, counted %q", err, len(p.inputs), o.seen)
	}
}

// K16: a page that is not all there says so, whoever cut it.
func TestFetchOutputSaysItWasCut(t *testing.T) {
	long, _ := json.Marshal(strings.Repeat("é", maxResultBytes))
	for name, tc := range map[string]struct {
		out string
		cut bool
	}{
		"whole":          {`{"text":"t","truncated":false}`, false},
		"by the tool":    {`{"text":"t","truncated":true}`, true},
		"by the gateway": {`{"text":` + string(long) + `}`, true},
		"an odd type":    {`{"text":"t","truncated":"yes"}`, false},
	} {
		r, why := parseFetchOutput(json.RawMessage(tc.out), "https://a.example/")
		if why != "" || strings.HasSuffix(r.text, pageCutNote) != tc.cut || len(r.text) > maxResultBytes || !utf8.ValidString(r.text) {
			t.Errorf("%s: %q, %d bytes, ends %q", name, why, len(r.text), r.text[max(0, len(r.text)-60):])
		}
	}
}

// K16a: a link is measured in characters, as tool-server measures it: a search
// result's of more than 2048 bytes is fetched.
func TestRunFetchLongLinkFromASearch(t *testing.T) {
	link := "https://a.example/" + strings.Repeat("é", 1500)
	m := &fakeModel{answers: []string{chatCalls(search("q")), chatCalls(fetchCall(link)), chatAnswer}}
	fetched := ""
	l := &Loop{Format: FormatChat, Model: m.round, Tool: func(_ context.Context, _ int, tool string, in map[string]any) (json.RawMessage, Call, error) {
		c := Call{State: ST5, Sent: true, Answered: true, Status: 200}
		if tool == ToolWebSearch {
			return json.RawMessage(`{"results":[{"title":"t","url":"` + link + `","content":"c"}]}`), c, nil
		}
		fetched, _ = in["url"].(string)
		return json.RawMessage(`{"text":"page"}`), c, nil
	}}
	if _, err := l.Run(context.Background(), request(t, fetchRequest("hi", "", `,{"type":"0g:web_search"}`))); err != nil || fetched != link {
		t.Errorf("%v, fetched %.40q", err, fetched)
	}
}

// L5: a buffered round has at most as many tool calls as a streamed one.
func TestCheckRound(t *testing.T) {
	calls := func(n int, one string) string { return strings.TrimSuffix(strings.Repeat(one+",", n), ",") }
	for n, ok := range map[int]bool{0: true, MaxRoundToolCalls: true, MaxRoundToolCalls + 1: false} {
		for f, body := range map[Format]string{
			FormatChat:      `{"choices":[{"message":{"tool_calls":[` + calls(n, `{"function":{"name":"mine"}}`) + `]}}]}`,
			FormatAnthropic: `{"content":[{"type":"text","text":"x"}` + strings.Repeat(`,{"type":"tool_use","name":"web_fetch"}`, n) + `]}`,
		} {
			resp, err := Decode([]byte(body))
			if err != nil {
				t.Fatal(err)
			}
			if err := CheckRound(f, resp); (err == nil) != ok || err != nil && !errors.Is(err, ErrRoundRefused) {
				t.Errorf("%v, %d calls: %v", f, n, err)
			}
		}
	}
}

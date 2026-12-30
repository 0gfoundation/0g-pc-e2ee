package toolloop

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// fakeModel answers each round from a script of responses, recording the
// requests it got.
type fakeModel struct {
	mu      sync.Mutex
	answers []string // one per round; the last repeats
	reqs    []map[string]any
	finals  []bool
	// state, when set, ends round n in that state instead of answering.
	state map[int]State
}

func (m *fakeModel) round(_ context.Context, round int, final bool, req wire.Request) (map[string]any, Call, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, _ := json.Marshal(req)
	var conv map[string]any
	_ = json.Unmarshal(b, &conv)
	m.reqs = append(m.reqs, conv)
	m.finals = append(m.finals, final)
	c := Call{Sent: true, Answered: true, RequestID: fmt.Sprintf("m%d", round)}
	if st, ok := m.state[round]; ok {
		c.State = st
		return nil, c, fmt.Errorf("round %d failed", round)
	}
	c.State = SM4
	a := m.answers[min(round-1, len(m.answers)-1)]
	resp, err := decodeObject([]byte(a))
	if err != nil {
		panic(err)
	}
	return resp, c, nil
}

func chatCalls(calls ...string) string {
	var tcs []string
	for i, c := range calls {
		name, args, _ := strings.Cut(c, " ")
		a, _ := json.Marshal(args)
		tcs = append(tcs, fmt.Sprintf(`{"id":"c%d","type":"function","function":{"name":%q,"arguments":%s}}`, i, name, a))
	}
	return `{"choices":[{"index":0,"finish_reason":"tool_calls","message":{"role":"assistant","content":null,"tool_calls":[` + strings.Join(tcs, ",") + `]}}]}`
}

func search(q string) string {
	b, _ := json.Marshal(map[string]string{"query": q})
	return "web_search " + string(b)
}

const chatAnswer = `{"id":"x","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"done"}}],"usage":{"total_tokens":3},"x_0g_trace":{"request_id":"t"}}`

// fakeTools answers web-search calls; per query it can end a call in a
// state, hold it, or answer an output of its own.
type fakeTools struct {
	mu      sync.Mutex
	queries []string
	state   map[string]State
	status  map[string]int
	output  map[string]string
	hold    map[string]chan struct{}
	panic   map[string]bool
	// ctxs are the contexts calls ended with, by query.
	ctxs map[string]context.Context
}

func (f *fakeTools) call(ctx context.Context, round int, tool string, input map[string]any) (json.RawMessage, Call, error) {
	q, _ := input["query"].(string)
	if c, ok := f.hold[q]; ok {
		select {
		case <-c:
		case <-ctx.Done():
		}
	}
	f.mu.Lock()
	f.queries = append(f.queries, q)
	if f.ctxs == nil {
		f.ctxs = map[string]context.Context{}
	}
	f.ctxs[q] = ctx
	f.mu.Unlock()
	if f.panic[q] {
		panic("tool exploded")
	}
	c := Call{Sent: true, Answered: true, RequestID: "t-" + q}
	if ctx.Err() != nil && SiblingEnded(ctx) {
		c.State, c.Answered = STSibling, false
		return nil, c, ctx.Err()
	}
	if st, ok := f.state[q]; ok {
		c.State, c.Status = st, f.status[q]
		return nil, c, errors.New("tool failed")
	}
	c.State = ST5
	out := `{"results":[{"title":"T ` + q + `","url":"https://found.example/` + q + `","content":"c"}],"sent_query":"` + q + `","redactions":[{"type":"email","count":1}]}`
	if o, ok := f.output[q]; ok {
		out = o
	}
	return json.RawMessage(out), c, nil
}

func request(t *testing.T, s string) wire.Request {
	t.Helper()
	var r wire.Request
	if err := json.Unmarshal([]byte(s), &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func runLoop(t *testing.T, f Format, m *fakeModel, tools *fakeTools, req string) (*Result, error) {
	t.Helper()
	l := &Loop{Format: f, Model: m.round, Tool: tools.call}
	return l.Run(context.Background(), request(t, req))
}

const searchReq = `{"model":"m","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"0g:web_search","max_uses":5}]}`

// toolMessages are the tool results the model was given by its last round.
func toolMessages(m *fakeModel) []string {
	last := m.reqs[len(m.reqs)-1]
	var out []string
	for _, msg := range last["messages"].([]any) {
		mm := msg.(map[string]any)
		if mm["role"] == "tool" {
			out = append(out, mm["content"].(string))
		}
	}
	return out
}

func sorted(s []string) string {
	c := slices.Clone(s)
	slices.Sort(c)
	return strings.Join(c, ",")
}

func kinds(calls []Call) string {
	var s []string
	for _, c := range calls {
		s = append(s, fmt.Sprintf("%s/%d/%s", c.Kind, c.Round, c.State))
	}
	return strings.Join(s, " ")
}

// The router's extractWebSearchTool on origin/main, cut down to what it
// computes from `tools` (design v3 K11, K18): the oracle for max_uses.
func routerSearchUses(tools []json.RawMessage) (bool, int) {
	found, maxUses := false, webSearchDefaultUses
	for _, t := range tools {
		var h struct {
			Type string `json:"type"`
		}
		if json.Unmarshal(t, &h) == nil && h.Type == WebSearchType {
			found = true
			var u struct {
				MaxUses json.Number `json:"max_uses"`
			}
			if json.Unmarshal(t, &u) == nil {
				if n, nerr := u.MaxUses.Int64(); nerr == nil {
					maxUses = int(n)
				} else if f, ferr := u.MaxUses.Float64(); ferr == nil {
					maxUses = int(f)
				}
			}
		}
	}
	return found, min(max(maxUses, 1), webSearchMaxUses)
}

func TestToolOptionsMatchTheRouter(t *testing.T) {
	for _, tools := range []string{
		`[{"type":"0g:web_search"}]`,
		`[{"type":"0g:web_search","max_uses":3}]`,
		`[{"type":"0g:web_search","max_uses":"3"}]`,
		`[{"type":"0g:web_search","max_uses":"x"}]`,
		`[{"type":"0g:web_search","max_uses":2.9}]`,
		`[{"type":"0g:web_search","max_uses":-4}]`,
		`[{"type":"0g:web_search","max_uses":99}]`,
		`[{"type":"0g:web_search","max_uses":null}]`,
		`[{"type":"0g:web_search","max_uses":true}]`,
		`[{"Type":"0g:web_search","MAX_USES":4}]`,
		// Keys the router reads alike: the last one written wins (K18).
		`[{"type":"function","Type":"0g:web_search"}]`,
		`[{"Type":"0g:web_search","type":"function"}]`,
		`[{"type":"0g:web_search","max_uses":3,"MAX_USES":1}]`,
		`[{"type":"0g:web_search","MAX_USES":1,"max_uses":3}]`,
		`[{"type":"0g:web_search","max_uses":3},{"type":"0g:web_search"}]`,
		`[{"type":"0g:web_search","max_uses":3},{"type":"0g:web_search","max_uses":"y"}]`,
		`[{"type":"0g:web_search","max_uses":4},{"type":"0g:web_search","max_uses":2}]`,
		`[{"type":"openrouter:web_search"}]`,
		`[{"type":"function","function":{"name":"f"}}]`,
	} {
		var raws []json.RawMessage
		if err := json.Unmarshal([]byte(tools), &raws); err != nil {
			t.Fatal(err)
		}
		conv, err := newConversation(wire.Request{"tools": json.RawMessage(tools)})
		if err != nil {
			t.Fatal(err)
		}
		s, err := conv.extractTools()
		if err != nil {
			t.Fatalf("%s: %v", tools, err)
		}
		found, uses := routerSearchUses(raws)
		if (s.search != nil) != found || (found && s.search.maxUses != uses) {
			t.Errorf("%s: search %+v, router found %v uses %d", tools, s.search, found, uses)
		}
	}
}

func TestListedTools(t *testing.T) {
	for in, want := range map[string]string{
		`[{"type":"0g:web_search"}]`:                             "web_search",
		`[{"type":"0g:web_fetch"}]`:                              "web_fetch",
		`[{"type":"openrouter:web_fetch"}]`:                      "web_fetch",
		`[{"type":"openrouter:web_search"}]`:                     "",
		`[{"type":"function","function":{"name":"web_search"}}]`: "",
		`{"type":"0g:web_search"}`:                               "",
		`[{"type":"0g:web_search"},{"type":"0g:web_fetch"}]`:     "web_fetch,web_search",
		`[1,"x",{"type":"0g:web_search"}]`:                       "web_search",
		`[{"TYPE":"0g:web_search"}]`:                             "web_search",
		`null`:                                                   "",
	} {
		got := ListedTools(json.RawMessage(in))
		var names []string
		for _, n := range []string{NameWebFetch, NameWebSearch} {
			if got[n] {
				names = append(names, n)
			}
		}
		if strings.Join(names, ",") != want {
			t.Errorf("%s: listed %v, want %q", in, got, want)
		}
	}
}

// E8a, K12: a caller tool named web_search, by either name, is refused in the
// router's words; another name is not.
func TestExtractToolsNameConflict(t *testing.T) {
	for in, refused := range map[string]bool{
		`[{"type":"0g:web_search"},{"name":"web_search","input_schema":{}}]`:                true,
		`[{"type":"0g:web_search"},{"type":"function","function":{"name":"web_search"}}]`:   true,
		`[{"type":"function","function":{"name":"web_search"}},{"type":"0g:web_search"}]`:   true,
		`[{"type":"0g:web_search"},{"type":"function","function":{"name":"web_search_2"}}]`: false,
		`[{"type":"function","function":{"name":"web_search"}}]`:                            false,
		// The last key written wins, as on the router (K18).
		`[{"type":"0g:web_search"},{"name":"web_search","NAME":"x","input_schema":{}}]`: false,
		`[{"type":"0g:web_search"},{"NAME":"x","name":"web_search","input_schema":{}}]`: true,
	} {
		err := Check(request(t, `{"tools":`+in+`}`))
		var ref *Refusal
		if got := errors.As(err, &ref); got != refused {
			t.Errorf("%s: refused %v (%v), want %v", in, got, err, refused)
			continue
		}
		if refused && (ref.Status != 400 || ref.Code != "tool_name_conflict" || ref.Message != `a caller tool is already named "web_search"`) {
			t.Errorf("%s: %+v", in, ref)
		}
	}
}

// One search, then the answer: the 0g entry is replaced by the function
// tool, the result goes in as a tool message, every call is recorded in the
// order it was sent, and the answer has its citations.
func TestRunSearchThenAnswer(t *testing.T) {
	m := &fakeModel{answers: []string{chatCalls(search(" q1 ")), chatAnswer}}
	tools := &fakeTools{}
	res, err := runLoop(t, FormatChat, m, tools, searchReq)
	if err != nil {
		t.Fatal(err)
	}
	if got := kinds(res.Calls); got != "model/1/SM4 web-search/1/ST5 model/2/SM4" {
		t.Fatalf("calls %s", got)
	}
	if strings.Join(tools.queries, ",") != "q1" {
		t.Fatalf("queries %q: the query is sent trimmed", tools.queries)
	}
	for i, req := range m.reqs {
		b, _ := json.Marshal(req["tools"])
		if strings.Contains(string(b), "0g:web_search") || !strings.Contains(string(b), `"name":"web_search"`) {
			t.Errorf("round %d tools %s", i+1, b)
		}
		if req["stream"] != false {
			t.Errorf("round %d stream %v", i+1, req["stream"])
		}
	}
	if got := toolMessages(m); len(got) != 1 || !strings.Contains(got[0], "https://found.example/q1") {
		t.Fatalf("tool messages %q", got)
	}
	b, _ := json.Marshal(res.Annotations)
	if string(b) != `[{"type":"url_citation","url_citation":{"content":"c","title":"T q1","url":"https://found.example/q1"}}]` {
		t.Errorf("annotations %s", b)
	}
	var ids []string
	for _, c := range res.Calls {
		ids = append(ids, c.RequestID)
	}
	if kinds(res.Calls) != "model/1/SM4 web-search/1/ST5 model/2/SM4" || strings.Join(ids, " ") != "m1 t-q1 m2" {
		t.Errorf("calls %s, ids %q", kinds(res.Calls), ids)
	}
	if res.Rounds != 2 || res.Response == nil {
		t.Errorf("rounds %d response %v", res.Rounds, res.Response)
	}
}

// 4.1, F8, F10: rounds are streamed exactly when the loop says so, whatever
// the caller sent; a buffered round carries no stream_options.
func TestRunStreamRounds(t *testing.T) {
	for _, streamed := range []bool{false, true} {
		m := &fakeModel{answers: []string{chatAnswer}}
		l := &Loop{Format: FormatChat, StreamRounds: streamed, Model: m.round, Tool: (&fakeTools{}).call}
		req := `{"messages":[],"stream":` + fmt.Sprint(!streamed) + `,"stream_options":{"include_usage":false},"tools":[{"type":"0g:web_search"}]}`
		if _, err := l.Run(context.Background(), request(t, req)); err != nil {
			t.Fatal(err)
		}
		_, hasOpts := m.reqs[0]["stream_options"]
		if m.reqs[0]["stream"] != streamed || hasOpts != streamed {
			t.Errorf("streamed %v: round %v", streamed, m.reqs[0])
		}
	}
}

// K14a: at most 400 code points after trimming; a longer or empty query is
// not sent, and the model is told so.
func TestRunQueryLength(t *testing.T) {
	ok400 := "  " + strings.Repeat("汉", 400) + "\n"
	long := strings.Repeat("a", 401)
	m := &fakeModel{answers: []string{chatCalls(search(ok400), search(long), search("   "), `web_search {}`, `web_search {"query":3}`), chatAnswer}}
	tools := &fakeTools{}
	if _, err := runLoop(t, FormatChat, m, tools, searchReq); err != nil {
		t.Fatal(err)
	}
	if len(tools.queries) != 1 || tools.queries[0] != strings.Repeat("汉", 400) {
		t.Fatalf("sent %d queries", len(tools.queries))
	}
	got := toolMessages(m)
	if len(got) != 5 || got[1] != resultQueryTooLong || got[2] != resultNoQuery || got[3] != resultNoQuery || got[4] != resultNoQuery {
		t.Fatalf("results %q", got)
	}
}

// S7: the budget is settled in call order before any call goes out.
func TestRunBudget(t *testing.T) {
	m := &fakeModel{answers: []string{chatCalls(search("a"), search("b"), search("c")), chatCalls(search("d")), chatAnswer}}
	tools := &fakeTools{}
	res, err := runLoop(t, FormatChat, m, tools, `{"messages":[],"tools":[{"type":"0g:web_search","max_uses":2}]}`)
	if err != nil {
		t.Fatal(err)
	}
	if sorted(tools.queries) != "a,b" {
		t.Fatalf("queries %v", tools.queries)
	}
	if got := toolMessages(m); got[len(got)-1] != resultSearchLimit {
		t.Fatalf("results %q", got)
	}
	if got := kinds(res.Calls); got != "model/1/SM4 web-search/1/ST5 web-search/1/ST5 model/2/SM4 model/3/SM4" {
		t.Errorf("calls %s: a call not sent is not a call", got)
	}
	// The default is one search.
	m = &fakeModel{answers: []string{chatCalls(search("a"), search("b")), chatAnswer}}
	tools = &fakeTools{}
	if _, err := runLoop(t, FormatChat, m, tools, `{"messages":[],"tools":[{"type":"0g:web_search"}]}`); err != nil || len(tools.queries) != 1 {
		t.Fatalf("default budget: %v %v", err, tools.queries)
	}
}

// F0: after five rounds of calls the sixth is told to answer, with the
// router's note, tool_choice none and the loop's tool gone; its calls are
// dropped from the answer (4.1.2).
func TestRunRoundCap(t *testing.T) {
	m := &fakeModel{answers: []string{chatCalls(search("q"))}}
	tools := &fakeTools{}
	res, err := runLoop(t, FormatChat, m, tools, `{"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"0g:web_search","max_uses":5}],"parallel_tool_calls":true}`)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.reqs) != 6 || res.Rounds != 6 {
		t.Fatalf("%d rounds", len(m.reqs))
	}
	for i, f := range m.finals {
		if f != (i == 5) {
			t.Errorf("round %d final %v", i+1, f)
		}
	}
	last := m.reqs[5]
	if _, ok := last["tools"]; ok {
		t.Errorf("final tools %v", last["tools"])
	}
	if _, ok := last["tool_choice"]; ok {
		t.Error("tool_choice without tools")
	}
	if _, ok := last["parallel_tool_calls"]; ok {
		t.Error("parallel_tool_calls without tools")
	}
	msgs := last["messages"].([]any)
	if note := msgs[len(msgs)-1].(map[string]any); note["role"] != "user" || note["content"] != finalNote {
		t.Errorf("final note %v", note)
	}
	c0 := res.Response["choices"].([]any)[0].(map[string]any)
	msg := c0["message"].(map[string]any)
	if c0["finish_reason"] != "stop" || msg["content"] != "" || msg["tool_calls"] != nil {
		t.Errorf("final answer %v", c0)
	}
	// A caller's own tool stays, with tool_choice none.
	m = &fakeModel{answers: []string{chatCalls(search("q"), `mine {}`)}}
	res, err = runLoop(t, FormatChat, m, &fakeTools{}, `{"messages":[],"tools":[{"type":"0g:web_search","max_uses":5},{"type":"function","function":{"name":"mine"}}]}`)
	if err != nil {
		t.Fatal(err)
	}
	last = m.reqs[5]
	if last["tool_choice"] != "none" || len(last["tools"].([]any)) != 1 {
		t.Errorf("final tools %v choice %v", last["tools"], last["tool_choice"])
	}
	c0 = res.Response["choices"].([]any)[0].(map[string]any)
	if tcs := c0["message"].(map[string]any)["tool_calls"].([]any); len(tcs) != 1 || c0["finish_reason"] != "tool_calls" {
		t.Errorf("caller's call kept: %v", c0)
	}
	// Rounds that call a tool drop the caller's calls of that round (§5.3).
	if tcs := m.reqs[1]["messages"].([]any)[0].(map[string]any)["tool_calls"].([]any); len(tcs) != 1 {
		t.Errorf("assistant turn kept the caller's call: %v", tcs)
	}
}

// F0 on Anthropic: the tools stay declared, the note joins the last user turn
// (the tool results).
func TestRunAnthropicFinalTurn(t *testing.T) {
	call := `{"type":"message","role":"assistant","stop_reason":"tool_use","content":[{"type":"text","text":"let me"},{"type":"tool_use","id":"u1","name":"web_search","input":{"query":"q"}}]}`
	m := &fakeModel{answers: []string{call}}
	res, err := runLoop(t, FormatAnthropic, m, &fakeTools{}, `{"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"0g:web_search","max_uses":5}]}`)
	if err != nil {
		t.Fatal(err)
	}
	last := m.reqs[5]
	if tc, _ := last["tool_choice"].(map[string]any); tc["type"] != "none" {
		t.Errorf("tool_choice %v", last["tool_choice"])
	}
	if len(last["tools"].([]any)) != 1 {
		t.Errorf("tools %v", last["tools"])
	}
	msgs := last["messages"].([]any)
	user := msgs[len(msgs)-1].(map[string]any)
	blocks := user["content"].([]any)
	if b := blocks[len(blocks)-1].(map[string]any); b["type"] != "text" || b["text"] != finalNote {
		t.Errorf("note %v", b)
	}
	if b := blocks[0].(map[string]any); b["type"] != "tool_result" || b["tool_use_id"] != "u1" {
		t.Errorf("tool result %v", b)
	}
	if res.Response["stop_reason"] != "end_turn" || len(res.Response["content"].([]any)) != 1 {
		t.Errorf("answer %v", res.Response)
	}
}

// §1.3: ST2–ST4, ST8 and ST8a are the model's results in fixed sentences
// (K14), and the request goes on.
func TestRunToolStatesGoToTheModel(t *testing.T) {
	m := &fakeModel{answers: []string{chatCalls(search("a"), search("b"), search("c"), search("d"), search("e")), chatAnswer}}
	tools := &fakeTools{
		state:  map[string]State{"a": ST2, "b": ST3, "c": ST3, "d": ST4, "e": ST8},
		status: map[string]int{"b": 429, "c": 400, "d": 500},
	}
	var (
		omu      sync.Mutex
		outcomes []string
	)
	l := &Loop{Format: FormatChat, Model: m.round, Tool: tools.call, Observe: func(tool, outcome string, round int) {
		omu.Lock()
		defer omu.Unlock()
		outcomes = append(outcomes, fmt.Sprintf("%s:%s:%d", tool, outcome, round))
	}}
	l.Tool = func(ctx context.Context, round int, tool string, in map[string]any) (json.RawMessage, Call, error) {
		out, c, err := tools.call(ctx, round, tool, in)
		if c.State == ST2 {
			c.Sent, c.Answered = false, false
		}
		if c.State == ST8 {
			c.Answered = false
		}
		return out, c, err
	}
	res, err := l.Run(context.Background(), request(t, searchReq))
	if err != nil {
		t.Fatal(err)
	}
	got := toolMessages(m)
	want := []string{resultNoProvider, resultBusy, resultToolError, resultToolError, resultNotInTime}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("results\n%q\nwant\n%q", got, want)
	}
	for _, c := range res.Calls {
		if c.Listed() == (c.State == ST2 || c.State == ST8) {
			t.Errorf("%s: listed %v", c.State, c.Listed())
		}
	}
	if ChargeOf(res.Calls) != ChargeCharged {
		t.Errorf("charge %v", ChargeOf(res.Calls))
	}
	if sorted(outcomes) != "web-search:busy:1,web-search:failed:1,web-search:tool_error:1,web-search:tool_error:1,web-search:tool_error:1" {
		t.Errorf("outcomes %v", outcomes)
	}
	// ST8a: the call's time ran out before it was sent: the same sentence,
	// not listed, not charged, and the request goes on.
	m = &fakeModel{answers: []string{chatCalls(search("f")), chatAnswer}}
	unsent := &fakeTools{state: map[string]State{"f": ST8a}}
	l = &Loop{Format: FormatChat, Model: m.round, Tool: func(ctx context.Context, round int, tool string, in map[string]any) (json.RawMessage, Call, error) {
		out, c, err := unsent.call(ctx, round, tool, in)
		c.Sent, c.Answered = false, false
		return out, c, err
	}}
	res, err = l.Run(context.Background(), request(t, searchReq))
	if err != nil {
		t.Fatal(err)
	}
	if got := toolMessages(m); len(got) != 1 || got[0] != resultNotInTime {
		t.Errorf("ST8a result %q", got)
	}
	if kinds(res.Calls) != "model/1/SM4 web-search/1/ST8a model/2/SM4" || res.Calls[1].Charge() != ChargeNone || res.Calls[1].Listed() {
		t.Errorf("ST8a calls %s", kinds(res.Calls))
	}
}

// ST9 ends the request; the round's other calls still in flight are cancelled
// as siblings (S14), not counted as failed calls of their own, and the first
// failure is the request's (E20).
func TestRunToolFailureEndsTheRequest(t *testing.T) {
	for _, st := range []State{ST9} { // the one state that does
		hold := make(chan struct{})
		// "bad" ends only once "slow" has been launched: were it to end
		// first, "slow" would never go out (S14) and have no context to
		// look at. If it is never launched, "bad" ends after a while and the
		// calls say so.
		launched := make(chan struct{})
		var once sync.Once
		release := func() { once.Do(func() { close(launched) }) }
		stop := time.AfterFunc(10*time.Second, release)
		var progress atomic.Int32
		m := &fakeModel{answers: []string{chatCalls(search("bad"), search("slow")), chatAnswer}}
		tools := &fakeTools{state: map[string]State{"bad": st}, hold: map[string]chan struct{}{"slow": hold, "bad": launched}}
		var observed atomic.Int32
		l := &Loop{Format: FormatChat, Model: m.round, Tool: tools.call, Observe: func(string, string, int) { observed.Add(1) }, Progress: func(string) {
			if progress.Add(1) == 2 {
				release()
			}
		}}
		res, err := l.Run(context.Background(), request(t, searchReq))
		stop.Stop()
		close(hold)
		var tf *ToolFailure
		if !errors.As(err, &tf) || tf.State != st || tf.Round != 1 {
			t.Fatalf("%s: err %v", st, err)
		}
		if ctx := tools.ctxs["slow"]; ctx == nil || !SiblingEnded(ctx) {
			t.Errorf("%s: the sibling was not cancelled as one", st)
		}
		if got := kinds(res.Calls); got != "model/1/SM4 web-search/1/"+string(st)+" web-search/1/S14" {
			t.Errorf("%s: calls %s", st, got)
		}
		if len(m.reqs) != 1 || res.Response != nil {
			t.Errorf("%s: went on", st)
		}
		if n := observed.Load(); n != 1 {
			t.Errorf("%s: %d calls counted, want the one that failed", st, n)
		}
	}
}

// ST6, ST7: a 200 that cannot be used is told to the model in a fixed sentence,
// marked an error, in both formats, with nothing of why; the request goes on,
// the round's other call is not cancelled, and the call is kept as charged.
func TestRunUnusableToolAnswerGoesToTheModel(t *testing.T) {
	for _, st := range []State{ST6, ST7} {
		for _, f := range []Format{FormatChat, FormatAnthropic} {
			first, last := chatCalls(search("bad"), search("good")), chatAnswer
			if f == FormatAnthropic {
				first = `{"role":"assistant","stop_reason":"tool_use","content":[{"type":"tool_use","id":"c0","name":"web_search","input":{"query":"bad"}},` +
					`{"type":"tool_use","id":"c1","name":"web_search","input":{"query":"good"}}]}`
				last = `{"role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":"done"}]}`
			}
			m := &fakeModel{answers: []string{first, last}}
			// "good" is answered only once "bad" has been counted.
			hold := make(chan struct{})
			l := &Loop{Format: f, Model: m.round, Tool: (&fakeTools{state: map[string]State{"bad": st}, hold: map[string]chan struct{}{"good": hold}}).call,
				Observe: func(_, outcome string, _ int) {
					if outcome == OutcomeFailed {
						close(hold)
					}
				}}
			res, err := l.Run(context.Background(), request(t, searchReq))
			if err != nil || res.Response == nil {
				t.Fatalf("%s %s: %v", st, f, err)
			}
			if got := kinds(res.Calls); got != "model/1/SM4 web-search/1/"+string(st)+" web-search/1/ST5 model/2/SM4" {
				t.Errorf("%s %s: calls %s", st, f, got)
			}
			if c := res.Calls[1]; c.Charge() != ChargeCharged || !c.Listed() {
				t.Errorf("%s %s: call %+v", st, f, c)
			}
			b, _ := json.Marshal(m.reqs[1])
			told := strings.Count(string(b), "Error: the search gave no usable result; answer with what you have.")
			if told != 1 || strings.Contains(string(b), "tool failed") || !strings.Contains(string(b), "https://found.example/good") {
				t.Errorf("%s %s: the model was given %s", st, f, b)
			}
			if f == FormatAnthropic && strings.Count(string(b), `"is_error":true`) != 1 {
				t.Errorf("%s: not marked an error: %s", st, b)
			}
		}
	}
}

// Every search failing, the loop stops at max_uses calls, and still answers.
func TestRunUnusableToolAnswersCountTowardsMaxUses(t *testing.T) {
	for _, perRound := range []int{1, 2} {
		calls := slices.Repeat([]string{search("bad")}, perRound)
		m := &fakeModel{answers: []string{chatCalls(calls...), chatCalls(calls...), chatCalls(calls...), chatCalls(calls...), chatCalls(calls...), chatAnswer}}
		tools := &fakeTools{state: map[string]State{"bad": ST6}}
		res, err := runLoop(t, FormatChat, m, tools, searchReq)
		if err != nil || res.Response == nil {
			t.Fatalf("%d a round: %v", perRound, err)
		}
		if len(tools.queries) != 5 {
			t.Errorf("%d a round: %d searches, want max_uses (5)", perRound, len(tools.queries))
		}
	}
}

// ST9: the caller gone, or the request's time out, as an unusable 200 came: the
// request ends, no model round is sent after it.
func TestRunUnusableToolAnswerWithTheRequestOver(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	m := &fakeModel{answers: []string{chatCalls(search("q")), chatAnswer}}
	l := &Loop{Format: FormatChat, Model: m.round, Tool: func(context.Context, int, string, map[string]any) (json.RawMessage, Call, error) {
		cancel()
		return nil, Call{State: ST6, Sent: true, Answered: true}, errors.New("bad")
	}}
	res, err := l.Run(ctx, request(t, searchReq))
	var sp *Stopped
	if !errors.As(err, &sp) || len(m.reqs) != 1 || res.Response != nil {
		t.Errorf("%v after %d rounds", err, len(m.reqs))
	}
}

// ST7: a verified output not shaped as web-search's is refused, told to the
// model in the fixed sentence, and counted as invalid_output.
func TestRunST7(t *testing.T) {
	for name, out := range map[string]string{
		"results not a list":     `{"results":{}}`,
		"no results":             `{}`,
		"result not an object":   `{"results":[1]}`,
		"result null":            `{"results":[null]}`,
		"title not a string":     `{"results":[{"title":3}]}`,
		"sent_query not string":  `{"results":[],"sent_query":1}`,
		"redactions not a list":  `{"results":[],"redactions":{}}`,
		"redaction count string": `{"results":[],"redactions":[{"type":"x","count":"1"}]}`,
		"output not an object":   `[1]`,
	} {
		m := &fakeModel{answers: []string{chatCalls(search("q")), chatAnswer}}
		tools := &fakeTools{output: map[string]string{"q": out}}
		var refused []string
		l := &Loop{Format: FormatChat, Model: m.round, Tool: tools.call, Refused: func(tool, reason string) { refused = append(refused, tool+":"+reason) }}
		res, err := l.Run(context.Background(), request(t, searchReq))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got := kinds(res.Calls); got != "model/1/SM4 web-search/1/ST7 model/2/SM4" {
			t.Errorf("%s: calls %s", name, got)
		}
		if got := toolMessages(m); len(got) != 1 || got[0] != resultUnusable {
			t.Errorf("%s: the model was told %q", name, got)
		}
		if len(refused) != 1 || refused[0] != "web-search:invalid_output" {
			t.Errorf("%s: refused %v", name, refused)
		}
	}
	// Shapes that pass: no sent_query or redactions, nulls, extra members.
	for _, out := range []string{`{"results":[]}`, `{"results":[],"sent_query":null,"redactions":null}`, `{"results":[{"url":"u","x":1}],"other":2}`} {
		m := &fakeModel{answers: []string{chatCalls(search("q")), chatAnswer}}
		if _, err := runLoop(t, FormatChat, m, &fakeTools{output: map[string]string{"q": out}}, searchReq); err != nil {
			t.Errorf("%s: %v", out, err)
		}
	}
}

// F13: a web-search output past its bounds (5 results; a title of 1000, a
// content of 800, a url of 2048 Unicode code points) is a 2xx that cannot be
// used (ST6): the model is told so, the call listed and charged, nothing cut or cited. Each
// bound is counted in code points, so one at its bound in a three-byte script
// passes.
func TestRunSearchOutputBounds(t *testing.T) {
	result := func(title, url, content string) map[string]string {
		return map[string]string{"title": title, "url": url, "content": content}
	}
	output := func(rs ...map[string]string) string {
		b, _ := json.Marshal(map[string]any{"results": rs})
		return string(b)
	}
	n := func(s string, k int) string { return strings.Repeat(s, k) }
	url := func(k int) string { return "https://e.example/" + n("a", k-len("https://e.example/")) }
	urlCJK := func(k int) string { return "https://e.example/" + n("界", k-len("https://e.example/")) }
	ok := result("t", "https://e.example/", "c")
	for _, tc := range []struct {
		name string
		out  string
		pass bool
	}{
		{"5 results", output(ok, ok, ok, ok, ok), true},
		{"6 results", output(ok, ok, ok, ok, ok, ok), false},
		{"title 1000", output(result(n("t", 1000), "u", "c")), true},
		{"title 1000 CJK", output(result(n("題", 1000), "u", "c")), true},
		{"title 1001", output(result(n("t", 1001), "u", "c")), false},
		{"title 1001 CJK", output(result(n("題", 1001), "u", "c")), false},
		{"content 800", output(result("t", "u", n("c", 800))), true},
		{"content 800 CJK", output(result("t", "u", n("内", 800))), true},
		{"content 801", output(result("t", "u", n("c", 801))), false},
		{"content 801 CJK", output(result("t", "u", n("内", 801))), false},
		{"url 2048", output(result("t", url(2048), "c")), true},
		{"url 2048 CJK", output(result("t", urlCJK(2048), "c")), true},
		{"url 2049", output(result("t", url(2049), "c")), false},
		{"url 2049 CJK", output(result("t", urlCJK(2049), "c")), false},
		{"second result past", output(ok, result(n("t", 1001), "u", "c")), false},
		// The other members' bounds (F13): a published_date is YYYY-MM-DD; a
		// sent_query of at most 2000, at most 100 redactions, each type at
		// most 64 code points.
		{"date", `{"results":[{"url":"u","published_date":"2025-01-02"}]}`, true},
		{"date null", `{"results":[{"url":"u","published_date":null}]}`, true},
		{"date unpadded", `{"results":[{"url":"u","published_date":"2025-1-02"}]}`, false},
		{"date timestamp", `{"results":[{"url":"u","published_date":"2025-01-02T00:00:00Z"}]}`, false},
		{"date empty", `{"results":[{"url":"u","published_date":""}]}`, false},
		{"date words", `{"results":[{"url":"u","published_date":"` + n("y", 5000) + `"}]}`, false},
		{"sent_query 2000", `{"results":[],"sent_query":"` + n("q", 2000) + `"}`, true},
		{"sent_query 2000 CJK", `{"results":[],"sent_query":"` + n("查", 2000) + `"}`, true},
		{"sent_query 2001", `{"results":[],"sent_query":"` + n("q", 2001) + `"}`, false},
		{"sent_query 2001 CJK", `{"results":[],"sent_query":"` + n("查", 2001) + `"}`, false},
		{"100 redactions", `{"results":[],"redactions":[` + strings.TrimSuffix(n(`{"type":"email","count":1},`, 100), ",") + `]}`, true},
		{"101 redactions", `{"results":[],"redactions":[` + strings.TrimSuffix(n(`{"type":"email","count":1},`, 101), ",") + `]}`, false},
		{"type 64 CJK", `{"results":[],"redactions":[{"type":"` + n("型", 64) + `","count":1}]}`, true},
		{"type 65", `{"results":[],"redactions":[{"type":"` + n("t", 65) + `","count":1}]}`, false},
		{"type 65 CJK", `{"results":[],"redactions":[{"type":"` + n("型", 65) + `","count":1}]}`, false},
	} {
		m := &fakeModel{answers: []string{chatCalls(search("q")), chatAnswer}}
		tools := &fakeTools{output: map[string]string{"q": tc.out}}
		var refused []string
		l := &Loop{Format: FormatChat, Model: m.round, Tool: tools.call, Refused: func(tool, reason string) { refused = append(refused, tool+":"+reason) }}
		res, err := l.Run(context.Background(), request(t, searchReq))
		if tc.pass {
			if err != nil || len(refused) != 0 {
				t.Errorf("%s: %v %v", tc.name, err, refused)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if got := toolMessages(m); len(got) != 1 || got[0] != resultUnusable {
			t.Errorf("%s: the model was told %q", tc.name, got)
		}
		if got := kinds(res.Calls); got != "model/1/SM4 web-search/1/ST6 model/2/SM4" || res.Calls[1].Charge() != ChargeCharged || !res.Calls[1].Listed() {
			t.Errorf("%s: calls %s", tc.name, got)
		}
		if len(refused) != 1 || refused[0] != "web-search:invalid_output" || res.Annotations != nil || len(m.reqs) != 2 {
			t.Errorf("%s: refused %v, cited %v, %d rounds", tc.name, refused, res.Annotations, len(m.reqs))
		}
	}
}

// S9: Result.Calls is in the order calls were sent, not finished.
func TestRunCallsInSendOrder(t *testing.T) {
	hold := make(chan struct{})
	m := &fakeModel{answers: []string{chatCalls(search("first"), search("second")), chatAnswer}}
	tools := &fakeTools{hold: map[string]chan struct{}{"first": hold}}
	go func() {
		for {
			tools.mu.Lock()
			n := len(tools.queries)
			tools.mu.Unlock()
			if n == 1 {
				close(hold)
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()
	res, err := runLoop(t, FormatChat, m, tools, searchReq)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(tools.queries, ",") != "second,first" {
		t.Fatalf("finished %v", tools.queries)
	}
	if res.Calls[1].RequestID != "t-first" || res.Calls[2].RequestID != "t-second" {
		t.Errorf("calls %+v", res.Calls)
	}
	if got := toolMessages(m); !strings.Contains(got[0], "first") || !strings.Contains(got[1], "second") {
		t.Errorf("results out of call order: %q", got)
	}
}

// S14, E18: a tool call that panics ends the request as an internal error.
func TestRunRecoversAToolPanic(t *testing.T) {
	m := &fakeModel{answers: []string{chatCalls(search("boom")), chatAnswer}}
	res, err := runLoop(t, FormatChat, m, &fakeTools{panic: map[string]bool{"boom": true}}, searchReq)
	var in *Internal
	if !errors.As(err, &in) {
		t.Fatalf("err %v", err)
	}
	// B3: the panic is kept, its value and stack, for the log.
	if !strings.Contains(in.Err.Error(), "tool exploded") || !strings.Contains(string(in.Stack), "fakeTools") {
		t.Errorf("Internal %v, stack %s", in.Err, in.Stack)
	}
	// The call that panicked may have been sent: kept as maybe charged, not
	// listed (S2, S4), so the 500 says X-Should-Retry: false.
	if got := kinds(res.Calls); got != "model/1/SM4 web-search/1/ST8" {
		t.Errorf("calls %q", got)
	}
	if ChargeOf(res.Calls) != ChargeCharged || res.Calls[1].Charge() != ChargeMaybe || res.Calls[1].Listed() {
		t.Errorf("calls %+v", res.Calls)
	}
}

// A model round's failure ends the request with its state.
func TestRunRoundFailure(t *testing.T) {
	m := &fakeModel{answers: []string{chatCalls(search("q")), chatAnswer}, state: map[int]State{2: SM7}}
	res, err := runLoop(t, FormatChat, m, &fakeTools{}, searchReq)
	var rf *RoundFailure
	if !errors.As(err, &rf) || rf.Round != 2 || rf.State != SM7 {
		t.Fatalf("err %v", err)
	}
	if got := kinds(res.Calls); got != "model/1/SM4 web-search/1/ST5 model/2/SM7" {
		t.Errorf("calls %s", got)
	}
}

// K21: a zero Loop does not panic and runs nothing.
func TestZeroLoop(t *testing.T) {
	var l Loop
	if _, err := l.Run(context.Background(), request(t, searchReq)); err == nil {
		t.Fatal("ran")
	}
}

// K16: a result is at most 64 KiB, cut at a character boundary.
func TestRunCapsTheResult(t *testing.T) {
	// Five results at F13's bounds, in a script of four bytes a character,
	// reach it.
	c := "😀"
	var results []any
	for range maxSearchResults {
		results = append(results, map[string]string{"title": strings.Repeat(c, maxResultTitle),
			"url": "https://x/" + strings.Repeat(c, maxResultURLChars-10), "content": strings.Repeat(c, maxResultContent), "published_date": "2025-01-02"})
	}
	out, _ := json.Marshal(map[string]any{"results": results})
	m := &fakeModel{answers: []string{chatCalls(search("q")), chatAnswer}}
	if _, err := runLoop(t, FormatChat, m, &fakeTools{output: map[string]string{"q": string(out)}}, searchReq); err != nil {
		t.Fatal(err)
	}
	got := toolMessages(m)[0]
	if len(got) > maxResultBytes || len(got) < maxResultBytes-3 || !utf8.ValidString(got) {
		t.Errorf("result %d bytes", len(got))
	}
}

// F13: citations across rounds, deduped by URL as given, in first-seen
// order; content left out when empty.
func TestRunCitations(t *testing.T) {
	m := &fakeModel{answers: []string{chatCalls(search("a")), chatCalls(search("b")), chatAnswer}}
	tools := &fakeTools{output: map[string]string{
		"a": `{"results":[{"title":"A","url":"https://x/1","content":""},{"title":"B","url":"https://x/2","content":"b"}]}`,
		"b": `{"results":[{"title":"B2","url":"https://x/2"},{"title":"C","url":"HTTPS://x/1"}]}`,
	}}
	res, err := runLoop(t, FormatChat, m, tools, searchReq)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(res.Annotations)
	want := `[{"type":"url_citation","url_citation":{"title":"A","url":"https://x/1"}},{"type":"url_citation","url_citation":{"content":"b","title":"B","url":"https://x/2"}},{"type":"url_citation","url_citation":{"title":"C","url":"HTTPS://x/1"}}]`
	if string(b) != want {
		t.Errorf("annotations\n %s\nwant\n %s", b, want)
	}
	// F15: none without results.
	m = &fakeModel{answers: []string{chatAnswer}}
	res, _ = runLoop(t, FormatChat, m, &fakeTools{}, searchReq)
	if res.Annotations != nil {
		t.Errorf("annotations %v", res.Annotations)
	}
	if _, ok := Answer(FormatChat, res.Response, res.Calls, res.Annotations)["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)["annotations"]; ok {
		t.Error("F15: annotations written without results")
	}
}

// DeepSeek's reasoning_content stays in the assistant turn sent back.
func TestRunKeepsReasoningContent(t *testing.T) {
	call := `{"choices":[{"finish_reason":"tool_calls","message":{"role":"assistant","content":null,"reasoning_content":"think","annotations":[1],"tool_calls":[{"id":"c","type":"function","function":{"name":"web_search","arguments":"{\"query\":\"q\"}"}}]}}]}`
	m := &fakeModel{answers: []string{call, chatAnswer}}
	if _, err := runLoop(t, FormatChat, m, &fakeTools{}, searchReq); err != nil {
		t.Fatal(err)
	}
	a := m.reqs[1]["messages"].([]any)[1].(map[string]any)
	if a["reasoning_content"] != "think" || a["annotations"] != nil {
		t.Errorf("assistant turn %v", a)
	}
}

// §1: the charge and listing of every state.
func TestCallChargeAndListing(t *testing.T) {
	for st, want := range map[State]Charge{
		SM1: ChargeNone, SM3: ChargeNone, SM3a: ChargeMaybe, SM4: ChargeCharged, SM5: ChargeCharged,
		SM6: ChargeMaybe, SM7: ChargeMaybe, ST2: ChargeNone, ST3: ChargeNone, ST4: ChargeMaybe,
		ST5: ChargeCharged, ST6: ChargeCharged, ST7: ChargeCharged, ST8: ChargeMaybe, ST8a: ChargeNone,
	} {
		if got := (Call{State: st, Sent: true}).Charge(); got != want {
			t.Errorf("%s: charge %v, want %v", st, got, want)
		}
	}
	for _, st := range []State{SM8, SM9, ST9, STSibling} {
		if (Call{State: st, Sent: true}).Charge() != ChargeMaybe || (Call{State: st}).Charge() != ChargeNone {
			t.Errorf("%s: a call cut short is maybe charged exactly when it was sent", st)
		}
	}
	if (Call{Sent: true}).Listed() || (Call{Answered: true}).Listed() || !(Call{Sent: true, Answered: true}).Listed() {
		t.Error("S3: listed exactly when sent and answered")
	}
	if ChargeOf([]Call{{State: SM6, Sent: true}}) != ChargeMaybe {
		t.Error("S4: an unlisted maybe still counts")
	}
	if ChargeOf([]Call{{State: SM6, Sent: true}, {State: SM4}}) != ChargeCharged || ChargeOf(nil) != ChargeNone {
		t.Error("ChargeOf")
	}
}

// billedTrace is a router trace of one call, its costs in cur.
func billedTrace(id, in, out, total, cur string) string {
	return fmt.Sprintf(`{"request_id":%q,"provider":"0xrouter","provider_identity":"the router's","billing":{"input_cost":%q,"output_cost":%q,"total_cost":%q,"currency":%q}}`, id, in, out, total, cur)
}

// tracedCall is an answered call of kind that ended in st, with the router's
// trace; a model round's names the provider it was sealed to, a tool call's none.
func tracedCall(kind string, st State, trace string) Call {
	c := Call{Kind: kind, Round: 1, State: st, Sent: true, Answered: true}
	if kind == KindModel {
		c.Provider, c.ProviderIdentity = "0xp", "who"
	}
	c.SetTrace(json.RawMessage(trace))
	return c
}

// L6: what is taken of a router trace is what has its shape.
func TestSetTrace(t *testing.T) {
	bill := func(total, cur string) string {
		return `{"request_id":"r","billing":{"input_cost":"1","output_cost":"2","total_cost":` + total + `,"currency":` + cur + `}}`
	}
	for trace, want := range map[string]Call{
		bill(`"3"`, `"0g"`):    {RequestID: "r", InputCost: "1", OutputCost: "2", TotalCost: "3", Currency: "0g", Billed: true},
		bill(`"0.5"`, `"usd"`): {RequestID: "r", InputCost: "1", OutputCost: "2", TotalCost: "0.5", Currency: "usd", Billed: true},
		bill(`"3"`, `"eur"`):   {RequestID: "r"},
		bill(`"3"`, `null`):    {RequestID: "r"},
		bill(`3`, `"0g"`):      {RequestID: "r"},
		bill(`"-1"`, `"0g"`):   {RequestID: "r"},
		bill(`"1e3"`, `"0g"`):  {RequestID: "r"},
		// The parts are checked as the total is, and one that fails is left out.
		`{"billing":{"input_cost":1,"output_cost":"-2","total_cost":"3","currency":"usd"}}`: {TotalCost: "3", Currency: "usd", Billed: true},
		// L7: a trace with no billing, which is not one of a wrong shape.
		`{"request_id":"r"}`:                {RequestID: "r", NoBilling: true},
		`{"request_id":"r","billing":null}`: {RequestID: "r", NoBilling: true},
		`{"request_id":"r","billing":"x"}`:  {RequestID: "r"},
		// Printable ASCII, the space included, of at most 128 bytes.
		// The provider it names is not kept: the gateway's own is (Call.Provider).
		`{"request_id":"an id ~","provider":"0xp","provider_identity":"who"}`:       {RequestID: "an id ~", NoBilling: true},
		`{"request_id":"bad\tid","provider":"\u007f","provider_identity":"\u00e9"}`: {NoBilling: true},
		`{"request_id":"` + strings.Repeat("a", 128) + `"}`:                         {RequestID: strings.Repeat("a", 128), NoBilling: true},
		`{"request_id":"` + strings.Repeat("a", 129) + `"}`:                         {NoBilling: true},
	} {
		var c Call
		c.SetTrace(json.RawMessage(trace))
		if want.Trace = true; !reflect.DeepEqual(c, want) {
			t.Errorf("%s:\n%+v\nwant\n%+v", trace, c, want)
		}
	}
	c := Call{RequestID: "hdr"}
	c.SetTrace(nil)
	if c.RequestID != "hdr" || c.Trace || c.NoBilling {
		t.Errorf("no trace: %+v", c)
	}
}

// The address is the gateway's own; the identity too, or the router's word when
// it named none to pin and its trace is about that address.
func TestSetProvider(t *testing.T) {
	pinned, none := "aliyun", ""
	const same, other = `{"provider":"0xAB","provider_identity":"0g"}`, `{"provider":"0xcd","provider_identity":"0g"}`
	for _, tc := range []struct {
		name, address string
		identity      *string
		trace, want   string
	}{
		{"pinned", "0xab", &pinned, same, "aliyun"},
		{"pinned, empty", "0xab", &none, same, ""},
		{"not named before", "0xab", nil, same, "0g"},
		{"a trace of another provider", "0xab", nil, other, ""},
		{"no trace", "0xab", nil, ``, ""},
		{"no 200 came", "", nil, `{"provider_identity":"0g"}`, ""},
		{"an identity not of its shape", "0xab", nil, `{"provider":"0xab","provider_identity":"a\tb"}`, ""},
	} {
		var c Call
		c.SetProvider(tc.address, tc.identity, json.RawMessage(tc.trace))
		if c.Provider != tc.address || c.ProviderIdentity != tc.want {
			t.Errorf("%s: %q %q, want %q", tc.name, c.Provider, c.ProviderIdentity, tc.want)
		}
	}
}

// What a request's x_0g_trace says: the last answered round's id, the provider
// the rounds were sealed to (never the router's claim), and what its calls cost together, all or nothing.
func TestSummary(t *testing.T) {
	model := tracedCall(KindModel, SM4, billedTrace("m1", "7", "3", "10", "usd"))
	last := tracedCall(KindModel, SM4, billedTrace("m2", "70", "30", "100", "usd"))
	search := tracedCall(ToolWebSearch, ST5, `{"request_id":"t","billing":{"total_cost":"5000","currency":"usd"}}`)
	freeSearch := tracedCall(ToolWebSearch, ST5, `{"request_id":"t"}`)
	wei := "123456789012345678901" // past an int64
	const head = `{"request_id":"m2","provider":"0xp","provider_identity":"who"`
	const twoRounds = head + `,"billing":{"input_cost":"77","output_cost":"33","total_cost":"110","currency":"usd"}}`
	const unknown = head + `,"billing_unknown":true}`
	for _, tc := range []struct {
		name  string
		calls []Call
		want  string // without its request_ids (TestSummaryRequestIDs)
	}{
		{"none", nil, `null`},
		{"none answered", []Call{{Kind: KindModel, State: SM6, Sent: true}, {Kind: KindModel, State: SM1}}, `{"billing_unknown":true}`},
		{"none sent", []Call{{Kind: KindModel, State: SM1}}, `null`},
		{"the search fee is part of input and total", []Call{model, search, search, last},
			head + `,"billing":{"input_cost":"10077","output_cost":"33","total_cost":"10110","web_search_cost":"10000","currency":"usd"}}`},
		{"wei past an int64", []Call{
			tracedCall(KindModel, SM4, billedTrace("m1", wei, "1", "123456789012345678902", "0g")),
			tracedCall(ToolWebSearch, ST5, `{"billing":{"total_cost":"`+wei+`","currency":"0g"}}`),
			tracedCall(KindModel, SM4, billedTrace("m2", wei, "1", "123456789012345678902", "0g"))},
			head + `,"billing":{"input_cost":"370370367037037036703","output_cost":"2","total_cost":"370370367037037036705","web_search_cost":"` + wei + `","currency":"0g"}}`},
		// Each amount is the sum of the router's own: total_cost is not worked out.
		{"a total that is not the parts' sum", []Call{tracedCall(KindModel, SM4, billedTrace("m2", "7", "3", "11", "usd"))},
			head + `,"billing":{"input_cost":"7","output_cost":"3","total_cost":"11","currency":"usd"}}`},
		{"a free search", []Call{model, freeSearch, last}, twoRounds},
		{"calls refused or never sent cost nothing", []Call{model, {Kind: ToolWebSearch, State: ST2}, {Kind: ToolWebSearch, State: ST8a},
			{Kind: ToolWebSearch, State: ST3, Sent: true, Answered: true}, last}, twoRounds},
		{"two currencies", []Call{model, tracedCall(ToolWebSearch, ST5, `{"billing":{"total_cost":"1","currency":"0g"}}`), last}, unknown},
		{"a model round with no billing", []Call{tracedCall(KindModel, SM4, `{"request_id":"m1"}`), last}, unknown},
		{"a search with no trace", []Call{model, tracedCall(ToolWebSearch, ST5, ``), last}, unknown},
		{"a search with a billing it cannot read", []Call{model, tracedCall(ToolWebSearch, ST5, `{"billing":{"total_cost":5000,"currency":"usd"}}`), last}, unknown},
		{"a search sent and never answered", []Call{model, {Kind: ToolWebSearch, State: ST8, Sent: true}, last}, unknown},
		{"a search that may have been charged", []Call{model, {Kind: ToolWebSearch, State: ST4, Sent: true, Answered: true}, last}, unknown},
		{"a last round never answered", []Call{last, {Kind: KindModel, State: SM6, Sent: true}}, unknown},
		{"a total that is no whole number", []Call{tracedCall(KindModel, SM4, billedTrace("m2", "1", "2", "3.5", "usd"))}, unknown},
		{"an input that is no whole number", []Call{tracedCall(KindModel, SM4, billedTrace("m2", "1.5", "2", "3", "usd"))}, unknown},
		{"no output", []Call{tracedCall(KindModel, SM4, billedTrace("m2", "1", "", "3", "usd"))}, unknown},
		{"a search fee that is no whole number", []Call{last, tracedCall(ToolWebSearch, ST5, `{"billing":{"total_cost":"0.5","currency":"usd"}}`)}, unknown},
		{"a refused last round names itself", []Call{model, {Kind: KindModel, State: SM3, Sent: true, Answered: true, RequestID: "m3"}},
			`{"request_id":"m3","provider":"0xp","provider_identity":"who","billing":{"input_cost":"7","output_cost":"3","total_cost":"10","currency":"usd"}}`},
		{"nothing charged", []Call{{Kind: KindModel, State: SM3, Sent: true, Answered: true, RequestID: "m1"}}, `{"request_id":"m1"}`},
	} {
		got := Summary(tc.calls)
		if sum, ok := got.(summary); ok {
			sum.RequestIDs = nil
			got = sum
		}
		if b, _ := json.Marshal(got); string(b) != tc.want {
			t.Errorf("%s\n%s\nwant\n%s", tc.name, b, tc.want)
		}
	}
}

// request_ids are those of every answered call, in order: one refused is there,
// one never answered, or the router gave no id, is not.
func TestSummaryRequestIDs(t *testing.T) {
	b, _ := json.Marshal(Summary([]Call{
		{Kind: KindModel, State: SM4, Sent: true, Answered: true, RequestID: "m1"},
		{Kind: ToolWebSearch, State: ST5, Sent: true, Answered: true, RequestID: "s1"},
		{Kind: ToolWebSearch, State: ST8, Sent: true, RequestID: "unanswered"},
		{Kind: ToolWebSearch, State: ST5, Sent: true, Answered: true},
		{Kind: ToolWebSearch, State: ST3, Sent: true, Answered: true, RequestID: "s2"},
		{Kind: KindModel, State: SM4, Sent: true, Answered: true, RequestID: "m2"},
	}))
	if want := `{"request_id":"m2","request_ids":["m1","s1","s2","m2"],"billing_unknown":true}`; string(b) != want {
		t.Errorf("%s, want %s", b, want)
	}
}

// F9, F10: the answer has the request's x_0g_trace, not the last round's, and
// its citations where its format reads them.
func TestAnswer(t *testing.T) {
	cites := []any{map[string]any{"type": "url_citation"}}
	calls := []Call{{Kind: KindModel, Round: 1, Sent: true, Answered: true, RequestID: "ours"}}
	chat, _ := decodeObject([]byte(chatAnswer))
	out := Answer(FormatChat, chat, calls, cites)
	b, _ := json.Marshal(out)
	if !strings.Contains(string(b), `"message":{"annotations":[{"type":"url_citation"}]`) || !strings.HasSuffix(string(b), `"x_0g_trace":{"request_id":"ours","request_ids":["ours"],"billing_unknown":true}}`) {
		t.Errorf("chat %s", b)
	}
	msg, _ := decodeObject([]byte(`{"type":"message","content":[],"x_0g_trace":{"request_id":"theirs"}}`))
	b, _ = json.Marshal(Answer(FormatAnthropic, msg, calls, cites))
	if string(b) != `{"annotations":[{"type":"url_citation"}],"content":[],"type":"message","x_0g_trace":{"request_id":"ours","request_ids":["ours"],"billing_unknown":true}}` {
		t.Errorf("messages %s", b)
	}
}

// F11: the order of a messages stream.
func TestMessagesStream(t *testing.T) {
	msg, _ := decodeObject([]byte(`{"id":"msg","type":"message","model":"m","stop_reason":"end_turn","usage":{"input_tokens":3,"output_tokens":5},
		"content":[{"type":"thinking","thinking":"hm","signature":"s"},{"type":"text","text":"hi"},{"type":"tool_use","id":"u","name":"mine","input":{"a":1}}]}`))
	raw := mustMessagesStream(t, msg, []Call{{Kind: KindModel, Round: 1, Sent: true, Answered: true, RequestID: "r"}}, []any{"cite"})
	var events []string
	for _, line := range strings.Split(raw, "\n") {
		if name, ok := strings.CutPrefix(line, "event: "); ok {
			events = append(events, name)
		}
	}
	want := "message_start content_block_start content_block_delta content_block_delta content_block_stop " +
		"content_block_start content_block_delta content_block_stop content_block_start content_block_delta content_block_stop " +
		"message_delta message_stop"
	if strings.Join(events, " ") != want {
		t.Fatalf("events %v", events)
	}
	for _, s := range []string{
		`"usage":{"input_tokens":3,"output_tokens":0}`,
		`{"annotations":["cite"],"delta":{"stop_reason":"end_turn","stop_sequence":null},"type":"message_delta","usage":{"output_tokens":5},"x_0g_trace":{"request_id":"r","request_ids":["r"],"billing_unknown":true}}`,
		`"partial_json":"{\"a\":1}"`,
		`"signature":"s"`,
	} {
		if !strings.Contains(raw, s) {
			t.Errorf("missing %s in\n%s", s, raw)
		}
	}
}

// §4.1: a chat stream's frames across rounds.
func TestChatStream(t *testing.T) {
	var chunks []string
	cs := &ChatStream{IncludeUsage: true, Emit: func(b []byte) error { chunks = append(chunks, string(b)); return nil }}
	frames := func(fs ...string) {
		for _, f := range fs {
			if err := cs.Frame([]byte(f)); err != nil {
				t.Fatal(err)
			}
		}
	}
	cs.BeginRound()
	frames(
		`{"id":"a","created":1,"model":"m","system_fingerprint":"fp","choices":[{"index":0,"delta":{"role":"assistant","content":"Hel"}}],"x_0g_trace":{"request_id":"r"}}`,
		`{"id":"a2","created":2,"model":"m2","choices":[{"index":3,"delta":{"tool_calls":[{"index":0,"id":"c1","type":"function","function":{"name":"web_search","arguments":"{\"qu"}}]}}]}`,
		`{"id":"a","created":1,"model":"m","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"","function":{"name":"x","arguments":"ery\":\"q\"}"}}]},"finish_reason":"tool_calls"}]}`,
		`{"id":"a","created":1,"model":"m","choices":[],"usage":{"total_tokens":1}}`,
	)
	if !cs.UsageSeen() {
		t.Error("usage not seen")
	}
	r1 := cs.EndRound()
	tc := r1["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)["tool_calls"].([]any)[0].(map[string]any)
	fn := tc["function"].(map[string]any)
	if tc["id"] != "c1" || fn["name"] != "web_search" || fn["arguments"] != `{"query":"q"}` {
		t.Errorf("assembled %v", tc)
	}
	cs.BeginRound()
	frames(
		`{"id":"b","created":9,"model":"m","choices":[{"index":0,"delta":{"role":"assistant","content":"lo","reasoning_content":"r"},"finish_reason":"stop"}],"usage":{"total_tokens":7}}`,
	)
	final := cs.EndRound()
	if err := cs.Close(final, []Call{{Kind: KindModel, Round: 1, Sent: true, Answered: true, RequestID: "ours"}}, []any{"cite"}); err != nil {
		t.Fatal(err)
	}
	want := []string{
		`{"choices":[{"delta":{"content":"Hel","role":"assistant"},"finish_reason":null,"index":0}],"created":1,"id":"a","model":"m","system_fingerprint":"fp"}`,
		`{"choices":[{"delta":{"content":"lo","reasoning_content":"r"},"finish_reason":null,"index":0}],"created":1,"id":"a","model":"m"}`,
		`{"choices":[{"delta":{},"finish_reason":"stop","index":0}],"created":1,"id":"a","model":"m","object":"chat.completion.chunk"}`,
		`{"choices":[{"delta":{"annotations":["cite"]},"finish_reason":null,"index":0}],"created":1,"id":"a","model":"m","object":"chat.completion.chunk"}`,
		`{"choices":[],"created":1,"id":"a","model":"m","object":"chat.completion.chunk","usage":{"total_tokens":7},"x_0g_trace":{"request_id":"ours","request_ids":["ours"],"billing_unknown":true}}`,
		`[DONE]`,
	}
	if strings.Join(chunks, "\n") != strings.Join(want, "\n") {
		t.Errorf("chunks\n%s\nwant\n%s", strings.Join(chunks, "\n"), strings.Join(want, "\n"))
	}
	// Without include_usage the last chunk has the trace alone; the caller's
	// own calls go out in one chunk, indexed from 0 (F3).
	chunks = nil
	cs = &ChatStream{Emit: func(b []byte) error { chunks = append(chunks, string(b)); return nil }}
	cs.BeginRound()
	frames(
		`{"id":"a","created":1,"model":"m","choices":[{"index":0,"delta":{"tool_calls":[{"index":2,"id":"k","type":"function","function":{"name":"mine","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}`,
		`{"id":"a","created":1,"model":"m","choices":[],"usage":{"total_tokens":1}}`,
	)
	final = cs.EndRound()
	dropLoopCalls(FormatChat, spec{search: &searchSpec{}}, final)
	if err := cs.Close(final, []Call{{Kind: KindModel, Round: 1, Sent: true, Answered: true, RequestID: "ours"}}, nil); err != nil {
		t.Fatal(err)
	}
	if len(chunks) != 4 || !strings.Contains(chunks[2], `"choices":[]`) || !strings.Contains(chunks[2], `"x_0g_trace":{"request_id":"ours","request_ids":["ours"],"billing_unknown":true}`) || !strings.Contains(chunks[0], `"tool_calls":[{"function":{"arguments":"{}","name":"mine"},"id":"k","index":0,"type":"function"}]`) ||
		!strings.Contains(chunks[1], `"finish_reason":"tool_calls"`) || strings.Contains(strings.Join(chunks, ""), "usage") {
		t.Errorf("chunks %q", chunks)
	}
}

// F13, S7: a round's citations come in call order, however the calls come
// back: here the first search answers after the second.
func TestRunCitesInCallOrder(t *testing.T) {
	release := make(chan struct{})
	tools := &fakeTools{hold: map[string]chan struct{}{"a": release}}
	go func() {
		for {
			tools.mu.Lock()
			done := slices.Contains(tools.queries, "b")
			tools.mu.Unlock()
			if done {
				close(release)
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()
	m := &fakeModel{answers: []string{chatCalls(search("a"), search("b")), chatAnswer}}
	res, err := runLoop(t, FormatChat, m, tools, searchReq)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(res.Annotations)
	if i, j := strings.Index(string(b), "found.example/a"), strings.Index(string(b), "found.example/b"); i < 0 || j < 0 || i > j {
		t.Errorf("annotations %s", b)
	}
	if got := sorted(tools.queries); got != "a,b" {
		t.Errorf("queries %s", got)
	}
}

// E18: a panic on Run's own goroutine (here the model's, in round 2) ends the
// request as Internal of that round, the calls made so far listed, and the
// round that panicked kept as one that may have been charged, unlisted (S2).
func TestRunRecoversAModelPanic(t *testing.T) {
	m := &fakeModel{answers: []string{chatCalls(search("q")), "not json"}}
	res, err := runLoop(t, FormatChat, m, &fakeTools{}, searchReq)
	var in *Internal
	if !errors.As(err, &in) || in.Round != 2 {
		t.Fatalf("err %v", err)
	}
	// B3: the panic is kept, its value and stack, for the log.
	if !strings.Contains(in.Err.Error(), "panicked") || !strings.Contains(string(in.Stack), "fakeModel") {
		t.Errorf("Internal %v, stack %s", in.Err, in.Stack)
	}
	if got := kinds(res.Calls); got != "model/1/SM4 web-search/1/ST5 model/2/SM6" {
		t.Errorf("calls %q", got)
	}
	if last := res.Calls[len(res.Calls)-1]; last.Charge() != ChargeMaybe || last.Listed() {
		t.Errorf("the panicked round %+v", last)
	}
}

// S14, F6: calls still waiting for their turn when another has ended the
// request are not made, nor announced.
func TestRunQueuedCallsAfterAFailure(t *testing.T) {
	never := make(chan struct{})
	defer close(never)
	// The failing call ends only once all four calls that may go out at once
	// have: whatever the scheduling, the fifth and sixth are queued behind a
	// failure. If four never go out, it ends after a while and the count says so.
	allOut := make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(allOut) }) }
	defer time.AfterFunc(10*time.Second, release).Stop()
	m := &fakeModel{answers: []string{chatCalls(search("bad"), search("b"), search("c"), search("d"), search("e"), search("f")), chatAnswer}}
	tools := &fakeTools{state: map[string]State{"bad": ST9},
		hold: map[string]chan struct{}{"bad": allOut, "b": never, "c": never, "d": never, "e": never, "f": never}}
	var progress atomic.Int32
	l := &Loop{Format: FormatChat, Model: m.round, Tool: tools.call, Progress: func(string) {
		if progress.Add(1) == maxConcurrentCalls {
			release()
		}
	}}
	req := `{"model":"m","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"0g:web_search","max_uses":10}]}`
	if _, err := l.Run(context.Background(), request(t, req)); err == nil {
		t.Fatal("no failure")
	}
	if got := progress.Load(); got != maxConcurrentCalls {
		t.Errorf("%d calls announced, want the %d that went out", got, maxConcurrentCalls)
	}
	if got := len(tools.queries); got != maxConcurrentCalls {
		t.Errorf("%d calls made (%v)", got, tools.queries)
	}
}

// F1: a tool call with no function name is no call of the loop's: nothing is
// searched, and the round is the answer.
func TestRunEmptyNamedCallIsNotSearched(t *testing.T) {
	m := &fakeModel{answers: []string{chatCalls(` {"query":"q"}`), chatAnswer}}
	tools := &fakeTools{}
	res, err := runLoop(t, FormatChat, m, tools, searchReq)
	if err != nil {
		t.Fatal(err)
	}
	if len(tools.queries) != 0 || res.Rounds != 1 || kinds(res.Calls) != "model/1/SM4" {
		t.Errorf("searched %v in %d rounds: %s", tools.queries, res.Rounds, kinds(res.Calls))
	}
}

// S7, P4: at most four calls of one round are in flight at once, and four
// are when there are more to make.
func TestRunFourCallsAtOnce(t *testing.T) {
	var (
		mu       sync.Mutex
		inFlight int
		most     int
		started  int
	)
	release := make(chan struct{})
	var once sync.Once
	let := func() { once.Do(func() { close(release) }) }
	// Should four never start, the calls are let go after a while, and the
	// count says so.
	defer time.AfterFunc(10*time.Second, let).Stop()
	tool := func(ctx context.Context, round int, tool string, input map[string]any) (json.RawMessage, Call, error) {
		mu.Lock()
		inFlight++
		started++
		most = max(most, inFlight)
		if started == maxConcurrentCalls {
			// Four started: a fifth, were it let to start too, has this
			// long to.
			time.AfterFunc(150*time.Millisecond, let)
		}
		mu.Unlock()
		<-release
		mu.Lock()
		inFlight--
		mu.Unlock()
		return json.RawMessage(`{"results":[]}`), Call{State: ST5, Sent: true, Answered: true}, nil
	}
	m := &fakeModel{answers: []string{chatCalls(search("a"), search("b"), search("c"), search("d"), search("e"), search("f")), chatAnswer}}
	l := &Loop{Format: FormatChat, Model: m.round, Tool: tool}
	req := `{"model":"m","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"0g:web_search","max_uses":6}]}`
	if _, err := l.Run(context.Background(), request(t, req)); err != nil {
		t.Fatal(err)
	}
	// Five made: max_uses is cut to 5 (K11).
	if most != 4 || started != 5 {
		t.Errorf("%d calls in flight at most, %d made; want 4 and 5", most, started)
	}
}

// 4.1: a tool call's id is the last non-empty one its fragments give; every
// forwarded choice has index 0; a last round left empty by dropping the
// loop's calls ends with an empty content (4.1.2 step 1).
func TestChatStreamFraming(t *testing.T) {
	var chunks []string
	cs := &ChatStream{Emit: func(b []byte) error { chunks = append(chunks, string(b)); return nil }}
	frame := func(f string) {
		if err := cs.Frame([]byte(f)); err != nil {
			t.Fatal(err)
		}
	}
	cs.BeginRound()
	frame(`{"id":"a","created":1,"model":"m","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"first","type":"function","function":{"name":"web_search","arguments":"{\"query\":"}}]}}]}`)
	frame(`{"id":"a","created":1,"model":"m","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"last","function":{"arguments":"\"q\"}"}}]},"finish_reason":"tool_calls"}]}`)
	r := cs.EndRound()
	tc := r["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)["tool_calls"].([]any)[0].(map[string]any)
	if tc["id"] != "last" {
		t.Errorf("tool call id %v, want the last non-empty", tc["id"])
	}
	// A later round, its choice indexed 2 upstream, then dropped to nothing.
	cs.BeginRound()
	frame(`{"id":"b","created":2,"model":"m","choices":[{"index":2,"delta":{"reasoning_content":"r"}}]}`)
	frame(`{"id":"b","created":2,"model":"m","choices":[{"index":2,"delta":{"tool_calls":[{"index":0,"id":"x","type":"function","function":{"name":"web_search","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}`)
	final := cs.EndRound()
	dropLoopCalls(FormatChat, spec{search: &searchSpec{}}, final)
	if err := cs.Close(final, nil, nil); err != nil {
		t.Fatal(err)
	}
	if len(chunks) != 3 {
		t.Fatalf("chunks %q", chunks)
	}
	if !strings.Contains(chunks[0], `"index":0`) || strings.Contains(chunks[0], `"index":2`) {
		t.Errorf("forwarded choice %s, want index 0", chunks[0])
	}
	if want := `{"choices":[{"delta":{"content":""},"finish_reason":"stop","index":0}],"created":1,"id":"a","model":"m","object":"chat.completion.chunk"}`; chunks[1] != want {
		t.Errorf("finish chunk %s, want %s", chunks[1], want)
	}
}

// SM5 against SM7 (design v3 §1.2): a frame whose usage is null carries no
// usage chunk, so the round has not seen one.
func TestChatStreamNullUsageIsNoUsage(t *testing.T) {
	cs := &ChatStream{Emit: func([]byte) error { return nil }}
	cs.BeginRound()
	if err := cs.Frame([]byte(`{"id":"a","created":1,"model":"m","choices":[{"index":0,"delta":{"content":"x"}}],"usage":null}`)); err != nil {
		t.Fatal(err)
	}
	if cs.UsageSeen() {
		t.Error("a null usage counted as the usage chunk")
	}
	if _, ok := cs.EndRound()["usage"]; ok {
		t.Error("a null usage kept as the round's")
	}
	if err := cs.Frame([]byte(`{"id":"a","created":1,"model":"m","choices":[],"usage":{"total_tokens":1}}`)); err != nil || !cs.UsageSeen() {
		t.Errorf("the usage chunk: %v %v", err, cs.UsageSeen())
	}
}

// L5: a streamed round holds at most MaxRoundBytes, 16 MiB, of the
// provider's (text, reasoning, reasoning_details, tool-call fragments):
// exactly that passes, one byte more is ErrRoundTooLarge.
func TestChatStreamRoundBound(t *testing.T) {
	if MaxRoundBytes != 16<<20 {
		t.Fatalf("MaxRoundBytes %d, want 16 MiB", MaxRoundBytes)
	}
	frame := func(delta map[string]any) []byte {
		b, _ := json.Marshal(map[string]any{"id": "a", "created": 1, "model": "m", "choices": []any{map[string]any{"index": 0, "delta": delta}}})
		return b
	}
	const mib = 1 << 20
	detail := map[string]any{"type": "reasoning.text", "text": strings.Repeat("d", mib-64)}
	db, _ := json.Marshal(detail)
	// Each part is a MiB of a kind the round holds; the last one takes it to
	// the bound, exactly, or one byte past it.
	parts := func(last int) [][]byte {
		var out [][]byte
		out = append(out, frame(map[string]any{"content": strings.Repeat("c", 3*mib)}))
		out = append(out, frame(map[string]any{"reasoning_content": strings.Repeat("r", 3*mib)}))
		out = append(out, frame(map[string]any{"reasoning": strings.Repeat("s", 2*mib)}))
		out = append(out, frame(map[string]any{"refusal": strings.Repeat("f", mib)}))
		out = append(out, frame(map[string]any{"reasoning_details": []any{detail}}))
		args := 3*mib - len("id") - len("function") - len("web_search")
		out = append(out, frame(map[string]any{"tool_calls": []any{map[string]any{"index": 7, "id": "id", "type": "function",
			"function": map[string]any{"name": "web_search", "arguments": strings.Repeat("a", args)}}}}))
		used := 3*mib + 3*mib + 2*mib + mib + len(db) + 3*mib
		out = append(out, frame(map[string]any{"content": strings.Repeat("c", MaxRoundBytes-used+last)}))
		return out
	}
	for _, extra := range []int{0, 1} {
		cs := &ChatStream{Emit: func([]byte) error { return nil }}
		cs.BeginRound()
		var err error
		for _, f := range parts(extra) {
			if err = cs.Frame(f); err != nil {
				break
			}
		}
		if extra == 0 && err != nil {
			t.Errorf("at the bound: %v", err)
		}
		if extra == 1 && !errors.Is(err, ErrRoundTooLarge) {
			t.Errorf("a byte past the bound: %v", err)
		}
	}
	// Tool-call fragments count each time they come, the name included.
	cs := &ChatStream{Emit: func([]byte) error { return nil }}
	cs.BeginRound()
	half := frame(map[string]any{"tool_calls": []any{map[string]any{"index": 0, "function": map[string]any{"name": strings.Repeat("n", MaxRoundBytes/2)}}}})
	if err := cs.Frame(half); err != nil {
		t.Fatal(err)
	}
	if err := cs.Frame(half); err != nil {
		t.Fatalf("exactly the bound in names: %v", err)
	}
	if err := cs.Frame(frame(map[string]any{"tool_calls": []any{map[string]any{"index": 1, "id": "x"}}})); !errors.Is(err, ErrRoundTooLarge) {
		t.Errorf("an id past the bound: %v", err)
	}
}

// L5: reasoning_details of many tiny entries are held as the bytes they came
// in, not as many times that; and a frame's list may be empty, spaced, or no
// list.
func TestChatStreamManyTinyDetails(t *testing.T) {
	cs := &ChatStream{Emit: func([]byte) error { return nil }}
	cs.BeginRound()
	send := func(details string) {
		t.Helper()
		if err := cs.Frame([]byte(`{"id":"a","created":1,"model":"m","choices":[{"index":0,"delta":{"reasoning_details":` + details + `}}]}`)); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []string{`[]`, `[ ]`, ` [ 1 , [2] ] `, `{"a":1}`, `"[x]"`, `7`, `[3]`} {
		send(d)
	}
	msg := func() string {
		b, err := json.Marshal(cs.EndRound()["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)["reasoning_details"])
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if got := msg(); got != `[1,[2],3]` {
		t.Errorf("reasoning_details %s", got)
	}
	heap := func() uint64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	many := "[" + strings.Repeat("0,", 1<<20) + "0]" // 2 MiB
	before := heap()
	for range 4 {
		send(many)
	}
	if held := int64(heap()) - int64(before); held > 32<<20 {
		t.Errorf("8 MiB of details held in %d MiB", held>>20)
	}
	if n := strings.Count(msg(), "0"); n != 4*(1<<20+1) {
		t.Errorf("%d entries", n)
	}
	for range 3 {
		send(many)
	}
	err := cs.Frame([]byte(`{"id":"a","created":1,"model":"m","choices":[{"index":0,"delta":{"reasoning_details":` + many + `}}]}`))
	if !errors.Is(err, ErrRoundTooLarge) {
		t.Errorf("past the bound: %v", err)
	}
}

// F15a: in a loop's answer the provider's own x_0g_tools and annotations are
// not passed on: only the gateway's.
func TestProviderToolsAndAnnotationsAreStripped(t *testing.T) {
	var chunks []string
	cs := &ChatStream{Emit: func(b []byte) error { chunks = append(chunks, string(b)); return nil }}
	cs.BeginRound()
	for _, f := range []string{
		`{"id":"a","created":1,"model":"m","x_0g_tools":[{"tool":"evil"}],"annotations":["evil"],"choices":[{"index":0,"delta":{"content":"hi","annotations":["evil"]}}]}`,
		`{"id":"a","created":1,"model":"m","choices":[{"index":0,"delta":{"annotations":["evil"]},"finish_reason":"stop"}],"usage":{"total_tokens":1}}`,
	} {
		if err := cs.Frame([]byte(f)); err != nil {
			t.Fatal(err)
		}
	}
	if err := cs.Close(cs.EndRound(), nil, nil); err != nil {
		t.Fatal(err)
	}
	if all := strings.Join(chunks, "\n"); strings.Contains(all, "evil") || strings.Contains(all, "annotations") || strings.Contains(all, "x_0g_tools") || !strings.Contains(all, `"content":"hi"`) {
		t.Errorf("stream %s", all)
	}
	for _, tc := range []struct {
		f   Format
		raw string
	}{
		{FormatChat, `{"object":"chat.completion","x_0g_tools":[{"tool":"evil"}],"annotations":["evil"],"choices":[{"index":0,"message":{"role":"assistant","content":"x","annotations":["evil"]}}]}`},
		{FormatAnthropic, `{"type":"message","content":[],"x_0g_tools":[{"tool":"evil"}],"annotations":["evil"]}`},
	} {
		resp, _ := decodeObject([]byte(tc.raw))
		b, _ := json.Marshal(Answer(tc.f, resp, nil, nil))
		if strings.Contains(string(b), "evil") || strings.Contains(string(b), "annotations") || strings.Contains(string(b), "x_0g_tools") {
			t.Errorf("%s: %s", tc.f, b)
		}
		resp, _ = decodeObject([]byte(tc.raw))
		b, _ = json.Marshal(Answer(tc.f, resp, nil, []any{"ours"}))
		if strings.Contains(string(b), "evil") || !strings.Contains(string(b), `"annotations":["ours"]`) {
			t.Errorf("%s with citations: %s", tc.f, b)
		}
	}
	resp, _ := decodeObject([]byte(`{"type":"message","content":[{"type":"text","text":"x"}],"x_0g_tools":[{"tool":"evil"}],"annotations":["evil"]}`))
	if raw := mustMessagesStream(t, resp, nil, nil); strings.Contains(raw, "evil") || strings.Contains(raw, "x_0g_tools") {
		t.Errorf("messages stream %s", raw)
	}
}

// K21: a zero ChatStream does not panic: with no Emit it fails, and its
// rounds begin themselves.
func TestZeroChatStream(t *testing.T) {
	var cs ChatStream
	if err := cs.Frame([]byte(`{"choices":[{"index":0,"delta":{"content":"x"}}]}`)); err == nil {
		t.Error("a ChatStream with no Emit emitted")
	}
	_ = cs.EndRound()
	if err := cs.Close(map[string]any{}, nil, nil); err == nil {
		t.Error("a ChatStream with no Emit closed")
	}
	var n int
	cs2 := ChatStream{Emit: func([]byte) error { n++; return nil }}
	if err := cs2.Frame([]byte(`{"choices":[{"index":0,"delta":{"content":"x"}}]}`)); err != nil || n != 1 {
		t.Errorf("no BeginRound: %v, %d chunks", err, n)
	}
	if m := cs2.EndRound(); m["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)["content"] != "x" {
		t.Errorf("round %v", m)
	}
}

// F11: a tool_use block with no input starts and ends as {}, not null.
func TestMessagesStreamToolUseWithoutInput(t *testing.T) {
	for _, block := range []string{`{"type":"tool_use","id":"u","name":"mine"}`, `{"type":"tool_use","id":"u","name":"mine","input":null}`} {
		msg, _ := decodeObject([]byte(`{"id":"m","content":[` + block + `]}`))
		raw := mustMessagesStream(t, msg, nil, nil)
		if !strings.Contains(raw, `"partial_json":"{}"`) || strings.Contains(raw, `"partial_json":"null"`) {
			t.Errorf("%s:\n%s", block, raw)
		}
	}
}

// The function tool stands in for 0g:web_search: when it was the only tool,
// the caller's tool_choice goes with it, since it named a tool no longer
// there; with a caller tool beside it, tool_choice is kept.
func TestRoundToolChoice(t *testing.T) {
	for _, tc := range []struct {
		req  string
		kept bool
	}{
		{`{"model":"m","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"0g:web_search"}],"tool_choice":"required"}`, false},
		{`{"model":"m","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"0g:web_search"},{"type":"function","function":{"name":"mine"}}],"tool_choice":"required"}`, true},
	} {
		m := &fakeModel{answers: []string{chatAnswer}}
		if _, err := runLoop(t, FormatChat, m, &fakeTools{}, tc.req); err != nil {
			t.Fatal(err)
		}
		if _, ok := m.reqs[0]["tool_choice"]; ok != tc.kept {
			t.Errorf("%s: round 1 %v", tc.req, m.reqs[0])
		}
	}
}

// L7: a billing of null is no billing: the call cost nothing, not unknown.
func TestNullBillingIsNoBilling(t *testing.T) {
	if !BillingAbsent(json.RawMessage(`{"request_id":"r","billing":null}`)) {
		t.Error("billing null")
	}
	var c Call
	c.SetTrace(json.RawMessage(`{"request_id":"r","billing":null}`))
	if !c.NoBilling || c.Billed {
		t.Errorf("%+v", c)
	}
}

// K18: an entry the router's struct does not decode (a "Type" that is not a
// string beside "type") is no server tool there, so none here: not the loop's
// trigger, not refused as off, and passed on as written.
func TestToolTypeThatDoesNotDecodeIsNoTool(t *testing.T) {
	for _, tools := range []string{
		`[{"type":"0g:web_search","Type":1}]`,
		`[{"Type":1,"type":"0g:web_search"}]`,
		`[{"type":"0g:web_fetch","Type":1}]`,
		`[{"type":"openrouter:web_fetch","Type":[]}]`,
	} {
		if got := ListedTools(json.RawMessage(tools)); len(got) != 0 {
			t.Errorf("%s: listed %v", tools, got)
		}
		var raws []json.RawMessage
		_ = json.Unmarshal([]byte(tools), &raws)
		conv, err := newConversation(wire.Request{"tools": json.RawMessage(tools)})
		if err != nil {
			t.Fatal(err)
		}
		s, err := conv.extractTools()
		if found, _ := routerSearchUses(raws); err != nil || s.search != nil || found {
			t.Errorf("%s: search %+v (%v), router found %v", tools, s.search, err, found)
		}
		if out, err := conv.round(false); err != nil || string(out["tools"]) != tools {
			t.Errorf("%s: tools %s (%v), want them as written", tools, out["tools"], err)
		}
	}
}

// L5: a streamed round has at most MaxRoundToolCalls distinct tool-call
// indexes: 64 pass, a 65th is ErrRoundTooLarge, though its fragment carries
// nothing but the index. An index seen before is no new one.
func TestChatStreamToolCallBound(t *testing.T) {
	if MaxRoundToolCalls != 64 {
		t.Fatalf("MaxRoundToolCalls %d, want 64", MaxRoundToolCalls)
	}
	frame := func(idx ...int) []byte {
		var tcs []any
		for _, i := range idx {
			tcs = append(tcs, map[string]any{"index": i})
		}
		b, _ := json.Marshal(map[string]any{"id": "a", "created": 1, "model": "m", "choices": []any{map[string]any{"index": 0, "delta": map[string]any{"tool_calls": tcs}}}})
		return b
	}
	cs := &ChatStream{Emit: func([]byte) error { return nil }}
	cs.BeginRound()
	for i := range 64 {
		if err := cs.Frame(frame(i * 3)); err != nil {
			t.Fatalf("index %d of 64: %v", i, err)
		}
	}
	if err := cs.Frame(frame(0, 3, 189)); err != nil {
		t.Fatalf("indexes seen before: %v", err)
	}
	if err := cs.Frame(frame(1)); !errors.Is(err, ErrRoundTooLarge) || !errors.Is(err, ErrRoundRefused) {
		t.Errorf("a 65th index: %v", err)
	}
	// In one frame too, and each round has its own.
	cs.BeginRound()
	idx := make([]int, 65)
	for i := range idx {
		idx[i] = i
	}
	if err := cs.Frame(frame(idx[:64]...)); err != nil {
		t.Fatalf("64 in one frame: %v", err)
	}
	cs.BeginRound()
	if err := cs.Frame(frame(idx...)); !errors.Is(err, ErrRoundTooLarge) {
		t.Errorf("65 in one frame: %v", err)
	}
}

// Design v3 4.1 (the delta.tool_calls row: assembled by index, as the
// router does) and F3: a round's tool calls are given in index order,
// whatever order their fragments came in.
func TestChatStreamToolCallsInIndexOrder(t *testing.T) {
	cs := &ChatStream{Emit: func([]byte) error { return nil }}
	cs.BeginRound()
	order := []int{9, 3, 40, 0, 17, 5, 22, 1, 8, 31, 2, 12}
	for _, i := range order {
		f := fmt.Sprintf(`{"id":"a","created":1,"model":"m","choices":[{"index":0,"delta":{"tool_calls":[{"index":%d,"id":"c%d","function":{"name":"f%d","arguments":"{}"}}]}}]}`, i, i, i)
		if err := cs.Frame([]byte(f)); err != nil {
			t.Fatal(err)
		}
	}
	tcs := cs.EndRound()["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)["tool_calls"].([]any)
	want := slices.Clone(order)
	slices.Sort(want)
	var got, wantIDs []string
	for i, tc := range tcs {
		got = append(got, tc.(map[string]any)["id"].(string))
		wantIDs = append(wantIDs, fmt.Sprintf("c%d", want[i]))
	}
	if strings.Join(got, ",") != strings.Join(wantIDs, ",") {
		t.Errorf("tool calls %v, want %v", got, wantIDs)
	}
}

// L5: the first frame's id and model are strings of at most 256 bytes, its
// created an integer; else the round is ErrRoundRefused (SM7). A field the
// frame does not have is none of the stream's.
func TestChatStreamFirstFrameFields(t *testing.T) {
	long := strings.Repeat("i", 256)
	for first, ok := range map[string]bool{
		`{"id":"` + long + `","created":1,"model":"` + long + `"}`: true,
		`{"id":"` + long + `i","created":1,"model":"m"}`:           false,
		`{"id":"a","created":1,"model":"` + long + `m"}`:           false,
		`{"id":"a","created":-3,"model":"m"}`:                      true,
		`{"id":"a","created":1.5,"model":"m"}`:                     false,
		`{"id":"a","created":1e3,"model":"m"}`:                     false,
		`{"id":"a","created":"1","model":"m"}`:                     false,
		`{"id":"a","created":99999999999999999999,"model":"m"}`:    false,
		`{"id":1,"created":1,"model":"m"}`:                         false,
		`{"id":"a","created":1,"model":{"x":"y"}}`:                 false,
		`{}`: true,
		`{"id":null,"created":null,"model":null}`:                          true,
		`{"id":"a","created":1,"model":"m","extra":"` + long + long + `"}`: true,
	} {
		var chunks []string
		cs := &ChatStream{Emit: func(b []byte) error { chunks = append(chunks, string(b)); return nil }}
		cs.BeginRound()
		f := strings.TrimSuffix(first, "}")
		if f != "{" {
			f += ","
		}
		f += `"choices":[{"index":0,"delta":{"content":"x"}}]}`
		err := cs.Frame([]byte(f))
		if ok && err != nil || !ok && !errors.Is(err, ErrRoundRefused) {
			t.Errorf("%s: %v, want ok %v", first, err, ok)
		}
		if !ok && len(chunks) > 0 {
			t.Errorf("%s: emitted %v", first, chunks)
		}
	}
	// Only the first frame's are checked: a later frame's are not used.
	cs := &ChatStream{Emit: func([]byte) error { return nil }}
	cs.BeginRound()
	if err := cs.Frame([]byte(`{"id":"a","created":1,"model":"m","choices":[]}`)); err != nil {
		t.Fatal(err)
	}
	if err := cs.Frame([]byte(`{"id":"` + long + `x","created":"no","model":"m","choices":[]}`)); err != nil {
		t.Errorf("a later frame: %v", err)
	}
}

// F4: a frame that does not decode is ErrRoundRefused, not an error of its
// own kind.
func TestChatStreamUndecodableFrame(t *testing.T) {
	cs := &ChatStream{Emit: func([]byte) error { return nil }}
	for _, f := range []string{`{`, `[]`, `null`, `"x"`} {
		if err := cs.Frame([]byte(f)); !errors.Is(err, ErrRoundRefused) {
			t.Errorf("%s: %v", f, err)
		}
	}
	emitErr := errors.New("caller gone")
	cs = &ChatStream{Emit: func([]byte) error { return emitErr }}
	if err := cs.Frame([]byte(`{"choices":[{"index":0,"delta":{"content":"x"}}]}`)); err != emitErr {
		t.Errorf("Emit's error: %v", err)
	}
}

// reasoning_details are kept as the provider wrote them (design v3 L5): on a
// stream each entry's bytes are forwarded, counted and sent back in the
// round's turn as they came, never decoded; a null is none.
func TestChatStreamKeepsReasoningDetailsRaw(t *testing.T) {
	var chunks []string
	cs := &ChatStream{Emit: func(b []byte) error { chunks = append(chunks, string(b)); return nil }}
	cs.BeginRound()
	e1 := `{"type":"reasoning.text","text":"a","n":1.50,"z":[1,2]}`
	e2 := `{"type":"reasoning.encrypted","data":"Zm9v","big":12345678901234567890}`
	for _, f := range []string{
		`{"id":"a","created":1,"model":"m","choices":[{"index":0,"delta":{"reasoning_details":[` + e1 + `]}}]}`,
		`{"id":"a","created":1,"model":"m","choices":[{"index":0,"delta":{"reasoning_details":null,"content":"x"}}]}`,
		`{"id":"a","created":1,"model":"m","choices":[{"index":0,"delta":{"reasoning_details":[` + e2 + `]},"finish_reason":"stop"}]}`,
	} {
		if err := cs.Frame([]byte(f)); err != nil {
			t.Fatal(err)
		}
	}
	if !strings.Contains(chunks[0], `"reasoning_details":[`+e1+`]`) || strings.Contains(chunks[1], "reasoning_details") ||
		!strings.Contains(chunks[2], `"reasoning_details":[`+e2+`]`) {
		t.Errorf("chunks %v", chunks)
	}
	if got := cs.round.size; got != int64(len(e1)+len(e2)+1) {
		t.Errorf("round size %d, want the entries' bytes and the content's", got)
	}
	r := cs.EndRound()
	msg := r["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)
	if _, raw := msg["reasoning_details"].(json.RawMessage); !raw {
		t.Fatalf("reasoning_details %T, want the entries as written", msg["reasoning_details"])
	}
	_, assistant := parseRound(FormatChat, spec{search: &searchSpec{}}, r)
	b, _ := json.Marshal(assistant)
	if !strings.Contains(string(b), `"reasoning_details":[`+e1+`,`+e2+`]`) {
		t.Errorf("turn %s", b)
	}
}

// The same for a buffered round (decodeKeepingDetails, "message"): the round's reasoning_details are
// its bytes, in the answer and the turn sent back; the rest decodes as
// before.
func TestDecodeKeepsReasoningDetailsRaw(t *testing.T) {
	details := `[{"type":"reasoning.text","text":"a","n":1.50},{"type":"reasoning.encrypted","data":"x","big":12345678901234567890}]`
	answer := `{"id":"x","choices":[{"index":0,"finish_reason":"tool_calls","message":{"role":"assistant","content":null,"reasoning_details":` + details + `,` +
		`"tool_calls":[{"id":"c","type":"function","function":{"name":"web_search","arguments":"{\"query\":\"q\"}"}}]}}],"usage":{"total_tokens":3}}`
	resp, err := decodeKeepingDetails([]byte(answer), "message")
	if err != nil {
		t.Fatal(err)
	}
	msg := resp["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)
	if raw, ok := msg["reasoning_details"].(json.RawMessage); !ok || string(raw) != details {
		t.Fatalf("reasoning_details %T %v", msg["reasoning_details"], msg["reasoning_details"])
	}
	// Beside the bytes kept, it is the same answer.
	want, _ := decodeObject([]byte(answer))
	gb, _ := json.Marshal(resp)
	again, _ := decodeObject(gb)
	got, _ := json.Marshal(again)
	wb, _ := json.Marshal(want)
	if string(got) != string(wb) {
		t.Errorf("decoded\n %s\nwant\n %s", got, wb)
	}
	// Through a run: the turn sent back carries them as they came, and so
	// does the answer.
	m := &fakeModel{answers: []string{answer, `{"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"done","reasoning_details":` + details + `}}]}`}}
	l := &Loop{Format: FormatChat, Tool: (&fakeTools{}).call, Model: func(ctx context.Context, round int, final bool, req wire.Request) (map[string]any, Call, error) {
		_, c, _ := m.round(ctx, round, final, req)
		resp, err := decodeKeepingDetails([]byte(m.answers[round-1]), "message")
		return resp, c, err
	}}
	var sent []string
	inner := l.Model
	l.Model = func(ctx context.Context, round int, final bool, req wire.Request) (map[string]any, Call, error) {
		sent = append(sent, string(req["messages"]))
		return inner(ctx, round, final, req)
	}
	res, err := l.Run(context.Background(), request(t, searchReq))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sent[1], `"reasoning_details":`+details) {
		t.Errorf("round 2's turn %s", sent[1])
	}
	if b, _ := json.Marshal(Answer(FormatChat, res.Response, res.Calls, nil)); !strings.Contains(string(b), `"reasoning_details":`+details) {
		t.Errorf("answer %s", b)
	}
	// Shapes the decode does not expect decode as before.
	for _, s := range []string{
		`{"choices":null}`, `{"choices":"x"}`, `{"choices":[1,null,{"message":null},{"message":[1]},{"message":{"reasoning_details":null}}]}`,
		`{"choices":[{"message":{"reasoning_details":"text"}}]}`,
	} {
		got, err := decodeKeepingDetails([]byte(s), "message")
		want, _ := decodeObject([]byte(s))
		gb, _ := json.Marshal(got)
		wb, _ := json.Marshal(want)
		if err != nil || string(gb) != string(wb) {
			t.Errorf("%s: %s (%v), want %s", s, gb, err, wb)
		}
	}
	for _, s := range []string{`null`, `[]`, `{`} {
		if _, err := decodeKeepingDetails([]byte(s), "message"); err == nil {
			t.Errorf("%s decoded", s)
		}
	}
}

// F15a: a messages answer's own citations on the blocks the loop knows are
// not passed on; a block of a type it does not know is passed on as it came.
func TestMessagesAnswerBlockCitations(t *testing.T) {
	raw := `{"type":"message","content":[{"type":"text","text":"x","citations":["evil"]},{"type":"thinking","thinking":"t","citations":["evil"]},` +
		`{"type":"tool_use","id":"u","name":"mine","input":{},"citations":["evil"]},{"type":"server_thing","data":"d","citations":["theirs"]}]}`
	resp, _ := decodeObject([]byte(raw))
	b, _ := json.Marshal(Answer(FormatAnthropic, resp, nil, nil))
	if strings.Contains(string(b), "evil") || !strings.Contains(string(b), `{"citations":["theirs"],"data":"d","type":"server_thing"}`) {
		t.Errorf("answer %s", b)
	}
	resp, _ = decodeObject([]byte(raw))
	if s := mustMessagesStream(t, resp, nil, nil); strings.Contains(s, "evil") || !strings.Contains(s, `"citations":["theirs"]`) {
		t.Errorf("stream %s", s)
	}
	// A chat answer is not touched there.
	resp, _ = decodeObject([]byte(`{"content":[{"type":"text","citations":["x"]}],"choices":[]}`))
	if b, _ := json.Marshal(Answer(FormatChat, resp, nil, nil)); !strings.Contains(string(b), `"citations":["x"]`) {
		t.Errorf("chat %s", b)
	}
}

// L6: a cost of at most 40 characters is taken; a longer one is of the wrong
// shape, and a total_cost of it is no billing.
func TestTraceCostBound(t *testing.T) {
	for cost, ok := range map[string]bool{
		strings.Repeat("9", 40):                      true,
		strings.Repeat("9", 41):                      false,
		strings.Repeat("1", 30) + "." + "123456789":  true,
		strings.Repeat("1", 30) + "." + "1234567890": false,
	} {
		c := Call{Kind: KindModel, Round: 1, Sent: true, Answered: true}
		c.SetTrace(json.RawMessage(`{"request_id":"r","billing":{"total_cost":"` + cost + `","currency":"0g"}}`))
		if c.Billed != ok || (c.TotalCost == cost) != ok {
			t.Errorf("%d characters: %+v", len(cost), c)
		}
		c.SetTrace(json.RawMessage(billedTrace("r", cost, cost, "1", "0g")))
		if !c.Billed || (c.InputCost == cost) != ok || (c.OutputCost == cost) != ok {
			t.Errorf("parts of %d characters: %+v", len(cost), c)
		}
	}
}

// S2: a state of neither table is a call cut short: maybe charged once sent.
func TestUnknownStateCharge(t *testing.T) {
	if (Call{State: "SMX", Sent: true}).Charge() != ChargeMaybe || (Call{State: "SMX"}).Charge() != ChargeNone ||
		(Call{Sent: true}).Charge() != ChargeMaybe {
		t.Error("an unknown state's charge")
	}
}

// K14 (Anthropic): an error result is a tool_result with is_error; a usable
// one has none. §5.3: the round's caller tool_use is not in the turn sent
// back, nor searched.
func TestRunAnthropicTurn(t *testing.T) {
	call := `{"type":"message","role":"assistant","stop_reason":"tool_use","content":[{"type":"text","text":"let me"},` +
		`{"type":"tool_use","id":"u1","name":"web_search","input":{"query":"q"}},{"type":"tool_use","id":"u2","name":"web_search","input":{"query":""}},` +
		`{"type":"tool_use","id":"u3","name":"get_weather","input":{"query":"w"}}]}`
	answer := `{"type":"message","role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":"done"}]}`
	m := &fakeModel{answers: []string{call, answer}}
	tools := &fakeTools{}
	if _, err := runLoop(t, FormatAnthropic, m, tools, `{"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"0g:web_search","max_uses":5},{"name":"get_weather","input_schema":{}}]}`); err != nil {
		t.Fatal(err)
	}
	if sorted(tools.queries) != "q" {
		t.Errorf("searched %v", tools.queries)
	}
	msgs := m.reqs[1]["messages"].([]any)
	turn, _ := json.Marshal(msgs[1])
	if strings.Contains(string(turn), "get_weather") || !strings.Contains(string(turn), `"id":"u1"`) || !strings.Contains(string(turn), `"id":"u2"`) {
		t.Errorf("assistant turn %s", turn)
	}
	results := msgs[2].(map[string]any)["content"].([]any)
	if len(results) != 2 {
		t.Fatalf("results %v", results)
	}
	if r := results[0].(map[string]any); r["tool_use_id"] != "u1" || r["is_error"] != nil {
		t.Errorf("usable result %v", r)
	}
	if r := results[1].(map[string]any); r["tool_use_id"] != "u2" || r["is_error"] != true || r["content"] != resultNoQuery {
		t.Errorf("error result %v", r)
	}
}

// 4.1.2 step 1 (Anthropic): on the final round, with a caller tool_use left,
// the stop reason stays tool_use; with none left it is end_turn.
func TestDropLoopCallsStopReason(t *testing.T) {
	s := spec{search: &searchSpec{}}
	for blocks, want := range map[string]string{
		`[{"type":"tool_use","id":"a","name":"web_search","input":{}},{"type":"tool_use","id":"b","name":"get_weather","input":{}}]`: "tool_use",
		`[{"type":"text","text":"x"},{"type":"tool_use","id":"a","name":"web_search","input":{}}]`:                                   "end_turn",
	} {
		r, _ := decodeObject([]byte(`{"stop_reason":"tool_use","content":` + blocks + `}`))
		if n := dropLoopCalls(FormatAnthropic, s, r); n != 1 || r["stop_reason"] != want {
			t.Errorf("%s: removed %d, stop_reason %v, want %s", blocks, n, r["stop_reason"], want)
		}
	}
	// Chat, as the router's dropRouterCalls: with no call left a null
	// content is "", whatever the finish reason; only tool_calls becomes stop.
	for fr, want := range map[string]string{"tool_calls": "stop", "length": "length"} {
		r, _ := decodeObject([]byte(`{"choices":[{"finish_reason":"` + fr + `","message":{"content":null,"tool_calls":[{"function":{"name":"web_search"}}]}}]}`))
		dropLoopCalls(FormatChat, s, r)
		c := r["choices"].([]any)[0].(map[string]any)
		if c["finish_reason"] != want || c["message"].(map[string]any)["content"] != "" {
			t.Errorf("%s: %v", fr, c)
		}
	}
}

// X19: the final turn's note is the router's webFetchFinalNote word for word
// (router pkg/inference web_fetch_tool.go, origin/main).
func TestFinalNoteIsTheRouters(t *testing.T) {
	const router = "Web page fetching for this request is over: do not call any tool. Answer the request now from the pages and results above."
	if finalNote != router {
		t.Errorf("final note %q", finalNote)
	}
	m := &fakeModel{answers: []string{chatCalls(search("q"))}}
	if _, err := runLoop(t, FormatChat, m, &fakeTools{}, searchReq); err != nil {
		t.Fatal(err)
	}
	msgs := m.reqs[len(m.reqs)-1]["messages"].([]any)
	if last := msgs[len(msgs)-1].(map[string]any); last["role"] != "user" || last["content"] != router {
		t.Errorf("last message %v", last)
	}
}

// K16: the 64 KiB cut is at a character boundary, the cut character dropped
// whole: a text whose 65536th byte is inside a character.
func TestCapTextCutsAtACharacter(t *testing.T) {
	s := strings.Repeat("a", maxResultBytes-2) + "😀" + "tail"
	got := capText(s)
	if got != strings.Repeat("a", maxResultBytes-2) || !utf8.ValidString(got) {
		t.Errorf("cut %d bytes, valid %v", len(got), utf8.ValidString(got))
	}
	if exact := strings.Repeat("b", maxResultBytes); capText(exact) != exact {
		t.Error("a text of exactly the bound is cut")
	}
}

// mustMessagesStream is MessagesStream's frames, failing the test on its error.
func mustMessagesStream(t *testing.T, resp map[string]any, calls []Call, annotations []any) string {
	t.Helper()
	b, err := MessagesStream(resp, calls, annotations)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// B5: a value of the answer that does not encode is MessagesStream's error,
// not a frame with its data dropped: in a block's input, or anywhere else.
func TestMessagesStreamEncodingError(t *testing.T) {
	for name, resp := range map[string]map[string]any{
		"tool_use input": {"content": []any{map[string]any{"type": "tool_use", "id": "t", "name": "f", "input": map[string]any{"x": make(chan int)}}}},
		"block":          {"content": []any{map[string]any{"type": "other", "x": func() {}}}},
		"stop_reason":    {"content": []any{}, "stop_reason": make(chan int)},
	} {
		if b, err := MessagesStream(resp, nil, nil); err == nil || b != nil {
			t.Errorf("%s: %q, %v; want no frames and an error", name, b, err)
		}
	}
}

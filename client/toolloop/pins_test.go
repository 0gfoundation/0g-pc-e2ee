package toolloop

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// Chat: each tool message answers its call by the call's id (tool_call_id),
// not its function name; the model matches results to calls by it.
func TestRunChatToolResultsNameTheirCallByID(t *testing.T) {
	call := `{"choices":[{"finish_reason":"tool_calls","message":{"role":"assistant","content":null,"tool_calls":[` +
		`{"id":"call-a","type":"function","function":{"name":"web_search","arguments":"{\"query\":\"a\"}"}},` +
		`{"id":"call-b","type":"function","function":{"name":"web_search","arguments":"{\"query\":\"\"}"}}]}}]}`
	m := &fakeModel{answers: []string{call, chatAnswer}}
	if _, err := runLoop(t, FormatChat, m, &fakeTools{}, searchReq); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, msg := range m.reqs[1]["messages"].([]any) {
		if mm := msg.(map[string]any); mm["role"] == "tool" {
			id, _ := mm["tool_call_id"].(string)
			ids = append(ids, id)
		}
	}
	if strings.Join(ids, ",") != "call-a,call-b" {
		t.Errorf("tool_call_id %q, want the calls' ids in call order", ids)
	}
}

// F3: the caller's own tool calls of a streamed chat's last round go out in
// one chunk, each with its own index, 0, 1, 2, … in order.
func TestChatStreamCloseIndexesTheCallersCalls(t *testing.T) {
	var chunks []string
	cs := &ChatStream{Emit: func(b []byte) error { chunks = append(chunks, string(b)); return nil }}
	cs.BeginRound()
	for _, f := range []string{
		`{"id":"a","created":1,"model":"m","choices":[{"index":0,"delta":{"tool_calls":[{"index":4,"id":"k4","type":"function","function":{"name":"mine","arguments":"{}"}}]}}]}`,
		`{"id":"a","created":1,"model":"m","choices":[{"index":0,"delta":{"tool_calls":[{"index":7,"id":"k7","type":"function","function":{"name":"web_search","arguments":"{}"}}]}}]}`,
		`{"id":"a","created":1,"model":"m","choices":[{"index":0,"delta":{"tool_calls":[{"index":9,"id":"k9","type":"function","function":{"name":"yours","arguments":"{}"}}]}}]}`,
		`{"id":"a","created":1,"model":"m","choices":[{"index":0,"delta":{"tool_calls":[{"index":12,"id":"k12","type":"function","function":{"name":"theirs","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}`,
	} {
		if err := cs.Frame([]byte(f)); err != nil {
			t.Fatal(err)
		}
	}
	final := cs.EndRound()
	dropLoopCalls(FormatChat, spec{search: &searchSpec{}}, final)
	if err := cs.Close(final, nil, nil); err != nil {
		t.Fatal(err)
	}
	var first struct {
		Choices []struct {
			Delta struct {
				ToolCalls []struct {
					Index *int   `json:"index"`
					ID    string `json:"id"`
				} `json:"tool_calls"`
			} `json:"delta"`
		} `json:"choices"`
	}
	if err := json.Unmarshal([]byte(chunks[0]), &first); err != nil || len(first.Choices) != 1 {
		t.Fatalf("first chunk %s: %v", chunks[0], err)
	}
	tcs := first.Choices[0].Delta.ToolCalls
	if len(tcs) != 3 {
		t.Fatalf("tool calls %s", chunks[0])
	}
	for i, want := range []string{"k4", "k9", "k12"} {
		if tcs[i].Index == nil || *tcs[i].Index != i || tcs[i].ID != want {
			t.Errorf("call %d: %s", i, chunks[0])
		}
	}
}

// The model's text of a search: results numbered from 1, each with its
// title, URL, date when there is one, and content; "No results." for none.
func TestSearchResultText(t *testing.T) {
	m := &fakeModel{answers: []string{chatCalls(search("a"), search("none")), chatAnswer}}
	tools := &fakeTools{output: map[string]string{
		"a": `{"results":[{"title":"One","url":"https://x/1","content":"first","published_date":"2025-03-04"},` +
			`{"title":"Two","url":"https://x/2","content":"second"}]}`,
		"none": `{"results":[]}`,
	}}
	if _, err := runLoop(t, FormatChat, m, tools, searchReq); err != nil {
		t.Fatal(err)
	}
	got := toolMessages(m)
	want := []string{
		"[1] One\nURL: https://x/1\nPublished: 2025-03-04\nfirst\n\n[2] Two\nURL: https://x/2\nsecond",
		"No results.",
	}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("tool messages\n%q\nwant\n%q", got, want)
	}
}

// The caller's request is read with its numbers as written: an integer past
// float64's precision reaches the model round unchanged.
func TestRunKeepsTheCallersNumbersAsWritten(t *testing.T) {
	var sent []string
	l := &Loop{Format: FormatChat, Tool: (&fakeTools{}).call,
		Model: func(_ context.Context, _ int, _ bool, req wire.Request) (map[string]any, Call, error) {
			b, _ := json.Marshal(req)
			sent = append(sent, string(b))
			resp, _ := decodeObject([]byte(chatAnswer))
			return resp, Call{State: SM4, Sent: true, Answered: true}, nil
		}}
	req := `{"model":"m","seed":12345678901234567891,"temperature":0.30000000000000004,"messages":[],"tools":[{"type":"0g:web_search"}]}`
	if _, err := l.Run(context.Background(), request(t, req)); err != nil {
		t.Fatal(err)
	}
	if len(sent) != 1 || !strings.Contains(sent[0], `"seed":12345678901234567891`) || !strings.Contains(sent[0], `"temperature":0.30000000000000004`) {
		t.Errorf("round body %q", sent)
	}
}

// F1, 4.1.2 step 1: a tool call with no function name in the final answer is
// no call: it is taken out, the caller's own named call kept.
func TestRunFinalAnswerDropsAnEmptyNamedCall(t *testing.T) {
	answer := `{"choices":[{"index":0,"finish_reason":"tool_calls","message":{"role":"assistant","content":null,"tool_calls":[` +
		`{"id":"e","type":"function","function":{"name":"","arguments":"{}"}},` +
		`{"id":"k","type":"function","function":{"name":"mine","arguments":"{}"}}]}}]}`
	m := &fakeModel{answers: []string{answer}}
	res, err := runLoop(t, FormatChat, m, &fakeTools{}, searchReq)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(res.Response["choices"])
	if !strings.Contains(string(b), `"id":"k"`) || strings.Contains(string(b), `"id":"e"`) {
		t.Errorf("final answer %s", b)
	}
	// With only the empty one, there is no call left: a plain stop.
	answer = `{"choices":[{"index":0,"finish_reason":"tool_calls","message":{"role":"assistant","content":null,"tool_calls":[` +
		`{"id":"e","type":"function","function":{"name":"","arguments":"{}"}}]}}]}`
	m = &fakeModel{answers: []string{answer}}
	if res, err = runLoop(t, FormatChat, m, &fakeTools{}, searchReq); err != nil {
		t.Fatal(err)
	}
	b, _ = json.Marshal(res.Response["choices"])
	if string(b) != `[{"finish_reason":"stop","index":0,"message":{"content":"","role":"assistant"}}]` {
		t.Errorf("final answer %s", b)
	}
}

// A streamed chunk whose only news is its logprobs goes out: the caller
// asked for them.
func TestChatStreamPassesALogprobsOnlyChunk(t *testing.T) {
	var chunks []string
	cs := &ChatStream{Emit: func(b []byte) error { chunks = append(chunks, string(b)); return nil }}
	cs.BeginRound()
	if err := cs.Frame([]byte(`{"id":"a","created":1,"model":"m","choices":[{"index":0,"delta":{},"logprobs":{"content":[{"token":"x","logprob":-0.5}]}}]}`)); err != nil {
		t.Fatal(err)
	}
	if err := cs.Frame([]byte(`{"id":"a","created":1,"model":"m","choices":[{"index":0,"delta":{}}]}`)); err != nil {
		t.Fatal(err)
	}
	if len(chunks) != 1 || !strings.Contains(chunks[0], `"logprobs":{"content":[{"logprob":-0.5,"token":"x"}]}`) {
		t.Errorf("chunks %q, want the logprobs chunk alone", chunks)
	}
}

// A streamed tool call whose fragments carry no type is a "function" call,
// as the router assembles one.
func TestChatStreamDefaultsTheToolCallType(t *testing.T) {
	cs := &ChatStream{Emit: func([]byte) error { return nil }}
	cs.BeginRound()
	for _, f := range []string{
		`{"id":"a","created":1,"model":"m","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c","function":{"name":"f","arguments":"{}"}}]}}]}`,
		`{"id":"a","created":1,"model":"m","choices":[{"index":0,"delta":{"tool_calls":[{"index":1,"id":"d","type":"custom","function":{"name":"g","arguments":"{}"}}]}}]}`,
	} {
		if err := cs.Frame([]byte(f)); err != nil {
			t.Fatal(err)
		}
	}
	tcs := cs.EndRound()["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)["tool_calls"].([]any)
	if len(tcs) != 2 || tcs[0].(map[string]any)["type"] != "function" || tcs[1].(map[string]any)["type"] != "custom" {
		t.Errorf("tool calls %v", tcs)
	}
}

// L5, as checkFirstFrame lets through: a first frame with no id, created or
// model gives every chunk a null one.
func TestChatStreamMissingFirstFrameFieldsAreNull(t *testing.T) {
	var chunks []string
	cs := &ChatStream{Emit: func(b []byte) error { chunks = append(chunks, string(b)); return nil }}
	cs.BeginRound()
	if err := cs.Frame([]byte(`{"choices":[{"index":0,"delta":{"content":"x"}}]}`)); err != nil {
		t.Fatal(err)
	}
	if len(chunks) != 1 || !strings.Contains(chunks[0], `"created":null`) || !strings.Contains(chunks[0], `"id":null`) ||
		!strings.Contains(chunks[0], `"model":null`) {
		t.Errorf("chunks %q", chunks)
	}
}

// L7: a trace that is JSON null is no trace, so it says nothing of billing:
// such a call is not one that cost nothing.
func TestNullTraceIsNoTrace(t *testing.T) {
	var c Call
	c.SetTrace(json.RawMessage(`null`))
	if c.Trace || c.NoBilling || c.Billed {
		t.Errorf("%+v", c)
	}
	c = Call{}
	c.SetTrace(json.RawMessage(`{"request_id":"r"}`))
	if !c.Trace || !c.NoBilling {
		t.Errorf("a trace without billing: %+v", c)
	}
}

// F13: a result with no URL is not cited; it still goes to the model.
func TestRunDoesNotCiteAResultWithoutURL(t *testing.T) {
	m := &fakeModel{answers: []string{chatCalls(search("a")), chatAnswer}}
	tools := &fakeTools{output: map[string]string{
		"a": `{"results":[{"title":"No link","url":"","content":"c"},{"title":"Linked","url":"https://x/1"}]}`,
	}}
	res, err := runLoop(t, FormatChat, m, tools, searchReq)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(res.Annotations)
	if string(b) != `[{"type":"url_citation","url_citation":{"title":"Linked","url":"https://x/1"}}]` {
		t.Errorf("annotations %s", b)
	}
	if got := toolMessages(m); len(got) != 1 || !strings.Contains(got[0], "No link") {
		t.Errorf("tool messages %q", got)
	}
}

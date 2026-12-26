package toolloop

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// K14 (Anthropic): every result the model is given instead of a search is a
// tool_result with is_error: a query too long, the search limit reached, no
// provider (ST2), the tool busy (ST3 429), its other refusals (ST3), an
// unknown outcome (ST4), and no answer in time (ST8); each with its sentence.
func TestRunAnthropicErrorResultsAreErrors(t *testing.T) {
	long := strings.Repeat("x", maxQueryChars+1)
	use := func(id, q string) string {
		in, _ := json.Marshal(map[string]string{"query": q})
		return fmt.Sprintf(`{"type":"tool_use","id":%q,"name":"web_search","input":%s}`, id, in)
	}
	call := `{"type":"message","role":"assistant","stop_reason":"tool_use","content":[` + strings.Join([]string{
		use("long", long), use("st2", "a"), use("busy", "b"), use("st3", "c"), use("st4", "d"), use("st8", "e"), use("limit", "f"),
	}, ",") + `]}`
	answer := `{"type":"message","role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":"done"}]}`
	m := &fakeModel{answers: []string{call, answer}}
	tools := &fakeTools{
		state:  map[string]State{"a": ST2, "b": ST3, "c": ST3, "d": ST4, "e": ST8},
		status: map[string]int{"b": 429, "c": 400, "d": 500},
	}
	if _, err := runLoop(t, FormatAnthropic, m, tools, `{"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"0g:web_search","max_uses":5}]}`); err != nil {
		t.Fatal(err)
	}
	msgs := m.reqs[1]["messages"].([]any)
	results := msgs[2].(map[string]any)["content"].([]any)
	want := map[string]string{
		"long": resultQueryTooLong, "st2": resultNoProvider, "busy": resultBusy, "st3": resultToolError,
		"st4": resultToolError, "st8": resultNotInTime, "limit": resultSearchLimit,
	}
	if len(results) != len(want) {
		t.Fatalf("results %v", results)
	}
	for _, r := range results {
		b := r.(map[string]any)
		id, _ := b["tool_use_id"].(string)
		if b["type"] != "tool_result" || b["content"] != want[id] || b["is_error"] != true {
			t.Errorf("%s: %v, want is_error with %q", id, b, want[id])
		}
	}
}

// L2: a busy tool (ST3 with a 429) is counted busy, and its other refusals
// (ST3 with another status) tool_error: each call by its own status.
func TestRunBusyIsCountedBusy(t *testing.T) {
	for status, want := range map[int]string{429: "web-search:busy:1", 400: "web-search:tool_error:1", 503: "web-search:tool_error:1"} {
		m := &fakeModel{answers: []string{chatCalls(search("q")), chatAnswer}}
		tools := &fakeTools{state: map[string]State{"q": ST3}, status: map[string]int{"q": status}}
		var outcomes []string
		l := &Loop{Format: FormatChat, Model: m.round, Tool: tools.call, Observe: func(tool, outcome string, round int) {
			outcomes = append(outcomes, fmt.Sprintf("%s:%s:%d", tool, outcome, round))
		}}
		if _, err := l.Run(context.Background(), request(t, searchReq)); err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(outcomes, ","); got != want {
			t.Errorf("ST3 %d: outcomes %s, want %s", status, got, want)
		}
	}
}

// E8a, K12: Run refuses a caller tool named web_search itself, as Check
// does, before any round: no call is made.
func TestRunRefusesANameConflict(t *testing.T) {
	m := &fakeModel{answers: []string{chatAnswer}}
	res, err := runLoop(t, FormatChat, m, &fakeTools{},
		`{"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"0g:web_search"},{"type":"function","function":{"name":"web_search"}}]}`)
	var ref *Refusal
	if !errors.As(err, &ref) || ref.Status != 400 || ref.Code != "tool_name_conflict" || ref.Type != "invalid_request_error" ||
		ref.Message != `a caller tool is already named "web_search"` {
		t.Fatalf("err %v", err)
	}
	if len(m.reqs) != 0 || len(res.Calls) != 0 || res.Rounds != 0 {
		t.Errorf("%d rounds sent, calls %v", len(m.reqs), res.Calls)
	}
}

// A round that ends in a state other than SM4 with no error of its own, and a
// tool call that ends the request so, still say why: the state, in the
// error's text the request's failure carries.
func TestRunFailuresSayTheirState(t *testing.T) {
	m := &fakeModel{answers: []string{chatAnswer}}
	l := &Loop{Format: FormatChat, Tool: (&fakeTools{}).call,
		Model: func(ctx context.Context, round int, final bool, req wire.Request) (map[string]any, Call, error) {
			_, _, _ = m.round(ctx, round, final, req)
			return nil, Call{State: SM7}, nil
		}}
	_, err := l.Run(context.Background(), request(t, searchReq))
	var rf *RoundFailure
	if !errors.As(err, &rf) || rf.Err == nil || rf.Err.Error() != "model round ended in SM7" ||
		err.Error() != "model round 1 (SM7): model round ended in SM7" {
		t.Errorf("round failure %v", err)
	}

	m = &fakeModel{answers: []string{chatCalls(search("q")), chatAnswer}}
	l = &Loop{Format: FormatChat, Model: m.round,
		Tool: func(context.Context, int, string, map[string]any) (json.RawMessage, Call, error) {
			return nil, Call{State: ST9, Sent: true}, nil
		}}
	_, err = l.Run(context.Background(), request(t, searchReq))
	var tf *ToolFailure
	if !errors.As(err, &tf) || tf.Err == nil || tf.Err.Error() != "web-search call ended in ST9" ||
		err.Error() != "web-search call in round 1 (ST9): web-search call ended in ST9" {
		t.Errorf("tool failure %v", err)
	}
}

// F12: with no citations, message_delta has no annotations member at all, not
// an "annotations": null an SDK would read as one; with some, it has them.
func TestMessagesStreamAnnotationsOnlyWhenCited(t *testing.T) {
	resp := map[string]any{"id": "m", "model": "x", "content": []any{}, "stop_reason": "end_turn", "usage": map[string]any{"output_tokens": json.Number("1")}}
	for _, tc := range []struct {
		annotations []any
		want        string
	}{
		{nil, ""},
		{[]any{}, ""},
		{[]any{"cite"}, `"annotations":["cite"]`},
	} {
		raw := mustMessagesStream(t, resp, nil, tc.annotations)
		var delta string
		for _, l := range strings.Split(raw, "\n") {
			if d, ok := strings.CutPrefix(l, "data: "); ok && strings.Contains(d, `"type":"message_delta"`) {
				delta = d
			}
		}
		switch {
		case delta == "":
			t.Fatalf("no message_delta in %s", raw)
		case tc.want == "" && strings.Contains(delta, "annotations"):
			t.Errorf("%v: message_delta %s, want no annotations member", tc.annotations, delta)
		case tc.want != "" && !strings.Contains(delta, tc.want):
			t.Errorf("%v: message_delta %s, want %s", tc.annotations, delta, tc.want)
		}
	}
}

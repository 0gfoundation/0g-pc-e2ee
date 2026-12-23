package toolloop

import (
	"encoding/json"
	"strings"
	"testing"
)

// X26, F2: a streamed chat round's reasoning, refusal and reasoning_content
// go to the caller as the model wrote them, each under its own name, and into
// the round's assistant turn, reasoning_details too; a round without them
// carries none of them.
func TestChatStreamReasoningFields(t *testing.T) {
	var chunks []string
	cs := &ChatStream{Emit: func(b []byte) error { chunks = append(chunks, string(b)); return nil }}
	frame := func(f string) {
		t.Helper()
		if err := cs.Frame([]byte(f)); err != nil {
			t.Fatal(err)
		}
	}
	turn := func(r map[string]any) (map[string]any, map[string]any) {
		t.Helper()
		msg := r["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)
		_, assistant := parseRound(FormatChat, spec{search: &searchSpec{}}, r)
		return msg, assistant
	}

	cs.BeginRound()
	frame(`{"id":"a","created":1,"model":"m","choices":[{"index":0,"delta":{"role":"assistant","reasoning":"R1","reasoning_details":[{"type":"reasoning.text","text":"d"}]}}]}`)
	frame(`{"id":"a","created":1,"model":"m","choices":[{"index":0,"delta":{"reasoning":"R2","reasoning_content":"C1"}}]}`)
	frame(`{"id":"a","created":1,"model":"m","choices":[{"index":0,"delta":{"refusal":"N1"}}]}`)
	frame(`{"id":"a","created":1,"model":"m","choices":[{"index":0,"delta":{"refusal":"N2","reasoning_content":"C2"},"finish_reason":"stop"}]}`)
	wantChunks := []string{
		`"delta":{"reasoning":"R1","reasoning_details":[{"type":"reasoning.text","text":"d"}],"role":"assistant"}`,
		`"delta":{"reasoning":"R2","reasoning_content":"C1"}`,
		`"delta":{"refusal":"N1"}`,
		`"delta":{"reasoning_content":"C2","refusal":"N2"}`,
	}
	if len(chunks) != len(wantChunks) {
		t.Fatalf("chunks %q", chunks)
	}
	for i, w := range wantChunks {
		if !strings.Contains(chunks[i], w) {
			t.Errorf("chunk %d %s, want %s", i, chunks[i], w)
		}
	}
	msg, assistant := turn(cs.EndRound())
	for _, m := range []map[string]any{msg, assistant} {
		if m["reasoning"] != "R1R2" || m["reasoning_content"] != "C1C2" || m["refusal"] != "N1N2" {
			t.Errorf("reasoning %v, reasoning_content %v, refusal %v", m["reasoning"], m["reasoning_content"], m["refusal"])
		}
		if b, _ := json.Marshal(m["reasoning_details"]); string(b) != `[{"type":"reasoning.text","text":"d"}]` {
			t.Errorf("reasoning_details %s", b)
		}
	}

	// Reasoning alone: it is not also reasoning_content, nor the reverse.
	chunks = nil
	cs.BeginRound()
	frame(`{"id":"a","created":1,"model":"m","choices":[{"index":0,"delta":{"reasoning":"only"},"finish_reason":"stop"}]}`)
	msg, assistant = turn(cs.EndRound())
	if len(chunks) != 1 || strings.Contains(chunks[0], "reasoning_content") || strings.Contains(chunks[0], "refusal") {
		t.Errorf("chunks %q", chunks)
	}
	for _, m := range []map[string]any{msg, assistant} {
		if m["reasoning"] != "only" {
			t.Errorf("reasoning %v", m["reasoning"])
		}
		for _, k := range []string{"reasoning_content", "refusal", "reasoning_details"} {
			if v, ok := m[k]; ok {
				t.Errorf("%s %v in a round without it", k, v)
			}
		}
	}

	// None of them: the turn has none of them.
	chunks = nil
	cs.BeginRound()
	frame(`{"id":"a","created":1,"model":"m","choices":[{"index":0,"delta":{"content":"x","reasoning_content":"rc"},"finish_reason":"stop"}]}`)
	msg, assistant = turn(cs.EndRound())
	for _, m := range []map[string]any{msg, assistant} {
		if m["reasoning_content"] != "rc" || m["content"] != "x" {
			t.Errorf("turn %v", m)
		}
		for _, k := range []string{"reasoning", "refusal", "reasoning_details"} {
			if v, ok := m[k]; ok {
				t.Errorf("%s %v in a round without it", k, v)
			}
		}
	}
}

// F0: when the round cap is reached and no caller tool is left, the final
// round has no tool_choice (a 400 on OpenAI without tools): the caller's
// tool_choice goes with the only tool it named.
//
// B6: a caller tool the router reads as named "mine" (its "Function" comes
// after its "function", and the last key wins case-insensitively) passed the
// admission check as the caller's own; the final round reads it the same way
// and keeps it, though decoded it looks like a function named web_search.
func TestRunFinalRoundDropsToolChoiceWithTheTools(t *testing.T) {
	for _, req := range []string{
		`{"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"0g:web_search","max_uses":5}],"tool_choice":"required"}`,
		`{"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"web_search"},"Function":{"name":"mine"}},{"type":"0g:web_search","max_uses":5}],"tool_choice":"required"}`,
	} {
		m := &fakeModel{answers: []string{chatCalls(search("q"))}}
		if _, err := runLoop(t, FormatChat, m, &fakeTools{}, req); err != nil {
			t.Fatalf("%s: %v", req, err)
		}
		if len(m.reqs) != MaxToolRounds+1 {
			t.Fatalf("%s: %d rounds", req, len(m.reqs))
		}
		last := m.reqs[MaxToolRounds]
		if !strings.Contains(req, `"Function"`) {
			if _, ok := last["tools"]; ok {
				t.Errorf("%s: final tools %v", req, last["tools"])
			}
			if v, ok := last["tool_choice"]; ok {
				t.Errorf("%s: final tool_choice %v without tools", req, v)
			}
			continue
		}
		if m.reqs[0]["tool_choice"] != "required" {
			t.Fatalf("%s: round 1 tool_choice %v, want the caller's kept while its tool is", req, m.reqs[0]["tool_choice"])
		}
		tools, _ := last["tools"].([]any)
		if len(tools) != 1 {
			t.Fatalf("%s: final tools %v, want the caller's own alone", req, last["tools"])
		}
		if tm, _ := tools[0].(map[string]any); tm["Function"] == nil {
			t.Errorf("%s: final tool %v, want the caller's (with its Function)", req, tools[0])
		}
		if last["tool_choice"] != "none" {
			t.Errorf("%s: final tool_choice %v, want none beside the caller's tool", req, last["tool_choice"])
		}
	}
}

// K12: every caller tool beside web_search is kept, each itself and in its
// place, whatever the search entries between them; the loop's function tool
// follows them.
func TestRunKeepsEachCallerToolBesideSearch(t *testing.T) {
	req := `{"messages":[{"role":"user","content":"hi"}],"tools":[` +
		`{"type":"function","function":{"name":"a"}},{"type":"0g:web_search"},` +
		`{"type":"function","function":{"name":"b"}},{"type":"0g:web_search"},{"type":"function","function":{"name":"c"}}]}`
	m := &fakeModel{answers: []string{chatAnswer}}
	if _, err := runLoop(t, FormatChat, m, &fakeTools{}, req); err != nil {
		t.Fatal(err)
	}
	tools, _ := m.reqs[0]["tools"].([]any)
	var names []string
	for _, tl := range tools {
		tm, _ := tl.(map[string]any)
		fn, _ := tm["function"].(map[string]any)
		name, _ := fn["name"].(string)
		names = append(names, name)
	}
	if got, want := strings.Join(names, ","), "a,b,c,web_search"; got != want {
		t.Fatalf("round 1 tools %s, want %s", got, want)
	}
}

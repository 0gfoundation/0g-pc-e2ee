package toolloop

import (
	"bytes"
	"context"
	"encoding/json"
	"runtime"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// What the caller wrote is sent as it was written, in every round: its
// spacing, its numbers, a key written twice. The loop's own entries follow it.
func TestConversationKeepsTheCallersBytes(t *testing.T) {
	const (
		msgs  = "[ {\"role\":\"user\",\"content\":\"<a> 1e400\",\"content\":\"b\"} ,\n{\"role\":\"user\",\"n\":1.0} ]"
		mine  = `{ "type":"function", "function":{"name":"mine"} }`
		tools = `[{"type":"0g:web_search"}, ` + mine + `]`
	)
	for _, f := range []Format{FormatChat, FormatAnthropic} {
		req := wire.Request{"model": json.RawMessage(`"m"`), "messages": json.RawMessage(msgs), "tools": json.RawMessage(tools), "x": nil}
		var sent []wire.Request
		call := chatCalls(search("q"))
		if f == FormatAnthropic {
			call = `{"content":[{"type":"tool_use","id":"1","name":"web_search","input":{"query":"q"}}]}`
		}
		l := &Loop{Format: f, Tool: (&fakeTools{}).call, Model: func(_ context.Context, round int, _ bool, r wire.Request) (map[string]any, Call, error) {
			sent = append(sent, r)
			resp, err := Decode([]byte(call))
			if round > MaxToolRounds {
				resp, err = Decode([]byte(chatAnswer))
			}
			return resp, Call{State: SM4, Sent: true}, err
		}}
		if _, err := l.Run(context.Background(), req); err != nil {
			t.Fatal(err)
		}
		if len(sent) != MaxToolRounds+1 {
			t.Fatalf("%d rounds", len(sent))
		}
		for i, r := range sent {
			for k, v := range r {
				if !json.Valid(v) {
					t.Fatalf("%s round %d: %s is not JSON: %s", f, i+1, k, v)
				}
			}
			head := []byte(msgs)
			if i > 0 {
				head = head[:len(head)-1]
			}
			if !bytes.HasPrefix(r["messages"], head) {
				t.Errorf("%s round %d: messages %s", f, i+1, r["messages"])
			}
			var got []json.RawMessage
			_ = json.Unmarshal(r["tools"], &got)
			want := 2 // the caller's and the loop's
			if f == FormatChat && i == MaxToolRounds {
				want = 1
			}
			if len(got) != want || string(got[0]) != mine {
				t.Errorf("%s round %d: tools %s", f, i+1, r["tools"])
			}
			if string(r["x"]) != "null" || string(r["stream"]) != "false" {
				t.Errorf("%s round %d: x %s stream %s", f, i+1, r["x"], r["stream"])
			}
		}
		if string(req["messages"]) != msgs || string(req["tools"]) != tools || req["stream"] != nil {
			t.Errorf("%s: the caller's request was changed: %s", f, req)
		}
	}
}

// Messages that are no list, or an empty one, are followed by the loop's turns
// alone; a member that is not JSON ends the request before any round.
func TestConversationOddMessages(t *testing.T) {
	for _, msgs := range []string{`[]`, `[ ]`, `null`, `"x"`, `{}`, ``} {
		req := wire.Request{"tools": json.RawMessage(`[{"type":"0g:web_search"}]`)}
		if msgs != "" {
			req["messages"] = json.RawMessage(msgs)
		}
		m := &fakeModel{answers: []string{chatCalls(search("q")), chatAnswer}}
		if _, err := (&Loop{Format: FormatChat, Model: m.round, Tool: (&fakeTools{}).call}).Run(context.Background(), req); err != nil {
			t.Fatalf("%s: %v", msgs, err)
		}
		if got, _ := m.reqs[1]["messages"].([]any); len(got) != 2 {
			t.Errorf("%s: messages %v, want the loop's two turns", msgs, m.reqs[1]["messages"])
		}
	}
	m := &fakeModel{answers: []string{chatAnswer}}
	_, err := (&Loop{Format: FormatChat, Model: m.round, Tool: (&fakeTools{}).call}).Run(context.Background(), wire.Request{"messages": json.RawMessage(`[`)})
	if err == nil || len(m.reqs) != 0 {
		t.Errorf("err %v after %d rounds, want a refusal before any", err, len(m.reqs))
	}
}

// A request of many small values is not held decoded: what a round adds to
// the heap over the request itself stays within a few times its size. Decoded,
// 10 MiB of {} held about 224 MiB for as long as the request ran.
func TestConversationHeldSize(t *testing.T) {
	const size = 10 << 20
	for _, member := range []string{"messages", "tools"} {
		pad := append(bytes.Repeat([]byte(`{},`), size/3), `{}]`...)
		req := wire.Request{"messages": json.RawMessage(`[]`), "tools": json.RawMessage(`[{"type":"0g:web_search"}]`)}
		if member == "messages" {
			req[member] = append(json.RawMessage(`[`), pad...)
		} else {
			req[member] = append(json.RawMessage(`[{"type":"0g:web_search"},`), pad...)
		}
		heap := func() uint64 {
			runtime.GC()
			var ms runtime.MemStats
			runtime.ReadMemStats(&ms)
			return ms.HeapAlloc
		}
		before, answers := heap(), []string{chatCalls(search("q")), chatAnswer}
		l := &Loop{Format: FormatChat, Tool: (&fakeTools{}).call, Model: func(_ context.Context, round int, _ bool, r wire.Request) (map[string]any, Call, error) {
			if held := int64(heap()) - int64(before); held > 3*size {
				t.Errorf("%s, round %d: %d MiB held over the request's %d", member, round, held>>20, size>>20)
			}
			runtime.KeepAlive(r)
			resp, err := Decode([]byte(answers[round-1]))
			return resp, Call{State: SM4, Sent: true}, err
		}}
		if _, err := l.Run(context.Background(), req); err != nil {
			t.Fatal(err)
		}
		runtime.KeepAlive(req)
	}
}

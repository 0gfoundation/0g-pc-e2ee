package toolloop

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// noTool is a Tool no test here may reach: the gateway answers datetime itself.
func noTool(t *testing.T) ToolCall {
	return func(_ context.Context, _ int, tool string, _ map[string]any) (json.RawMessage, Call, error) {
		t.Errorf("a call of %s went out", tool)
		return nil, Call{State: ST2}, errors.New("none")
	}
}

func fixedClock() time.Time { return time.Date(2026, 7, 15, 18, 30, 5, 100_900_000, time.UTC) }

func datetimeReq(tools string) string {
	return `{"model":"m","messages":[{"role":"user","content":"hi"}],"tools":[` + tools + `]}`
}

// The time zone is the entry's timezone, under "parameters" when that is there,
// else beside the type; the last entry's; and UTC, said as such, for anything
// that is no IANA name.
func TestDatetimeZone(t *testing.T) {
	const utc = `{"datetime":"2026-07-15T18:30:05.100Z","timezone":"UTC"}`
	const newYork = `{"datetime":"2026-07-15T14:30:05.100-04:00","timezone":"America/New_York"}`
	entry := func(more string) string { return `{"type":"0g:datetime"` + more + `}` }
	for _, tc := range []struct{ tools, want string }{
		{entry(``), utc},
		{entry(`,"parameters":{"timezone":"America/New_York"}`), newYork},
		{entry(`,"timezone":"America/New_York"`), newYork},
		{entry(`,"timezone":"Asia/Kolkata"`), `{"datetime":"2026-07-16T00:00:05.100+05:30","timezone":"Asia/Kolkata"}`},
		{entry(`,"parameters":{"timezone":"America/New_York"},"timezone":"Asia/Tokyo"`), newYork},
		// "parameters" is there, so the member beside the type is not read.
		{entry(`,"parameters":{},"timezone":"Asia/Tokyo"`), utc},
		{entry(`,"parameters":null,"timezone":"Asia/Tokyo"`), utc},
		{entry(`,"timezone":""`), utc},
		{entry(`,"timezone":"UTC"`), utc},
		{entry(`,"timezone":"Local"`), utc},
		{entry(`,"timezone":"Mars/Olympus"`), utc},
		{entry(`,"timezone":"UTC+8"`), utc},
		{entry(`,"timezone":"../../../etc/passwd"`), utc},
		{entry(`,"timezone":"/etc/localtime"`), utc},
		{entry(`,"timezone":"America"`), utc},
		{entry(`,"timezone":"America//New_York"`), utc},
		{entry(`,"timezone":"America/./New_York"`), utc},
		{entry(`,"timezone":"posixrules"`), utc},
		{entry(`,"timezone":"Factory"`), utc},
		{entry(`,"timezone":"asia/tokyo"`), utc},
		{entry(`,"timezone":"Etc/GMT-5"`), `{"datetime":"2026-07-15T23:30:05.100+05:00","timezone":"Etc/GMT-5"}`},
		{entry(`,"timezone":"Asia/Tokyo\u0000"`), utc},
		{entry(`,"timezone":"` + strings.Repeat("a/", 40000) + `"`), utc},
		{entry(`,"timezone":8`), utc},
		{entry(`,"parameters":"Asia/Tokyo"`), utc},
		{entry(`,"timezone":"Asia/Tokyo"`) + "," + entry(`,"timezone":"America/New_York"`), newYork},
		{entry(`,"timezone":"Asia/Tokyo"`) + "," + entry(``), utc},
	} {
		m := &fakeModel{answers: []string{chatCalls("current_datetime {}"), chatAnswer}}
		l := &Loop{Format: FormatChat, Model: m.round, Tool: noTool(t), clock: fixedClock}
		if _, err := l.Run(context.Background(), request(t, datetimeReq(tc.tools))); err != nil {
			t.Fatalf("%s: %v", tc.tools, err)
		}
		if got := toolMessages(m); len(got) != 1 || got[0] != tc.want {
			t.Errorf("%s: %v, want %s", tc.tools, got, tc.want)
		}
	}
	if loadZone("Local") != time.UTC { // even where the gateway's own zone is UTC
		t.Error("Local is not UTC")
	}
}

// The clock is the system's when none is given.
func TestDatetimeNow(t *testing.T) {
	m := &fakeModel{answers: []string{chatCalls("current_datetime {}"), chatAnswer}}
	before := time.Now().Truncate(time.Millisecond)
	l := &Loop{Format: FormatChat, Model: m.round, Tool: noTool(t)}
	if _, err := l.Run(context.Background(), request(t, datetimeReq(`{"type":"0g:datetime"}`))); err != nil {
		t.Fatal(err)
	}
	var r struct{ Datetime time.Time }
	if got := toolMessages(m); len(got) != 1 || json.Unmarshal([]byte(got[0]), &r) != nil || r.Datetime.Before(before) || r.Datetime.After(time.Now()) {
		t.Errorf("%v at %v", got, before)
	}
}

// A datetime call is answered in the gateway: no tool call, no Call on the
// record (so none in x_0g_trace), no progress; it is counted. The model is given
// a function without parameters, whatever arguments it sends are not read, and
// calls beside it are answered in call order.
func TestDatetimeCalls(t *testing.T) {
	for _, f := range []Format{FormatChat, FormatAnthropic} {
		answers := []string{chatCalls(`current_datetime {"timezone":"Asia/Tokyo"}`, search("a"), "current_datetime not json", "current_datetime "), chatAnswer}
		if f == FormatAnthropic {
			answers = []string{`{"type":"message","role":"assistant","stop_reason":"tool_use","content":[` +
				`{"type":"tool_use","id":"c0","name":"current_datetime","input":{"timezone":"Asia/Tokyo"}},` +
				`{"type":"tool_use","id":"c1","name":"web_search","input":{"query":"a"}},` +
				`{"type":"tool_use","id":"c2","name":"current_datetime"},` +
				`{"type":"tool_use","id":"c3","name":"current_datetime","input":""}]}`,
				`{"type":"message","role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":"done"}]}`}
		}
		m, tools := &fakeModel{answers: answers}, &fakeTools{}
		var observed, progress []string
		l := &Loop{Format: f, Model: m.round, Tool: tools.call, clock: fixedClock,
			Observe: func(tool, outcome string, round int) {
				observed = append(observed, fmt.Sprint(tool, " ", outcome, " ", round))
			},
			Progress: func(function string) { progress = append(progress, function) }}
		res, err := l.Run(context.Background(), request(t, datetimeReq(`{"type":"0g:datetime"},{"type":"0g:web_search"}`)))
		if err != nil {
			t.Fatal(err)
		}
		if got := kinds(res.Calls); got != "model/1/SM4 web-search/1/ST5 model/2/SM4" {
			t.Errorf("%s: calls %s", f, got)
		}
		if got := sorted(observed); got != "datetime success 1,datetime success 1,datetime success 1,web-search success 1" || !slices.Equal(progress, []string{"web_search"}) {
			t.Errorf("%s: observed %s, progress %v", f, got, progress)
		}
		b, _ := json.Marshal(m.reqs[0]["tools"])
		schema := map[Format]string{FormatChat: `"parameters":{"properties":{},"type":"object"}`, FormatAnthropic: `"input_schema":{"properties":{},"type":"object"}`}[f]
		if strings.Count(string(b), `"name":"current_datetime"`) != 1 || !strings.Contains(string(b), schema) || strings.Contains(string(b), "0g:") {
			t.Errorf("%s: tools %s", f, b)
		}
		var contents []string
		msgs := m.reqs[1]["messages"].([]any)
		if f == FormatChat {
			contents = toolMessages(m)
		} else {
			for _, bl := range msgs[len(msgs)-1].(map[string]any)["content"].([]any) {
				contents = append(contents, bl.(map[string]any)["content"].(string))
			}
		}
		const utc = `{"datetime":"2026-07-15T18:30:05.100Z","timezone":"UTC"}`
		if len(contents) != 4 || contents[0] != utc || !strings.Contains(contents[1], "found.example/a") || contents[2] != utc || contents[3] != utc {
			t.Errorf("%s: results %q", f, contents)
		}
		// The turn sent back has an object for each call's arguments: as the
		// model wrote it, or {} when that was none.
		var args []string
		for _, msg := range msgs {
			mm := msg.(map[string]any)
			if mm["role"] != "assistant" {
				continue
			}
			tcs, _ := mm["tool_calls"].([]any)
			for _, tc := range tcs {
				args = append(args, tc.(map[string]any)["function"].(map[string]any)["arguments"].(string))
			}
			blocks, _ := mm["content"].([]any)
			for _, bl := range blocks {
				b, _ := json.Marshal(bl.(map[string]any)["input"])
				args = append(args, string(b))
			}
		}
		if want := []string{`{"timezone":"Asia/Tokyo"}`, `{"query":"a"}`, `{}`, `{}`}; !slices.Equal(args, want) {
			t.Errorf("%s: arguments sent back %q", f, args)
		}
		if b, _ := json.Marshal(m.reqs[1]); strings.Contains(string(b), "is_error") {
			t.Errorf("%s: a result is an error: %s", f, b)
		}
	}
}

// Each round is told the time it is then, and a datetime call takes nothing from
// the fetches a request may make.
func TestDatetimeTellsEachRoundAndSpendsNoFetch(t *testing.T) {
	m := &fakeModel{answers: []string{chatCalls("current_datetime {}", "current_datetime {}", fetchCall("https://a.example/")), chatCalls("current_datetime {}"), chatAnswer}}
	at, p := fixedClock(), &pages{}
	l := &Loop{Format: FormatChat, Model: m.round, Tool: p.call, clock: func() time.Time { at = at.Add(time.Second); return at }}
	req := strings.Replace(datetimeReq(`{"type":"0g:datetime"},{"type":"0g:web_fetch","max_uses":1}`), `"hi"`, `"read https://a.example/"`, 1)
	if _, err := l.Run(context.Background(), request(t, req)); err != nil {
		t.Fatal(err)
	}
	got := toolMessages(m)
	if len(got) != 4 || !strings.Contains(got[0], ":06.") || !strings.Contains(got[1], ":07.") || !strings.Contains(got[2], "page of https://a.example/") || !strings.Contains(got[3], ":08.") {
		t.Errorf("results %q", got)
	}
}

// A model that never stops asking for the time is told to answer after
// MaxToolRounds, as with any tool, and the answer has no call to it.
func TestDatetimeRoundLimit(t *testing.T) {
	m := &fakeModel{answers: []string{chatCalls("current_datetime {}")}}
	l := &Loop{Format: FormatChat, Model: m.round, Tool: noTool(t)}
	res, err := l.Run(context.Background(), request(t, datetimeReq(`{"type":"0g:datetime"}`)))
	if err != nil {
		t.Fatal(err)
	}
	last := m.reqs[len(m.reqs)-1]
	if b, _ := json.Marshal(res.Response); res.Rounds != MaxToolRounds+1 || last["tools"] != nil || strings.Contains(string(b), "current_datetime") {
		t.Errorf("%d rounds, last tools %v, answer %s", res.Rounds, last["tools"], b)
	}
}

// A caller's own function named current_datetime is refused beside 0g:datetime,
// by Check as by Run, and only beside it; one named datetime is the caller's.
func TestDatetimeNameConflict(t *testing.T) {
	for _, tc := range []struct {
		tools string
		taken string
	}{
		{`{"type":"0g:datetime"},{"type":"function","function":{"name":"current_datetime"}}`, "current_datetime"},
		{`{"name":"current_datetime","input_schema":{}},{"type":"0g:datetime"}`, "current_datetime"},
		// Named so, though another member is not of the type expected.
		{`{"type":"0g:datetime"},{"name":"current_datetime","function":3}`, "current_datetime"},
		{`{"type":"0g:datetime"},{"type":"function","function":{"name":"datetime"}}`, ""},
		{`{"type":"0g:datetime"},{"type":"function","function":{"name":"web_search"}}`, ""},
		{`{"type":"0g:web_search"},{"type":"function","function":{"name":"current_datetime"}}`, ""},
		{`{"type":"0g:web_search"},{"type":"0g:datetime"},{"name":"web_search"}`, "web_search"},
		// web_search's check stays the router's, which does not read this entry.
		{`{"type":"0g:web_search"},{"type":"0g:datetime"},{"name":"web_search","function":3}`, ""},
	} {
		req := request(t, datetimeReq(tc.tools))
		_, runErr := runLoop(t, FormatChat, &fakeModel{answers: []string{chatAnswer}}, &fakeTools{}, datetimeReq(tc.tools))
		for _, err := range []error{Check(req), runErr} {
			var ref *Refusal
			if got := errors.As(err, &ref); got != (tc.taken != "") || got && (ref.Code != "tool_name_conflict" || !strings.Contains(ref.Message, `"`+tc.taken+`"`)) {
				t.Errorf("%s: %v, want %q taken", tc.tools, err, tc.taken)
			}
		}
	}
}

// A caller's own current_datetime, in a request that does not list 0g:datetime,
// is the caller's to run: the call is in the answer.
func TestCallersOwnCurrentDatetime(t *testing.T) {
	m := &fakeModel{answers: []string{chatCalls("current_datetime {}")}}
	res, err := runLoop(t, FormatChat, m, &fakeTools{}, datetimeReq(`{"type":"0g:web_search"},{"type":"function","function":{"name":"current_datetime"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := json.Marshal(res.Response); res.Rounds != 1 || !strings.Contains(string(b), `"name":"current_datetime"`) {
		t.Errorf("%d rounds, answer %s", res.Rounds, b)
	}
}

// Only 0g:datetime lists the tool: OpenRouter's spelling is the caller's entry,
// passed on as sent.
func TestDatetimeSpelling(t *testing.T) {
	for typ, want := range map[string]bool{"0g:datetime": true, "openrouter:datetime": false, "datetime": false, "0g:current_datetime": false, "0G:datetime": false} {
		if got := ListedTools(json.RawMessage(`[{"type":"` + typ + `"}]`)); got[NameDatetime] != want || len(got) > 0 != want {
			t.Errorf("%s: listed %v", typ, got)
		}
	}
}

package toolloop

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func chatFile(fields string) string {
	return `{"type":"file","file":{"filename":"a.bin",` + fields + `}}`
}

func userParts(parts ...string) string {
	return `{"model":"m","messages":[{"role":"user","content":[` + strings.Join(parts, ",") + `]}]}`
}

// readFiles runs a request through a loop that reads its files, and returns the
// request round 1 was sent; the rounds are 0 when it was refused.
func readFiles(req wire.Request) (sent wire.Request, rounds int, err error) {
	l := &Loop{ReadFiles: true,
		Tool: func(context.Context, int, string, map[string]any) (json.RawMessage, Call, error) {
			return nil, Call{State: ST2}, errors.New("no tool")
		},
		Model: func(_ context.Context, _ int, _ bool, rq wire.Request) (map[string]any, Call, error) {
			sent = rq
			return map[string]any{"choices": []any{}}, Call{State: SM4, Sent: true, Answered: true}, nil
		}}
	res, err := l.Run(context.Background(), req)
	return sent, res.Rounds, err
}

// snapshot is a deep copy of req, to show that the loop left it alone.
func snapshot(req wire.Request) map[string]string {
	out := map[string]string{}
	for k, v := range req {
		out[k] = string(v)
	}
	return out
}

func messages(t *testing.T, req wire.Request) []map[string]any {
	t.Helper()
	var m []map[string]any
	if err := json.Unmarshal(req["messages"], &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestChatTextFiles(t *testing.T) {
	req := request(t, `{"model":"m","temperature":0.10000000000000001,"messages":[
		{"role":"system","content":"be brief"},
		{"role":"user","content":[
			{"type":"text","text":"read these"},
			{"type":"file","file":{"filename":"notes.txt","file_data":"data:text/plain;base64,`+b64("\ufeffhello\x01 notes\t1\r\n2")+`"}},
			{"type":"file","file":{"filename":"  report\n2026.txt ","file_data":"`+b64("page one")+`"}}
		]}]}`)
	before := snapshot(req)

	got, _, err := readFiles(req)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(snapshot(req), before) {
		t.Error("the request passed in was changed")
	}
	if string(got["temperature"]) != "0.10000000000000001" || string(got["model"]) != `"m"` {
		t.Errorf("other fields changed: %s %s", got["temperature"], got["model"])
	}
	content := messages(t, got)[1]["content"].([]any)
	want := []any{
		map[string]any{"type": "text", "text": "read these"},
		map[string]any{"type": "text", "text": "[File: notes.txt]\nhello notes\t1\r\n2\n[End of file: notes.txt]"},
		map[string]any{"type": "text", "text": "[File: report 2026.txt]\npage one\n[End of file: report 2026.txt]"},
	}
	if !reflect.DeepEqual(content, want) {
		t.Errorf("content = %v\nwant      %v", content, want)
	}
	if messages(t, got)[0]["content"] != "be brief" {
		t.Error("a message without files changed")
	}
}

func TestAnthropicDocuments(t *testing.T) {
	req := request(t, `{"model":"m","max_tokens":10,"messages":[
		{"role":"user","content":[
			{"type":"document","title":"Q3","context":"the board pack","cache_control":{"type":"ephemeral"},
			 "source":{"type":"base64","media_type":"text/plain","data":"`+b64("revenue")+`"}},
			{"type":"document","source":{"type":"base64","media_type":"text/plain","data":"`+b64("plain")+`"}},
			{"type":"tool_result","tool_use_id":"t1","content":[
				{"type":"document","source":{"type":"base64","media_type":"text/plain","data":"`+b64("in a result")+`"}}]},
			{"type":"web_fetch_tool_result","content":{"type":"web_fetch_result","content":
				{"type":"document","source":{"type":"base64","media_type":"text/plain","data":"`+b64("fetched")+`"}}}}
		]}]}`)
	got, _, err := readFiles(req)
	if err != nil {
		t.Fatal(err)
	}
	content := messages(t, got)[0]["content"].([]any)
	want0 := map[string]any{"type": "text", "cache_control": map[string]any{"type": "ephemeral"},
		"text": "[File: Q3]\n[Context: the board pack]\nrevenue\n[End of file: Q3]"}
	if !reflect.DeepEqual(content[0], want0) {
		t.Errorf("document = %v\nwant       %v", content[0], want0)
	}
	if want := (map[string]any{"type": "text", "text": "[File: file 2]\nplain\n[End of file: file 2]"}); !reflect.DeepEqual(content[1], want) {
		t.Errorf("text document = %v", content[1])
	}
	inner := content[2].(map[string]any)["content"].([]any)[0]
	if want := (map[string]any{"type": "text", "text": "[File: file 3]\nin a result\n[End of file: file 3]"}); !reflect.DeepEqual(inner, want) {
		t.Errorf("document in a tool_result = %v", inner)
	}
	fetched, _ := json.Marshal(content[3])
	if !strings.Contains(string(fetched), `"type":"document"`) {
		t.Errorf("a server tool's document was replaced: %s", fetched)
	}
}

func TestNoFiles(t *testing.T) {
	for _, body := range []string{
		`{"model":"m","messages":[{"role":"user","content":"hi"}]}`,
		`{"model":"m","messages":"not a list"}`,
		`{"model":"m"}`,
	} {
		req := request(t, body)
		got, _, err := readFiles(req)
		if err != nil || !bytes.Equal(got["messages"], req["messages"]) || HasFiles(req["messages"]) {
			t.Errorf("%s: got %v, %v; want the messages as they were", body, got, err)
		}
	}
	// Unset, a file is sent on as it is.
	req := request(t, userParts(chatFile(`"file_data":"`+b64("x")+`"`)))
	var sent wire.Request
	l := &Loop{Tool: (&fakeTools{}).call, Model: func(_ context.Context, _ int, _ bool, rq wire.Request) (map[string]any, Call, error) {
		sent = rq
		return map[string]any{"choices": []any{}}, Call{State: SM4, Sent: true, Answered: true}, nil
	}}
	if _, err := l.Run(context.Background(), req); err != nil || !bytes.Equal(sent["messages"], req["messages"]) {
		t.Errorf("not reading files: %v, %s", err, sent["messages"])
	}
}

// refused checks that err refuses the request with this code for the file its
// message names.
func refused(t *testing.T, err error, code, name string) {
	t.Helper()
	var e *FileRefusal
	if !errors.As(err, &e) || e.Status != 400 || e.Type != "invalid_request_error" || e.Code != code || !strings.Contains(e.Message, name) {
		t.Errorf("error = %#v, want a 400 %s naming %q", err, code, name)
	}
}

func TestRefusals(t *testing.T) {
	file := func(fields string) string {
		return `{"model":"m","messages":[{"role":"user","content":[{"type":"file","file":{"filename":"a.bin",` + fields + `}}]}]}`
	}
	many := make([]string, maxFiles+1)
	for i := range many {
		many[i] = `{"type":"file","file":{"file_data":"` + b64("t") + `"}}`
	}
	for _, c := range []struct {
		name, body, code, names string
	}{
		{"too many", `{"model":"m","messages":[{"role":"user","content":[` + strings.Join(many, ",") + `]}]}`, "file_parse_failed", "21 files"},
		{"not UTF-8", file(`"file_data":"` + b64("caf\xe9 \xe8") + `"`), "unsupported_file_type", `file 1 ("a.bin")`},
		{"null data beside an id", file(`"file_data":null,"file_id":"f"`), "unsupported_file_type", "file_id"},
		{"empty data beside an id", file(`"file_data":"","file_id":"f"`), "unsupported_file_type", "file_id"},
		{"input_file by id", `{"model":"m","messages":[{"role":"user","content":[{"type":"input_file","filename":"a.txt","file_id":"f"}]}]}`, "unsupported_file_type", "file_id"},
		{"binary", file(`"file_data":"` + base64.StdEncoding.EncodeToString([]byte{0x89, 'P', 'N', 'G', 0}) + `"`), "unsupported_file_type", `file 1 ("a.bin")`},
		{"file_id", file(`"file_id":"file-123"`), "unsupported_file_type", `file 1 ("a.bin")`},
		{"no data", file(`"file_data":""`), "file_parse_failed", `file 1 ("a.bin")`},
		{"bad base64", file(`"file_data":"%%%"`), "file_parse_failed", `file 1 ("a.bin")`},
		{"file_url", `{"model":"m","messages":[{"role":"user","content":[{"type":"input_file","filename":"u.pdf","file_url":"https://example.com/u.pdf"}]}]}`, "unsupported_file_type", `file 1 ("u.pdf")`},
		{"PDF", file(`"file_data":"` + b64("%PDF-1.7\n") + `"`), "unsupported_file_type", `file 1 ("a.bin"): PDF files are not supported`},
		{"url document", `{"model":"m","messages":[{"role":"user","content":[{"type":"document","title":"d.pdf","source":{"type":"url","url":"https://example.com/d.pdf"}}]}]}`, "unsupported_file_type", `file 1 ("d.pdf")`},
	} {
		t.Run(c.name, func(t *testing.T) {
			if !HasFiles(request(t, c.body)["messages"]) {
				t.Error("HasFiles found none")
			}
			_, rounds, err := readFiles(request(t, c.body))
			refused(t, err, c.code, c.names)
			if rounds != 0 {
				t.Errorf("%d rounds were sent", rounds)
			}
			if c.name == "too many" {
				return
			}
			// After a good file too, and named by its own place.
			body := strings.Replace(c.body, `"content":[`, `"content":[{"type":"file","file":{"filename":"ok.txt","file_data":"`+b64("fine")+`"}},`, 1)
			_, _, err = readFiles(request(t, body))
			refused(t, err, c.code, strings.Replace(c.names, "file 1", "file 2", 1))
		})
	}
}

// A source type the caller made up is not repeated to it (E7).
func TestDocumentSourceTypes(t *testing.T) {
	for typ, want := range map[string]string{`"url"`: `source type "url"`, `"my note"`: "this source type", `7`: "a missing source type"} {
		_, _, err := readFiles(request(t, `{"model":"m","messages":[{"role":"user","content":[
			{"type":"document","source":{"type":`+typ+`,"data":"x"}}]}]}`))
		if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "my note") {
			t.Errorf("%s: %v", typ, err)
		}
	}
}

func TestOtherRules(t *testing.T) {
	t.Run("long names", func(t *testing.T) {
		name := strings.Repeat("名", 250)
		req := request(t, `{"model":"m","messages":[{"role":"user","content":[{"type":"file","file":{"filename":"`+name+`","file_data":"`+b64("x")+`"}}]}]}`)
		got, _, err := readFiles(req)
		if err != nil {
			t.Fatal(err)
		}
		if want := "[File: " + strings.Repeat("名", 200) + `]\n`; !strings.Contains(string(got["messages"]), want) {
			t.Errorf("messages = %.300s", got["messages"])
		}
	})
	t.Run("numbers and markup in messages are kept", func(t *testing.T) {
		req := request(t, `{"model":"m","messages":[{"role":"user","n":12345678901234567890,"f":1.10,"content":[
			{"type":"text","text":"<b>&</b>"},{"type":"file","file":{"file_data":"`+b64("x")+`"}}]}]}`)
		got, _, err := readFiles(req)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{`"n":12345678901234567890`, `"f":1.10`, `"text":"<b>&</b>"`} {
			if !strings.Contains(string(got["messages"]), want) {
				t.Errorf("%s not in %s", want, got["messages"])
			}
		}
	})
}

// A file's text is put in without touching the rest: a message with none stays
// the bytes it came in, and what is not an object is skipped (design v3 K8).
func TestFilesLeaveTheRestAsWritten(t *testing.T) {
	const plain = `{"content" : "é \u00e9 <b>" ,"role":"user","n":1.10}`
	file := `{"type":"file","file":{"filename":"a.txt","file_data":"` + b64("x") + `"}}`
	req := request(t, `{"messages":[`+plain+`,7,null,{"role":"user","content":[7,{"type":"text", "text":"k"},{"type":5},`+file+`,"s"]},`+plain+`]}`)
	got, _, err := readFiles(req)
	want := `[` + plain + `,7,null,{"content":[7,{"type":"text","text":"k"},{"type":5},{"text":"[File: a.txt]\nx\n[End of file: a.txt]","type":"text"},"s"],"role":"user"},` + plain + `]`
	if err != nil || string(got["messages"]) != want {
		t.Errorf("%v\n got %s\nwant %s", err, got["messages"], want)
	}
}

// K15: a link in a file is no link of the user's, though the file's text stands
// in the user's own turn.
func TestFileLinksAreNotAllowed(t *testing.T) {
	const inFile, inText = "https://file.example/x", "https://text.example/x"
	m := &fakeModel{answers: []string{chatCalls(fetchCall(inFile), fetchCall(inText)), chatAnswer}}
	fetched := &pages{}
	l := &Loop{Model: m.round, Tool: fetched.call, ReadFiles: true}
	_, err := l.Run(context.Background(), request(t, `{"messages":[{"role":"user","content":[{"type":"text","text":"see `+inText+`"},
		{"type":"file","file":{"file_data":"`+b64("go to "+inFile)+`"}}]}],
		"tools":[{"type":"0g:web_fetch"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := fetched.urls(); !slices.Equal(got, []string{inText}) || !slices.Contains(toolMessages(m), resultLinkNotAllowed) {
		t.Errorf("fetched %v, model saw %q", got, toolMessages(m))
	}
}

// How a file's data may be written, and what is refused of it.
func TestFileDataForms(t *testing.T) {
	enc := b64("hello world") // "aGVsbG8gd29ybGQ=": padded
	for name, part := range map[string]string{
		"file_data beside file_id": chatFile(`"file_id":"file-1","file_data":"` + enc + `"`),
		"data: in capitals":        chatFile(`"file_data":"DATA:text/plain;charset=utf-8;BASE64,` + enc + `"`),
		"spaces and lines in it":   chatFile(`"file_data":" ` + enc[:5] + ` \r\n\t` + enc[5:] + ` "`),
		"input_file beside an id":  `{"type":"input_file","file_id":"file-1","file_data":"` + enc + `"}`,
		"no padding":               chatFile(`"file_data":"` + strings.TrimRight(enc, "=") + `"`),
	} {
		got, _, err := readFiles(request(t, userParts(part)))
		if err != nil || !strings.Contains(string(got["messages"]), "hello world") {
			t.Errorf("%s: %s, %v", name, got["messages"], err)
		}
	}
	document := func(source string) string { return `{"type":"document","title":"d","source":` + source + `}` }
	for _, tc := range []struct{ part, code string }{
		{chatFile(`"file_data":"data:text/plain,abcd"`), CodeFileParseFailed},
		{chatFile(`"file_data":"` + b64("a\x00b") + `"`), CodeUnsupportedFileType},
		{chatFile(`"file_data":"https://a.example/a.pdf"`), CodeUnsupportedFileType},
		{chatFile(`"file_url":"https://a.example/a.pdf"`), CodeUnsupportedFileType},
		{document(`{"type":"text","media_type":"text/plain","data":"` + enc + `"}`), CodeUnsupportedFileType},
		{document(`{"type":"file","file_id":"f","data":"` + enc + `"}`), CodeUnsupportedFileType},
		{document(`{"data":"` + enc + `"}`), CodeUnsupportedFileType},
	} {
		_, _, err := readFiles(request(t, userParts(tc.part)))
		refused(t, err, tc.code, "file 1")
	}
	// Of two, the first is the one named.
	_, _, err := readFiles(request(t, userParts(chatFile(`"file_data":"%"`), chatFile(`"file_id":"f"`))))
	refused(t, err, CodeFileParseFailed, "file 1")
}

// What the caller says about a file is one line without control characters, but
// that a context may have lines; only a document has a context.
func TestFileHeader(t *testing.T) {
	got, _, err := readFiles(request(t, userParts(
		`{"type":"document","title":"a\u0000\u001b\n b","context":"one\u0000\ntwo","source":{"type":"base64","data":"`+b64("x")+`"}}`,
		`{"type":"document","title":"\u0001","source":{"type":"base64","data":"`+b64("x")+`"}}`,
		`{"type":"file","context":"no","file":{"filename":"c","file_data":"`+b64("x")+`"}}`)))
	if err != nil {
		t.Fatal(err)
	}
	var texts []string
	for _, p := range messages(t, got)[0]["content"].([]any) {
		texts = append(texts, p.(map[string]any)["text"].(string))
	}
	if want := []string{"[File: a b]\n[Context: one\ntwo]\nx\n[End of file: a b]", "[File: file 2]\nx\n[End of file: file 2]", "[File: c]\nx\n[End of file: c]"}; !slices.Equal(texts, want) {
		t.Errorf("got %q", texts)
	}
}

// The search for a file ends at the first one, whatever follows it, and an entry
// that is no object is not decoded: it runs before the request has a slot.
func TestHasFilesStopsAtTheFirst(t *testing.T) {
	file, many := chatFile(`"file_data":"x"`), 1<<16
	for name, list := range map[string]string{
		"parts after it":     `[{"content":[` + file + strings.Repeat(`,{"type":"text"}`, many) + `]}]`,
		"messages after it":  `[{"content":[` + file + `]}` + strings.Repeat(`,{"content":"hi"}`, many) + `]`,
		"numbers before it":  `[{"content":[7` + strings.Repeat(",7", many) + "," + file + `]}]`,
		"numbers for a list": `[7` + strings.Repeat(",7", many) + `,{"content":[` + file + `]}]`,
	} {
		n := testing.AllocsPerRun(1, func() {
			if !HasFiles(json.RawMessage(list)) {
				t.Errorf("%s: no file found", name)
			}
		})
		if n > float64(many) { // decoding an entry takes several; the race detector adds some
			t.Errorf("%s: %v allocations", name, n)
		}
	}
}

// The limits, as numbers (contract v2 §5.5), and that each itself is allowed.
func TestFileLimits(t *testing.T) {
	parts := make([]string, 20)
	for i := range parts {
		parts[i] = chatFile(`"file_data":"` + b64("t") + `"`)
	}
	if _, _, err := readFiles(request(t, userParts(parts...))); err != nil {
		t.Errorf("20 files: %v", err)
	}
	for n, cut := range map[int]bool{200_000: false, 200_001: true} {
		got, _, err := readFiles(request(t, userParts(chatFile(`"file_data":"`+b64(strings.Repeat("a", n))+`"`))))
		msgs := string(got["messages"])
		if err != nil || strings.Contains(msgs, "[... truncated: at most 200000 bytes") != cut || strings.Count(msgs, strings.Repeat("a", 200_000)) != 1 {
			t.Errorf("a text of %d bytes: %v, %d bytes sent", n, err, len(msgs))
		}
	}
	// Cut between two characters, not inside one: "é" is two bytes, and the
	// limit falls in the middle of one.
	got, _, err := readFiles(request(t, userParts(chatFile(`"file_data":"`+b64("a"+strings.Repeat("é", 100_000))+`"`))))
	if msgs := string(got["messages"]); err != nil || strings.Count(msgs, "é") != 99_999 || strings.Contains(msgs, "\ufffd") {
		t.Errorf("a cut in a character: %v, %d kept", err, strings.Count(msgs, "é"))
	}
}

// What is read where: a custom tool's output as a function's; of tool results,
// those of a message, not one in another (as HasFilePart finds them).
func TestFilesInResults(t *testing.T) {
	doc := `{"type":"document","source":{"type":"base64","data":"` + b64("inside") + `"}}`
	nested := userParts(`{"type":"tool_result","content":[{"type":"tool_result","content":[` + doc + `]}]}`)
	got, _, err := readFiles(request(t, nested))
	if err != nil || strings.Contains(string(got["messages"]), "inside") || !strings.Contains(string(got["messages"]), `"document"`) {
		t.Errorf("a result in a result: %s, %v", got["messages"], err)
	}
	// In an output item: a file in its content alone, and a tool_result in its
	// output, which is no message's and is left as it is.
	got, _, err = readFiles(request(t, `{"model":"m","messages":[{"type":"function_call_output","content":[`+doc+`],"output":[{"type":"text","text":"t"}]},
		{"type":"function_call_output","output":[{"type":"tool_result","content":[`+doc+`]}]}]}`))
	if msgs := string(got["messages"]); err != nil || strings.Count(msgs, "inside") != 1 || strings.Count(msgs, `"document"`) != 1 {
		t.Errorf("an output item: %s, %v", msgs, err)
	}
	for _, typ := range []string{"custom_tool_call_output", "function_call_output"} {
		part := func(s string) string { return `[{"type":"input_file","file_data":"` + b64(s) + `"}]` }
		items := `[{"type":"` + typ + `","content":` + part("beside") + `,"output":` + part("inside") + `}]`
		got, _, err = readFiles(request(t, `{"model":"m","messages":`+items+`}`))
		want := `[{"content":[{"text":"[File: file 1]\nbeside\n[End of file: file 1]","type":"input_text"}],"output":[{"text":"[File: file 2]\ninside\n[End of file: file 2]","type":"input_text"}],"type":"` + typ + `"}]`
		if err != nil || string(got["messages"]) != want {
			t.Errorf("%s: %s, %v", typ, got["messages"], err)
		}
		// A top-level input is not sealed: a file's text is never written there.
		got, _, err = readFiles(request(t, `{"model":"m","messages":[],"input":`+items+`}`))
		if err != nil || string(got["input"]) != items {
			t.Errorf("%s under input: %s, %v", typ, got["input"], err)
		}
	}
}

// A data: URI's header is read without a copy of each of its parameters.
func TestFileDataHeaderOfManyParameters(t *testing.T) {
	long := "data:" + strings.Repeat(";", 1<<20)
	if data, err := decodeFileData(long + "base64," + b64("x")); err != nil || string(data) != "x" {
		t.Errorf("%q, %v", data, err)
	}
	if n := testing.AllocsPerRun(1, func() { _, _ = decodeFileData(long + ",x") }); n > 10 {
		t.Errorf("%v allocations", n)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err := decodeFileData(long + ",x")
	runtime.ReadMemStats(&after)
	if d := after.TotalAlloc - before.TotalAlloc; err == nil || d > 4<<20 {
		t.Errorf("%v, %d bytes allocated", err, d)
	}
}

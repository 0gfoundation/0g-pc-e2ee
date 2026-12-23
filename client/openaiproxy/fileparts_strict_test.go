package openaiproxy

import (
	"encoding/json"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// mainHasFilePart is HasFilePart as main has it (d3434e2
// openaiproxy/fileparts.go), kept here to check the strict reading against.
func mainHasFilePart(req wire.Request) bool {
	for _, key := range []string{"messages", "input"} {
		var items []map[string]json.RawMessage
		if json.Unmarshal(req[key], &items) != nil {
			continue
		}
		for _, item := range items {
			if mainFilePartIn(item["content"], true) {
				return true
			}
			var typ string
			_ = json.Unmarshal(item["type"], &typ)
			if (typ == "function_call_output" || typ == "custom_tool_call_output") && mainFilePartIn(item["output"], false) {
				return true
			}
		}
	}
	return false
}

func mainFilePartIn(raw json.RawMessage, inMessage bool) bool {
	var parts []map[string]json.RawMessage
	if json.Unmarshal(raw, &parts) != nil {
		return false
	}
	for _, part := range parts {
		var typ string
		_ = json.Unmarshal(part["type"], &typ)
		if filePartTypes[typ] {
			return true
		}
		if typ == "tool_result" && inMessage && mainFilePartIn(part["content"], false) {
			return true
		}
	}
	return false
}

// The strict reading HasFilePart uses decides every body as main's does
// (design v3 §8.1: it decides sealing and 0g/auto's choice outside the loop).
func FuzzHasFilePartIsMains(f *testing.F) {
	file := `{"type":"file","file":{"file_data":"data:application/pdf;base64,AA=="}}`
	for _, body := range []string{
		`{}`, `{"messages":null}`, `{"messages":{}}`, `{"messages":[]}`, `{"messages":[null]}`,
		`{"messages":[{"content":[` + file + `]}]}`,
		`{"messages":["x",{"content":[` + file + `]}]}`,
		`{"messages":[{"content":["x",` + file + `]}]}`,
		// An object before a non-object, in the messages list and in a part
		// list: main's reading gives up on the whole list, so the object
		// already read must not count either.
		`{"messages":[{"content":[` + file + `]},5]}`,
		`{"messages":[{"content":[` + file + `]},"x",{"content":[]}]}`,
		`{"messages":[{"content":[` + file + `,5]}]}`,
		`{"messages":[{"content":[{"type":"tool_result","content":[` + file + `,"x"]}]}]}`,
		`{"input":[{"type":"function_call_output","output":[{"type":"input_file"}]},5]}`,
		`{"input":[{"type":"function_call_output","output":[{"type":"input_file"},1]}]}`,
		`{"messages":[{"content":[null,` + file + `]}]}`,
		`{"messages":[{"content":` + file + `}]}`,
		`{"messages":[{"content":[{"type":"tool_result","content":[` + file + `]}]}]}`,
		`{"messages":[{"content":[{"type":"tool_result","content":[1,` + file + `]}]}]}`,
		`{"messages":[{"content":[{"type":"tool_result","content":[{"type":"tool_result","content":[` + file + `]}]}]}]}`,
		`{"input":[{"type":"function_call_output","output":[{"type":"input_file"}]}]}`,
		`{"input":[{"type":"function_call_output","output":["x",{"type":"input_file"}]}]}`,
		`{"input":[{"type":"custom_tool_call_output","output":[1,{"type":"input_file"}]}]}`,
		`{"input":[{"type":"function_call_output","output":[null,{"type":"document"}]}]}`,
		`{"input":[{"type":"function_call_output","output":[{"type":"tool_result","content":["x",` + file + `]}]}]}`,
		`{"input":[{"type":"custom_tool_call_output","output":[{"type":"document"}]}]}`,
		`{"input":[{"type":"message","output":[{"type":"document"}]}]}`,
		`{"input":[{"type":"function_call_output","output":[{"type":"tool_result","content":[` + file + `]}]}]}`,
		`{"input":"text","messages":[{"content":[{"type":"input_file"}]}]}`,
		`{"messages":[{"content":[{"type":["file"]}]}]}`,
		`{"messages":[{"content":[{"type":"FILE"}]}]}`,
	} {
		f.Add(body)
	}
	f.Fuzz(func(t *testing.T, body string) {
		var req wire.Request
		if json.Unmarshal([]byte(body), &req) != nil {
			return
		}
		if got, want := HasFilePart(req), mainHasFilePart(req); got != want {
			t.Errorf("%s: HasFilePart %v, main's %v", body, got, want)
		}
	})
}

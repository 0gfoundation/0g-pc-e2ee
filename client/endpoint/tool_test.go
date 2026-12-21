package endpoint

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

func toolReq(t *testing.T, body string) wire.Request {
	t.Helper()
	var req wire.Request
	if err := json.Unmarshal([]byte(body), &req); err != nil {
		t.Fatalf("bad fixture: %v", err)
	}
	return req
}

func sameJSON(t *testing.T, got any, want string) {
	t.Helper()
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var a, b any
	if err := json.Unmarshal(raw, &a); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if err := json.Unmarshal([]byte(want), &b); err != nil {
		t.Fatalf("bad want: %v", err)
	}
	if !reflect.DeepEqual(a, b) {
		t.Errorf("got  %s\nwant %s", raw, want)
	}
}

func TestToolPreSeal(t *testing.T) {
	for _, tc := range []struct{ name, in, want string }{
		{"query", `{"query":"q"}`, `{"model":"web-search","input":{"query":"q"}}`},
		{"an argument the tool may not know is still sealed", `{"query":"q","qurey":"typo"}`,
			`{"model":"web-search","input":{"query":"q","qurey":"typo"}}`},
		{"routing preferences stay outside the input", `{"query":"q","provider":{"sort":"price"}}`,
			`{"model":"web-search","input":{"query":"q"},"provider":{"sort":"price"}}`},
		{"stream false is dropped", `{"query":"q","stream":false}`, `{"model":"web-search","input":{"query":"q"}}`},
		{"no arguments", `{}`, `{"model":"web-search","input":{}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := toolReq(t, tc.in)
			out, err := WebSearch.PreSeal(req)
			if err != nil {
				t.Fatalf("PreSeal: %v", err)
			}
			sameJSON(t, out, tc.want)
			sameJSON(t, req, tc.in) // the caller's request is not modified
		})
	}
	for _, in := range []string{
		`{"query":"SECRET","model":"web-search"}`, `{"query":"SECRET","model":null}`,
		`{"input":{"query":"SECRET"}}`, `null`,
	} {
		_, err := WebSearch.PreSeal(toolReq(t, in))
		if err == nil {
			t.Errorf("%s was accepted", in)
		} else if strings.Contains(err.Error(), "SECRET") {
			t.Errorf("the error quotes the request: %v", err)
		}
	}
}

func TestToolPostOpen(t *testing.T) {
	for _, tc := range []struct{ name, in, want string }{
		{"flattened",
			`{"model":"web-search","output":{"sent_query":"q","redactions":[],"results":[]},"usage":{"units":0},"x_0g_trace":{"request_id":"r"}}`,
			`{"sent_query":"q","redactions":[],"results":[],"usage":{"units":0},"x_0g_trace":{"request_id":"r"}}`},
		{"no trace", `{"model":"web-search","output":{"sent_query":"q"},"usage":{"units":1}}`,
			`{"sent_query":"q","usage":{"units":1}}`},
		{"any other cleartext field is not the caller's", `{"model":"web-search","id":"x","output":{},"usage":{"units":1}}`,
			`{"usage":{"units":1}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := WebSearch.PostOpen(wire.Response(toolReq(t, tc.in)))
			if err != nil {
				t.Fatalf("PostOpen: %v", err)
			}
			sameJSON(t, out, tc.want)
		})
	}

	refused := map[string]string{
		"another tool":      `{"model":"web-fetch","output":{"a":"SECRET"},"usage":{"units":1}}`,
		"another case":      `{"model":"Web-Search","output":{"a":"SECRET"},"usage":{"units":1}}`,
		"no model":          `{"output":{"a":"SECRET"},"usage":{"units":1}}`,
		"null output":       `{"model":"web-search","output":null,"usage":{"units":1}}`,
		"output not object": `{"model":"web-search","output":["SECRET"],"usage":{"units":1}}`,
		"no output":         `{"model":"web-search","usage":{"units":1}}`,
	}
	for _, k := range []string{"model", "input", "output", "usage", "x_0g_trace", "_e2ee"} {
		// The outer response has no trace: the name is reserved all the same.
		refused["output carries "+k] = `{"model":"web-search","output":{"` + k + `":"SECRET"},"usage":{"units":1}}`
	}
	for name, in := range refused {
		out, err := WebSearch.PostOpen(wire.Response(toolReq(t, in)))
		if err == nil {
			t.Errorf("%s was accepted: %v", name, out)
		} else if strings.Contains(err.Error(), "SECRET") {
			t.Errorf("%s: the error quotes the response: %v", name, err)
		}
	}
}

// The gateway decides what is a tool by the namespace, and what may never go out
// in the clear by Tool; PostOpen runs only on a plain buffered response.
func TestToolRowsAreConsistent(t *testing.T) {
	for _, ep := range All {
		inNamespace := strings.HasPrefix(ep.Path, ToolsPath+"/")
		if isTool := ep.Tool != ""; isTool != inNamespace || isTool != (ep.Profile == wire.ProfileTool) {
			t.Errorf("%s: Tool %q, Profile %q: the three must say the same", ep.Path, ep.Tool, ep.Profile)
		}
		if ep.Tool != "" && (ep.PreSeal == nil || ep.PostOpen == nil) {
			t.Errorf("%s: a tool row needs both conversions", ep.Path)
		}
		if ep.PostOpen != nil && (ep.Streams || ep.Async) {
			t.Errorf("%s: PostOpen is not run on a stream or an async submit", ep.Path)
		}
	}
}

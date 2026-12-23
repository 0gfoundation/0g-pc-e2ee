package main

import (
	"net/http"
	"strings"
	"testing"
)

func rec(status int, h http.Header, body string) record {
	resp := &http.Response{StatusCode: status, Header: h}
	return normalize(resp, []byte(body))
}

// What varies from run to run is taken out; anything else is a difference.
func TestCompare(t *testing.T) {
	h := func(kv ...string) http.Header {
		out := http.Header{"Content-Type": {"application/json"}}
		for i := 0; i+1 < len(kv); i += 2 {
			out.Set(kv[i], kv[i+1])
		}
		return out
	}
	a := rec(200, h("Date", "x", "X-Request-ID", "0123456789abcdef, router-id", "ZG-Res-Key", strings.Repeat("a", 32)),
		`{"id":"1","created":5,"x_mock_received":{"headers":{"Traceparent":["t1"],"X-0g-Keep":["k"]}},"v":1}`)
	b := rec(200, h("Date", "y", "X-Request-ID", "fedcba9876543210, router-id", "ZG-Res-Key", strings.Repeat("b", 32)),
		`{"id":"2","created":6,"x_mock_received":{"headers":{"Traceparent":["t2"],"X-0g-Keep":["k"]}},"v":1}`)
	if d := compare(a, b); len(d) != 0 {
		t.Errorf("volatile fields differ: %v", d)
	}
	// A broker's handle is a UUID.
	u1 := rec(200, h("ZG-Res-Key", "ca5cf5ce-df79-4478-91fc-06e6a22da81e"), `{}`)
	u2 := rec(200, h("ZG-Res-Key", "0f0e0d0c-0b0a-4908-8706-050403020100"), `{}`)
	if d := compare(u1, u2); len(d) != 0 {
		t.Errorf("UUID handles differ: %v", d)
	}
	for name, c := range map[string]record{
		"status":       rec(201, h("X-Request-ID", "fedcba9876543210, router-id", "ZG-Res-Key", strings.Repeat("b", 32)), `{"id":"2","created":6,"x_mock_received":{"headers":{"Traceparent":["t2"],"X-0g-Keep":["k"]}},"v":1}`),
		"router id":    rec(200, h("X-Request-ID", "fedcba9876543210", "ZG-Res-Key", strings.Repeat("b", 32)), `{"id":"2","created":6,"x_mock_received":{"headers":{"Traceparent":["t2"],"X-0g-Keep":["k"]}},"v":1}`),
		"res key":      rec(200, h("X-Request-ID", "fedcba9876543210, router-id", "ZG-Res-Key", "fixed"), `{"id":"2","created":6,"x_mock_received":{"headers":{"Traceparent":["t2"],"X-0g-Keep":["k"]}},"v":1}`),
		"echoed":       rec(200, h("X-Request-ID", "fedcba9876543210, router-id", "ZG-Res-Key", strings.Repeat("b", 32)), `{"id":"2","created":6,"x_mock_received":{"headers":{"Traceparent":["t2"],"X-0g-Keep":["other"]}},"v":1}`),
		"body value":   rec(200, h("X-Request-ID", "fedcba9876543210, router-id", "ZG-Res-Key", strings.Repeat("b", 32)), `{"id":"2","created":6,"x_mock_received":{"headers":{"Traceparent":["t2"],"X-0g-Keep":["k"]}},"v":2}`),
		"extra header": rec(200, h("X-Request-ID", "fedcba9876543210, router-id", "ZG-Res-Key", strings.Repeat("b", 32), "X-Provider", "p"), `{"id":"2","created":6,"x_mock_received":{"headers":{"Traceparent":["t2"],"X-0g-Keep":["k"]}},"v":1}`),
	} {
		if d := compare(a, c); len(d) != 1 {
			t.Errorf("%s: differences %v, want one", name, d)
		}
	}
	// A stream is compared line by line, its JSON scrubbed.
	sse := http.Header{"Content-Type": {"text/event-stream"}}
	s1 := rec(200, sse, "data: {\"id\":\"a\",\"x\":1}\n\n: ping\n\ndata: [DONE]\n\n")
	s2 := rec(200, sse, "data: {\"id\":\"b\",\"x\":1}\n\n: ping\n\ndata: [DONE]\n\n")
	s3 := rec(200, sse, "data: {\"id\":\"b\",\"x\":1}\n\ndata: [DONE]\n\n")
	if d := compare(s1, s2); len(d) != 0 {
		t.Errorf("streams: %v", d)
	}
	if d := compare(s1, s3); len(d) == 0 {
		t.Error("a missing stream line is no difference")
	}
	// A difference past what is shown is still one: a long stream that loses
	// its last line, a long value that changes at its end.
	long := strings.Repeat("data: {\"x\":\""+strings.Repeat("a", 80)+"\"}\n\n", 6)
	l1 := rec(200, sse, long+"data: [DONE]\n\n")
	l2 := rec(200, sse, long)
	if d := compare(l1, l2); len(d) == 0 {
		t.Error("a long stream without its [DONE] is no difference")
	}
	v1 := rec(200, h(), `{"b64_json":"`+strings.Repeat("A", 400)+`B"}`)
	v2 := rec(200, h(), `{"b64_json":"`+strings.Repeat("A", 400)+`C"}`)
	if d := compare(v1, v2); len(d) != 1 {
		t.Errorf("a long value differing at its end: %v, want one difference", d)
	}
}

// A baseline that answers nothing usable stops the comparison rather than
// matching a new build that answers nothing either.
func TestCheckBaseline(t *testing.T) {
	scripted := tcase{header: map[string]string{"X-0G-Mock-Status": "429"}}
	for _, tc := range []struct {
		name string
		c    tcase
		r    record
		ok   bool
	}{
		{"200", tcase{}, record{Status: 200}, true},
		{"400", tcase{}, record{Status: 400}, true},
		{"502", tcase{}, record{Status: 502}, false},
		{"502 expected", tcase{mayFail: true}, record{Status: 502}, true},
		{"scripted as asked", scripted, record{Status: 429}, true},
		{"scripted, other", scripted, record{Status: 502}, false},
		{"a body cut off", tcase{}, record{Status: 200, ReadError: "EOF"}, false},
		{"a body cut off, the upstream drops it", tcase{mayDrop: true, mayFail: true}, record{Status: 200, ReadError: "EOF"}, true},
	} {
		if got := checkBaseline(tc.c, tc.r) == ""; got != tc.ok {
			t.Errorf("%s: ok = %v", tc.name, got)
		}
	}
}

// A loop answer is checked, not only reported.
func TestCheckLoop(t *testing.T) {
	for _, tc := range []struct {
		status int
		raw    string
		ok     bool
	}{
		{200, `{"choices":[],"x_0g_tools":[]}`, true},
		{200, `{"choices":[]}`, false},
		{500, `{"error":{"code":"x"}}`, false},
		{501, `{"error":{"code":"tools_not_enabled"}}`, true},
		{400, `{"error":{"message":"m"}}`, false},
		{400, `not json`, false},
	} {
		if got := checkLoop(record{Status: tc.status}, []byte(tc.raw)) == ""; got != tc.ok {
			t.Errorf("%d %s: ok = %v", tc.status, tc.raw, got)
		}
	}
}

// An expected difference must be there, anchored to its answer: the
// gateway's own 404 not_found, not any difference, and only on the gateway it
// names. Where the baseline already answers so (a base that has the change),
// none is required or explained, and a difference is one as in any case. It
// explains the status, the body and the headers it lists, no other header.
func TestMissingExpected(t *testing.T) {
	jsonCT := http.Header{"Content-Type": {"application/json"}}
	refused := rec(404, jsonCT, `{"error":{"type":"invalid_request_error","code":"not_found","message":"m"},"_0g":{"source":"gateway"}}`)
	forwarded := rec(404, http.Header{"Content-Type": {"text/plain"}}, "404 page not found")
	for _, tc := range []struct {
		name      string
		gw, cas   string
		base, got record
		missing   bool
		explained bool // every difference explained
	}{
		{"refused, baseline forwarded", "new", "tools/run", forwarded, refused, false, true},
		{"forwarded on both", "new", "tools/run", forwarded, forwarded, true, false},
		{"a 403 instead", "new", "tools/run", forwarded, rec(403, jsonCT, `{"error":{"code":"forbidden"}}`), true, false},
		{"a 400 instead", "new", "tools/catalog-post", forwarded, rec(400, jsonCT, `{"error":{"code":"not_found"}}`), true, false},
		{"a 404 of another code", "new", "tools/encoded", forwarded, rec(404, jsonCT, `{"error":{"code":"model_not_found"}}`), true, false},
		{"a 404 not_found that is not the gateway's", "new", "tools/run", forwarded,
			rec(404, jsonCT, `{"error":{"code":"not_found"},"_0g":{"source":"provider"}}`), true, false},
		{"a 404 not_found with no source", "new", "tools/run", forwarded, rec(404, jsonCT, `{"error":{"code":"not_found"}}`), true, false},
		{"the gateway's not_found under another status", "new", "tools/run", forwarded,
			rec(400, jsonCT, `{"error":{"code":"not_found"},"_0g":{"source":"gateway"}}`), true, false},
		{"baseline refuses too", "new", "tools/run", refused, refused, false, false},
		// Both refuse, in other words: the expectation is not what changed, so
		// it explains nothing.
		{"both refuse, differently", "new", "tools/run", refused,
			rec(404, jsonCT, `{"error":{"type":"invalid_request_error","code":"not_found","message":"other"},"_0g":{"source":"gateway"}}`), false, false},
		// The baseline already refuses: nothing is required, and that this
		// gateway forwards is a difference no expectation explains.
		{"baseline refuses, gateway forwards", "new", "tools/run", refused, forwarded, false, false},
		{"refused, with a header no expectation lists", "new", "tools/run", forwarded,
			rec(404, http.Header{"Content-Type": {"application/json"}, "X-Other": {"1"}}, `{"error":{"code":"not_found"},"_0g":{"source":"gateway"}}`), false, false},
		{"another gateway's name", "next", "tools/run", forwarded, refused, false, false},
		{"the baseline's name", "main", "tools/run", forwarded, refused, false, false},
		{"unrelated case", "new", "chat/plain/buffered/default", forwarded, rec(200, jsonCT, `{}`), false, false},
	} {
		if m := missingExpected(tc.gw, tc.cas, tc.base, tc.got); (len(m) > 0) != tc.missing {
			t.Errorf("%s: missing %v, want %v", tc.name, m, tc.missing)
		}
		diffs := compare(tc.base, tc.got)
		all := len(diffs) > 0
		for _, d := range diffs {
			if explain(tc.gw, tc.cas, d, tc.base, tc.got) == "" {
				all = false
			}
		}
		if all != tc.explained {
			t.Errorf("%s: every difference of %v explained %v, want %v", tc.name, diffs, all, tc.explained)
		}
	}
	// Every tools/ case but the catalog's GET and HEAD, and the other names
	// that only start like it, is expected refused.
	for _, c := range buildCases("s", "p", "s", true, true, false) {
		if !strings.HasPrefix(c.name, "tools/") {
			continue
		}
		catalog := c.name == "tools/catalog" || c.name == "tools/catalog-head" || strings.HasPrefix(c.name, "tools/prefix")
		if m := missingExpected("new", c.name, forwarded, forwarded); (len(m) > 0) == catalog {
			t.Errorf("%s: expected refused %v", c.name, len(m) > 0)
		}
	}
}

// A gateway with tools on whose every loop case answered 501
// tools_not_enabled ran no loop, and fails the run; one answered otherwise
// does not.
func TestLoopTally(t *testing.T) {
	notEnabled := []byte(`{"error":{"code":"tools_not_enabled","message":"m"}}`)
	var all, some, none loopTally
	for i := 0; i < 3; i++ {
		all.note(record{Status: 501}, notEnabled)
		some.note(record{Status: 501}, notEnabled)
	}
	some.note(record{Status: 200}, []byte(`{"x_0g_tools":[]}`))
	if !all.unexercised() || some.unexercised() || none.unexercised() {
		t.Errorf("unexercised: all %v, some %v, none %v", all.unexercised(), some.unexercised(), none.unexercised())
	}
	var other loopTally
	other.note(record{Status: 501}, []byte(`{"error":{"code":"other"}}`))
	if other.unexercised() {
		t.Error("a 501 of another code counted as tools_not_enabled")
	}
}

// The flags are checked before anything is sent.
func TestCheckFlags(t *testing.T) {
	two := []gateway{{"main", "http://a"}, {"new", "http://b"}}
	for _, tc := range []struct {
		name    string
		gws     []gateway
		toolsOn string
		run     string
		ok      bool
	}{
		{"two", two, "", "", true},
		{"tools on one", two, "new", "", true},
		{"a run regexp", two, "", "^tools/", true},
		{"one gateway", two[:1], "", "", false},
		{"a name twice", []gateway{{"main", "http://a"}, {"main", "http://b"}}, "", "", false},
		{"tools on no gateway", two, "nwe", "", false},
		{"a bad run regexp", two, "", "(", false},
	} {
		on, filter, err := checkFlags(tc.gws, tc.toolsOn, tc.run)
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if err == nil && (len(on) > 0) != (tc.toolsOn != "") || err == nil && (filter != nil) != (tc.run != "") {
			t.Errorf("%s: on %v filter %v", tc.name, on, filter)
		}
	}
}

// A header empty on one side and absent on the other is a difference, and so
// is a body key only one side has, either side.
func TestCompareMissingOnOneSide(t *testing.T) {
	jsonCT := func(kv ...string) http.Header {
		h := http.Header{"Content-Type": {"application/json"}}
		for i := 0; i+1 < len(kv); i += 2 {
			h[kv[i]] = []string{kv[i+1]}
		}
		return h
	}
	for name, pair := range map[string][2]record{
		"a header empty, then absent":     {rec(200, jsonCT("X-A", ""), `{}`), rec(200, jsonCT(), `{}`)},
		"a header absent, then empty":     {rec(200, jsonCT(), `{}`), rec(200, jsonCT("X-A", ""), `{}`)},
		"a body key only on the new side": {rec(200, jsonCT(), `{"a":1}`), rec(200, jsonCT(), `{"a":1,"b":null}`)},
		"a body key only on the baseline": {rec(200, jsonCT(), `{"a":1,"b":null}`), rec(200, jsonCT(), `{"a":1}`)},
		"a nested key only on one side":   {rec(200, jsonCT(), `{"a":{"x":1}}`), rec(200, jsonCT(), `{"a":{"x":1,"y":""}}`)},
		"a read error on one side":        {rec(200, jsonCT(), `{}`), func() record { r := rec(200, jsonCT(), `{}`); r.ReadError = "EOF"; return r }()},
	} {
		if d := compare(pair[0], pair[1]); len(d) != 1 {
			t.Errorf("%s: %v, want one difference", name, d)
		}
	}
}

// Event boundaries are compared, and only top-level ids are masked.
func TestNormalizeKeepsStructure(t *testing.T) {
	sse := func(s string) record {
		return normalize(&http.Response{Header: http.Header{"Content-Type": {"text/event-stream"}}}, []byte(s))
	}
	if d := compare(sse("data: a\ndata: b\n\n"), sse("data: a\n\ndata: b\n\n")); len(d) == 0 {
		t.Error("one event and two compare equal")
	}
	js := func(s string) record {
		return normalize(&http.Response{Header: http.Header{"Content-Type": {"application/json"}}}, []byte(s))
	}
	if d := compare(js(`{"id":"a","x":1}`), js(`{"id":"b","x":1}`)); len(d) != 0 {
		t.Errorf("top-level id: %v", d)
	}
	if d := compare(js(`{"message":{"id":"a"}}`), js(`{"message":{"id":"b"}}`)); len(d) != 0 {
		t.Errorf("message id: %v", d)
	}
	if d := compare(js(`{"choices":[{"tool_calls":[{"id":"a"}]}]}`), js(`{"choices":[{"tool_calls":[{"id":"b"}]}]}`)); len(d) == 0 {
		t.Error("a tool call id was masked")
	}
}

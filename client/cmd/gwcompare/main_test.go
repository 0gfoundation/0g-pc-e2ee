package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync/atomic"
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
		{200, `{"choices":[],"x_0g_trace":{"request_id":"r"}}`, true},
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

// The tests have an expectation of their own: `expected` changes with each
// answer changed on purpose (scripts/compare-gateways.sh), and they must not.
func init() {
	expected = []expectation{{
		gateway: regexp.MustCompile(`^(` + newGateway + `|` + newStarGateway + `|` + newToolGateway + `|` + newToolsGateway + `)$`),
		cas:     regexp.MustCompile(`^tools/(run|web-search|catalog-slash|catalog-post|catalog-delete|encoded)$`),
		answers: notFound,
		answer:  "404 not_found",
		headers: map[string]bool{"Content-Type": true, "X-0g-Mock-Echo": true, "X-Request-Id": true},
		why:     "the tests' own",
	}}
}

// notFound reports whether r is the gateway's own 404 not_found: a 404 whose
// error code is not_found and whose _0g.source is "gateway".
func notFound(r record) bool {
	if r.Status != http.StatusNotFound {
		return false
	}
	body, _ := r.Body.(map[string]any)
	e, _ := body["error"].(map[string]any)
	src, _ := body["_0g"].(map[string]any)
	return e["code"] == "not_found" && src["source"] == "gateway"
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
		{"refused with every model sealed", "new-star", "tools/run", forwarded, refused, false, true},
		{"forwarded with every model sealed", "new-star", "tools/run", forwarded, forwarded, true, false},
		{"refused with a tool on", "new-tool", "tools/run", forwarded, refused, false, true},
		{"forwarded with a tool on", "new-tool", "tools/run", forwarded, forwarded, true, false},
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
	some.note(record{Status: 200}, []byte(`{"x_0g_trace":{}}`))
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

// Where tools cannot run (K3, K6, K19), a sealed request listing a server
// tool must be the gateway's 501 tools_not_enabled, retry off; where the loop
// runs, only one listing a tool not on.
func TestNotEnabled(t *testing.T) {
	ws, wf, or := tcase{serverTool: "0g:web_search"}, tcase{serverTool: "0g:web_fetch"}, tcase{serverTool: "openrouter:web_fetch"}
	tools := map[string]bool{"web_search": true}
	for _, tc := range []struct {
		c               tcase
		on, unavailable bool
		want            bool
	}{
		{ws, true, false, false}, {wf, true, false, true}, {or, true, false, true},
		{ws, false, true, true}, {wf, false, true, true},
		{tcase{}, false, true, false}, {ws, false, false, false},
	} {
		if got := notEnabledFor(tc.c, tc.on, tc.unavailable, tools); got != tc.want {
			t.Errorf("%+v on=%v unavailable=%v: %v", tc.c.serverTool, tc.on, tc.unavailable, got)
		}
	}
	if notEnabledFor(tcase{serverTool: "openrouter:web_search"}, false, true, tools) {
		t.Error("openrouter:web_search is not a tool of the loop")
	}
	no := http.Header{"X-Should-Retry": {"false"}}
	body := `{"error":{"message":"m","type":"gateway_error","code":"tools_not_enabled"}}`
	for _, tc := range []struct {
		r    record
		want bool
	}{
		{rec(501, no, body), true},
		{rec(501, http.Header{}, body), false},
		{rec(400, no, body), false},
		{rec(501, no, `{"error":{"code":"other"}}`), false},
	} {
		if got := checkNotEnabled(tc.r) == ""; got != tc.want {
			t.Errorf("%+v: %v (%s)", tc.r, got, checkNotEnabled(tc.r))
		}
	}
}

// A loop case that dropped, or answered a 2xx other than 200 or a 3xx, fails.
func TestCheckLoopStatuses(t *testing.T) {
	for _, st := range []int{0, 201, 204, 302} {
		if checkLoop(record{Status: st}, nil) == "" {
			t.Errorf("status %d passed", st)
		}
	}
}

// A 200 that names one round's provider is an ordinary answer, whose trace is
// the router's: no loop ran.
func TestCheckLoopOrdinaryAnswer(t *testing.T) {
	r := record{Status: 200, Header: map[string][]string{"X-Provider": {"0xp"}}}
	if checkLoop(r, []byte(`{"x_0g_trace":{"request_id":"r"}}`)) == "" {
		t.Error("an ordinary answer passed as the loop's")
	}
}

// checkLoop names a dropped connection as such, not as a status.
func TestCheckLoopDropped(t *testing.T) {
	if why := checkLoop(record{}, nil); why != "dropped the connection" {
		t.Errorf("status 0: %q", why)
	}
}

// A sealed server-tool case lists its tool (serverTool, for the 501s it must
// answer where the tool is off) and is a loop case; one in the clear is
// neither, unless every model is sealed (-all-sealed).
func TestServerToolCases(t *testing.T) {
	for _, allSealed := range []bool{false, true} {
		n := 0
		for _, c := range buildCases("s", "p", "s", true, true, allSealed) {
			sealed := strings.HasPrefix(c.name, "chat/sealed/") || strings.HasPrefix(c.name, "messages/sealed/") || allSealed
			spelling, isServerTool := strings.CutPrefix(c.name[strings.LastIndex(c.name, "/server-tool/")+1:], "server-tool/")
			if !strings.Contains(c.name, "/server-tool/") {
				if c.serverTool != "" {
					t.Errorf("%s lists %q", c.name, c.serverTool)
				}
				continue
			}
			n++
			want := ""
			if sealed && isServerTool {
				want = spelling
			}
			if c.serverTool != want || c.loop != sealed {
				t.Errorf("all-sealed %v, %s: serverTool %q loop %v", allSealed, c.name, c.serverTool, c.loop)
			}
		}
		if n != 16 {
			t.Errorf("all-sealed %v: %d server-tool cases", allSealed, n)
		}
	}
}

// A sealed case with a file is marked so, whatever it is called: it must be the
// 501 of a gateway that has file_parse on and cannot run the loop, and only
// there.
func TestFileCases(t *testing.T) {
	n := 0
	for _, c := range buildCases("s", "p", "s", true, true, false) {
		if c.file {
			n++
			if !strings.HasSuffix(c.name, "/sealed/pdf") && c.name != "auto/pdf/malformed-list" || c.loop || c.serverTool != "" {
				t.Errorf("%+v", c)
			}
		}
	}
	if n != 3 {
		t.Errorf("%d file cases", n)
	}
	all, search := map[string]bool{"web_search": true, fileParse: true}, map[string]bool{"web_search": true}
	f := tcase{file: true}
	if !notEnabledFor(f, false, true, all) || notEnabledFor(f, false, true, search) || notEnabledFor(f, true, false, all) || notEnabledFor(f, false, false, all) {
		t.Error("a file case is not the 501 of the gateways that must refuse it, or of others")
	}
}

// -tools takes the -seal-models names of the tools it has cases for.
func TestCheckTools(t *testing.T) {
	for in, ok := range map[string]bool{"web_search": true, "web_search, web_fetch": true, "datetime": true, "": true, "web_search,web_fetch,file_parse": true, "web-search": false, "0g:web_search": false} {
		if _, err := checkTools(in); (err == nil) != ok {
			t.Errorf("%q: %v", in, err)
		}
	}
	var out, errOut strings.Builder
	if code := run([]string{"-gateway", "a=http://127.0.0.1:1", "-gateway", "b=http://127.0.0.1:1", "-tools-on", "b", "-tools", "web-search", "-no-scripted"}, &out, &errOut, ""); code != exitUsage ||
		!strings.Contains(errOut.String(), "web-search") {
		t.Errorf("exit %d: %s", code, errOut.String())
	}
}

// A gateway cannot both run the loop and be one that cannot: naming it in
// -tools-on and -tools-unavailable is a usage error, found before any
// request is sent.
func TestToolsOnAndUnavailableExclude(t *testing.T) {
	var sent atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { sent.Add(1) }))
	defer srv.Close()
	base := []string{"-gateway", "main=" + srv.URL, "-gateway", "new=" + srv.URL, "-gateway", "other=" + srv.URL, "-no-scripted"}
	var stderr strings.Builder
	if code := run(append(base, "-tools-on", "new", "-tools-unavailable", "other,new"), io.Discard, &stderr, ""); code != exitUsage ||
		!strings.Contains(stderr.String(), "-tools-on and -tools-unavailable both name new") || sent.Load() != 0 {
		t.Errorf("exit %d, %d sent: %s", code, sent.Load(), stderr.String())
	}
	stderr.Reset()
	if code := run(append(base, "-tools-unavailable", "nwe"), io.Discard, &stderr, ""); code != exitUsage ||
		!strings.Contains(stderr.String(), "names no -gateway") || sent.Load() != 0 {
		t.Errorf("an unknown -tools-unavailable name: exit %d: %s", code, stderr.String())
	}
}

// A case about the way out in the clear is compared only against a baseline
// that went it for want of a provider to seal to.
func TestCheckBaselineInClear(t *testing.T) {
	c := tcase{inClear: true}
	for reason, ok := range map[string]bool{"no_encrypted_provider": true, "opted_out": false, "": false} {
		r := record{Status: 200, Header: map[string][]string{}}
		if reason != "" {
			r.Header[transitReason] = []string{reason}
		}
		if why := checkBaseline(c, r); (why == "") != ok {
			t.Errorf("%q: %q", reason, why)
		}
		if why := checkBaseline(tcase{}, r); why != "" {
			t.Errorf("%q, a case not about it: %q", reason, why)
		}
	}
}

// A baseline that answers a request it is to refuse is not one to compare with.
func TestCheckBaselineRefused(t *testing.T) {
	c := tcase{refused: true}
	transit := func(s string) map[string][]string {
		return map[string][]string{"X-0g-Encrypted-Transit-Status": {s}}
	}
	for _, tc := range []struct {
		name string
		r    record
		ok   bool
	}{
		{"its provider's key answered 404", record{Status: 404, Header: transit("encrypted")}, true},
		{"nothing to seal to", record{Status: 503, Header: transit("encrypted")}, true},
		{"let out", record{Status: 200, Header: transit("plaintext")}, false},
		{"let out, and an error", record{Status: 404, Header: transit("plaintext")}, false},
		{"answered", record{Status: 200, Header: transit("encrypted")}, false},
		{"does not say", record{Status: 404}, false},
	} {
		if why := checkBaseline(c, tc.r); (why == "") != tc.ok {
			t.Errorf("%s: %q", tc.name, why)
		}
	}
}

// An unsealable case goes out in the clear for a preferred caller alone; any
// other's is refused, and with a server tool on gets the 501.
func TestUnsealableCases(t *testing.T) {
	names, clear, plain := map[string]bool{}, 0, 0
	for _, c := range unsealableCases("u") {
		names[c.name] = true
		if want := map[string]string{"chat": chatPath, "messages": messagesPath}[strings.Split(c.name, "/")[0]]; c.path != want ||
			strings.Contains(c.name, "/stream/") != strings.Contains(c.body, `"stream":true`) {
			t.Errorf("%s: sent to %s: %s", c.name, c.path, c.body)
		}
		preferred := c.header["X-0G-Encrypted-Transit"] == "preferred"
		tool := strings.Contains(c.body, `"tools"`)
		if preferred {
			clear++
		}
		if !tool {
			plain++
		}
		if c.inClear != preferred || c.refused == preferred || !strings.Contains(c.body, `"model":"u"`) ||
			c.loop != (tool && !preferred) || notEnabledFor(c, false, true, nil) != (tool && !preferred) {
			t.Errorf("%+v", c)
		}
	}
	if len(names) != 60 || clear != 20 || plain != 12 {
		t.Errorf("%d cases, %d preferred, %d with no tool", len(names), clear, plain)
	}
}

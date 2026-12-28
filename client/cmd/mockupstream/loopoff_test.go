package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/toolloop"
)

// volatileField matches the fields of an answer that differ from one run to
// the next whatever the gateway does, by name (design v3 8.1: set aside by
// name, not inferred): the date and length, the per-answer key, ids and
// times the fixture draws (and the router trace's request id, one of them),
// the signer address of a fixture that makes a key per run, and what each
// seal draws afresh, echoed as received.
var volatileField = regexp.MustCompile(`^(header Date|header Zg-Res-Key|header Content-Length` +
	`|(body|line \d+)\.(id|created|message\.id|x_0g_trace\.request_id)` +
	`|(body|line \d+)\.(choices\[\d+\]\.(message|delta)\.tool_calls\[\d+\]\.id|content\[\d+\]\.id|content_block\.id)` +
	`|(body|line \d+)\.x_mock_received\.e2ee\.(signer_addr|client_eph_pub|nonce|request_nonce|timestamp)` +
	`|(body|line \d+)\.x_mock_received\.header\.(X-Request-Id|Zg-Res-Key))$`)

// volatileHex is a hash or key in a message (a failed signature's hash half),
// drawn afresh each run; the rest of the message is compared.
var volatileHex = regexp.MustCompile(`[0-9a-fA-F]{32,}`)

// A sealed request that does not list a 0g tool is answered with the loop on
// exactly as with the loop off (design v3 8.1), tested where the loop can
// run: verifying clients, the tool rows built. Each case is sent with the loop
// off twice and on once, with Web Search and with every tool: every field but those volatileField names must match
// between the two runs off (else the list is wrong) and between off and on:
// the status, every header, every field of the body and of each stream line,
// what the provider received (the fixture's x_mock_received), and the calls
// made to the router.
func TestToolLoopOnLeavesOtherRequestsAsOff(t *testing.T) {
	fn := `,"tools":[{"type":"function","function":{"name":"lookup","parameters":{"type":"object"}}}]`
	anthFn := `,"tools":[{"name":"lookup","input_schema":{"type":"object"}}]`
	badSignature := func(path string, status int, body []byte) (int, []byte) {
		if !strings.HasPrefix(path, "/v1/proxy/signature/") || status != http.StatusOK {
			return status, body
		}
		var sig map[string]any
		_ = json.Unmarshal(body, &sig)
		sig["text"] = sig["text"].(string) + "0" // recovers to no signer the gateway knows
		out, _ := json.Marshal(sig)
		return status, out
	}
	providerFails := func(path string, status int, body []byte) (int, []byte) {
		if path == endpoint.Chat.Path || path == endpoint.Anthropic.Path {
			return http.StatusInternalServerError, []byte(`{"error":{"message":"boom","type":"api_error"}}`)
		}
		return status, body
	}
	filePart := `{"model":"mock-model","messages":[{"role":"user","content":[{"type":"file","file":{"filename":"a.pdf","file_data":"data:application/pdf;base64,AAAA"}}]}]`
	type rewrite = func(string, int, []byte) (int, []byte)
	cases := []struct {
		name, path, body string
		hdr              []string
		rewrite          rewrite
	}{
		{"chat", endpoint.Chat.Path, chatBody("hello", ""), nil, nil},
		{"chat stream", endpoint.Chat.Path, chatBody("hello", `,"stream":true`), nil, nil},
		{"chat stream usage", endpoint.Chat.Path, chatBody("hello", `,"stream":true,"stream_options":{"include_usage":true}`), nil, nil},
		{"chat caller tool", endpoint.Chat.Path, chatBody("hello", fn+`,"tool_choice":"auto"`), nil, nil},
		{"chat caller tool called", endpoint.Chat.Path, chatBody(`MOCKTOOL 1 lookup {"q":"x"}`, fn), nil, nil},
		{"chat caller tool called stream", endpoint.Chat.Path, chatBody(`MOCKTOOL 1 lookup {"q":"x"}`, fn+`,"stream":true`), nil, nil},
		{"chat caller web_search function", endpoint.Chat.Path, chatBody("hello", `,"tools":[{"type":"function","function":{"name":"web_search"}}]`), nil, nil},
		{"chat openrouter datetime", endpoint.Chat.Path, chatBody("hello", `,"tools":[{"type":"openrouter:datetime"}]`), nil, nil},
		{"chat openrouter web_search", endpoint.Chat.Path, chatBody("hello", `,"tools":[{"type":"openrouter:web_search"}]`), nil, nil},
		{"chat web plugin", endpoint.Chat.Path, chatBody("hello", `,"plugins":[{"id":"web"}]`), nil, nil},
		{"chat empty tools", endpoint.Chat.Path, chatBody("hello", `,"tools":[]`), nil, nil},
		{"chat n 2", endpoint.Chat.Path, chatBody("hello", `,"n":2`), nil, nil},
		{"chat text parts", endpoint.Chat.Path, `{"model":"mock-model","messages":[{"role":"system","content":"s"},{"role":"user","content":[{"type":"text","text":"see https://a.example/x"}]}]}`, nil, nil},
		{"chat file part", endpoint.Chat.Path, filePart + `}`, nil, nil},
		{"chat preferred", endpoint.Chat.Path, chatBody("hello", ""), []string{"X-0G-Encrypted-Transit", "preferred"}, nil},
		{"chat required", endpoint.Chat.Path, chatBody("hello", ""), []string{"X-0G-Encrypted-Transit", "required"}, nil},
		{"chat stream preferred", endpoint.Chat.Path, chatBody("hello", `,"stream":true`), []string{"X-0G-Encrypted-Transit", "preferred"}, nil},
		{"chat provider header", endpoint.Chat.Path, chatBody("hello", ""), []string{"X-0G-Provider-Sort", "price"}, nil},
		{"chat bad json", endpoint.Chat.Path, `{"model":"mock-model","messages":[`, nil, nil},
		{"chat no messages", endpoint.Chat.Path, `{"model":"mock-model"}`, nil, nil},
		{"chat unknown model", endpoint.Chat.Path, `{"model":"other-model","messages":[{"role":"user","content":"x"}]}`, nil, nil},
		{"messages", endpoint.Anthropic.Path, anthropicBody("hello", ""), nil, nil},
		{"messages stream", endpoint.Anthropic.Path, anthropicBody("hello", `,"stream":true`), nil, nil},
		{"messages caller tool", endpoint.Anthropic.Path, anthropicBody("hello", anthFn), nil, nil},
		{"messages caller tool called", endpoint.Anthropic.Path, anthropicBody(`MOCKTOOL 1 lookup {"q":"x"}`, anthFn), nil, nil},
		{"messages required", endpoint.Anthropic.Path, anthropicBody("hello", ""), []string{"X-0G-Encrypted-Transit", "required"}, nil},
		{"messages stream preferred", endpoint.Anthropic.Path, anthropicBody("hello", `,"stream":true`), []string{"X-0G-Encrypted-Transit", "preferred"}, nil},
		{"chat signature fails", endpoint.Chat.Path, chatBody("hello", ""), nil, badSignature},
		{"messages signature fails", endpoint.Anthropic.Path, anthropicBody("hello", ""), nil, badSignature},
		{"chat provider 500", endpoint.Chat.Path, chatBody("hello", ""), nil, providerFails},
		{"chat stream provider 500", endpoint.Chat.Path, chatBody("hello", `,"stream":true`), nil, providerFails},
		{"messages provider 500", endpoint.Anthropic.Path, anthropicBody("hello", ""), nil, providerFails},
	}
	cfg := testConfig()
	cfg.Plaintext = true // echo what a sealed request carried
	send := func(o loopOpts, path, body string, hdr []string, rw rewrite) offRun {
		gw, tp := loopGateway(t, o)
		tp.rewrite = rw
		resp, raw := post(t, gw, path, body, hdr...)
		out := map[string]string{"status": fmt.Sprint(resp.StatusCode)}
		for k, v := range resp.Header {
			out["header "+k] = strings.Join(v, ", ")
		}
		if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
			for i, line := range strings.Split(string(raw), "\n") {
				flattenInto(out, fmt.Sprintf("line %d", i), line)
			}
		} else {
			flattenInto(out, "body", string(raw))
		}
		var calls []string
		for _, r := range tp.all() {
			path := r.path
			if strings.HasPrefix(path, "/v1/proxy/signature/") {
				path = "/v1/proxy/signature/{handle}" // one per answer
			}
			calls = append(calls, r.method+" "+path)
		}
		return offRun{out, strings.Join(calls, "; ")}
	}
	check := func(name, path, body string, hdr []string, rw rewrite, o loopOpts) {
		t.Run(name, func(t *testing.T) {
			o.cfg = cfg
			off := o
			off.noLoop = true
			off1, off2 := send(off, path, body, hdr, rw), send(off, path, body, hdr, rw)
			sameAsOff(t, off1, off2, send(o, path, body, hdr, rw))
		})
	}
	for _, tc := range cases {
		check(tc.name, tc.path, tc.body, tc.hdr, tc.rewrite, loopOpts{})
		on := allTools()
		if tc.name == "chat file part" {
			delete(on, toolloop.NameFileParse) // else the file is the loop's, unlike on main (TestToolLoopFiles)
		}
		check(tc.name+"/every tool", tc.path, tc.body, tc.hdr, tc.rewrite, loopOpts{on: on})
	}

	// A caller that sent preferred is not refused for a tool that is not on,
	// or a loop that cannot run: its request takes the way it takes with the
	// loop off, sealed as sent, or in the clear when nothing can be sealed to.
	preferred := []string{"X-0G-Encrypted-Transit", "preferred"}
	noKey := func(path string, status int, body []byte) (int, []byte) {
		if path == "/v1/e2ee/pubkey" {
			return http.StatusInternalServerError, []byte(`{}`)
		}
		return status, body
	}
	filePartWithFetch := filePart + `,"tools":[{"type":"0g:web_fetch"}]}`
	// A tool_addition lists the tool that is not on; the request's own is on.
	additionOfFetch := `{"model":"mock-model","max_tokens":64,"messages":[{"role":"user","content":[{"type":"text","text":"hi"},` +
		`{"type":"tool_addition","tool":{"type":"tool_definition","definition":{"type":"0g:web_fetch","name":"web_fetch_x"}}}]}]` + searchTool + `}`
	for _, tc := range []struct {
		name, tools, unavailable string
	}{
		{"web_fetch not on", `,"tools":[{"type":"0g:web_fetch"}]`, ""},
		{"datetime not on", `,"tools":[{"type":"0g:datetime"}]`, ""},
		{"openrouter web_fetch not on", `,"tools":[{"type":"openrouter:web_fetch"}]`, ""},
		{"web_search on, web_fetch not", `,"tools":[{"type":"0g:web_search"},{"type":"0g:web_fetch"}]`, ""},
		{"loop cannot run", searchTool, "no -attest"},
	} {
		for _, stream := range []string{"", `,"stream":true`} {
			for _, sealable := range []bool{true, false} {
				rw, way := rewrite(nil), "sealed"
				if !sealable {
					rw, way = noKey, "clear"
				}
				for _, rq := range []struct{ name, path, body string }{
					{"chat", endpoint.Chat.Path, chatBody("hello", tc.tools+stream)},
					{"messages", endpoint.Anthropic.Path, anthropicBody("hello", tc.tools+stream)},
					{"chat file part", endpoint.Chat.Path, filePartWithFetch},
					{"messages tool_addition", endpoint.Anthropic.Path, additionOfFetch},
				} {
					if (rq.name == "chat file part" || rq.name == "messages tool_addition") && (tc.name != "web_fetch not on" || stream != "") {
						continue
					}
					var cleared atomic.Int32
					o := loopOpts{unavailable: tc.unavailable, cleartext: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						cleared.Add(1)
						b, _ := io.ReadAll(r.Body)
						w.Header().Set("Content-Type", "application/json")
						_, _ = w.Write(b)
					})}
					hdr := preferred
					if stream != "" { // read as the header is everywhere (callerTransit)
						hdr = []string{"X-0G-Encrypted-Transit", " Preferred "}
					}
					check(fmt.Sprintf("preferred/%s/%s%s/%s", tc.name, rq.name, stream, way), rq.path, rq.body, hdr, rw, o)
					// Off twice and on once, each the same way.
					if want := map[bool]int32{true: 0, false: 3}[sealable]; cleared.Load() != want {
						t.Errorf("%s, %s%s, %s: %d of 3 went in the clear, want %d", tc.name, rq.name, stream, way, cleared.Load(), want)
					}
				}
			}
		}
	}
}

// offRun is what one run of a case gave.
type offRun struct {
	resp  map[string]string
	calls string
}

func sameAsOff(t *testing.T, off1, off2, on offRun) {
	t.Helper()
	if on.calls != off1.calls || off2.calls != off1.calls {
		t.Errorf("router calls\n on: %s\noff: %s\noff: %s", on.calls, off1.calls, off2.calls)
	}
	keys := map[string]bool{}
	for _, r := range []offRun{off1, off2, on} {
		for k := range r.resp {
			keys[k] = true
		}
	}
	var sorted []string
	for k := range keys {
		sorted = append(sorted, k)
	}
	sort.Strings(sorted)
	compared := 0
	for _, k := range sorted {
		if volatileField.MatchString(k) {
			continue
		}
		a, aok := off1.resp[k]
		b, bok := off2.resp[k]
		c, cok := on.resp[k]
		a, b, c = volatileHex.ReplaceAllString(a, "<hex>"), volatileHex.ReplaceAllString(b, "<hex>"), volatileHex.ReplaceAllString(c, "<hex>")
		if aok != bok || a != b {
			t.Errorf("%s differs between two runs with the loop off (%q, %q): name it in volatileField or fix the fixture", k, a, b)
			continue
		}
		compared++
		if cok != aok || c != a {
			t.Errorf("%s: on %q (%v), off %q (%v)", k, c, cok, a, aok)
		}
	}
	if compared < 3 {
		t.Errorf("only %d fields compared: %v", compared, off1.resp)
	}
}

// flattenInto adds raw's JSON leaves to out under prefix ("prefix.a[0].b"),
// or raw itself when it is not JSON. An SSE "data: " line is read as JSON.
func flattenInto(out map[string]string, prefix, raw string) {
	raw = strings.TrimPrefix(raw, "data: ")
	var v any
	if json.Unmarshal([]byte(raw), &v) != nil {
		out[prefix] = raw
		return
	}
	var walk func(p string, v any)
	walk = func(p string, v any) {
		switch x := v.(type) {
		case map[string]any:
			if len(x) == 0 {
				out[p] = "{}"
			}
			for k, e := range x {
				walk(p+"."+k, e)
			}
		case []any:
			out[p+".len"] = fmt.Sprint(len(x))
			for i, e := range x {
				walk(fmt.Sprintf("%s[%d]", p, i), e)
			}
		default:
			b, _ := json.Marshal(x)
			out[p] = string(b)
		}
	}
	walk(prefix, v)
}

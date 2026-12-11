package route

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// The typed signals (D5): the router's parameter rules read a value's FORM —
// which tool_choice mode, which response_format type, whether a schema is
// strict — so that is what the preview carries, with every caller-chosen string
// replaced.

func TestToolChoiceSignalKeepsTheFormOnly(t *testing.T) {
	cases := []struct {
		profile wire.Profile
		in      string
		want    string
	}{
		{wire.ProfileChat, `"none"`, `"none"`},
		{wire.ProfileChat, `"auto"`, `"auto"`},
		{wire.ProfileChat, `"required"`, `"required"`},
		{wire.ProfileChat, `"transfer_funds"`, `"_"`},
		{wire.ProfileChat, `{"type":"function","function":{"name":"transfer_funds"}}`, `{"type":"function","function":{"name":"_"}}`},
		{wire.ProfileChat, `{"type":"allowed_tools","allowed_tools":{"tools":[{"name":"transfer_funds"}]}}`, `{"type":"_"}`},
		// duplicates: the last wins, as the router and the rules read it
		{wire.ProfileChat, `{"type":"none","type":"function","function":{"name":"f"}}`, `{"type":"function","function":{"name":"_"}}`},
		{wire.ProfileChat, `{"type":"function","type":"none"}`, `{"type":"_"}`},
		// a non-null case variant: either way, so unknown
		{wire.ProfileChat, `{"type":"function","Type":"none"}`, `{"type":"_"}`},
		{wire.ProfileChat, `{"type":"function","Type":null}`, `{"type":"function","function":{"name":"_"}}`},
		{wire.ProfileChat, `[1]`, `{"type":"_"}`},
		{wire.ProfileAnthropic, `{"type":"auto"}`, `{"type":"auto"}`},
		{wire.ProfileAnthropic, `{"type":"any"}`, `{"type":"any"}`},
		{wire.ProfileAnthropic, `{"type":"any","disable_parallel_tool_use":null}`, `{"disable_parallel_tool_use":null,"type":"any"}`},
		{wire.ProfileAnthropic, `{"type":"none"}`, `{"type":"none"}`},
		{wire.ProfileAnthropic, `{"type":"tool","name":"transfer_funds"}`, `{"name":"_","type":"tool"}`},
		{wire.ProfileAnthropic, `{"type":"auto","disable_parallel_tool_use":true}`, `{"disable_parallel_tool_use":true,"type":"auto"}`},
		{wire.ProfileAnthropic, `{"type":"any","disable_parallel_tool_use":"transfer_funds"}`, `{"disable_parallel_tool_use":1,"type":"any"}`},
		{wire.ProfileAnthropic, `"auto"`, `"_"`}, // Anthropic takes only the object form
		{wire.ProfileAnthropic, `{"type":"whatever"}`, `{"type":"_"}`},
		{wire.ProfileAnthropic, `{"type":"any","Type":"none"}`, `{"type":"_"}`},
		// disable_parallel_tool_use is read whatever the type is, and its case variant is "either way"
		{wire.ProfileAnthropic, `{"type":"x","disable_parallel_tool_use":true}`, `{"disable_parallel_tool_use":true,"type":"_"}`},
		{wire.ProfileAnthropic, `{"type":"auto","Disable_Parallel_Tool_Use":true}`, `{"disable_parallel_tool_use":1,"type":"auto"}`},
	}
	for _, tc := range cases {
		got := string(toolChoiceSignal(tc.profile, json.RawMessage(tc.in)))
		if got != tc.want {
			t.Errorf("%s %s: signal %s, want %s", tc.profile, tc.in, got, tc.want)
		}
	}
}

func TestResponseFormatSignalKeepsTypeAndStrictOnly(t *testing.T) {
	cases := []struct{ in, want string }{
		{`{"type":"text"}`, `{"type":"text"}`},
		{`{"type":"json_object"}`, `{"type":"json_object"}`},
		{`{"type":"json_schema","json_schema":{"name":"payroll","strict":true,"schema":{"properties":{"iban":{}}}}}`,
			`{"json_schema":{"name":"_","strict":true},"type":"json_schema"}`},
		{`{"type":"json_schema","json_schema":{"name":"payroll","schema":{}}}`, `{"json_schema":{"name":"_"},"type":"json_schema"}`},
		{`{"type":"json_schema","json_schema":{"name":"payroll","strict":false}}`, `{"json_schema":{"name":"_","strict":false},"type":"json_schema"}`},
		{`{"type":"json_schema","json_schema":{"name":"payroll","strict":"yes"}}`, `{"json_schema":{"name":"_","strict":1},"type":"json_schema"}`},
		{`{"type":"json_schema","json_schema":{"strict":true,"strict":false}}`, `{"json_schema":{"name":"_","strict":false},"type":"json_schema"}`},
		{`{"type":"json_schema","json_schema":{"strict":true,"Strict":false}}`, `{"json_schema":{"name":"_","strict":1},"type":"json_schema"}`},
		{`{"type":"json_schema","json_schema":{"Strict":true}}`, `{"json_schema":{"name":"_","strict":1},"type":"json_schema"}`},
		{`{"type":"json_schema","Json_Schema":{"strict":true}}`, `{"json_schema":1,"type":"json_schema"}`},
		{`{"type":"json_schema","Strict":true}`, `{"strict":1,"type":"json_schema"}`},
		{`{"type":"json_schema","json_schema":null}`, `{"json_schema":null,"type":"json_schema"}`},
		{`{"type":"json_schema","json_schema":"payroll"}`, `{"json_schema":1,"type":"json_schema"}`},
		{`{"type":"json_schema","strict":true}`, `{"strict":true,"type":"json_schema"}`},
		{`{"type":"json_schema"}`, `{"type":"json_schema"}`},
		// null strict is "not strict" to the rules, not "either": kept as null
		{`{"type":"json_schema","json_schema":{"name":"p","strict":null}}`, `{"json_schema":{"name":"_","strict":null},"type":"json_schema"}`},
		{`{"type":"json_schema","strict":null}`, `{"strict":null,"type":"json_schema"}`},
		{`{"type":"payroll_format"}`, `{"type":"_"}`},
		{`{"type":"json_object","type":"text"}`, `{"type":"json_object","type":"text"}`},
		{`{"type":"text","type":"json_object"}`, `{"type":"text","type":"json_object"}`},
		{`{"type":"json_object","Type":"text"}`, `{"type":"json_object","Type":"text"}`},
		// "type" repeated or in another case: the members in the caller's order,
		// each value reduced to its class, so every reader reads the signal as
		// it reads the caller's value
		{`{"Type":"json_object"}`, `{"Type":"json_object"}`},
		{`{"type":"text","Type":"json_schema"}`, `{"type":"text","Type":"json_schema"}`},
		{`{"Type":"json_object","type":1}`, `{"Type":"json_object","type":1}`},
		{`{"type":"json_object","type":null}`, `{"type":"json_object","type":null}`},
		{`{"type":"json_schema","json_schema":{"strict":true},"type":null}`, `{"type":"json_schema","type":null}`},
		{`{"type":1,"type":"json_object"}`, `{"type":1,"type":"json_object"}`},
		{`{"type":"json_object","type":5}`, `{"type":"json_object","type":1}`},
		{`{"type":"text","type":null}`, `{"type":"text","type":null}`},
		{`{"type":"payroll","TYPE":"invoice"}`, `{"type":"_","TYPE":"_"}`},
		{`{"type":"text","type":"json_schema","json_schema":{"name":"p","strict":true}}`, `{"type":"text","type":"json_schema","json_schema":{"name":"_","strict":true}}`},
		{`"json_object"`, `{"type":"_"}`},
	}
	for _, tc := range cases {
		got := string(responseFormatSignal(wire.ProfileChat, json.RawMessage(tc.in)))
		if got != tc.want {
			t.Errorf("%s: signal %s, want %s", tc.in, got, tc.want)
		}
	}
}

// Through the preview: the schema and the selected tool never leave; the form
// the router routes on does.
func TestPreviewSignalsResponseFormatAndToolChoiceForms(t *testing.T) {
	ep := endpoint.Endpoint{}
	for _, e := range endpoint.All {
		if e.Profile == wire.ProfileChat {
			ep = e
			break
		}
	}
	req := toolsRequest(ep, secretToolSchema)
	req["response_format"] = json.RawMessage(`{"type":"json_schema","json_schema":{"name":"payroll_export","strict":true,"schema":{"properties":{"iban":{"type":"string"}}}}}`)
	req["tool_choice"] = json.RawMessage(`"required"`)
	req["stop"] = json.RawMessage(`["Move money"]`)
	req["user"] = json.RawMessage(`"customer-transfer_funds"`)
	preview := previewOn(t, ep, req)
	body, _ := json.Marshal(preview)
	for _, leak := range append(secretToolLeaks, "payroll_export") {
		if strings.Contains(string(body), leak) {
			t.Errorf("%q leaked into the preview: %s", leak, body)
		}
	}
	if got := string(preview["response_format"]); got != `{"json_schema":{"name":"_","strict":true},"type":"json_schema"}` {
		t.Errorf("response_format signal %s", got)
	}
	if got := string(preview["tool_choice"]); got != `"required"` {
		t.Errorf("tool_choice signal %s", got)
	}
	if got := string(preview["stop"]); got != `["_"]` {
		t.Errorf("stop signal %s", got)
	}
	if strings.Contains(string(body), "Move money") {
		t.Errorf("the stop string leaked into the preview: %s", body)
	}
	if _, ok := preview["user"]; ok {
		t.Errorf("%q is sealed by default and has no signal: it must be absent from the preview", "user")
	}
}

// Every derived signal must satisfy its own detection and be valid JSON, for
// every input the form tables above use.
func TestDerivedSignalsAreDetected(t *testing.T) {
	inputs := []string{`"auto"`, `"x"`, `{"type":"function","function":{"name":"f"}}`, `{"type":"tool","name":"f"}`,
		`{"type":"json_schema","json_schema":{"strict":true}}`, `{"type":"zz"}`, `[1]`, `{"type":"a","type":"b"}`}
	for field, sig := range previewCapabilitySignals {
		if sig.derive == nil {
			continue
		}
		for profile := range sig.placeholder {
			for _, in := range inputs {
				out := sig.derive(profile, json.RawMessage(in))
				if !json.Valid(out) || !sig.detected(out) {
					t.Errorf("%s/%q signal for %s is %s: not valid or not detected", profile, field, in, out)
				}
			}
		}
	}
}

// Every surface: the fields its profile seals by default (not yet required)
// are absent from the preview unless they have a signal.
func TestPreviewWithholdsDefaultSealedFieldsOnEverySurface(t *testing.T) {
	extra := map[wire.Profile]map[string]string{
		wire.ProfileAnthropic:  {"metadata": `{"user_id":"customer-42"}`, "stop_sequences": `["customer-42"]`},
		wire.ProfileImage:      {"user": `"customer-42"`},
		wire.ProfileAsyncImage: {"user": `"customer-42"`},
		wire.ProfileEmbedding:  {"user": `"customer-42"`},
	}
	for _, ep := range endpoint.All {
		fields, ok := extra[ep.Profile]
		if !ok {
			continue
		}
		t.Run(string(ep.Profile), func(t *testing.T) {
			req := wire.Request{"model": json.RawMessage(`"m"`)}
			switch ep.Profile {
			case wire.ProfileImage, wire.ProfileAsyncImage:
				req["prompt"] = json.RawMessage(`"a cat"`)
				req["response_format"] = json.RawMessage(`"b64_json"`)
			case wire.ProfileEmbedding:
				req["input"] = json.RawMessage(`["chunk"]`)
			default:
				req["messages"] = json.RawMessage(`[{"role":"user","content":"hi"}]`)
				req["max_tokens"] = json.RawMessage(`16`)
			}
			for f, v := range fields {
				req[f] = json.RawMessage(v)
			}
			preview := previewOn(t, ep, req)
			body, _ := json.Marshal(preview)
			if strings.Contains(string(body), "customer-42") {
				t.Errorf("a default-sealed value reached the preview: %s", body)
			}
			if (ep.Profile == wire.ProfileImage || ep.Profile == wire.ProfileAsyncImage) && string(preview["response_format"]) != `"b64_json"` {
				t.Errorf("image's pinned response_format must stay in the preview: %s", preview["response_format"])
			}
			if ep.Profile == wire.ProfileAnthropic && string(preview["stop_sequences"]) != `["_"]` {
				t.Errorf("anthropic's stop_sequences must preview as the signal [\"_\"]: %s", preview["stop_sequences"])
			}
		})
	}
}

// signalTokens walks a signal and fails on any string that is not an enum the
// router reads or the "_" placeholder, any number other than 1, and any key
// that is not one the router reads or "_".
func signalTokens(t *testing.T, v any, where string) {
	allowed := map[string]bool{"_": true, "none": true, "auto": true, "required": true, "any": true, "tool": true,
		"function": true, "text": true, "json_object": true, "json_schema": true}
	switch x := v.(type) {
	case string:
		if !allowed[x] {
			t.Errorf("%s: signal carries the string %q", where, x)
		}
	case float64:
		if x != 1 {
			t.Errorf("%s: signal carries the number %v", where, x)
		}
	case []any:
		for _, e := range x {
			signalTokens(t, e, where)
		}
	case map[string]any:
		for k, e := range x {
			if !strings.EqualFold(k, "type") && !map[string]bool{"_": true, "function": true, "name": true, "strict": true, "json_schema": true,
				"disable_parallel_tool_use": true}[k] {
				t.Errorf("%s: signal carries the key %q", where, k)
			}
			signalTokens(t, e, where)
		}
	}
}

// Whatever the caller sends, a derived signal holds only enums, "_", booleans,
// null and 1.
func TestDerivedSignalsCarryOnlyAllowedTokens(t *testing.T) {
	inputs := []string{
		`"secret"`, `"required"`, `123`, `[1,"secret"]`, `{"secret":"secret"}`,
		`{"type":"secret","function":{"name":"secret"},"secret":1}`,
		`{"type":"tool","name":"secret","disable_parallel_tool_use":"secret"}`,
		`{"type":"json_schema","json_schema":{"name":"secret","strict":"secret","schema":{"secret":1}},"strict":42}`,
		`{"type":"json_schema","json_schema":["secret"]}`, `{"Type":"secret","TYPE":"x"}`,
		`{"type":"json_schema","Json_Schema":{"name":"secret"},"STRICT":"secret"}`,
		`{"Type":"json_object","x":"secret"}`, `{"TYPE":"secret","Type":"json_schema"}`,
	}
	for field, sig := range previewCapabilitySignals {
		if sig.derive == nil {
			continue
		}
		for profile := range sig.placeholder {
			for _, in := range inputs {
				var v any
				out := sig.derive(profile, json.RawMessage(in))
				if err := json.Unmarshal(out, &v); err != nil {
					t.Fatalf("%s/%s: invalid signal %s", profile, field, out)
				}
				signalTokens(t, v, string(profile)+"/"+field+" "+in)
			}
		}
	}
}

// routerDetects is a minimal copy of the router's capability readers
// (0g-router backend/pkg/inference/capabilities.go: DetectRequiredCapabilities
// for response_format, DetectChatParamCapabilities for tool_choice): Go struct
// decoding, keys matched case-insensitively, last one winning. A signal must
// make the router conclude what the caller's own value would have.
func routerDetects(field string, raw json.RawMessage) string {
	switch field {
	case "response_format":
		if len(raw) == 0 || string(raw) == "null" {
			return ""
		}
		var rf struct {
			Type string `json:"type"`
		}
		if json.Unmarshal(raw, &rf) != nil {
			return ""
		}
		switch rf.Type {
		case "json_object":
			return "json_mode"
		case "json_schema":
			return "json_schema"
		}
		return ""
	case "tool_choice":
		if presentAndNotNull(raw) {
			return "tool_choice"
		}
	}
	return ""
}

func TestSignalsMatchTheRoutersReading(t *testing.T) {
	inputs := map[string][]string{
		"response_format": {
			`{"type":"text"}`, `{"type":"json_object"}`, `{"type":"json_schema","json_schema":{"strict":true}}`,
			`{"Type":"json_object"}`, `{"TYPE":"json_schema"}`, `{"type":"text","Type":"json_schema"}`,
			`{"tyPe":"json_object","type":"json_object"}`, `{"type":"json_object","Type":null}`,
			`{"Type":"json_object","type":1}`, `{"type":1,"Type":"json_object"}`, `{"type":"json_object","type":"text"}`, `{"Type":"zz"}`,
			`{"type":"json_object","type":null}`, `{"type":"json_schema","type":null}`, `{"type":1,"type":"json_object"}`,
			`{"type":"json_object","type":5}`, `{"type":null,"type":"json_object"}`, `{"type":"json_object","Type":null,"type":null}`,
			`"json_object"`, `[]`, `{}`,
		},
		"tool_choice": {`"auto"`, `"required"`, `{"type":"function","function":{"name":"f"}}`, `{"Type":"x"}`, `"zz"`},
	}
	for field, ins := range inputs {
		sig := previewCapabilitySignals[field]
		for _, in := range ins {
			out, ok := capabilitySignalFor(wire.ProfileChat, field, json.RawMessage(in))
			if !ok {
				out = nil
			}
			if got, want := routerDetects(field, out), routerDetects(field, json.RawMessage(in)); got != want {
				t.Errorf("%s %s: router reads the signal %s as %q, the value as %q", field, in, out, got, want)
			}
			_ = sig
		}
	}
}

// chat: every default-sealed field is absent from the preview except the
// signals (response_format, stop, logit_bias), which carry none of the
// caller's content, and a null response_format sends none.
func TestChatPreviewWithholdsEveryDefaultSealedField(t *testing.T) {
	var ep endpoint.Endpoint
	for _, e := range endpoint.All {
		if e.Profile == wire.ProfileChat {
			ep = e
			break
		}
	}
	req := toolsRequest(ep, "")
	for f, v := range map[string]string{
		"metadata": `{"k":"customer-42"}`, "prompt_cache_key": `"customer-42"`, "logit_bias": `{"42":-100}`,
		"stop": `["customer-42"]`, "user": `"customer-42"`, "response_format": `null`,
	} {
		req[f] = json.RawMessage(v)
	}
	preview := previewOn(t, ep, req)
	for _, f := range []string{"metadata", "prompt_cache_key", "user", "response_format"} {
		if v, ok := preview[f]; ok {
			t.Errorf("%q reached the preview: %s", f, v)
		}
	}
	for f, want := range map[string]string{"stop": `["_"]`, "logit_bias": `{"_":1}`} {
		if got := string(preview[f]); got != want {
			t.Errorf("%q previews as %s, want the signal %s", f, got, want)
		}
	}
	if body, _ := json.Marshal(preview); strings.Contains(string(body), "customer-42") || strings.Contains(string(body), "42") {
		t.Errorf("caller content reached the preview: %s", body)
	}
}

// rulesSend is a copy of the parameter rules' presence test for the fields
// signalled by presence (0g-param-normalization v0.3.1, classify.go noOp and
// Classify): null is not sent; an empty array, however spaced, is not sent;
// an empty object is not sent for logit_bias only (a map of overrides); every
// other value is sent. Checked against the library itself outside this
// repository (it is not a dependency here); a signal must be sent exactly when
// the caller's value is.
func rulesSend(field string, raw json.RawMessage) bool {
	var v any
	if json.Unmarshal(raw, &v) != nil || v == nil {
		return false
	}
	switch x := v.(type) {
	case []any:
		return len(x) > 0
	case map[string]any:
		return len(x) > 0 || field != "logit_bias"
	}
	return true
}

func TestPresenceSignalsMatchTheRules(t *testing.T) {
	inputs := []string{`null`, `""`, `"x"`, `[]`, `[ ]`, "[\n]", `[""]`, `["x"]`, `["a","b"]`, `[1]`, `{}`, `{ }`,
		`{"50256":-100}`, `{"0":0}`, `0`, `1`, `false`, `true`}
	for _, c := range []struct {
		field   string
		profile wire.Profile
	}{{"stop", wire.ProfileChat}, {"stop_sequences", wire.ProfileAnthropic}, {"logit_bias", wire.ProfileChat}} {
		for _, in := range inputs {
			out, sent := capabilitySignalFor(c.profile, c.field, json.RawMessage(in))
			if want := rulesSend(c.field, json.RawMessage(in)); sent != want {
				t.Errorf("%s %s: signal sent = %v, the rules read the value as sent = %v", c.field, in, sent, want)
				continue
			}
			if sent && !rulesSend(c.field, out) {
				t.Errorf("%s %s: the rules read the signal %s as not sent", c.field, in, out)
			}
		}
	}
}

// The signal keeps the caller's JSON type and nothing else.
func TestPresenceFormKeepsTheTypeOnly(t *testing.T) {
	for in, want := range map[string]string{
		`"customer-42"`: `"_"`, `["customer-42","END"]`: `["_"]`, `{"42":-100}`: `{"_":1}`, `{}`: `{}`,
		`42`: `1`, `true`: `true`, `false`: `false`,
	} {
		if got := string(presenceForm(wire.ProfileChat, json.RawMessage(in))); got != want {
			t.Errorf("presenceForm(%s) = %s, want %s", in, got, want)
		}
	}
	// each presence row sends the caller's type, not its fixed placeholder
	for field, profile := range map[string]wire.Profile{
		"stop": wire.ProfileChat, "stop_sequences": wire.ProfileAnthropic, "logit_bias": wire.ProfileChat,
	} {
		for in, want := range map[string]string{`"customer-42"`: `"_"`, `true`: `true`, `[1]`: `["_"]`} {
			out, ok := capabilitySignalFor(profile, field, json.RawMessage(in))
			if !ok || string(out) != want {
				t.Errorf("%s %s: signal %s (sent %v), want %s", field, in, out, ok, want)
			}
		}
	}
}

// A number beyond float64 is valid JSON that the request's decode, the router
// and the rules all accept, so it must not make a present field read as absent
// (and so send no signal).
func TestSignalsSurviveNumbersBeyondFloat64(t *testing.T) {
	for _, tc := range []struct {
		profile   wire.Profile
		field, in string
		want      string
	}{
		{wire.ProfileChat, "response_format", `{"type":"json_schema","json_schema":{"name":"x","strict":true,"schema":{"maximum":1e400}}}`,
			`{"json_schema":{"name":"_","strict":true},"type":"json_schema"}`},
		{wire.ProfileChat, "response_format", `{"type":"json_object","x":1e400}`, `{"type":"json_object"}`},
		{wire.ProfileChat, "tool_choice", `{"type":"function","function":{"name":"f"},"x":1e400}`, `{"type":"function","function":{"name":"_"}}`},
		{wire.ProfileAnthropic, "tool_choice", `{"type":"any","x":1e400}`, `{"type":"any"}`},
		{wire.ProfileChat, "stop", `["a",1e400]`, `["_"]`},
		{wire.ProfileChat, "stop", `1e400`, `1`},
		{wire.ProfileChat, "logit_bias", `{"50256":1e400}`, `{"_":1}`},
	} {
		out, ok := capabilitySignalFor(tc.profile, tc.field, json.RawMessage(tc.in))
		if !ok || string(out) != tc.want {
			t.Errorf("%s %s %s: signal %s (sent %v), want %s", tc.profile, tc.field, tc.in, out, ok, tc.want)
		}
	}
}

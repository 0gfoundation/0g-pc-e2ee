package wire_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

const sampleToolReq = `{"tool":"web-search","input":{"query":"patient 4471 test results"}}`

const sampleToolResp = `{
  "tool": "web-search",
  "output": {"sent_query":"patient 4471 test results","redactions":[],"results":[]},
  "usage": {"units": 1}
}`

// toolResp is sampleToolResp with one field replaced, or removed when value is "".
func toolResp(t *testing.T, field, value string) wire.Response {
	t.Helper()
	resp := mustResp(t, sampleToolResp)
	if value == "" {
		delete(resp, field)
	} else {
		resp[field] = json.RawMessage(value)
	}
	return resp
}

// editE2EE returns a copy of a sealed frame with one `_e2ee` member replaced:
// what a non-conforming enclave declares, on frames no sealer here will build.
// The profile checks run before decryption, so they are what refuses it; callers
// assert the message, since the AEAD would refuse the edited frame anyway.
func editE2EE(t *testing.T, frame wire.Response, member, value string) wire.Response {
	t.Helper()
	var e2ee map[string]json.RawMessage
	if err := json.Unmarshal(frame["_e2ee"], &e2ee); err != nil {
		t.Fatalf("decode _e2ee: %v", err)
	}
	e2ee[member] = json.RawMessage(value)
	raw, err := json.Marshal(e2ee)
	if err != nil {
		t.Fatalf("encode _e2ee: %v", err)
	}
	out := make(wire.Response, len(frame))
	for k, v := range frame {
		out[k] = v
	}
	out["_e2ee"] = raw
	return out
}

func wantRefusal(t *testing.T, who string, err error, mention string) {
	t.Helper()
	if err == nil {
		t.Errorf("%s accepted the frame", who)
	} else if !strings.Contains(err.Error(), mention) {
		t.Errorf("%s refused for another reason (want a mention of %q): %v", who, mention, err)
	}
}

func TestToolRequestRoundTrip(t *testing.T) {
	priv, pub, ephPub := speechKeys(t)
	req := mustReq(t, sampleToolReq)
	env, err := wire.SealRequestFor(wire.ProfileTool, pub, req, nil, testProvider, ephPub, wire.DefaultUnboundFields()...)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "patient 4471") {
		t.Error("the query leaked into the sealed envelope")
	}
	if string(env["tool"]) != `"web-search"` {
		t.Errorf("tool = %s, want it cleartext for routing", env["tool"])
	}
	got, err := wire.OpenRequestFor(wire.ProfileTool, priv, env)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if string(got["input"]) != string(req["input"]) {
		t.Errorf("input = %s after open, want %s", got["input"], req["input"])
	}
}

// Both ends refuse a request that does not seal `input`, whether the field is
// there in cleartext or not there at all.
func TestToolRequestMustSealInput(t *testing.T) {
	priv, pub, ephPub := speechKeys(t)
	for name, body := range map[string]string{
		"input in cleartext": `{"tool":"web-search","input":{"query":"q"},"note":"x","messages":[]}`,
		"input missing":      `{"tool":"web-search","note":"x","messages":[]}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := wire.SealRequestFor(wire.ProfileTool, pub, mustReq(t, body), []string{"note"}, testProvider, ephPub)
			wantRefusal(t, "sealer", err, `"input"`)

			// The enclave's half: the same request from a client that checks nothing,
			// built under a profile whose own payload it does satisfy.
			env, err := wire.SealRequestFor(wire.ProfileChat, pub, mustReq(t, body), []string{"messages"}, testProvider, ephPub)
			if err != nil {
				t.Fatalf("premise: %v", err)
			}
			_, err = wire.OpenRequestFor(wire.ProfileTool, priv, env)
			wantRefusal(t, "enclave", err, `"input"`)
		})
	}
}

// Zero units is a valid answer: the tool ran and found nothing to charge for.
func TestToolResponseRoundTrip(t *testing.T) {
	ephPriv, ephPub := ephKeys(t)
	for _, usage := range []string{`{"units":1}`, `{"units":0}`} {
		t.Run(usage, func(t *testing.T) {
			resp := toolResp(t, "usage", usage)
			sealed, err := wire.SealResponseFor(wire.ProfileTool, ephPub, resp, nil, "x_0g_trace")
			if err != nil {
				t.Fatalf("seal: %v", err)
			}
			raw, err := json.Marshal(sealed)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(raw), "patient 4471") {
				t.Error("the output leaked into the sealed frame")
			}
			if string(sealed["tool"]) != `"web-search"` || string(sealed["usage"]) != usage {
				t.Errorf("tool = %s, usage = %s: both must stay readable", sealed["tool"], sealed["usage"])
			}
			// The one edit a router may make.
			sealed["x_0g_trace"] = json.RawMessage(`{"request_id":"r1"}`)
			got, err := wire.OpenResponseFor(wire.ProfileTool, ephPriv, sealed)
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			if string(got["output"]) != string(resp["output"]) {
				t.Errorf("output = %s after open, want %s", got["output"], resp["output"])
			}
		})
	}
}

// Both ends refuse a frame whose cleartext half does not say which tool ran and
// how much it used. The receiving half runs against a sealer with the profile
// checks dropped, so only the receiver's own check can refuse it.
func TestToolResponseRequiresToolAndUnits(t *testing.T) {
	ephPriv, ephPub := ephKeys(t)
	cases := []struct{ name, field, value, mention string }{
		{"tool missing", "tool", "", `"tool"`},
		{"tool null", "tool", `null`, `"tool"`},
		{"tool empty", "tool", `""`, `"tool"`},
		{"tool not a string", "tool", `7`, `"tool"`},
		{"usage missing", "usage", "", "usage.units"},
		{"usage null", "usage", `null`, "usage.units"},
		{"units missing", "usage", `{"input_tokens":3}`, "usage.units"},
		{"units null", "usage", `{"units":null}`, "usage.units"},
		{"units negative", "usage", `{"units":-1}`, "usage.units"},
		{"units fractional", "usage", `{"units":0.5}`, "usage.units"},
		{"units a string", "usage", `{"units":"1"}`, "usage.units"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := toolResp(t, tc.field, tc.value)
			_, err := wire.SealResponseFor(wire.ProfileTool, ephPub, resp, nil, "x_0g_trace")
			wantRefusal(t, "sealer", err, tc.mention)

			frame, err := wire.SealResponseNonConforming(ephPub, resp, []string{"output"}, "x_0g_trace")
			if err != nil {
				t.Fatalf("premise: %v", err)
			}
			_, err = wire.OpenResponseFor(wire.ProfileTool, ephPriv, frame)
			wantRefusal(t, "receiver", err, tc.mention)
		})
	}
}

// `tool` is required on every frame, so a sealer cannot decline the check by
// not marking the frame final.
func TestToolNameIsRequiredOnANonFinalFrame(t *testing.T) {
	ephPriv, ephPub := ephKeys(t)
	rs, err := wire.NewResponseSealerNonConforming(ephPub)
	if err != nil {
		t.Fatal(err)
	}
	frame, err := rs.SealFrame(toolResp(t, "tool", ""), []string{"output"}, false)
	if err != nil {
		t.Fatal(err)
	}
	ro, err := wire.NewResponseOpenerFor(wire.ProfileTool, ephPriv, frame)
	if err != nil {
		t.Fatal(err)
	}
	_, err = ro.OpenFrame(frame)
	wantRefusal(t, "receiver", err, `"tool"`)
}

// Both ends refuse a response that does not seal `output`, whether the field is
// there in cleartext or not there at all.
func TestToolResponseMustSealOutput(t *testing.T) {
	ephPriv, ephPub := ephKeys(t)
	missing := toolResp(t, "output", "")
	missing["note"] = json.RawMessage(`"x"`)
	for name, resp := range map[string]wire.Response{
		"output in cleartext": toolResp(t, "note", `"x"`),
		"output missing":      missing,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := wire.SealResponseFor(wire.ProfileTool, ephPub, resp, []string{"note"})
			wantRefusal(t, "sealer", err, `"output"`)

			frame, err := wire.SealResponseNonConforming(ephPub, resp, []string{"note"})
			if err != nil {
				t.Fatalf("premise: %v", err)
			}
			_, err = wire.OpenResponseFor(wire.ProfileTool, ephPriv, frame)
			wantRefusal(t, "receiver", err, `"output"`)
		})
	}
}

func TestToolResponseRefusesSealedToolOrUsage(t *testing.T) {
	ephPriv, ephPub := ephKeys(t)
	honest, err := wire.SealResponseFor(wire.ProfileTool, ephPub, mustResp(t, sampleToolResp), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"tool", "usage"} {
		t.Run(f, func(t *testing.T) {
			_, err := wire.SealResponseFor(wire.ProfileTool, ephPub, mustResp(t, sampleToolResp), []string{"output", f})
			wantRefusal(t, "sealer", err, f)

			frame := editE2EE(t, honest, "sealed_fields", `["output","`+f+`"]`)
			delete(frame, f)
			_, err = wire.OpenResponseFor(wire.ProfileTool, ephPriv, frame)
			wantRefusal(t, "receiver", err, f)
		})
	}
}

// Only `x_0g_trace` may be unbound. `tool` is the case that matters: freed, the
// tool's name would be rewritable with Open and the §8 check both still passing.
func TestToolResponseUnboundFieldsAreLimitedToTheTrace(t *testing.T) {
	ephPriv, ephPub := ephKeys(t)
	honest, err := wire.SealResponseFor(wire.ProfileTool, ephPub, mustResp(t, sampleToolResp), nil, "x_0g_trace")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"tool", "usage", "error"} {
		t.Run(f, func(t *testing.T) {
			_, err := wire.SealResponseFor(wire.ProfileTool, ephPub, mustResp(t, sampleToolResp), nil, f, "x_0g_trace")
			wantRefusal(t, "sealer", err, `"`+f+`"`)

			frame := editE2EE(t, honest, "unbound_fields", `["`+f+`","x_0g_trace"]`)
			_, err = wire.OpenResponseFor(wire.ProfileTool, ephPriv, frame)
			wantRefusal(t, "receiver", err, `"`+f+`"`)
		})
	}
	// And a genuinely sealed one, which opens under a profile that allows it.
	frame, err := wire.SealResponseNonConforming(ephPub, mustResp(t, sampleToolResp), []string{"output"}, "tool", "x_0g_trace")
	if err != nil {
		t.Fatal(err)
	}
	_, err = wire.OpenResponseFor(wire.ProfileTool, ephPriv, frame)
	wantRefusal(t, "receiver", err, `"tool"`)
}

// The request's `tool` is cleartext, bound and present: both ends refuse a
// request without it, one that seals it, and one that declares it unbound.
func TestToolRequestToolIsBound(t *testing.T) {
	priv, pub, ephPub := speechKeys(t)
	cases := []struct {
		name    string
		body    string
		sealed  []string
		unbound []string
	}{
		{"missing", `{"input":{"query":"q"}}`, []string{"input"}, nil},
		{"empty", `{"tool":"","input":{"query":"q"}}`, []string{"input"}, nil},
		{"not a string", `{"tool":7,"input":{"query":"q"}}`, []string{"input"}, nil},
		{"sealed", sampleToolReq, []string{"input", "tool"}, nil},
		{"unbound", sampleToolReq, []string{"input"}, []string{"tool"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := wire.SealRequestFor(wire.ProfileTool, pub, mustReq(t, tc.body), tc.sealed, testProvider, ephPub, tc.unbound...)
			wantRefusal(t, "sealer", err, `"tool"`)

			// The enclave's half, from a client that checks nothing.
			env, err := wire.SealRequestFor(wire.ProfileChat, pub, mustReq(t, `{"messages":[],`+tc.body[1:]), append([]string{"messages"}, tc.sealed...), testProvider, ephPub, tc.unbound...)
			if err != nil {
				t.Fatalf("premise: %v", err)
			}
			_, err = wire.OpenRequestFor(wire.ProfileTool, priv, env)
			wantRefusal(t, "enclave", err, `"tool"`)
		})
	}
}

func TestMatchToolResponse(t *testing.T) {
	_, pub, ephPub := speechKeys(t)
	_, respPub := ephKeys(t)
	req := mustReq(t, sampleToolReq)
	env, err := wire.SealRequestFor(wire.ProfileTool, pub, req, nil, testProvider, ephPub)
	if err != nil {
		t.Fatal(err)
	}
	frame, err := wire.SealResponseFor(wire.ProfileTool, respPub, mustResp(t, sampleToolResp), nil, "x_0g_trace")
	if err != nil {
		t.Fatal(err)
	}
	// Sealed or opened, on either side.
	for _, r := range []wire.Request{req, env} {
		for _, f := range []wire.Response{mustResp(t, sampleToolResp), frame} {
			if err := wire.MatchToolResponse(r, f); err != nil {
				t.Errorf("match: %v", err)
			}
		}
	}
	if name, err := wire.ToolName(env); err != nil || name != "web-search" {
		t.Errorf("ToolName = %q, %v", name, err)
	}

	other := toolResp(t, "tool", `"web-fetch"`)
	wantRefusal(t, "match", wire.MatchToolResponse(req, other), `"web-fetch"`)
	wantRefusal(t, "match", wire.MatchToolResponse(req, toolResp(t, "tool", "")), `"tool"`)
	wantRefusal(t, "match", wire.MatchToolResponse(mustReq(t, `{"input":{}}`), mustResp(t, sampleToolResp)), `"tool"`)
	wantRefusal(t, "match", wire.MatchToolResponse(req, editE2EE(t, frame, "unbound_fields", `["tool","x_0g_trace"]`)), `"tool"`)
}

// The up-front validators refuse the same two sets for the tool profile, so a
// caller checking its configuration at startup learns it before any request.
func TestToolFieldSetValidators(t *testing.T) {
	wantRefusal(t, "sealed-set validator", wire.ValidateSealedFieldsFor(wire.ProfileTool, []string{"input", "tool"}), `"tool"`)
	wantRefusal(t, "unbound-set validator", wire.ValidateUnboundFieldsFor(wire.ProfileTool, []string{"tool"}, []string{"input"}), `"tool"`)
	// The default unbound set every client uses names `model`, which a tool
	// request does not carry: still valid.
	if err := wire.ValidateUnboundFieldsFor(wire.ProfileTool, wire.DefaultUnboundFields(), wire.DefaultSealedFieldsFor(wire.ProfileTool)); err != nil {
		t.Errorf("default unbound set refused: %v", err)
	}
}

// `tool` means nothing to any other profile: it may be sealed, unbound or
// absent there, exactly as before the tool profile named it.
func TestToolFieldRulesStayOnTheToolProfile(t *testing.T) {
	for _, p := range wire.Profiles() {
		if p == wire.ProfileTool {
			continue
		}
		t.Run(string(p), func(t *testing.T) {
			sealed := append(wire.DefaultSealedFieldsFor(p), "tool")
			if err := wire.ValidateSealedFieldsFor(p, sealed); err != nil {
				t.Errorf("sealing `tool`: %v", err)
			}
			if err := wire.ValidateUnboundFieldsFor(p, []string{"model", "tool"}, wire.DefaultSealedFieldsFor(p)); err != nil {
				t.Errorf("unbinding `tool`: %v", err)
			}
		})
	}
}

// withE2EEMember returns a copy of a sealed message whose raw `_e2ee` has one
// more member appended as written: a key that differs from an existing one only
// in case, which a map round trip would not keep apart from the original.
func withE2EEMember(t *testing.T, msg map[string]json.RawMessage, member, value string) map[string]json.RawMessage {
	t.Helper()
	raw := strings.TrimSpace(string(msg["_e2ee"]))
	if !strings.HasSuffix(raw, "}") {
		t.Fatalf("_e2ee is not an object: %s", raw)
	}
	out := make(map[string]json.RawMessage, len(msg))
	for k, v := range msg {
		out[k] = v
	}
	out["_e2ee"] = json.RawMessage(raw[:len(raw)-1] + `,"` + member + `":` + value + `}`)
	return out
}

// An `_e2ee` member spelled in another case is refused on every tool-profile
// path that reads `_e2ee`. Without it the checks would read the variant while
// the AAD reads the original, so a frame could unbind `tool` and `usage` with
// Open and MatchToolResponse both passing.
func TestToolRefusesCaseVariantE2EEMembers(t *testing.T) {
	priv, pub, ephPub := speechKeys(t)
	ephPriv, respPub := ephKeys(t)
	req := mustReq(t, sampleToolReq)
	env, err := wire.SealRequestFor(wire.ProfileTool, pub, req, nil, testProvider, ephPub)
	if err != nil {
		t.Fatal(err)
	}
	frame, err := wire.SealResponseFor(wire.ProfileTool, respPub, mustResp(t, sampleToolResp), nil, "x_0g_trace")
	if err != nil {
		t.Fatal(err)
	}
	for _, variant := range []string{"Unbound_fields", "UNBOUND_FIELDS", "unbound_fieldſ", "ſealed_fields"} {
		t.Run(variant, func(t *testing.T) {
			badFrame := wire.Response(withE2EEMember(t, frame, variant, `["x_0g_trace"]`))
			_, err := wire.OpenResponseFor(wire.ProfileTool, ephPriv, badFrame)
			wantRefusal(t, "response opener", err, "case variant")
			wantRefusal(t, "match (response)", wire.MatchToolResponse(req, badFrame), "case variant")

			badEnv := wire.Request(withE2EEMember(t, env, variant, `[]`))
			_, err = wire.OpenRequestFor(wire.ProfileTool, priv, badEnv)
			wantRefusal(t, "request opener", err, "case variant")
			wantRefusal(t, "match (request)", wire.MatchToolResponse(badEnv, frame), "case variant")
		})
	}
	// The Kelvin sign (U+212A) folds to "k": `kem_id` and `key_id` are
	// request members only.
	for _, variant := range []string{"\u212Aem_id", "\u212Aey_id"} {
		badEnv := wire.Request(withE2EEMember(t, env, variant, `"x"`))
		_, err = wire.OpenRequestFor(wire.ProfileTool, priv, badEnv)
		wantRefusal(t, "request opener "+variant, err, "case variant")
		wantRefusal(t, "check "+variant, wire.CheckToolRequest(badEnv), "case variant")
	}
	// The honest pair still passes.
	if err := wire.MatchToolResponse(env, frame); err != nil {
		t.Errorf("honest pair: %v", err)
	}
}

// An `_e2ee` that repeats a member is refused on every tool-profile path that
// reads it, whatever the values: a decoder that reuses what the first
// occurrence left (`null` for a string, `[null]` for a list) can read another
// value than the AAD does.
func TestToolRefusesRepeatedE2EEMembers(t *testing.T) {
	priv, pub, ephPub := speechKeys(t)
	ephPriv, respPub := ephKeys(t)
	req := mustReq(t, sampleToolReq)
	// Each message declares its unbound list, so that adding one repeats it.
	env, err := wire.SealRequestFor(wire.ProfileTool, pub, req, nil, testProvider, ephPub, "x_0g_trace")
	if err != nil {
		t.Fatal(err)
	}
	frame, err := wire.SealResponseFor(wire.ProfileTool, respPub, mustResp(t, sampleToolResp), nil, "x_0g_trace")
	if err != nil {
		t.Fatal(err)
	}
	const want = "more than once"
	for _, c := range []struct{ member, value string }{
		{"unbound_fields", `[null]`},
		{"unbound_fields", `null`},
		{"unbound_fields", `["x_0g_trace"]`},
		{`unbound_field\u0073`, `[null]`},
		{"sealed_fields", `[null]`},
		{"enc", `null`},
		{"v", `1`},
		// Not in the AAD, so anyone on the path can add it.
		{"ciphertext", `null`},
	} {
		t.Run(c.member+" "+c.value, func(t *testing.T) {
			badFrame := wire.Response(withE2EEMember(t, frame, c.member, c.value))
			_, err := wire.OpenResponseFor(wire.ProfileTool, ephPriv, badFrame)
			wantRefusal(t, "response opener", err, want)
			wantRefusal(t, "match (response)", wire.MatchToolResponse(req, badFrame), want)

			badEnv := wire.Request(withE2EEMember(t, env, c.member, c.value))
			_, err = wire.OpenRequestFor(wire.ProfileTool, priv, badEnv)
			wantRefusal(t, "request opener", err, want)
			wantRefusal(t, "check (request)", wire.CheckToolRequest(badEnv), want)
		})
	}
	// A member this version does not define, once and then twice.
	once := withE2EEMember(t, env, "later", `1`)
	if err := wire.CheckToolRequest(wire.Request(once)); err != nil {
		t.Errorf("one undefined member: %v", err)
	}
	twice := wire.Request(withE2EEMember(t, once, "later", `1`))
	wantRefusal(t, "undefined member twice", wire.CheckToolRequest(twice), want)
	// The honest pair still passes.
	if err := wire.MatchToolResponse(env, frame); err != nil {
		t.Errorf("honest pair: %v", err)
	}
}

// `units` repeated inside `usage` cannot be read two ways: the AAD has no
// canonical form for an object that repeats a name.
func TestToolRefusesRepeatedUnits(t *testing.T) {
	_, respPub := ephKeys(t)
	frame, err := wire.SealResponseFor(wire.ProfileTool, respPub, mustResp(t, sampleToolResp), nil, "x_0g_trace")
	if err != nil {
		t.Fatal(err)
	}
	for _, usage := range []string{`{"units":1,"units":null}`, `{"units":null,"units":1}`, `{"units":9,"units":1}`} {
		frame["usage"] = json.RawMessage(usage)
		if err := wire.MatchToolResponse(mustReq(t, sampleToolReq), frame); err == nil {
			t.Errorf("accepted usage %s", usage)
		}
	}
}

// For a sealed request, MatchToolResponse refuses one that declares `tool`
// unbound, the router-side half of the enclave's rule.
func TestMatchToolResponseRefusesAnUnboundRequestTool(t *testing.T) {
	_, pub, ephPub := speechKeys(t)
	_, respPub := ephKeys(t)
	// Built under chat, which does not refuse it, as a client checking nothing would.
	env, err := wire.SealRequestFor(wire.ProfileChat, pub, mustReq(t, `{"messages":[],"tool":"web-search","input":{}}`), []string{"messages", "input"}, testProvider, ephPub, "tool")
	if err != nil {
		t.Fatal(err)
	}
	frame, err := wire.SealResponseFor(wire.ProfileTool, respPub, mustResp(t, sampleToolResp), nil, "x_0g_trace")
	if err != nil {
		t.Fatal(err)
	}
	wantRefusal(t, "match", wire.MatchToolResponse(env, frame), `"tool"`)
	// The same request with a case-variant member after the real one: a struct
	// decoder would read `[]` and pass, while the AAD still frees `tool`.
	hidden := wire.Request(withE2EEMember(t, env, "Unbound_fields", `[]`))
	if e, err := hidden.E2EE(); err != nil || len(e.UnboundFields) != 0 {
		t.Fatalf("premise: struct decode reads %v, %v; want the variant's empty set", e.UnboundFields, err)
	}
	wantRefusal(t, "match", wire.MatchToolResponse(hidden, frame), "case variant")
	env["_e2ee"] = json.RawMessage(`"not an object"`)
	if err := wire.MatchToolResponse(env, frame); err == nil {
		t.Error("match accepted an unreadable _e2ee")
	}
}

// For a sealed response, MatchToolResponse runs the key-free checks the client's
// Open will run, so a router does not bill a frame the client then refuses.
func TestMatchToolResponseRunsTheKeyFreeFrameChecks(t *testing.T) {
	_, respPub := ephKeys(t)
	req := mustReq(t, sampleToolReq)
	honest, err := wire.SealResponseFor(wire.ProfileTool, respPub, mustResp(t, sampleToolResp), nil, "x_0g_trace")
	if err != nil {
		t.Fatal(err)
	}
	withField := func(f wire.Response, k, v string) wire.Response {
		out := make(wire.Response, len(f))
		for kk, vv := range f {
			out[kk] = vv
		}
		if v == "" {
			delete(out, k)
		} else {
			out[k] = json.RawMessage(v)
		}
		return out
	}
	for name, tc := range map[string]struct {
		frame   wire.Response
		mention string
	}{
		"not final":         {editE2EE(t, honest, "final", `false`), "final"},
		"usage sealed":      {editE2EE(t, honest, "sealed_fields", `["output","usage"]`), "usage"},
		"tool sealed":       {editE2EE(t, honest, "sealed_fields", `["output","tool"]`), `"tool"`},
		"output not sealed": {editE2EE(t, honest, "sealed_fields", `["note"]`), `"output"`},
		"cleartext output":  {withField(honest, "output", `{}`), `"output"`},
		"units missing":     {withField(honest, "usage", `{}`), "usage.units"},
		"units fractional":  {withField(honest, "usage", `{"units":1.5}`), "usage.units"},
		"usage unbound":     {editE2EE(t, honest, "unbound_fields", `["usage","x_0g_trace"]`), `"usage"`},
		"another unbound":   {editE2EE(t, honest, "unbound_fields", `["error","x_0g_trace"]`), `"error"`},
	} {
		t.Run(name, func(t *testing.T) {
			wantRefusal(t, "match", wire.MatchToolResponse(req, tc.frame), tc.mention)
		})
	}
}

// A request of another profile that carries a `tool` field — cleartext, unbound
// or sealed — seals and opens as it did before the tool profile named the field.
func TestOtherProfilesRoundTripATool(t *testing.T) {
	priv, pub, ephPub := speechKeys(t)
	body := `{"messages":[{"role":"user","content":"hi"}],"tool":"x"}`
	for name, tc := range map[string]struct{ sealed, unbound []string }{
		"cleartext": {[]string{"messages"}, nil},
		"unbound":   {[]string{"messages"}, []string{"model", "tool"}},
		"sealed":    {[]string{"messages", "tool"}, nil},
		"absent":    {[]string{"messages"}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			b := body
			if name == "absent" {
				b = `{"messages":[{"role":"user","content":"hi"}]}`
			}
			req := mustReq(t, b)
			env, err := wire.SealRequestFor(wire.ProfileChat, pub, req, tc.sealed, testProvider, ephPub, tc.unbound...)
			if err != nil {
				t.Fatalf("seal: %v", err)
			}
			got, err := wire.OpenRequestFor(wire.ProfileChat, priv, env)
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			if string(got["tool"]) != string(req["tool"]) {
				t.Errorf("tool = %s after open, want %s", got["tool"], req["tool"])
			}
		})
	}
}

// On a sealed response, MatchToolResponse refuses what the client's opener
// refuses before decrypting, so a router does not bill a frame the client then
// cannot open; and the opener does refuse each of these.
func TestMatchToolResponseAgreesWithTheOpenerOnE2EEMembers(t *testing.T) {
	ephPriv, respPub := ephKeys(t)
	req := mustReq(t, sampleToolReq)
	honest, err := wire.SealResponseFor(wire.ProfileTool, respPub, mustResp(t, sampleToolResp), nil, "x_0g_trace")
	if err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]struct{ member, value string }{
		"version":            {"v", `2`},
		"version a string":   {"v", `"1"`},
		"enc missing":        {"enc", `""`},
		"enc not base64url":  {"enc", `"a+b/"`},
		"ciphertext number":  {"ciphertext", `5`},
		"ciphertext padded":  {"ciphertext", `"AAAA=="`},
		"ciphertext bad len": {"ciphertext", `"AAAAA"`},
		"final a string":     {"final", `"yes"`},
	} {
		t.Run(name, func(t *testing.T) {
			frame := editE2EE(t, honest, edit.member, edit.value)
			if _, err := wire.OpenResponseFor(wire.ProfileTool, ephPriv, frame); err == nil {
				t.Fatal("premise: the opener accepted it")
			}
			if err := wire.MatchToolResponse(req, frame); err == nil {
				t.Error("MatchToolResponse accepted a frame the opener refuses")
			}
		})
	}
	if err := wire.MatchToolResponse(req, honest); err != nil {
		t.Errorf("honest frame: %v", err)
	}
}

// A name the tool profile defines may not appear a second time in another case,
// top-level or as the billed `units` key: the checks read the exact name, and a
// router decoding into a Go struct could read the other one.
func TestToolRefusesCaseVariantFieldNames(t *testing.T) {
	priv, pub, ephPub := speechKeys(t)
	ephPriv, respPub := ephKeys(t)
	req := mustReq(t, sampleToolReq)

	for name, edit := range map[string]struct{ field, value, mention string }{
		"Tool":        {"Tool", `"web-fetch"`, `"Tool"`},
		"TOOL":        {"TOOL", `"web-fetch"`, `"TOOL"`},
		"Usage":       {"Usage", `{"units":7}`, `"Usage"`},
		"units twice": {"usage", `{"units":1,"Units":-7}`, `"Units"`},
		"Output":      {"Output", `{}`, `"Output"`},
		// Variants only Unicode folding finds: U+017F (long s) folds to "s",
		// as Go's JSON decoder folds field names. No top-level name the profile
		// defines holds a "k"; the Kelvin sign is tested on `_e2ee` members.
		"uſage":       {"uſage", `{"units":7}`, `"uſage"`},
		"unitſ twice": {"usage", `{"units":1,"unitſ":-7}`, `"unitſ"`},
	} {
		t.Run("response/"+name, func(t *testing.T) {
			resp := toolResp(t, edit.field, edit.value)
			_, err := wire.SealResponseFor(wire.ProfileTool, respPub, resp, nil, "x_0g_trace")
			wantRefusal(t, "sealer", err, edit.mention)

			frame, err := wire.SealResponseNonConforming(respPub, resp, []string{"output"}, "x_0g_trace")
			if err != nil {
				t.Fatalf("premise: %v", err)
			}
			_, err = wire.OpenResponseFor(wire.ProfileTool, ephPriv, frame)
			wantRefusal(t, "receiver", err, edit.mention)
			wantRefusal(t, "match", wire.MatchToolResponse(req, frame), edit.mention)
		})
	}
	// Sealed, the variant is visible to the opener only after decrypting.
	t.Run("response/sealed Tool", func(t *testing.T) {
		resp := toolResp(t, "Tool", `"web-fetch"`)
		frame, err := wire.SealResponseNonConforming(respPub, resp, []string{"output", "Tool"}, "x_0g_trace")
		if err != nil {
			t.Fatalf("premise: %v", err)
		}
		_, err = wire.OpenResponseFor(wire.ProfileTool, ephPriv, frame)
		wantRefusal(t, "receiver", err, `"Tool"`)
	})

	for name, tc := range map[string]struct {
		body   string
		sealed []string
	}{
		"cleartext Tool": {`{"tool":"web-search","Tool":"web-fetch","input":{}}`, []string{"input"}},
		"sealed Tool":    {`{"tool":"web-search","Tool":"web-fetch","input":{}}`, []string{"input", "Tool"}},
		"Input":          {`{"tool":"web-search","input":{},"Input":{}}`, []string{"input"}},
	} {
		t.Run("request/"+name, func(t *testing.T) {
			_, err := wire.SealRequestFor(wire.ProfileTool, pub, mustReq(t, tc.body), tc.sealed, testProvider, ephPub)
			wantRefusal(t, "sealer", err, "case variant")

			env, err := wire.SealRequestFor(wire.ProfileChat, pub, mustReq(t, `{"messages":[],`+tc.body[1:]), append([]string{"messages"}, tc.sealed...), testProvider, ephPub)
			if err != nil {
				t.Fatalf("premise: %v", err)
			}
			_, err = wire.OpenRequestFor(wire.ProfileTool, priv, env)
			wantRefusal(t, "enclave", err, "case variant")
		})
	}
	wantRefusal(t, "match", wire.MatchToolResponse(mustReq(t, `{"tool":"web-search","Tool":"web-fetch","input":{}}`), mustResp(t, sampleToolResp)), `"Tool"`)
	// And an opened response, which has no `_e2ee` for the frame checks to run on.
	opened := toolResp(t, "Tool", `"web-fetch"`)
	wantRefusal(t, "match (opened response)", wire.MatchToolResponse(req, opened), `"Tool"`)
	wantRefusal(t, "match (opened response)", wire.MatchToolResponse(req, toolResp(t, "usage", `{"units":1,"Units":9}`)), `"Units"`)
	wantRefusal(t, "match (opened response)", wire.MatchToolResponse(req, toolResp(t, "uſage", `{"units":9}`)), `"uſage"`)

	// Names the profile does not define are not touched.
	ok := toolResp(t, "note", `"x"`)
	ok["Note"] = json.RawMessage(`"y"`)
	if _, err := wire.SealResponseFor(wire.ProfileTool, respPub, ok, []string{"output", "note", "Note"}, "x_0g_trace"); err != nil {
		t.Errorf("undefined names refused: %v", err)
	}
}

// The exact-name rules are the tool profile's alone: on every other profile an
// `_e2ee` member or a field spelled in another case is handled as before this
// change. This pins "unchanged", not "safe"; the gap is documented in SPEC §7.8.
func TestExactNamesStayOnTheToolProfile(t *testing.T) {
	priv, pub, ephPub := speechKeys(t)
	ephPriv, respPub := ephKeys(t)

	env, err := wire.SealRequestFor(wire.ProfileChat, pub, mustReq(t, `{"messages":[],"Messages":1}`), []string{"messages"}, testProvider, ephPub)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wire.OpenRequestFor(wire.ProfileChat, priv, env); err != nil {
		t.Errorf("chat request with a case-variant field: %v", err)
	}

	frame, err := wire.SealResponseFor(wire.ProfileChat, respPub, mustResp(t, `{"choices":[],"Choices":1,"usage":{"total_tokens":1,"Total_tokens":2}}`), []string{"choices"})
	if err != nil {
		t.Fatalf("chat seal with case-variant fields: %v", err)
	}
	if _, err := wire.OpenResponseFor(wire.ProfileChat, ephPriv, frame); err != nil {
		t.Errorf("chat open with case-variant fields: %v", err)
	}
	// A case-variant `_e2ee` member on a chat frame reaches the AEAD, as before:
	// the refusal comes from Open, not from a name check.
	_, err = wire.OpenResponseFor(wire.ProfileChat, ephPriv, wire.Response(withE2EEMember(t, frame, "Unbound_fields", `[]`)))
	if err != nil && strings.Contains(err.Error(), "case variant") {
		t.Errorf("chat frame refused by the tool profile's name check: %v", err)
	}
	_, err = wire.OpenRequestFor(wire.ProfileChat, priv, wire.Request(withE2EEMember(t, env, "Unbound_fields", `[]`)))
	if err != nil && strings.Contains(err.Error(), "case variant") {
		t.Errorf("chat request refused by the tool profile's name check: %v", err)
	}
}

// A request whose `_e2ee` is not an object counts as sealed and is refused.
func TestMatchToolResponseRefusesANonObjectE2EE(t *testing.T) {
	for _, v := range []string{`null`, `"x"`, `[]`, `1`} {
		r := mustReq(t, sampleToolReq)
		r["_e2ee"] = json.RawMessage(v)
		err := wire.MatchToolResponse(r, mustResp(t, sampleToolResp))
		if err == nil || !strings.Contains(err.Error(), "must be a JSON object") {
			t.Errorf("_e2ee %s: err = %v, want the object refusal", v, err)
		}
	}
}

// The name checks run before decryption, so an enclave refuses a malformed
// request for its form even when it is sealed to some other key.
func TestToolNameChecksRunBeforeDecrypting(t *testing.T) {
	_, pub, ephPub := speechKeys(t)
	otherPriv, _, _ := speechKeys(t)
	env, err := wire.SealRequestFor(wire.ProfileChat, pub, mustReq(t, `{"messages":[],"tool":"web-search","Tool":"x","input":{}}`), []string{"messages", "input"}, testProvider, ephPub)
	if err != nil {
		t.Fatal(err)
	}
	_, err = wire.OpenRequestFor(wire.ProfileTool, otherPriv, env)
	wantRefusal(t, "enclave with another key", err, "case variant")
}

// The sender refuses to make a tool request or response the other side would
// refuse for its form: one no answer could be sealed to, and one whose
// cleartext is over the size bound.
func TestToolSealersRefuseWhatTheReceiverRefuses(t *testing.T) {
	_, pub, ephPub := speechKeys(t)
	_, respPub := ephKeys(t)
	_, err := wire.SealRequestFor(wire.ProfileTool, pub, mustReq(t, sampleToolReq), nil, testProvider, make([]byte, 32))
	wantRefusal(t, "sealer (low-order client key)", err, "client_eph_pub")

	big := `"` + strings.Repeat("a", 17<<10) + `"`
	req := mustReq(t, sampleToolReq)
	req["note"] = json.RawMessage(big)
	_, err = wire.SealRequestFor(wire.ProfileTool, pub, req, nil, testProvider, ephPub)
	wantRefusal(t, "request sealer", err, "outside its ciphertext")

	_, err = wire.SealResponseFor(wire.ProfileTool, respPub, toolResp(t, "note", big), nil, "x_0g_trace")
	wantRefusal(t, "response sealer", err, "outside its ciphertext")

	// A request's unbound trace counts: no router adds one after sealing.
	traced := mustReq(t, sampleToolReq)
	traced["x_0g_trace"] = json.RawMessage(big)
	_, err = wire.SealRequestFor(wire.ProfileTool, pub, traced, nil, testProvider, ephPub, "x_0g_trace")
	wantRefusal(t, "request sealer (unbound trace)", err, "outside its ciphertext")

	// Chat is not bound by it.
	if _, err := wire.SealRequestFor(wire.ProfileChat, pub, mustReq(t, `{"messages":[],"note":`+big+`}`), nil, testProvider, make([]byte, 32)); err != nil {
		t.Errorf("chat sealer: %v", err)
	}
}

// A `_e2ee` object led by whitespace, as a map built in code can hold, is still
// an object: the checks trim before they look, and accept it as the enclave does.
func TestToolChecksAcceptAWhitespaceLedE2EE(t *testing.T) {
	_, pub, ephPub := speechKeys(t)
	env, err := wire.SealRequestFor(wire.ProfileTool, pub, mustReq(t, sampleToolReq), nil, testProvider, ephPub)
	if err != nil {
		t.Fatal(err)
	}
	env["_e2ee"] = append(json.RawMessage(" \n\t"), env["_e2ee"]...)
	if err := wire.CheckToolRequest(env); err != nil {
		t.Errorf("CheckToolRequest: %v", err)
	}
	_, respPub := ephKeys(t)
	frame, err := wire.SealResponseFor(wire.ProfileTool, respPub, mustResp(t, sampleToolResp), nil, "x_0g_trace")
	if err != nil {
		t.Fatal(err)
	}
	frame["_e2ee"] = append(json.RawMessage(" \n\t"), frame["_e2ee"]...)
	if err := wire.MatchToolResponse(env, frame); err != nil {
		t.Errorf("MatchToolResponse: %v", err)
	}
}

// The exact-name profile's answerability rule stays on it: a chat request
// sealed to a low-order client key still opens.
func TestAnswerabilityStaysOnTheToolProfile(t *testing.T) {
	priv, pub, _ := speechKeys(t)
	env, err := wire.SealRequestFor(wire.ProfileChat, pub, mustReq(t, `{"messages":[]}`), nil, testProvider, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wire.OpenRequestFor(wire.ProfileChat, priv, env); err != nil {
		t.Errorf("chat request with a low-order client key: %v", err)
	}
}

// A frame sealed with the router's trace already in it, declared unbound,
// is sealed, checked and opened alike: the trace does not count.
func TestToolSealerLeavesAnUnboundTraceOut(t *testing.T) {
	ephPriv, respPub := ephKeys(t)
	resp := mustResp(t, sampleToolResp)
	resp["x_0g_trace"] = json.RawMessage(`"` + strings.Repeat("a", 32<<10) + `"`)
	frame, err := wire.SealResponseFor(wire.ProfileTool, respPub, resp, nil, "x_0g_trace")
	if err != nil {
		t.Fatalf("sealer: %v", err)
	}
	if err := wire.MatchToolResponse(mustReq(t, sampleToolReq), frame); err != nil {
		t.Errorf("match: %v", err)
	}
	if _, err := wire.OpenResponseFor(wire.ProfileTool, ephPriv, frame); err != nil {
		t.Errorf("opener: %v", err)
	}
}

// The bound (mode_psk) round trip on the tool profile: every party's check
// passes on what the honest other party made.
func TestToolBoundRoundTrip(t *testing.T) {
	priv, pub, _ := speechKeys(t)
	clientEphPriv, clientEphPub := ephKeys(t)
	req, err := wire.AttachResponseBind(wire.ProfileTool, mustReq(t, sampleToolReq), clientEphPriv)
	if err != nil {
		t.Fatal(err)
	}
	env, err := wire.SealRequestFor(wire.ProfileTool, pub, req, nil, testProvider, clientEphPub)
	if err != nil {
		t.Fatal(err)
	}
	if err := wire.CheckToolRequest(env); err != nil {
		t.Fatalf("check: %v", err)
	}
	opened, err := wire.OpenRequestFor(wire.ProfileTool, priv, env)
	if err != nil {
		t.Fatalf("enclave: %v", err)
	}
	bind, _, err := wire.TakeResponseBind(wire.ProfileTool, opened)
	if err != nil || bind == nil {
		t.Fatalf("bind = %v, err = %v", bind, err)
	}
	frame, err := wire.SealBoundResponseFor(wire.ProfileTool, clientEphPub, bind, mustResp(t, sampleToolResp), nil, "x_0g_trace")
	if err != nil {
		t.Fatal(err)
	}
	frame["x_0g_trace"] = json.RawMessage(`{"router":"r"}`)
	if err := wire.MatchToolResponse(env, frame); err != nil {
		t.Errorf("match: %v", err)
	}
	if _, err := wire.OpenBoundResponseFor(wire.ProfileTool, clientEphPriv, frame); err != nil {
		t.Errorf("client: %v", err)
	}
}

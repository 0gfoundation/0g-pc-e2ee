package wire_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

const sampleToolReq = `{"model":"web-search","input":{"query":"patient 4471 test results"}}`

const sampleToolResp = `{
  "model": "web-search",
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
	if string(env["model"]) != `"web-search"` {
		t.Errorf("model = %s, want it cleartext for routing", env["model"])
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
		"input in cleartext": `{"model":"web-search","input":{"query":"q"},"note":"x","messages":[]}`,
		"input missing":      `{"model":"web-search","note":"x","messages":[]}`,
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
			if string(sealed["model"]) != `"web-search"` || string(sealed["usage"]) != usage {
				t.Errorf("model = %s, usage = %s: both must stay readable", sealed["model"], sealed["usage"])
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
func TestToolResponseRequiresModelAndUnits(t *testing.T) {
	ephPriv, ephPub := ephKeys(t)
	cases := []struct{ name, field, value, mention string }{
		{"model missing", "model", "", `"model"`},
		{"model null", "model", `null`, `"model"`},
		{"model empty", "model", `""`, `"model"`},
		{"model not a string", "model", `7`, `"model"`},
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

// `model` is required on every frame, so a sealer cannot decline the check by
// not marking the frame final.
func TestToolModelIsRequiredOnANonFinalFrame(t *testing.T) {
	ephPriv, ephPub := ephKeys(t)
	rs, err := wire.NewResponseSealerNonConforming(ephPub)
	if err != nil {
		t.Fatal(err)
	}
	frame, err := rs.SealFrame(toolResp(t, "model", ""), []string{"output"}, false)
	if err != nil {
		t.Fatal(err)
	}
	ro, err := wire.NewResponseOpenerFor(wire.ProfileTool, ephPriv, frame)
	if err != nil {
		t.Fatal(err)
	}
	_, err = ro.OpenFrame(frame)
	wantRefusal(t, "receiver", err, `"model"`)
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

func TestToolResponseRefusesSealedModelOrUsage(t *testing.T) {
	ephPriv, ephPub := ephKeys(t)
	honest, err := wire.SealResponseFor(wire.ProfileTool, ephPub, mustResp(t, sampleToolResp), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"model", "usage"} {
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

// Only `x_0g_trace` may be unbound. `model` is the case that matters: every
// other profile frees it, so an enclave reusing its usual set would leave the
// tool's name rewritable with Open and the §8 check both still passing.
func TestToolResponseUnboundFieldsAreLimitedToTheTrace(t *testing.T) {
	ephPriv, ephPub := ephKeys(t)
	honest, err := wire.SealResponseFor(wire.ProfileTool, ephPub, mustResp(t, sampleToolResp), nil, "x_0g_trace")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"model", "usage", "error"} {
		t.Run(f, func(t *testing.T) {
			_, err := wire.SealResponseFor(wire.ProfileTool, ephPub, mustResp(t, sampleToolResp), nil, f, "x_0g_trace")
			wantRefusal(t, "sealer", err, `"`+f+`"`)

			frame := editE2EE(t, honest, "unbound_fields", `["`+f+`","x_0g_trace"]`)
			_, err = wire.OpenResponseFor(wire.ProfileTool, ephPriv, frame)
			wantRefusal(t, "receiver", err, `"`+f+`"`)
		})
	}
	// And a genuinely sealed one, which opens under a profile that allows it.
	frame, err := wire.SealResponseNonConforming(ephPub, mustResp(t, sampleToolResp), []string{"output"}, "model", "x_0g_trace")
	if err != nil {
		t.Fatal(err)
	}
	_, err = wire.OpenResponseFor(wire.ProfileTool, ephPriv, frame)
	wantRefusal(t, "receiver", err, `"model"`)
}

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

// Every surface: the fields its profile seals by default (not yet required)
// are absent from the preview unless they have a signal.
func TestPreviewWithholdsDefaultSealedFieldsOnEverySurface(t *testing.T) {
	extra := map[wire.Profile]map[string]string{
		wire.ProfileAnthropic: {"metadata": `{"user_id":"customer-42"}`, "stop_sequences": `["customer-42"]`},
		wire.ProfileImage:     {"user": `"customer-42"`},
		wire.ProfileEmbedding: {"user": `"customer-42"`},
	}
	for _, ep := range endpoint.All {
		fields, ok := extra[ep.Profile]
		if !ok {
			continue
		}
		t.Run(string(ep.Profile), func(t *testing.T) {
			req := wire.Request{"model": json.RawMessage(`"m"`)}
			switch ep.Profile {
			case wire.ProfileImage:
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
			if ep.Profile == wire.ProfileImage && string(preview["response_format"]) != `"b64_json"` {
				t.Errorf("image's pinned response_format must stay in the preview: %s", preview["response_format"])
			}
			if ep.Profile == wire.ProfileAnthropic && string(preview["stop_sequences"]) != `["_"]` {
				t.Errorf("anthropic's stop_sequences must preview as the signal [\"_\"]: %s", preview["stop_sequences"])
			}
		})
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

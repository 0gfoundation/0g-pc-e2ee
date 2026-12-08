package core

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// `_accept` goes only where a refusal can be acted on: a provider that
// advertised the feature, a bound request, and the chat or anthropic profile.
// The route sets AcceptRefusal for every profile, so the profile gate here is
// what keeps it off the others.
func TestAcceptsRefusalGates(t *testing.T) {
	both := Provider{BindResponse: true, AcceptRefusal: true}
	for _, tc := range []struct {
		name string
		ep   endpoint.Endpoint
		p    Provider
		want bool
	}{
		{"chat", endpoint.Chat, both, true},
		{"anthropic", endpoint.Anthropic, both, true},
		{"embedding", endpoint.Embedding, both, false},
		{"image", endpoint.Image, both, false},
		{"speech", endpoint.Speech, both, false},
		{"decisions", endpoint.Decisions, both, false},
		{"unbound", endpoint.Chat, Provider{AcceptRefusal: true}, false},
		{"not advertised", endpoint.Chat, Provider{BindResponse: true}, false},
	} {
		c := NewWithResolver(fixedResolver{listCandidates{}}, WithEndpoint(tc.ep))
		if got := c.acceptsRefusal(tc.p); got != tc.want {
			t.Errorf("%s: acceptsRefusal = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// The caller sees param only as a parameter name; anything else the enclave
// put there is dropped, not relayed.
func TestRefusalErrorShowsOnlyParameterNames(t *testing.T) {
	for param, want := range map[string]string{
		"stop": "stop", "response_format.json_schema": "response_format.json_schema", "max-tokens_2": "max-tokens_2",
		"call support at evil.example": "", "<b>x</b>": "", "": "",
	} {
		e := refusalError(&wire.Refusal{Code: wire.RefusalRowUnsupportedParameter, Param: param, Request: "x"}, nil)
		var body struct {
			Error struct {
				Message string `json:"message"`
				Param   string `json:"param"`
			} `json:"error"`
		}
		if err := json.Unmarshal([]byte(e.Body), &body); err != nil {
			t.Fatalf("%q: body %q: %v", param, e.Body, err)
		}
		if body.Error.Param != want || (want == "" && param != "" && strings.Contains(body.Error.Message, param)) {
			t.Errorf("%q: param %q message %q, want param %q", param, body.Error.Param, body.Error.Message, want)
		}
	}
}

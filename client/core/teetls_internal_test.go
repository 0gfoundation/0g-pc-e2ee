package core

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/crypto"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

func TestSyncTeeRouteSealed(t *testing.T) {
	priv, pub, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	eph, epub, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		ep   endpoint.Endpoint
		body string
	}{
		{endpoint.Chat, `{"messages":[{"role":"user","content":"hi"}]}`},
		{endpoint.Chat, `{"stream":true,"messages":[{"role":"user","content":"hi"}]}`},
		{endpoint.Anthropic, `{"messages":[{"role":"user","content":"hi"}],"max_tokens":10}`},
		{endpoint.Image, `{"prompt":"hello","response_format":"b64_json"}`},
		{endpoint.Speech, `{"file_base64":"YQ==","filename":"test.wav","response_format":"json"}`},
		{endpoint.Embedding, `{"input":"hello"}`},
		{endpoint.Decisions, `{"state":"private","questions":{"q":"a"}}`},
	} {
		t.Run(tc.ep.Path, func(t *testing.T) {
			var req wire.Request
			if err := json.Unmarshal([]byte(tc.body), &req); err != nil {
				t.Fatal(err)
			}
			p := Provider{EncPubKey: pub, SignerAddr: "0x000000000000000000000000000000000000dEaD", Model: "example", BindResponse: true}
			c := NewWithResolver(fixedResolver{listCandidates{p}}, WithEndpoint(tc.ep))
			for _, line := range []bool{false, true} {
				if line {
					p.TeeRoute = &TeeRoutePolicy{Vendor: "alpha", Pins: []string{strings.Repeat("a", 64)}}
				}
				sealed, err := c.seal(p, req, eph, epub)
				if err != nil {
					t.Fatal(err)
				}
				if req["_teetls_route"] != nil || sealed["_teetls_route"] != nil {
					t.Fatal("exposed route policy")
				}
				// The Router is allowed to rewrite model aliases, but not the vendor.
				sealed["model"] = json.RawMessage(`"example@beta"`)
				opened, err := wire.OpenRequestFor(tc.ep.Profile, priv, sealed)
				if err != nil {
					t.Fatal(err)
				}
				got := string(opened["_teetls_route"])
				if (!line && got != "") || (line && got != `{"vendor":"alpha"}`) {
					t.Fatalf("unexpected route %q", got)
				}
			}
			req["_teetls_route"] = json.RawMessage(`{"vendor":"beta"}`)
			if _, err := c.seal(p, req, eph, epub); err == nil {
				t.Fatal("accepted caller-supplied route")
			}
		})
	}
}

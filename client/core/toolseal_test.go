package core_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/crypto"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// A tool request is sealed with no `model` and nothing unbound (contract v2
// §3.2, Kai 2026-12-22): any cleartext field the router adds in transit, a
// `model` included, or a changed `tool`, makes the broker's Open fail, so it
// can never reach the tool.
func TestToolRequestBindsEveryCleartextField(t *testing.T) {
	encPriv, encPub, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	var sent []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusTeapot)
	}))
	defer srv.Close()
	for _, ep := range endpoint.Tools {
		t.Run(ep.Tool, func(t *testing.T) {
			c := core.New(core.Provider{URL: srv.URL + ep.UpstreamPath, EncPubKey: encPub,
				SignerAddr: "0x0000000000000000000000000000000000000001", Model: ep.Tool}, core.WithEndpoint(ep))
			name, _ := json.Marshal(ep.Tool)
			_, _ = c.Complete(context.Background(), wire.Request{"tool": name, "input": json.RawMessage(`{"query":"q"}`)})
			var env wire.Request
			if err := json.Unmarshal(sent, &env); err != nil {
				t.Fatalf("sent %s", sent)
			}
			if _, ok := env["model"]; ok {
				t.Errorf("the sealed request carries a model: %s", sent)
			}
			if strings.Contains(string(env["_e2ee"]), "unbound_fields\":[\"") {
				t.Errorf("a field is unbound: %s", env["_e2ee"])
			}
			opened, err := wire.OpenRequestFor(wire.ProfileTool, encPriv, env)
			if err != nil || string(opened["tool"]) != string(name) {
				t.Fatalf("as sent: %v", err)
			}
			for _, tc := range []struct{ field, value string }{
				{"model", `"web-fetch"`},
				{"model", `"a-canonical-id"`},
				{"provider", `{"order":["x"]}`},
				{"x_extra", `1`},
				{"tool", `"another-tool"`},
			} {
				tampered := wire.Request{}
				for k, v := range env {
					tampered[k] = v
				}
				tampered[tc.field] = json.RawMessage(tc.value)
				if _, err := wire.OpenRequestFor(wire.ProfileTool, encPriv, tampered); err == nil {
					t.Errorf("Open accepted %s=%s added in transit", tc.field, tc.value)
				}
			}
		})
	}
}

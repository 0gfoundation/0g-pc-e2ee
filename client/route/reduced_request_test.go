package route

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// The gateway's routing preview and an enclave's reduced request (SPEC §7.8)
// must be the same request: a refusal decided on anything the preview did not
// show tells the router what it withheld. So for every known-answer vector the
// preview this gateway sends — less the routing metadata it adds — equals
// wire.ReducedRequest over the profile's default sealed set. (A sender that
// leaves a default field in the clear previews its signal while the enclave
// sees the value; the router sees that value on the attempt itself.)
func TestPreviewIsTheReducedRequest(t *testing.T) {
	b, err := os.ReadFile("../../protocol/wire/testdata/row-refusal-reduced-request.json")
	if err != nil {
		t.Fatal(err)
	}
	var vs []struct {
		Name    string       `json:"name"`
		Profile wire.Profile `json:"profile"`
		Request wire.Request `json:"request"`
	}
	if err := json.Unmarshal(b, &vs); err != nil {
		t.Fatal(err)
	}
	for _, v := range vs {
		var ep endpoint.Endpoint
		for _, e := range endpoint.All {
			if e.Profile == v.Profile {
				ep = e
				break
			}
		}
		if ep.Profile == "" {
			t.Fatalf("%s: no surface for profile %q", v.Name, v.Profile)
		}
		t.Run(v.Name, func(t *testing.T) {
			preview := PreviewPayload(ep, v.Request)
			delete(preview, "service_type")
			delete(preview, "api_format")
			want := wire.ReducedRequest(v.Profile, v.Request, wire.DefaultSealedFieldsFor(v.Profile))
			if len(preview) != len(want) {
				t.Errorf("preview has %d fields, the reduced request %d", len(preview), len(want))
			}
			for k, w := range want {
				if !bytes.Equal(preview[k], w) {
					t.Errorf("%q: preview %s, reduced request %s", k, preview[k], w)
				}
			}
		})
	}
}

package proof

import (
	"encoding/json"
	"testing"
)

// Golden vectors for the TOOL profile (SPEC §7.8). The §8 math is the same for
// every profile; what these pin is what it covers here: the response's
// `unbound_fields` is ["x_0g_trace"] alone, so the response's `tool` is inside
// the signature, and the request's `tool` is bound, so it is too. The request
// declares ["model"] unbound (the general default set); the tool profile
// carries no `model`, so that frees nothing. A sender following SPEC §7.8
// declares an empty set instead, which changes reqH but not what is bound: the
// second vector has that `_e2ee` shape.
//
// Fixtures are hand-crafted sealed envelopes; no HPKE and no keys. Regenerate
// only alongside a §9 scheme bump.
const (
	katToolReqEnv  = `{"tool":"web-search","_e2ee":{"v":1,"kem_id":"0x0020","key_id":"AAAAAAAAAAA","signer_addr":"0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","client_eph_pub":"Y2xpZW50ZXBo","enc":"ZW5jYXBz","sealed_fields":["input"],"unbound_fields":["model"],"ciphertext":"AAECAwQF"}}`
	katToolRespEnv = `{"tool":"web-search","usage":{"units":1},"_e2ee":{"v":1,"enc":"cmVzcGVuYw","sealed_fields":["output"],"unbound_fields":["x_0g_trace"],"final":true,"ciphertext":"BgcICQoL"}}`

	// The same request with the empty unbound set a gateway declares (SPEC
	// §7.8). Like the first, it fixes the signed text only: its client key and
	// ciphertext are placeholders no enclave would accept.
	katToolReqEnvNoUnbound = `{"tool":"web-search","_e2ee":{"v":1,"kem_id":"0x0020","key_id":"AAAAAAAAAAA","signer_addr":"0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","client_eph_pub":"Y2xpZW50ZXBo","enc":"ZW5jYXBz","sealed_fields":["input"],"ciphertext":"AAECAwQF"}}`
	katToolSignedNoUnbound = "zg-sig-v1/e2ee-ct:8ffe99a1c4409e6f7a2d8bc7c6c901c3d542e53880acf1b19600a17809e1bff0:2acd24fde6e849fdb231b4ee8cefb74246f9d571a1db591a603d255b7be39499"

	katToolSigned = "zg-sig-v1/e2ee-ct:2dfde3ef94454b8136ff8563e4909778837f4543b41ed8eefa751b3d9342615f:2acd24fde6e849fdb231b4ee8cefb74246f9d571a1db591a603d255b7be39499"
)

func TestKAT_ToolSignedTextNoUnbound(t *testing.T) {
	got, err := SignedTextE2EE(katEnv(t, katToolReqEnvNoUnbound), katEnv(t, katToolRespEnv))
	if err != nil {
		t.Fatal(err)
	}
	if got != katToolSignedNoUnbound {
		t.Fatalf("tool signed-text drift:\n got  %s\n want %s", got, katToolSignedNoUnbound)
	}
}

func TestKAT_ToolSignedText(t *testing.T) {
	got, err := SignedTextE2EE(katEnv(t, katToolReqEnv), katEnv(t, katToolRespEnv))
	if err != nil {
		t.Fatal(err)
	}
	if got != katToolSigned {
		t.Fatalf("tool signed-text drift:\n got  %s\n want %s", got, katToolSigned)
	}
}

// What the signature does and does not cover, checked the way a router checks
// it: from the two envelopes, without decrypting.
func TestToolSignatureCoversToolAndUnits(t *testing.T) {
	sig := fakeSig(katToolSigned)
	// Recovery is not under test: it always yields the expected signer.
	recoverSigner := stubRecover(testSigner)

	for _, tc := range []struct {
		name, field, value string
		ok                 bool
	}{
		{"untouched", "", "", true},
		{"trace added", "x_0g_trace", `{"request_id":"r1","billing":{"currency":"usd","total_cost":"20000"}}`, true},
		{"tool changed", "tool", `"web-fetch"`, false},
		{"tool removed", "tool", "", false},
		{"units raised", "usage", `{"units":2}`, false},
		{"units zeroed", "usage", `{"units":0}`, false},
		{"another field added", "note", `"x"`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := katEnv(t, katToolRespEnv)
			switch {
			case tc.field == "":
			case tc.value == "":
				delete(resp, tc.field)
			default:
				resp[tc.field] = json.RawMessage(tc.value)
			}
			err := sig.VerifyE2EE(katEnv(t, katToolReqEnv), resp, testSigner, recoverSigner)
			if (err == nil) != tc.ok {
				t.Errorf("verify err = %v, want ok = %v", err, tc.ok)
			}
		})
	}

	// The request's `tool` is bound, so a router that redirects the request to
	// another tool breaks the signature as well as the enclave's Open.
	req := katEnv(t, katToolReqEnv)
	req["tool"] = json.RawMessage(`"web-fetch"`)
	if err := sig.VerifyE2EE(req, katEnv(t, katToolRespEnv), testSigner, recoverSigner); err == nil {
		t.Error("the request's tool is bound and must affect the signature")
	}
}

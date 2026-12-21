package proof

import (
	"encoding/json"
	"testing"
)

// Golden vectors for the TOOL profile (SPEC §7.8). The §8 math is the same for
// every profile; what these pin is what it covers here: the response's
// `unbound_fields` is ["x_0g_trace"] alone, so `model` is inside the signature.
// A broker that reused the set it declares elsewhere (["model","x_0g_trace"])
// would sign a different text.
//
// Fixtures are hand-crafted sealed envelopes; no HPKE and no keys. Regenerate
// only alongside a §9 scheme bump.
const (
	katToolReqEnv  = `{"model":"web-search","_e2ee":{"v":1,"kem_id":"0x0020","key_id":"AAAAAAAAAAA","signer_addr":"0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","client_eph_pub":"Y2xpZW50ZXBo","enc":"ZW5jYXBz","sealed_fields":["input"],"unbound_fields":["model"],"ciphertext":"AAECAwQF"}}`
	katToolRespEnv = `{"model":"web-search","usage":{"units":1},"_e2ee":{"v":1,"enc":"cmVzcGVuYw","sealed_fields":["output"],"unbound_fields":["x_0g_trace"],"final":true,"ciphertext":"BgcICQoL"}}`

	katToolSigned = "zg-sig-v1/e2ee-ct:52c6c24ea8f33dc3329ab0c28beab4c6a60fddf24b44e5e523442e07baf1be4f:e283a404064f076d7497b8d7a81a78d4c66ca927524575ceab680f18350bebe1"
)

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
func TestToolSignatureCoversModelAndUnits(t *testing.T) {
	sig := fakeSig(katToolSigned)
	// Recovery is not under test: it always yields the expected signer.
	recoverSigner := stubRecover(testSigner)

	for _, tc := range []struct {
		name, field, value string
		ok                 bool
	}{
		{"untouched", "", "", true},
		{"trace added", "x_0g_trace", `{"request_id":"r1","billing":{"currency":"usd","total_cost":"20000"}}`, true},
		{"model changed", "model", `"web-fetch"`, false},
		{"model removed", "model", "", false},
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

	// The request's `model` is unbound, so rewriting it does not show here. This
	// is why the receiver must compare the RESPONSE's `model` with its request.
	req := katEnv(t, katToolReqEnv)
	req["model"] = json.RawMessage(`"web-fetch"`)
	if err := sig.VerifyE2EE(req, katEnv(t, katToolRespEnv), testSigner, recoverSigner); err != nil {
		t.Errorf("the request's model is unbound and must not affect the signature: %v", err)
	}
}

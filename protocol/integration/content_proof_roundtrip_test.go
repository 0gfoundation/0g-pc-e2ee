package integration

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/protocol/crypto"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/proof"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// A content-signed exchange over the full sealed path (SPEC §8.3): the hashes
// the broker computes inside the enclave equal the ones a person computes from
// what they sent and received, with the gateway and the router making every change
// they are allowed to on the way.
func TestContentProofRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		name    string
		profile wire.Profile
		request string
		frames  []string // as the broker sends them, before sealing
	}{
		{
			"openai", wire.ProfileChat,
			`{"model":"0g/auto","verify_tee":true,"temperature":0.70,"messages":[{"role":"user","content":"hi"}]}`,
			[]string{`{"id":"c1","model":"engine","created":1,"choices":[{"index":0,"message":{"role":"assistant","content":"yo"}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`},
		},
		{
			"openai stream", wire.ProfileChat,
			`{"model":"0g/auto","stream":true,"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"f"}}]}`,
			[]string{
				`{"id":"c1","model":"engine","choices":[{"index":0,"delta":{"content":"yo"}}]}`,
				`{"id":"c1","model":"engine","choices":[],"usage":{"prompt_tokens":1,"completion_tokens":1}}`,
			},
		},
		{
			"anthropic stream", wire.ProfileAnthropic,
			`{"model":"0g/auto","max_tokens":9,"stream":true,"system":"s","messages":[{"role":"user","content":"hi"}]}`,
			[]string{
				`{"type":"message_start","message":{"id":"m1","type":"message","role":"assistant","model":"engine","content":[],"usage":{"input_tokens":1,"output_tokens":0}}}`,
				`{"type":"ping"}`,
				`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
				`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"yo"}}`,
				`{"type":"content_block_stop","index":0}`,
				`{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":1}}`,
				`{"type":"message_stop"}`,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fatal := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			encPriv, encPub, err := crypto.GenerateRecipientKey()
			fatal(err)
			ephPriv, ephPub, err := crypto.GenerateRecipientKey()
			fatal(err)
			salt, err := wire.NewContentSalt()
			fatal(err)

			// The gateway: its rewrites, then the salt and the response binding.
			sent, err := proof.ParseContentRequest([]byte(tc.request))
			fatal(err)
			out := wire.Request{}
			for k, v := range sent {
				out[k] = v
			}
			out["model"] = json.RawMessage(`"canonical"`)
			delete(out, "verify_tee")
			if tc.profile == wire.ProfileChat && out["stream"] != nil {
				out["stream_options"] = json.RawMessage(`{"include_usage":true}`)
			}
			out, err = wire.AttachResponseBind(tc.profile, out, ephPriv)
			fatal(err)
			out, err = wire.AttachContentProof(tc.profile, out, salt)
			fatal(err)
			env, err := wire.SealRequestFor(tc.profile, encPub, out, nil, brokerSigner, ephPub, "model")
			fatal(err)

			// The router renames the model and re-serializes.
			env["model"] = json.RawMessage(`"provider-name"`)
			raw, err := json.Marshal(env)
			fatal(err)
			env = nil
			fatal(json.Unmarshal(raw, &env))

			// The broker.
			opened, err := wire.OpenRequestFor(tc.profile, encPriv, env)
			fatal(err)
			bind, opened, err := wire.TakeResponseBind(tc.profile, opened)
			fatal(err)
			gotSalt, opened, err := wire.TakeContentProof(tc.profile, opened)
			fatal(err)
			reqH, err := proof.ContentRequestHash(gotSalt, opened)
			fatal(err)
			hasher, err := proof.NewContentResponseHasher(gotSalt)
			fatal(err)
			sealer, err := wire.NewBoundResponseSealerFor(tc.profile, ephPub, bind, "model", "x_0g_trace")
			fatal(err)
			var opener *wire.ResponseOpener
			var got []map[string]json.RawMessage
			for i, body := range tc.frames {
				var frame wire.Response
				fatal(json.Unmarshal([]byte(body), &frame))
				fatal(hasher.Add(frame))
				sealed, err := sealer.SealFrame(frame, nil, i == len(tc.frames)-1)
				fatal(err)

				// The router: the two fields it may change.
				if _, ok := sealed["model"]; ok {
					sealed["model"] = json.RawMessage(`"0g/auto"`)
				}
				sealed["x_0g_trace"] = json.RawMessage(`{"request_id":"r1"}`)

				// The gateway opens, and the person receives.
				if opener == nil {
					opener, err = wire.NewBoundResponseOpenerFor(tc.profile, ephPriv, sealed)
					fatal(err)
				}
				plain, err := opener.OpenFrame(sealed)
				fatal(err)
				got = append(got, plain)
			}
			respH, err := hasher.Sum()
			fatal(err)

			signed := proof.ContentProof{Text: proof.SignedTextContent(reqH, respH), Signature: "0x" + strings.Repeat("11", 65)}
			recover := func(string, []byte) (string, error) { return brokerSigner, nil }
			if err := signed.Verify(salt, sent, got, brokerSigner, recover); err != nil {
				t.Errorf("what the person holds does not verify: %v", err)
			}
		})
	}
}

package core

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/crypto"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// verifyTEEBodies is one request per row of endpoint.All, by path. Each carries
// a nested "verify_tee", which is the caller's data and must survive.
var verifyTEEBodies = map[string]string{
	endpoint.Chat.Path:       `{"model":"m","messages":[{"role":"user","content":"x","verify_tee":true}],"temperature":0.5,"extra":{"verify_tee":true}}`,
	endpoint.Anthropic.Path:  `{"model":"m","max_tokens":9,"messages":[{"role":"user","content":"x"}],"extra":{"verify_tee":true}}`,
	endpoint.Decisions.Path:  `{"model":"m","state":{"verify_tee":true},"questions":[{"id":"q"}],"extra":{"verify_tee":true}}`,
	endpoint.Embedding.Path:  `{"model":"m","input":"x","extra":{"verify_tee":true}}`,
	endpoint.Image.Path:      `{"model":"m","prompt":"x","n":1,"response_format":"b64_json","extra":{"verify_tee":true}}`,
	endpoint.AsyncImage.Path: `{"model":"m","prompt":"x","n":1,"response_format":"b64_json","extra":{"verify_tee":true}}`,
	endpoint.Speech.Path:     `{"model":"m","file_base64":"eA==","filename":"a.mp3","response_format":"json","extra":{"verify_tee":true}}`,
}

// A top-level verify_tee never leaves in a sealed request, on any surface and
// on every candidate of a fallback walk; what the enclave opens is otherwise
// the request as sent without the field.
func TestSealedRequestDropsVerifyTEE(t *testing.T) {
	for _, ep := range endpoint.All {
		t.Run(ep.Path, func(t *testing.T) {
			body, ok := verifyTEEBodies[ep.Path]
			if !ok {
				t.Fatalf("no request for %s: add one to verifyTEEBodies", ep.Path)
			}
			encPriv, encPub, err := crypto.GenerateRecipientKey()
			if err != nil {
				t.Fatal(err)
			}
			var sent [][]byte
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				sent = append(sent, b)
				w.WriteHeader(http.StatusServiceUnavailable) // on to the next candidate
			}))
			defer srv.Close()
			provider := Provider{URL: srv.URL, EncPubKey: encPub, Model: "m",
				SignerAddr: "0x0000000000000000000000000000000000000001"}
			c := NewWithResolver(fixedResolver{listCandidates{provider, provider}}, WithEndpoint(ep))

			sends := map[string]func(wire.Request) error{}
			if ep.Async {
				sends["async"] = func(r wire.Request) error { _, _, err := c.SubmitAsync(context.Background(), r); return err }
			} else {
				sends["buffered"] = func(r wire.Request) error { _, err := c.Complete(context.Background(), r); return err }
			}
			if ep.Streams {
				sends["stream"] = func(r wire.Request) error {
					return c.CompleteStream(context.Background(), r, func(wire.Response) error { return nil })
				}
			}

			// opened sends req and returns what the enclave opens on each candidate,
			// after checking the cleartext part.
			opened := func(send func(wire.Request) error, req wire.Request) []wire.Request {
				t.Helper()
				sent = nil
				err := send(req)
				if err == nil || len(sent) != 2 {
					t.Fatalf("sent %d requests (err %v), want 2", len(sent), err)
				}
				var out []wire.Request
				for _, b := range sent {
					var env wire.Request
					if err := json.Unmarshal(b, &env); err != nil {
						t.Fatal(err)
					}
					if _, ok := env["verify_tee"]; ok {
						t.Errorf("verify_tee is in the envelope: %s", b)
					}
					o, err := wire.OpenRequestFor(ep.Profile, encPriv, env)
					if err != nil {
						t.Fatalf("open: %v", err)
					}
					out = append(out, o)
				}
				return out
			}

			var without, with wire.Request
			if err := json.Unmarshal([]byte(body), &without); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal([]byte(body), &with); err != nil {
				t.Fatal(err)
			}
			with["verify_tee"] = json.RawMessage(`true`)

			for how, send := range sends {
				for name, req := range map[string]wire.Request{"without": without, "with": with} {
					for _, got := range opened(send, req) {
						// The async response binding is added by the client, per attempt.
						if ep.Async {
							delete(got, "_bind")
						}
						if len(got) != len(without) {
							t.Errorf("%s, %s: enclave opened %v, want the fields of %s", how, name, got, body)
						}
						for k, v := range without {
							if string(got[k]) != string(v) {
								t.Errorf("%s, %s: %s = %s, want %s", how, name, k, got[k], v)
							}
						}
					}
				}
			}
			// The caller's request is untouched: it may still go out in the clear,
			// where the router needs the field.
			if string(with["verify_tee"]) != "true" {
				t.Error("the caller's request lost verify_tee")
			}
		})
	}
}

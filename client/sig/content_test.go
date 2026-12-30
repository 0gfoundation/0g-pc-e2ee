package sig

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/protocol/proof"
)

// The shared content-signature vectors (protocol/testdata/content-signature)
// with the real recovery: their signatures come from another implementation, so
// this is what shows a broker's signature verifies here (SPEC §10).
func TestContentVectors(t *testing.T) {
	raw, err := os.ReadFile("../../protocol/testdata/content-signature/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		ProofID       string `json:"proof_id"`
		SignerAddress string `json:"signer_address"`
		Cases         []struct {
			Name      string `json:"name"`
			Request   string `json:"request"`
			Response  string `json:"response"`
			Text      string `json:"text"`
			Signature string `json:"signature"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Cases) == 0 {
		t.Fatal("no cases")
	}
	id, err := proof.ParseContentProofID(v.ProofID)
	if err != nil {
		t.Fatal(err)
	}
	for i, tc := range v.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			req, err := proof.ParseContentRequest([]byte(tc.Request))
			if err != nil {
				t.Fatal(err)
			}
			resp, err := proof.ParseContentResponse([]byte(tc.Response))
			if err != nil {
				t.Fatal(err)
			}
			signed := proof.ContentProof{Text: tc.Text, Signature: tc.Signature}
			if err := signed.Verify(id.Salt, req, resp, v.SignerAddress, Recover); err != nil {
				t.Errorf("did not verify: %v", err)
			}
			if err := signed.Verify(id.Salt, req, resp, "0x"+strings.Repeat("1", 40), Recover); !errors.Is(err, proof.ErrSigner) {
				t.Errorf("another signer: err = %v, want ErrSigner", err)
			}
			// The signature covers the text it came with and no other.
			forged := proof.ContentProof{Text: v.Cases[(i+1)%len(v.Cases)].Text, Signature: tc.Signature}
			if err := forged.Verify(id.Salt, req, resp, v.SignerAddress, Recover); !errors.Is(err, proof.ErrSigner) {
				t.Errorf("a signature moved to another text: err = %v, want ErrSigner", err)
			}
		})
	}
}

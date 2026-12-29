package wire

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/protocol/crypto"
)

func proofKeys(t *testing.T) (priv crypto.PrivateKey, pub, ephPub crypto.PublicKey) {
	t.Helper()
	priv, pub, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	_, ephPub, err = crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	return priv, pub, ephPub
}

func chatRequest() Request {
	return Request{
		"model":    json.RawMessage(`"m"`),
		"messages": json.RawMessage(`[{"role":"user","content":"hi"}]`),
	}
}

func TestContentProofRoundTrip(t *testing.T) {
	priv, pub, ephPub := proofKeys(t)
	for _, profile := range []Profile{ProfileChat, ProfileAnthropic} {
		t.Run(string(profile), func(t *testing.T) {
			salt, err := NewContentSalt()
			if err != nil {
				t.Fatal(err)
			}
			sent := chatRequest()
			req, err := AttachContentProof(profile, sent, salt)
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := sent[fieldProof]; ok {
				t.Error("the caller's request was changed")
			}
			env, err := SealRequestFor(profile, pub, req, nil, guardSignerAddr, ephPub)
			if err != nil {
				t.Fatal(err)
			}
			e2ee, err := env.E2EE()
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Contains(e2ee.SealedFields, fieldProof) {
				t.Errorf("sealed_fields = %v, want %s in it", e2ee.SealedFields, fieldProof)
			}
			if raw, _ := json.Marshal(env); strings.Contains(string(raw), salt) {
				t.Error("the salt is readable in the envelope")
			}
			opened, err := OpenRequestFor(profile, priv, env)
			if err != nil {
				t.Fatal(err)
			}
			got, forward, err := TakeContentProof(profile, opened)
			if err != nil {
				t.Fatal(err)
			}
			if got != salt {
				t.Errorf("salt %q, want %q", got, salt)
			}
			if _, ok := forward[fieldProof]; ok || len(forward) != len(sent) {
				t.Errorf("forwarded request %v, want what was sent", forward)
			}
		})
	}
}

func TestContentProofNotAskedFor(t *testing.T) {
	req := chatRequest()
	salt, forward, err := TakeContentProof(ProfileChat, req)
	if err != nil || salt != "" || len(forward) != len(req) {
		t.Errorf("salt %q, forward %v, err %v", salt, forward, err)
	}
	// The profile does not matter when nothing was asked.
	if _, _, err := TakeContentProof(ProfileImage, req); err != nil {
		t.Error(err)
	}
}

// A salt in the clear lets the router test guesses, so both ends refuse it, on
// every profile.
func TestContentSaltInTheClearIsRefused(t *testing.T) {
	priv, pub, ephPub := proofKeys(t)
	salt, _ := NewContentSalt()
	raw, _ := json.Marshal(salt)

	req := chatRequest()
	req[fieldProof] = raw
	if _, err := SealRequestFor(ProfileChat, pub, req, []string{"messages"}, guardSignerAddr, ephPub); err == nil {
		t.Error("sealed a request with its salt in the clear")
	}

	// A router can add the field: unbound or not, the enclave refuses it.
	env, err := SealRequestFor(ProfileChat, pub, chatRequest(), nil, guardSignerAddr, ephPub, "model", fieldProof)
	if err != nil {
		t.Fatal(err)
	}
	env[fieldProof] = raw
	if _, err := OpenRequestFor(ProfileChat, priv, env); err == nil || !strings.Contains(err.Error(), fieldProof) {
		t.Errorf("err = %v, want a refusal naming %s", err, fieldProof)
	}
	for _, p := range Profiles() {
		if err := validatePayloadSealedFor(p, nil, Request{fieldProof: raw}); err == nil {
			t.Errorf("%s: accepted a salt in the clear", p)
		}
	}
}

// An enclave that ignored the field would answer without the proof asked for,
// so a profile without content proofs refuses it even sealed.
func TestContentProofOnOtherProfilesIsRefused(t *testing.T) {
	salt, _ := NewContentSalt()
	raw, _ := json.Marshal(salt)
	for _, p := range append(Profiles(), "unknown") {
		want := p == ProfileChat || p == ProfileAnthropic
		if got := ContentProofApplies(p); got != want {
			t.Errorf("ContentProofApplies(%s) = %v, want %v", p, got, want)
		}
		if want {
			continue
		}
		if _, err := AttachContentProof(p, Request{}, salt); err == nil {
			t.Errorf("%s: attached", p)
		}
		if _, _, err := TakeContentProof(p, Request{fieldProof: raw}); err == nil {
			t.Errorf("%s: taken", p)
		}
		// Both ends run this check on the sealed set.
		if err := validatePayloadSealedFor(p, []string{fieldProof}, Request{}); err == nil {
			t.Errorf("%s: accepted sealed", p)
		}
	}
}

func TestContentSaltFormat(t *testing.T) {
	a, err := NewContentSalt()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := NewContentSalt()
	if a == b {
		t.Error("two salts are equal")
	}
	if err := ValidateContentSalt(a); err != nil {
		t.Error(err)
	}
	withSalt := chatRequest()
	withSalt[fieldProof] = json.RawMessage(`"` + a + `"`)
	if _, err := AttachContentProof(ProfileChat, withSalt, a); err == nil {
		t.Error("attached over a caller's own _proof")
	}
	if _, err := AttachContentProof(ProfileChat, chatRequest(), a[1:]); err == nil {
		t.Error("attached a short salt")
	}
	for _, raw := range []string{`null`, `""`, `1`, `{}`, `["` + a + `"]`, `"` + strings.ToUpper(a) + `x"`, `"` + a[:63] + `é"`, `"` + a[:63] + `"`} {
		if salt, _, err := TakeContentProof(ProfileChat, Request{fieldProof: json.RawMessage(raw)}); err == nil {
			t.Errorf("%s taken as salt %q", raw, salt)
		}
	}
}

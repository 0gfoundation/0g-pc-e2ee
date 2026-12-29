package wire

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

// Content proof request (SPEC §8.3).
//
// The §8.1 signature covers ciphertext, so only the party that sealed the
// request can check it. A sender that wants a signature an outside party can
// check against the plaintext seals a random salt into the request as `_proof`.
// The enclave then signs the content as well, over hashes keyed with that salt
// (proof.SchemeContent).
//
// The salt travels sealed because the signature endpoint needs no login and the
// router knows every chatKey: with a salt it could read, the router could test
// guesses of the content against the hashes.

const (
	// FeatureContentProof is the entry an enclave implementing §8.3 lists in the
	// `e2ee_features` array of its /v1/quote reply. A sender MUST NOT attach
	// `_proof` for an enclave that does not list it: an older one would forward the
	// field to the model. Like FeatureResponseBind, it is read only over a path the
	// router cannot redirect.
	FeatureContentProof = "content-proof"
	// contentSaltBytes is the entropy of the salt; as text it is twice as long.
	contentSaltBytes = 32
)

// NewContentSalt returns a fresh salt for one request: 32 random bytes in
// lowercase hex. The hashes use the text, not the bytes (§8.3).
func NewContentSalt() (string, error) {
	b := make([]byte, contentSaltBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// ValidateContentSalt checks that salt is 64 lowercase hex characters. Upper
// case is refused because the salt is hashed as text: the same bytes spelled
// differently give a different hash.
func ValidateContentSalt(salt string) error {
	if len(salt) != 2*contentSaltBytes || strings.Trim(salt, "0123456789abcdef") != "" {
		return fmt.Errorf("content salt must be %d lowercase hex characters", 2*contentSaltBytes)
	}
	return nil
}

// ContentProofApplies reports whether a request of this profile may ask for a
// content proof: chat and Anthropic messages in this version of §8.3.
func ContentProofApplies(profile Profile) bool {
	spec, err := profile.spec()
	return err == nil && spec.contentProof
}

// AttachContentProof returns a copy of req carrying salt as `_proof`. The caller
// must seal it: name `_proof` in the sealed set, or pass a nil set to
// SealRequestFor, whose default picks it up. A request carrying `_proof` in the
// clear is refused at seal and at open.
//
// A request that already carries `_proof` is refused: the name is reserved, and
// a caller-supplied value is one the sender did not draw.
func AttachContentProof(profile Profile, req Request, salt string) (Request, error) {
	if !ContentProofApplies(profile) {
		return nil, fmt.Errorf("a %q request cannot ask for a content proof", profile)
	}
	if err := ValidateContentSalt(salt); err != nil {
		return nil, err
	}
	if _, ok := req[fieldProof]; ok {
		return nil, fmt.Errorf("request already carries %q, which the content proof reserves", fieldProof)
	}
	raw, err := json.Marshal(salt)
	if err != nil {
		return nil, err
	}
	out := make(Request, len(req)+1)
	for k, v := range req {
		out[k] = v
	}
	out[fieldProof] = raw
	return out, nil
}

// TakeContentProof is the enclave's half: given a request OpenRequestFor
// reconstructed, it returns the salt — "" when the sender did not ask for a
// content proof — and the request WITHOUT `_proof`, the one to hash and to
// forward upstream.
//
// A non-empty salt means the enclave MUST either sign the content or fail the
// request. Take `_bind` out as well (TakeResponseBind) before hashing: neither
// field is in the request the person holds.
func TakeContentProof(profile Profile, opened Request) (salt string, forward Request, err error) {
	raw, ok := opened[fieldProof]
	if !ok {
		return "", opened, nil
	}
	// OpenRequestFor already refuses this; checked again for a request from
	// anywhere else.
	if !ContentProofApplies(profile) {
		return "", nil, fmt.Errorf("a %q request cannot ask for a content proof", profile)
	}
	if err := json.Unmarshal(raw, &salt); err != nil {
		return "", nil, fmt.Errorf("%q must be a JSON string: %w", fieldProof, err)
	}
	if err := ValidateContentSalt(salt); err != nil {
		return "", nil, fmt.Errorf("%q: %w", fieldProof, err)
	}
	forward = make(Request, len(opened)-1)
	for k, v := range opened {
		if k != fieldProof {
			forward[k] = v
		}
	}
	return salt, forward, nil
}

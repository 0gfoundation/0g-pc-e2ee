package wire

import (
	"encoding/json"
	"fmt"
)

// FrameBinding returns the two on-wire byte artifacts the §8 ciphertext binding
// hashes for one envelope — a sealed request or a single response frame: the AAD
// (JCS of the envelope minus `_e2ee.ciphertext` minus `unbound_fields`, per
// §5.2) and the raw ciphertext bytes.
//
// Both the enclave (when it signs) and the client (when it verifies) derive
// these from the same envelope, so hashing them needs no plaintext and no
// further canonicalization of the sealed content (SPEC §8). This is the seam the
// response-signature verifier hashes; it deliberately does NOT decrypt.
//
// The parameter is the generic envelope type shared by Request and Response
// (both are `map[string]json.RawMessage`), so one helper covers both halves of
// the binding. It fails closed on a malformed or ciphertext-less envelope.
//
// It applies no profile's rules, including the tool profile's cleartext size
// bound, whose purpose is to keep the AAD's canonical form cheap: on the tool
// profile, call it only on a message that has passed a bounded check (SPEC §7.8).
func FrameBinding(env map[string]json.RawMessage) (aad, ct []byte, err error) {
	aad, err = aadFromEnvelope(env)
	if err != nil {
		return nil, nil, err
	}
	rawE2EE, ok := env[e2eeKey]
	if !ok {
		return nil, nil, fmt.Errorf("envelope missing %q", e2eeKey)
	}
	// The ciphertext as a slice of rawE2EE, decoded without a copy when it is
	// plain base64url, as every sealer writes it.
	var meta struct {
		Ciphertext stringRef `json:"ciphertext"`
	}
	if err := json.Unmarshal(rawE2EE, &meta); err != nil {
		return nil, nil, fmt.Errorf("decode %q for binding: %w", e2eeKey, err)
	}
	if plain, ok := plainB64String(meta.Ciphertext); ok {
		if len(plain) == 0 {
			return nil, nil, fmt.Errorf("envelope %q carries no ciphertext to bind", e2eeKey)
		}
		ct, err = decodeB64(plain)
	} else {
		var s string
		if meta.Ciphertext != nil {
			if err := json.Unmarshal(meta.Ciphertext, &s); err != nil {
				return nil, nil, fmt.Errorf("decode %q for binding: %w", e2eeKey, err)
			}
		}
		if s == "" {
			return nil, nil, fmt.Errorf("envelope %q carries no ciphertext to bind", e2eeKey)
		}
		ct, err = b64.DecodeString(s)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("decode ciphertext for binding: %w", err)
	}
	return aad, ct, nil
}

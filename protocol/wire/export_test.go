package wire

import (
	"bytes"
	"encoding/json"

	"github.com/0gfoundation/0g-pc-e2ee/protocol/crypto"
)

// newNonConformingResponseSealer returns a sealer that skips the profile-level
// checks SealFrame applies, so tests can build the frames a hostile or
// third-party enclave would emit.
//
// It exists because those frames are exactly what the receiver-side checks are
// for, and a conforming sealer can no longer produce them — which is the point
// of the seal-time half. Without an escape hatch the receiver tests would have
// to assert against frames the library refuses to build, i.e. not test the
// threat at all.
//
// This file is _test.go, so the field it sets has no way to be set in a build of
// the package. The frames it produces are still well-formed on the wire: only
// the profile's own requirements are dropped, never the AEAD, the AAD, or the
// invariants that hold for every profile.
func newNonConformingResponseSealer(clientEphPub crypto.PublicKey, unboundFields ...string) (*ResponseSealer, error) {
	rs, err := NewResponseSealerFor(ProfileChat, clientEphPub, unboundFields...)
	if err != nil {
		return nil, err
	}
	rs.nonConforming = true
	return rs, nil
}

// SealResponseNonConforming seals a single final frame through such a sealer.
// Exported so the external wire_test package can reach it; it is still test-only
// (export_test.go is compiled only into the test binary).
func SealResponseNonConforming(clientEphPub crypto.PublicKey, resp Response, sealedFields []string, unboundFields ...string) (Response, error) {
	rs, err := newNonConformingResponseSealer(clientEphPub, unboundFields...)
	if err != nil {
		return nil, err
	}
	return rs.SealFrame(resp, sealedFields, true)
}

// NewResponseSealerNonConforming exposes the streaming form, for a test that
// needs a sealer which starts out conforming and stops partway.
func NewResponseSealerNonConforming(clientEphPub crypto.PublicKey, unboundFields ...string) (*ResponseSealer, error) {
	return newNonConformingResponseSealer(clientEphPub, unboundFields...)
}

// ValidateResponseSealedFieldsForTest exposes the PROFILE-WIDE response
// validator, which no production path calls directly any more (SealFrame and
// OpenFrame go through the frame-aware one). A test still needs to reach it, to
// pin that it refuses a frame-typed profile outright instead of resolving against
// an empty spec.responsePayload and waving through a frame that seals nothing.
func ValidateResponseSealedFieldsForTest(p Profile, fields []string) error {
	return validateResponseSealedFieldsFor(p, fields)
}

// SealBoundResponseNonConforming is SealResponseNonConforming in mode_psk keyed
// by bind (§7.6), for the frames a non-conforming enclave would emit on a profile
// whose responses are always bound (async-image): a base-mode frame there is
// refused before any profile check is reached, so it would not test them.
func SealBoundResponseNonConforming(clientEphPub crypto.PublicKey, bind []byte, resp Response, sealedFields []string, unboundFields ...string) (Response, error) {
	rs, err := newResponseSealer(ProfileChat, clientEphPub, bind, unboundFields)
	if err != nil {
		return nil, err
	}
	rs.nonConforming = true
	return rs.SealFrame(resp, sealedFields, true)
}

// SealOddRefusalForTest seals a refusal under the genuine binding value but
// lets the test alter the frame and its `_e2ee` BEFORE the AAD is computed, so
// the result opens cryptographically and only OpenRefusal's shape checks can
// refuse it — what a non-conforming enclave could send.
func SealOddRefusalForTest(clientEphPub crypto.PublicKey, bind []byte, requestEnc string, r Refusal, alter func(frame Response, e *ResponseE2EE)) (Response, error) {
	r.Request = requestEnc
	errJSON, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	return SealRawRefusalForTest(clientEphPub, bind, map[string]json.RawMessage{fieldError: errJSON}, alter)
}

// SealRawRefusalForTest is SealOddRefusalForTest with the sealed object given
// whole, so a test can seal content a conforming SealRefusal never would (extra
// members, an invalid refusal) under the genuine binding value.
func SealRawRefusalForTest(clientEphPub crypto.PublicKey, bind []byte, sealed map[string]json.RawMessage, alter func(frame Response, e *ResponseE2EE)) (Response, error) {
	pt, err := json.Marshal(sealed)
	if err != nil {
		return nil, err
	}
	if len(pt) < RefusalPlaintextLen {
		pt = append(pt, bytes.Repeat([]byte(" "), RefusalPlaintextLen-len(pt))...)
	}
	return sealRefusalPlaintextForTest(clientEphPub, bind, pt, alter)
}

// SealUnpaddedRefusalForTest seals a valid refusal object WITHOUT the padding,
// under the genuine binding value: what an enclave that skipped §7.8's fixed
// length would send. OpenRefusal must refuse it.
func SealUnpaddedRefusalForTest(clientEphPub crypto.PublicKey, bind []byte, requestEnc string, r Refusal) (Response, error) {
	r.Request = requestEnc
	errJSON, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	pt, err := json.Marshal(map[string]json.RawMessage{fieldError: errJSON})
	if err != nil {
		return nil, err
	}
	return sealRefusalPlaintextForTest(clientEphPub, bind, pt, func(Response, *ResponseE2EE) {})
}

func sealRefusalPlaintextForTest(clientEphPub crypto.PublicKey, bind []byte, pt []byte, alter func(frame Response, e *ResponseE2EE)) (Response, error) {
	enc, s, err := crypto.SetupSenderPSK(clientEphPub, []byte(RespInfo), bind, []byte(RespBindPSKID))
	if err != nil {
		return nil, err
	}
	out := Response{}
	e2ee := ResponseE2EE{V: Version, Enc: b64.EncodeToString(enc), SealedFields: []string{fieldError}, Final: true}
	alter(out, &e2ee)
	if err := setResponseE2EE(out, e2ee); err != nil {
		return nil, err
	}
	aad, err := aadFromEnvelope(out)
	if err != nil {
		return nil, err
	}
	ct, err := s.Seal(pt, aad)
	if err != nil {
		return nil, err
	}
	e2ee.Ciphertext = b64.EncodeToString(ct)
	return out, setResponseE2EE(out, e2ee)
}

// SealBaseModeRefusalForTest builds what a party holding only the request's
// cleartext could: the §7.8 refusal shape, sealed in base mode to
// client_eph_pub. OpenRefusal must refuse it.
func SealBaseModeRefusalForTest(clientEphPub crypto.PublicKey, r Refusal) (Response, error) {
	errJSON, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	pt, err := json.Marshal(map[string]json.RawMessage{fieldError: errJSON})
	if err != nil {
		return nil, err
	}
	enc, s, err := crypto.SetupSender(clientEphPub, []byte(RespInfo))
	if err != nil {
		return nil, err
	}
	out := Response{}
	e2ee := ResponseE2EE{V: Version, Enc: b64.EncodeToString(enc), SealedFields: []string{fieldError}, Final: true}
	if err := setResponseE2EE(out, e2ee); err != nil {
		return nil, err
	}
	aad, err := aadFromEnvelope(out)
	if err != nil {
		return nil, err
	}
	ct, err := s.Seal(pt, aad)
	if err != nil {
		return nil, err
	}
	e2ee.Ciphertext = b64.EncodeToString(ct)
	return out, setResponseE2EE(out, e2ee)
}

package wire

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/0gfoundation/0g-pc-e2ee/protocol/crypto"
)

// Row refusal (SPEC §7.8).
//
// An enclave that opens a request its row cannot serve (a parameter the row's
// rules say it refuses or ignores) may refuse it before the upstream call, so
// the sender can try its next candidate instead of getting a 200 that silently
// did not do what was asked. The reason has to reach the sender without the
// router reading it and without the router being able to forge it: a router
// that could fake "this row cannot serve" could steer traffic off any provider.
//
// So the refusal is a sealed frame, and only a BOUND one (§7.6): base-mode
// response sealing does not authenticate the sender, so anyone holding the
// request's cleartext client_eph_pub could seal a refusal the client would
// open. Sealed under the request's `_bind`, it opens only for the party that
// derived that value from its ephemeral private key. The router can drop or
// replace the body — the sender then sees an ordinary 400 — but cannot make one.
//
// Opt-in on both sides, because a refusal changes what a caller sees:
//   - the enclave lists FeatureRowRefusal in its /v1/quote `e2ee_features`
//     (read by the sender over a path the router cannot redirect, as for §7.6);
//   - the sender, only for such an enclave and only on a request that carries
//     `_bind`, adds the sealed `_accept` (AttachAccept);
//   - the enclave refuses only a request whose opened body carried both
//     (TakeAccept), and removes `_accept` before the upstream call. An enclave
//     that predates §7.8 never receives `_accept`, since the sender only sends
//     it where the feature was advertised — an older one would forward it
//     upstream like any other field.
//
// The frame is profile-independent: it is not a response of the request's
// profile (no `choices`, no `usage`), and the profile rules for such responses
// do not apply to it. It is valid only as the body of a non-200 answer.

const (
	// FeatureRowRefusal is the entry an enclave implementing §7.8 lists in the
	// `e2ee_features` array of its /v1/quote reply.
	FeatureRowRefusal = "row-refusal"
	// RefusalRowUnsupportedParameter is the refusal code for a request the
	// row's parameter rules say it cannot serve.
	RefusalRowUnsupportedParameter = "row_unsupported_parameter"
	// fieldError is the one field a refusal frame seals.
	fieldError = "error"
	// maxRefusalText bounds each field: a refusal names a code, a parameter
	// and the request it answers.
	maxRefusalText = 512
	// RefusalPlaintextLen is the exact length of a refusal's sealed plaintext:
	// the JSON object followed by spaces. The ciphertext's length is the
	// plaintext's plus a constant, so without this it would tell the router
	// which parameter was refused.
	RefusalPlaintextLen = 2048
)

// Refusal is the sealed content of a refusal frame.
//
// Request is the `_e2ee.enc` of the request envelope being refused. Every
// attempt of one fallback walk shares the client's ephemeral key, and so the
// binding value a refusal is sealed under; without this a router could relay a
// genuine refusal from one candidate as another candidate's answer. The enc is
// fresh for every seal, so a refusal names the one attempt it answers.
//
// There is no free text: the sender words the caller's error itself, from
// Param, so nothing a refusal carries varies beyond the parameter's name.
type Refusal struct {
	Code    string `json:"code"`
	Param   string `json:"param,omitempty"`
	Request string `json:"request"`
}

func (r Refusal) validate() error {
	if r.Code == "" {
		return fmt.Errorf("refusal code is empty")
	}
	if r.Request == "" {
		return fmt.Errorf("refusal names no request")
	}
	for name, v := range map[string]string{"code": r.Code, "param": r.Param, "request": r.Request} {
		if len(v) > maxRefusalText {
			return fmt.Errorf("refusal %s is %d bytes, over %d", name, len(v), maxRefusalText)
		}
	}
	return nil
}

// AttachAccept returns a copy of req carrying `_accept` naming features. It
// requires `_bind` already attached (AttachResponseBind): a refusal the sender
// would act on must be one only the enclave could have sealed. The caller must
// seal `_accept` — name it in the sealed set, or pass a nil set to
// SealRequestFor, whose default picks it up; in the clear it is refused at
// seal and at open.
//
// Send it only to an enclave that advertised every listed feature: one that
// did not would forward `_accept` upstream.
func AttachAccept(profile Profile, req Request, features ...string) (Request, error) {
	if _, err := profile.spec(); err != nil {
		return nil, err
	}
	if _, ok := req[fieldBind]; !ok {
		return nil, fmt.Errorf("%q needs %q: a refusal is acted on only when it is bound (§7.8)", fieldAccept, fieldBind)
	}
	if _, ok := req[fieldAccept]; ok {
		return nil, fmt.Errorf("request already carries %q", fieldAccept)
	}
	if len(features) == 0 {
		return nil, fmt.Errorf("%q needs at least one feature", fieldAccept)
	}
	raw, err := json.Marshal(features)
	if err != nil {
		return nil, err
	}
	out := make(Request, len(req)+1)
	for k, v := range req {
		out[k] = v
	}
	out[fieldAccept] = raw
	return out, nil
}

// TakeAccept is the enclave's half: given a request OpenRequestFor
// reconstructed and the binding value TakeResponseBind returned for it (nil
// when there was none), it reports whether the sender accepts row refusals and
// returns the request WITHOUT `_accept`, the one to forward upstream.
//
// Acceptance requires the request to have been bound: an unbound refusal is
// one the sender must not trust, so it is not sent. `_accept` is removed
// either way — it is protocol metadata, not a model parameter. It does not
// look at the profile: the enclave refuses only on the chat and anthropic
// profiles (§7.8), and must check that itself.
func TakeAccept(opened Request, bind []byte) (rowRefusal bool, forward Request, err error) {
	raw, ok := opened[fieldAccept]
	if !ok {
		return false, opened, nil
	}
	var features []string
	if err := json.Unmarshal(raw, &features); err != nil || features == nil {
		return false, nil, fmt.Errorf("%q must be an array of strings", fieldAccept)
	}
	forward = make(Request, len(opened)-1)
	for k, v := range opened {
		if k != fieldAccept {
			forward[k] = v
		}
	}
	return bind != nil && slices.Contains(features, FeatureRowRefusal), forward, nil
}

// SealRefusal builds the body of a refusal (§7.8): one final frame whose only
// member is `_e2ee`, sealing `{"error": r}` padded with spaces to
// RefusalPlaintextLen, in mode_psk keyed by bind — the
// value TakeResponseBind returned for the request. There is no unbound set
// and no cleartext: nothing about the refusal is the router's to read.
// requestEnc is the refused envelope's `_e2ee.enc`; it is written into the
// refusal (Refusal.Request), overriding whatever r carried.
func SealRefusal(clientEphPub crypto.PublicKey, bind []byte, requestEnc string, r Refusal) (Response, error) {
	r.Request = requestEnc
	if len(bind) != respBindLen {
		return nil, fmt.Errorf("a refusal is sealed only under the request's binding value: want %d bytes, got %d", respBindLen, len(bind))
	}
	if err := r.validate(); err != nil {
		return nil, err
	}
	errJSON, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	pt, err := json.Marshal(map[string]json.RawMessage{fieldError: errJSON})
	if err != nil {
		return nil, err
	}
	if len(pt) > RefusalPlaintextLen {
		return nil, fmt.Errorf("refusal is %d bytes, over the padded length %d", len(pt), RefusalPlaintextLen)
	}
	pt = append(pt, bytes.Repeat([]byte(" "), RefusalPlaintextLen-len(pt))...)
	enc, s, err := crypto.SetupSenderPSK(clientEphPub, []byte(RespInfo), bind, []byte(RespBindPSKID))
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
	if err := setResponseE2EE(out, e2ee); err != nil {
		return nil, err
	}
	return out, nil
}

// OpenRefusal is the sender's half: given the body of a non-200 answer to a
// request it sealed with AttachResponseBind and AttachAccept, it returns the
// refusal, or an error when the body is not a refusal this sender can open —
// in which case the answer is handled as before (an ordinary error).
//
// It accepts only the exact §7.8 shape (one member, `_e2ee`; sealed set
// exactly ["error"]; final; no unbound set), opens only in mode_psk with
// the bind derived from clientEphPriv, so a frame anyone else sealed fails,
// and only a refusal naming requestEnc — the `_e2ee.enc` of the envelope this
// answer is to — so one attempt's refusal cannot stand in for another's.
func OpenRefusal(clientEphPriv crypto.PrivateKey, body []byte, requestEnc string) (*Refusal, error) {
	var frame Response
	if err := json.Unmarshal(body, &frame); err != nil {
		return nil, fmt.Errorf("refusal body is not a JSON object: %w", err)
	}
	if len(frame) != 1 {
		return nil, fmt.Errorf("refusal frame has %d members, want only %q", len(frame), e2eeKey)
	}
	e2ee, err := frame.E2EE()
	if err != nil {
		return nil, err
	}
	if e2ee.V != Version {
		return nil, fmt.Errorf("unsupported response envelope version %d", e2ee.V)
	}
	if !e2ee.Final {
		return nil, fmt.Errorf("refusal frame is not final")
	}
	if !slices.Equal(e2ee.SealedFields, []string{fieldError}) {
		return nil, fmt.Errorf("refusal frame seals %v, want [%q]", e2ee.SealedFields, fieldError)
	}
	if len(e2ee.UnboundFields) != 0 {
		return nil, fmt.Errorf("refusal frame frees %v from the AAD; it may free nothing", e2ee.UnboundFields)
	}
	enc, err := b64.DecodeString(e2ee.Enc)
	if err != nil || len(enc) == 0 {
		return nil, fmt.Errorf("refusal frame has no usable enc")
	}
	ct, err := b64.DecodeString(e2ee.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("bad ciphertext: %w", err)
	}
	bind, err := DeriveResponseBind(clientEphPriv)
	if err != nil {
		return nil, err
	}
	o, err := crypto.SetupReceiverPSK(clientEphPriv, enc, []byte(RespInfo), bind, []byte(RespBindPSKID))
	if err != nil {
		return nil, err
	}
	aad, err := aadFromEnvelope(frame)
	if err != nil {
		return nil, err
	}
	pt, err := o.Open(ct, aad)
	if err != nil {
		return nil, err
	}
	if len(pt) != RefusalPlaintextLen {
		return nil, fmt.Errorf("refusal plaintext is %d bytes, want exactly %d", len(pt), RefusalPlaintextLen)
	}
	var sealedObj map[string]json.RawMessage
	if err := json.Unmarshal(pt, &sealedObj); err != nil {
		return nil, fmt.Errorf("decrypted object is not a JSON object: %w", err)
	}
	if !sameKeys(sealedObj, e2ee.SealedFields) {
		return nil, fmt.Errorf("decrypted fields do not match sealed_fields")
	}
	var r Refusal
	if err := json.Unmarshal(sealedObj[fieldError], &r); err != nil {
		return nil, fmt.Errorf("sealed %q is not a refusal object: %w", fieldError, err)
	}
	if err := r.validate(); err != nil {
		return nil, err
	}
	if requestEnc == "" || r.Request != requestEnc {
		return nil, fmt.Errorf("refusal answers another request")
	}
	return &r, nil
}

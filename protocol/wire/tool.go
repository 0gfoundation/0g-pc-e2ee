package wire

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/0gfoundation/0g-pc-e2ee/protocol/crypto"
)

// ToolName returns the tool a tool-profile request or response names: its
// cleartext `tool` (SPEC §7.8), read by its exact key — the one the AAD covers.
// It refuses a message without one, or with one that is not a non-empty JSON
// string.
//
// It is key-free and works on a sealed envelope or frame as well as on an opened
// one, because `tool` is never sealed. It does not check that the field is
// bound: OpenRequestFor and the response opener do that, and CheckToolRequest
// and MatchToolResponse do it for a caller that cannot open.
func ToolName(msg map[string]json.RawMessage) (string, error) {
	return cleartextField(ProfileTool, "request or response", msg, fieldTool)
}

// MatchToolResponse checks that a tool-profile response names the tool its
// request did (SPEC §7.8). Run it wherever both are in hand: a router before it
// bills, a gateway after it opens. A party that decodes either message from
// bytes runs CheckToolMembers on those bytes first.
//
// It is key-free, so either message may be sealed or opened. In both, no field
// name the profile defines may appear a second time in another case. For a
// sealed one (carrying `_e2ee`) it also runs every check that needs no key, so
// that the `tool` compared here and the `usage.units` a router bills on are both
// inside the AAD:
//
//   - request: CheckToolRequest. A request that passes it is never refused
//     here for its own form;
//   - response: what the client's opener refuses for its form — `_e2ee`
//     member names (none repeated) and types, `v`, `enc`, the `ciphertext` encoding and a
//     ciphertext too short to open (checkCiphertextLen), an AAD that
//     cannot be computed, `final` set, nothing unbound but `x_0g_trace`,
//     `output` sealed and neither `tool` nor `usage`, field names (sealed
//     ones included) exact, no sealed field also in cleartext, `usage.units`
//     a whole number ≥ 0.
//
// What it does NOT do: verify the §8 signature (a router still must, from the
// same two envelopes) or decrypt anything. An opened message has no `_e2ee`
// left, and for it only the names are checked and compared — so a router, which
// only ever holds sealed messages, must not take a pass on a message without
// `_e2ee` as a pass on a sealed one.
//
// The request's `tool` is bound, so a router cannot redirect a sealed input to
// another tool without the enclave's Open failing. This check holds even so —
// against an enclave that answers as a different tool, or a caller comparing
// against the wrong request.
func MatchToolResponse(req Request, resp Response) error {
	spec := profiles[ProfileTool]
	// Names first, sealed or opened: the `tool` read below by its exact key must
	// be the only spelling a case-insensitive decoder could read.
	if _, sealed := req[e2eeKey]; sealed {
		// Every request check lives in CheckToolRequest, so the two cannot
		// disagree about which requests are well formed.
		if err := CheckToolRequest(req); err != nil {
			return err
		}
	} else if err := validateRequestNamesExact(ProfileTool, spec, "request", req); err != nil {
		return err
	}
	if _, sealed := resp[e2eeKey]; sealed {
		// First, before anything decodes the frame's fields.
		if err := validateToolCleartextSize(ProfileTool, "response frame", resp, fieldTrace); err != nil {
			return err
		}
	}
	if err := validateResponseNamesExact(ProfileTool, spec, "response", resp); err != nil {
		return err
	}
	want, err := cleartextField(ProfileTool, "request", req, fieldTool)
	if err != nil {
		return err
	}
	got, err := cleartextField(ProfileTool, "response", resp, fieldTool)
	if err != nil {
		return err
	}
	if _, sealed := resp[e2eeKey]; sealed {
		var e responseE2EEMeta
		err := readE2EEMeta(resp, &e)
		if err != nil {
			return err
		}
		// The opener's first-frame checks; a tool response is that one frame.
		if e.V != Version {
			return fmt.Errorf("unsupported response envelope version %d", e.V)
		}
		if e.Enc == "" {
			return fmt.Errorf("%s response frame missing enc", ProfileTool)
		}
		if err := checkEnc(e.Enc, RespInfo); err != nil {
			return err
		}
		if err := checkCiphertextLen(e.Ciphertext.n, e.SealedFields); err != nil {
			return err
		}
		if err := checkAAD(resp); err != nil {
			return err
		}
		// The names in `sealed_fields` are the opened frame's fields; the opener
		// checks them after decrypting, but they are on the wire already.
		sealedNames := make(map[string]json.RawMessage, len(e.SealedFields))
		for _, f := range e.SealedFields {
			sealedNames[f] = nil
		}
		if err := validateNoCaseVariants(ProfileTool, "sealed", sealedNames, spec.responseNames()); err != nil {
			return err
		}
		if !e.Final {
			return fmt.Errorf("%s response frame is not final: the profile has one frame per response", ProfileTool)
		}
		if err := validateResponseUnboundFieldsFor(ProfileTool, e.UnboundFields); err != nil {
			return err
		}
		if err := validateResponseSealedFieldsForFrame(ProfileTool, resp, e.SealedFields); err != nil {
			return err
		}
		if err := validateResponseCleartextFor(ProfileTool, resp); err != nil {
			return err
		}
		// Open refuses this only after decrypting, as a collision; the key-free
		// side has to see it on the names.
		for _, f := range e.SealedFields {
			if _, clear := resp[f]; clear {
				return fmt.Errorf("%s response frame carries %q both sealed and in cleartext", ProfileTool, f)
			}
		}
	}
	if got != want {
		return fmt.Errorf("tool response names %q, but the request named %q", got, want)
	}
	return nil
}

// e2eeMemberNames are every member name a request's or a response's `_e2ee`
// defines (E2EE, ResponseE2EE).
var e2eeMemberNames = []string{
	"v", "kem_id", "key_id", "signer_addr", "client_eph_pub", "enc",
	"sealed_fields", "unbound_fields", "final", "ciphertext",
}

// requestE2EEMeta and responseE2EEMeta are the parts of a request's and a
// response's `_e2ee` that the key-free checks read. Each names only members its
// own side defines, with the types E2EE and ResponseE2EE give them, so a member
// the opener ignores is ignored here too, and one it cannot decode is refused
// here too: a request's `_e2ee` has no `final`, and a request carrying
// `"final":"yes"` must not be refused here when the enclave accepts it.
// `ciphertext` is checked in place (b64Shape), so decoding does not copy the
// sealed payload: on a large request that copy is as big as the request.
type requestE2EEMeta struct {
	V             int      `json:"v"`
	KEMID         string   `json:"kem_id"`
	KeyID         string   `json:"key_id"`
	SignerAddr    string   `json:"signer_addr"`
	ClientEphPub  string   `json:"client_eph_pub"`
	Enc           string   `json:"enc"`
	SealedFields  []string `json:"sealed_fields"`
	UnboundFields []string `json:"unbound_fields"`
	Ciphertext    b64Shape `json:"ciphertext"`
}

type responseE2EEMeta struct {
	V             int      `json:"v"`
	Enc           string   `json:"enc"`
	SealedFields  []string `json:"sealed_fields"`
	UnboundFields []string `json:"unbound_fields"`
	Final         bool     `json:"final"`
	// Ciphertext is checked, not kept: the opener decodes it as an unpadded
	// base64url string, so a frame with anything else there is one the client
	// refuses.
	Ciphertext b64Shape `json:"ciphertext"`
}

// readE2EEMeta checks a sealed message's `_e2ee` member names
// (validateE2EEKeysExact: exact, none repeated) and decodes into dst the members it names, without
// copying the ciphertext.
func readE2EEMeta(msg map[string]json.RawMessage, dst any) error {
	// Read in place: a string conversion would copy the ciphertext.
	if raw := bytes.TrimLeft(msg[e2eeKey], " \t\r\n"); len(raw) == 0 || raw[0] != '{' {
		return fmt.Errorf("%q must be a JSON object", e2eeKey)
	}
	if err := validateE2EEKeysExact(msg); err != nil {
		return err
	}
	// Member names are exact now, so the case-insensitive struct decoder reads
	// the same members the AAD does. A member dst does not name is skipped, and
	// `ciphertext` is scanned in place (b64Shape); neither is copied.
	if err := json.Unmarshal(msg[e2eeKey], dst); err != nil {
		return fmt.Errorf("decode %q: %w", e2eeKey, err)
	}
	return nil
}

// b64Shape accepts what the opener's b64.DecodeString accepts — a JSON string
// holding unpadded base64url, or null, which decodes as "" — without keeping
// it, and records the length it decodes to. The bytes are scanned in place,
// escapes included, so a hostile `\u0041` cannot force a copy: the decoder
// skips `\r` and `\n`, an escape for an alphabet character counts as that
// character, and anything else is refused, as the decoder refuses it.
type b64Shape struct{ n int }

func (s *b64Shape) UnmarshalJSON(b []byte) error {
	s.n = 0
	if string(b) == "null" {
		return nil
	}
	if len(b) < 2 || b[0] != '"' || b[len(b)-1] != '"' {
		return fmt.Errorf("must be a JSON string")
	}
	inner := b[1 : len(b)-1]
	chars := 0
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if c == '\\' {
			if i+1 >= len(inner) {
				return fmt.Errorf("not unpadded base64url")
			}
			switch inner[i+1] {
			case 'n', 'r':
				i++
				continue
			case 'u':
				if i+5 >= len(inner) {
					return fmt.Errorf("not unpadded base64url")
				}
				var r rune
				for _, h := range inner[i+2 : i+6] {
					r <<= 4
					switch {
					case h >= '0' && h <= '9':
						r |= rune(h - '0')
					case h >= 'a' && h <= 'f':
						r |= rune(h-'a') + 10
					case h >= 'A' && h <= 'F':
						r |= rune(h-'A') + 10
					default:
						return fmt.Errorf("not unpadded base64url")
					}
				}
				i += 5
				if r == '\n' || r == '\r' {
					continue
				}
				if r > 0x7f || !isB64URLChar(byte(r)) {
					return fmt.Errorf("not unpadded base64url")
				}
				chars++
				continue
			default:
				return fmt.Errorf("not unpadded base64url")
			}
		}
		if !isB64URLChar(c) {
			return fmt.Errorf("not unpadded base64url")
		}
		chars++
	}
	if chars%4 == 1 {
		return fmt.Errorf("not unpadded base64url: bad length")
	}
	s.n = chars * 6 / 8
	return nil
}

func isB64URLChar(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_'
}

// aeadTagLen is the Poly1305 tag every AEAD ciphertext ends with.
const aeadTagLen = 16

// checkCiphertextLen refuses a ciphertext too short to open under any key. The
// opened plaintext must be a JSON object whose names are exactly sealed, so it
// is at least `{"a":0,"b":0}` long: each name with its quotes, a colon and a
// one-byte value, the commas between them and the braces, with each name at
// its shortest JSON form (shortestJSONString). That is exactly the shortest
// plaintext that opens, so this refuses every length too short to open, and
// no length that can.
func checkCiphertextLen(n int, sealed []string) error {
	min := 2
	for i, f := range sealed {
		if i > 0 {
			min++
		}
		min += shortestJSONString(f) + 2
	}
	if n < aeadTagLen+min {
		return fmt.Errorf("ciphertext is %d bytes, shorter than the %d-byte AEAD tag and the %d-byte smallest object of the sealed fields: it cannot open", n, aeadTagLen, min)
	}
	return nil
}

// shortestJSONString is the fewest bytes of JSON string, quotes included, that
// the openers' decoder (encoding/json) reads as s. Per rune: U+FFFD is one
// byte, since the decoder makes it of a single invalid byte; `"`, `\` and
// U+0008, U+0009, U+000A, U+000C, U+000D take two (`\b \t \n \f \r`); the
// rest of U+0000–U+001F take six (`\u00XX`), as a raw one is refused; every
// other rune, U+007F and above included, its UTF-8 bytes.
func shortestJSONString(s string) int {
	n := 2
	for _, r := range s {
		switch {
		case r == utf8.RuneError:
			n++
		case r == '"' || r == '\\' || r == '\b' || r == '\f' || r == '\n' || r == '\r' || r == '\t':
			n += 2
		case r < 0x20:
			n += 6
		default:
			n += utf8.RuneLen(r)
		}
	}
	return n
}

// skipJSON accepts any JSON value without keeping it. The decoder hands
// UnmarshalJSON a slice of its input, so nothing is copied.
type skipJSON struct{}

func (*skipJSON) UnmarshalJSON([]byte) error { return nil }

// memberKey is an object member's name as a map key that keeps repeated names
// apart: id is new for each occurrence, so a map keyed by memberKey has one
// entry per member of the object.
type memberKey struct {
	name string
	id   *byte
}

func (k *memberKey) UnmarshalText(b []byte) error {
	k.name, k.id = string(b), new(byte)
	return nil
}

// validateE2EEKeysExact refuses an `_e2ee` with a member whose name differs from
// a known one only in case (see profileSpec.exactNames), or with a member that
// appears more than once.
//
// The checks read `_e2ee` through struct decoding, which matches a name
// case-insensitively and keeps the LAST match; the AAD reads `unbound_fields`
// by exact name. An `_e2ee` carrying `"unbound_fields":["tool",…]` followed by
// `"Unbound_fields":["x_0g_trace"]` shows the checks the second list while the
// AAD, and so the §8 signature, leaves `tool` out. Refusing any such spelling
// makes the two read the same member.
//
// A repeated name splits them too. Struct decoding writes each occurrence over
// the one before, and a `null` list entry, string or number leaves what is
// there: after
// `"unbound_fields":["x_0g_trace"]`, a second `"unbound_fields":[null]` still
// shows the checks `x_0g_trace`, while the AAD, which decodes the last list
// alone, covers the trace. `"ciphertext":null` after a ciphertext likewise reads
// as the first to the openers and as none to the key-free checks.
func validateE2EEKeysExact(msg map[string]json.RawMessage) error {
	raw, ok := msg[e2eeKey]
	if !ok {
		return fmt.Errorf("envelope missing %q", e2eeKey)
	}
	// Names only: a map of json.RawMessage would copy every value, the
	// ciphertext included.
	var members map[memberKey]skipJSON
	if err := json.Unmarshal(raw, &members); err != nil {
		return fmt.Errorf("decode %q: %w", e2eeKey, err)
	}
	seen := make(map[string]bool, len(members))
	for m := range members {
		k := m.name
		if seen[k] {
			return fmt.Errorf("%q carries member %q more than once", e2eeKey, k)
		}
		seen[k] = true
		for _, name := range e2eeMemberNames {
			if k != name && strings.EqualFold(k, name) {
				return fmt.Errorf("%q member %q is a case variant of %q: it would be read as that member by some checks and not by the AAD", e2eeKey, k, name)
			}
		}
	}
	return nil
}

// requestNames are the top-level request fields a profile defines: its
// request-bound fields, its payload, `_e2ee` and the optional `_bind` (§7.6).
func (s profileSpec) requestNames() []string {
	names := append([]string{e2eeKey, fieldBind}, s.requestBound...)
	for _, f := range s.payload {
		names = append(names, f.name)
	}
	return names
}

// responseNames are the top-level response fields a profile defines: its bound
// fields, its payload, the fields its billed quantities sit in, the fields it
// may leave unbound, and `_e2ee`.
func (s profileSpec) responseNames() []string {
	names := append([]string{e2eeKey}, s.unboundAllowed...)
	for _, f := range s.bound {
		names = append(names, f.name)
	}
	for _, f := range s.responsePayload {
		names = append(names, f.name)
	}
	for _, q := range s.requiredResponseCleartext {
		for _, loc := range q.locators {
			names = append(names, loc.field)
		}
	}
	return names
}

// validateRequestNamesExact refuses a request field whose name differs from one
// the profile defines only in case (see profileSpec.exactNames).
func validateRequestNamesExact(p Profile, spec profileSpec, what string, msg map[string]json.RawMessage) error {
	return validateNoCaseVariants(p, what, msg, spec.requestNames())
}

// validateResponseNamesExact refuses a response field whose name differs from
// one the profile defines only in case, and likewise a key inside an object a
// billed quantity is located in: `Units` beside `units` in `usage`.
func validateResponseNamesExact(p Profile, spec profileSpec, what string, msg map[string]json.RawMessage) error {
	if err := validateNoCaseVariants(p, what, msg, spec.responseNames()); err != nil {
		return err
	}
	for _, q := range spec.requiredResponseCleartext {
		for _, loc := range q.locators {
			raw, ok := msg[loc.field]
			if !ok || loc.key == "" {
				continue
			}
			var inner map[string]skipJSON
			if err := json.Unmarshal(raw, &inner); err != nil {
				// Not an object: the quantity checks refuse it with their own
				// message.
				continue
			}
			for k := range inner {
				if k != loc.key && strings.EqualFold(k, loc.key) {
					return fmt.Errorf("%s %s %q holds %q, a case variant of %q: a decoder that ignores case could bill on it instead", p, what, loc.field, k, loc.key)
				}
			}
		}
	}
	return nil
}

func validateNoCaseVariants(p Profile, what string, msg map[string]json.RawMessage, names []string) error {
	for k := range msg {
		for _, name := range names {
			if k != name && strings.EqualFold(k, name) {
				return fmt.Errorf("%s %s field %q is a case variant of %q: a decoder that ignores case could read it instead", p, what, k, name)
			}
		}
	}
	return nil
}

// CheckToolRequest checks a sealed tool-profile request without a key: it
// refuses every request the enclave's OpenRequestFor would refuse for its form
// and that can be told without the enclave's private key (SPEC §7.8). A router
// runs it on the envelope it is about to forward, after CheckToolMembers on the
// bytes it decoded that envelope from; MatchToolResponse runs it on
// the sealed request it is given, so a request that passes here is never
// refused there for its own form.
//
// Refused: a request without `_e2ee` or with one that is not an object; an
// `_e2ee` member or a field whose name differs from a defined one only in
// case, including in `sealed_fields`; an `_e2ee` member that appears more than
// once, or of the wrong JSON type;
// `v` other than 1 or another `kem_id`; an `enc` that is not unpadded base64url
// of a key any enclave could set up with, or a `ciphertext` that is not
// unpadded base64url or is too short to open (checkCiphertextLen); a
// request no enclave could answer (validateAnswerable); a sealed set the
// profile refuses (no `input`, `tool` sealed, duplicates); a cleartext
// `input` or `_bind`; a missing, empty or unbound `tool`; a sealed field also
// present in cleartext; and an envelope whose AAD cannot be computed.
//
// Not checked: decryption and whether the decrypted fields are the declared
// `sealed_fields`, which only the enclave can tell; and whether `key_id` and
// `signer_addr` name the provider the request is routed to, which this
// function is not told. A router knows that provider's attested key and signer
// and can compare them itself (SPEC §7.8): a request sealed to another key is
// one the enclave refuses.
//
// It does not copy `ciphertext`, and everything else it reads is bounded by
// maxToolCleartext, so what it allocates does not grow with the request; the
// time it takes does, linearly, as it scans the ciphertext.
func CheckToolRequest(req Request) error {
	p, spec := ProfileTool, profiles[ProfileTool]
	if _, sealed := req[e2eeKey]; !sealed {
		return fmt.Errorf("%s request is not sealed: no %q", p, e2eeKey)
	}
	if err := validateToolCleartextSize(p, "request", req, ""); err != nil {
		return err
	}
	var e requestE2EEMeta
	if err := readE2EEMeta(req, &e); err != nil {
		return err
	}
	if err := validateRequestNamesExact(p, spec, "request", req); err != nil {
		return err
	}
	// The names in `sealed_fields` are the opened request's fields; the enclave
	// checks them after decrypting, but they are on the wire already.
	sealedNames := make(map[string]json.RawMessage, len(e.SealedFields))
	for _, f := range e.SealedFields {
		sealedNames[f] = nil
	}
	if err := validateRequestNamesExact(p, spec, "sealed", sealedNames); err != nil {
		return err
	}
	if err := ValidateSealedFieldsFor(p, e.SealedFields); err != nil {
		return err
	}
	if err := validatePayloadSealedFor(p, e.SealedFields, req); err != nil {
		return err
	}
	if err := validatePinnedFor(p, req, e.SealedFields, e.UnboundFields); err != nil {
		return err
	}
	if err := validateRequestBoundPresent(p, spec, req); err != nil {
		return err
	}
	if err := validateRequestBoundNotUnbound(p, spec, e.UnboundFields); err != nil {
		return err
	}
	// OpenRequest's checks before it decrypts.
	if e.V != Version {
		return fmt.Errorf("unsupported envelope version %d", e.V)
	}
	if e.KEMID != KEMID {
		return fmt.Errorf("unsupported kem_id %q", e.KEMID)
	}
	if err := checkEnc(e.Enc, SealInfo); err != nil {
		return err
	}
	// It cannot open under any key.
	if err := checkCiphertextLen(e.Ciphertext.n, e.SealedFields); err != nil {
		return err
	}
	if err := validateAnswerable(e.KeyID, e.SignerAddr, e.ClientEphPub); err != nil {
		return err
	}
	// OpenRequest refuses a collision after decrypting; the names are enough.
	for _, f := range e.SealedFields {
		if _, clear := req[f]; clear {
			return fmt.Errorf("%s request carries %q both sealed and in cleartext", p, f)
		}
	}
	return checkAAD(req)
}

// validateAnswerable refuses a tool request no enclave could answer, though it
// could open it: a `key_id` or `signer_addr` that cannot name any enclave, or a
// `client_eph_pub` no response can be sealed to (not X25519, or a low-order
// point). The enclave would otherwise run the tool, then fail to seal, and the
// caller's error would look like the provider's. OpenRequestFor runs it on the
// tool profile, and CheckToolRequest with it.
func validateAnswerable(keyIDv, signer, clientEphPub string) error {
	if k, err := b64.DecodeString(keyIDv); err != nil || len(k) != 8 {
		return fmt.Errorf("key_id %q is not unpadded base64url of 8 bytes", keyIDv)
	}
	if !isSignerAddr(signer) {
		return fmt.Errorf("invalid signer_addr %q (want 0x followed by 40 hex)", signer)
	}
	pub, err := b64.DecodeString(clientEphPub)
	if err != nil {
		return fmt.Errorf("bad client_eph_pub: %w", err)
	}
	if len(pub) != clientEphPubLen {
		return fmt.Errorf("client_eph_pub must be %d bytes (X25519), got %d", clientEphPubLen, len(pub))
	}
	if _, _, err := crypto.SetupSender(pub, []byte(RespInfo)); err != nil {
		return fmt.Errorf("client_eph_pub cannot be sealed to: %w", err)
	}
	return nil
}

// checkEnc refuses an `enc` the opener could not set up a receiver with, for any
// key: not base64url, or not an X25519 public key the KEM accepts (wrong length,
// or a low-order point, whose shared secret is zero whatever the private key).
// It sets up a receiver with a throwaway key: for X25519, whether setup fails
// depends on `enc` alone.
func checkEnc(enc, info string) error {
	b, err := b64.DecodeString(enc)
	if err != nil {
		return fmt.Errorf("bad enc: %w", err)
	}
	priv, err := throwawayKey()
	if err != nil {
		return err
	}
	if _, err := crypto.SetupReceiver(priv, b, []byte(info)); err != nil {
		return fmt.Errorf("bad enc: %w", err)
	}
	return nil
}

var (
	throwawayOnce sync.Once
	throwawayPriv crypto.PrivateKey
	throwawayErr  error
)

func throwawayKey() (crypto.PrivateKey, error) {
	throwawayOnce.Do(func() {
		throwawayPriv, _, throwawayErr = crypto.GenerateRecipientKey()
	})
	return throwawayPriv, throwawayErr
}

// checkAAD computes a request's or a frame's AAD the way the opener does, from a
// copy of `_e2ee` without `ciphertext` (the AAD leaves it out anyway), so a
// message whose AAD cannot be canonicalized is refused without copying the
// payload.
func checkAAD(req map[string]json.RawMessage) error {
	var members map[string]rawRef
	if err := json.Unmarshal(req[e2eeKey], &members); err != nil {
		return fmt.Errorf("decode %q: %w", e2eeKey, err)
	}
	slim := make(map[string]json.RawMessage, len(members))
	for k, v := range members {
		if k == "ciphertext" {
			continue
		}
		slim[k] = json.RawMessage(v)
	}
	rawE2EE, err := json.Marshal(slim)
	if err != nil {
		return fmt.Errorf("encode %q: %w", e2eeKey, err)
	}
	env := make(map[string]json.RawMessage, len(req))
	for k, v := range req {
		env[k] = v
	}
	env[e2eeKey] = rawE2EE
	if _, err := aadFromEnvelope(env); err != nil {
		return err
	}
	return nil
}

// rawRef keeps a JSON value as a slice of the decoder's input rather than a
// copy, as json.RawMessage would make. Valid only while that input is: used
// within one call, on a message the caller does not change meanwhile.
type rawRef []byte

func (r *rawRef) UnmarshalJSON(b []byte) error {
	*r = b
	return nil
}

// maxToolCleartext bounds, on the tool profile, the bytes of a sealed request or
// frame outside its ciphertext (and outside a response's router-added
// `x_0g_trace`, when the frame declares it unbound), counted over the message as
// parsed: each top-level name and its raw value. A conforming message has well
// under 1 KiB there: the tool's name, the billed count and `_e2ee`'s metadata.
//
// The bound exists because the checks compute the AAD, whose canonical form
// takes time that grows faster than linearly with the members of an object and
// with nesting depth, and because a router runs those checks on the caller's
// input before forwarding. Within the bound the worst case measured is about
// 17 ms (a 16 KiB array nested ~8,000 deep); a depth limit would lower it.
// The §8 binding hash (FrameBinding) computes the AAD too and does not know
// the profile, so a party runs the bounded checks first (SPEC §7.8).
// Every party enforces it — sealers, openers and both key-free helpers — before
// the AAD is computed, so they keep agreeing on what they refuse and none of
// them canonicalizes an unbounded object.
const maxToolCleartext = 16 << 10

// maxToolMembers bounds the top-level members of a tool-profile message as
// received, before it is decoded (CheckToolMembers). Every member a message
// keeps after decoding counts at least one byte toward maxToolCleartext (its
// value), and at most one name is empty, so a message with more distinct
// members than this never passes the cleartext bound; this bound refuses only
// what that one would, or a message that repeats names.
const maxToolMembers = 16 << 10

// CheckToolMembers refuses a raw tool-profile message — a sealed request or a
// response frame, as received — that is not a JSON object, or that has more
// than 16384 top-level members (SPEC §7.8). It counts on the bytes, without
// decoding, so a repeated name counts each time it appears, though decoding
// keeps only the last. A party runs it before it decodes the message:
// decoding into a map merges repeated names, so CheckToolRequest,
// MatchToolResponse and OpenRequestFor, which take a decoded message, cannot
// tell them apart, and decoding millions of small members costs many times
// the message's size in memory.
//
// A body that does not start with '{' after whitespace, or that is not valid
// JSON, is refused with an error matching ErrNotJSONObject (errors.Is). The
// count runs first and stops at the limit, so a body starting with '{' that
// reaches it is refused for too many members, with another error, whether or
// not the rest is valid JSON.
//
// It allocates nothing that grows with body and takes time linear in it.
func CheckToolMembers(body []byte) error {
	i := 0
	for i < len(body) && isJSONSpace(body[i]) {
		i++
	}
	if i == len(body) || body[i] != '{' {
		return fmt.Errorf("%s message: %w", ProfileTool, ErrNotJSONObject)
	}
	// Commas one level deep, outside strings, separate top-level members.
	// The count assumes valid JSON; json.Valid below refuses the rest.
	depth, commas := 0, 0
	inString, escaped := false, false
	for _, b := range body[i:] {
		switch {
		case inString:
			switch {
			case escaped:
				escaped = false
			case b == '\\':
				escaped = true
			case b == '"':
				inString = false
			}
		case b == '"':
			inString = true
		case b == '{' || b == '[':
			depth++
		case b == '}' || b == ']':
			depth--
		case b == ',' && depth == 1:
			if commas++; commas >= maxToolMembers {
				return fmt.Errorf("%s message has more than %d top-level members", ProfileTool, maxToolMembers)
			}
		}
	}
	if !json.Valid(body) {
		return fmt.Errorf("%s message: %w", ProfileTool, ErrNotJSONObject)
	}
	return nil
}

// ErrNotJSONObject is what CheckToolMembers refuses a body with when it is not
// a valid JSON object and has not already been refused for too many members.
var ErrNotJSONObject = errors.New("not a valid JSON object")

// isJSONSpace reports whether b is JSON whitespace (RFC 8259 §2).
func isJSONSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r'
}

// ciphertextSpan records the length of a raw JSON value without keeping it.
type ciphertextSpan struct{ n int }

func (c *ciphertextSpan) UnmarshalJSON(b []byte) error {
	c.n = len(b)
	return nil
}

// boundedNames decodes a list of names only if it is short enough to sit within
// maxToolCleartext; a longer one is not decoded at all (the size check refuses
// the message anyway, since the list is counted).
type boundedNames struct{ names []string }

func (l *boundedNames) UnmarshalJSON(b []byte) error {
	if len(b) > maxToolCleartext {
		return nil
	}
	// Afresh: when the member is repeated, the decoder would otherwise reuse the
	// list before, and a `null` entry would keep the name it held there.
	l.names = nil
	return json.Unmarshal(b, &l.names)
}

// validateToolCleartextSize enforces maxToolCleartext on a sealed message.
// trace names a top-level field left out of the count when the message
// declares it unbound: the router adds it after sealing, and the AAD leaves it
// out. Declared bound, it is counted like any other field, since the AAD then
// covers it. It reads `_e2ee` once, keeping only the ciphertext's length and a
// short unbound list.
func validateToolCleartextSize(p Profile, what string, msg map[string]json.RawMessage, trace string) error {
	// A flag, not a name: "" is a valid top-level name, and would otherwise
	// be left out of the count.
	skipTrace := false
	var meta struct {
		Ciphertext ciphertextSpan `json:"ciphertext"`
		Unbound    boundedNames   `json:"unbound_fields"`
	}
	raw, sealed := msg[e2eeKey]
	decoded := sealed && json.Unmarshal(raw, &meta) == nil
	if decoded && trace != "" && slices.Contains(meta.Unbound.names, trace) {
		skipTrace = true
	}
	total := 0
	for k, v := range msg {
		if skipTrace && k == trace {
			continue
		}
		total += len(k) + len(v)
	}
	if decoded {
		total -= meta.Ciphertext.n
	}
	if total > maxToolCleartext {
		return fmt.Errorf("%s %s carries %d bytes outside its ciphertext; at most %d are allowed", p, what, total, maxToolCleartext)
	}
	return nil
}

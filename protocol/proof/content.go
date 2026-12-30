package proof

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"maps"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// The content signature (SPEC §8.3): what the broker signs when a request
// carries `_proof`, and what anyone holding the request, the response and the
// proof ID can check.
//
//	zg-sig-v1/content:<reqH>:<respH>
//	reqH  = sha256( salt ‖ JCS(request without model, stream_options, verify_tee) )
//	respH = sha256( salt ‖ JCS([each response JSON without model, x_0g_trace]) )
//
// Only top-level members are removed, and nothing else in the JSON is looked at,
// so the rule is the same for every chat format.

// The members left out are part of the scheme: changing either list needs a new
// scheme tag, or signatures already made would stop verifying (SPEC §9).
var (
	// contentRequestOmitted are the request members the gateway or the router
	// changes on the way, so the broker does not receive what the person sent.
	contentRequestOmitted = []string{"model", "stream_options", "verify_tee"}
	// contentResponseOmitted are the response members the router may change: the
	// unbound fields of a sealed response (SPEC §5.2).
	contentResponseOmitted = []string{"model", "x_0g_trace"}
)

// protocolFields never appear in the JSON a person holds. Finding one means the
// caller hashed a sealed message, or forgot to take the field out; the resulting
// signature would never verify, so the hash functions refuse it.
var protocolFields = []string{"_e2ee", "_bind", "_proof"}

var (
	// ErrContentRequest and ErrContentResponse say which half of the content does
	// not match its signed hash. A wrong salt gives both.
	ErrContentRequest  = errors.New("proof: the request does not match the signed hash")
	ErrContentResponse = errors.New("proof: the response does not match the signed hash")
	// ErrRepeatedMember refuses JSON in which an object names a member twice.
	ErrRepeatedMember = errors.New("a member is repeated")
)

// The reasons for which an answer has no content proof although the request asked for
// one. The enclave reports the first three in ChatSignature.ContentProofError. They are
// fixed words, so that none quotes the content.
const (
	// ContentProofNotCanonical: the response has no canonical form to hash, for
	// example because of a number out of range or a name given twice.
	ContentProofNotCanonical = "not_canonical"
	// ContentProofIncomplete: the response was cut short.
	ContentProofIncomplete = "incomplete"
	// ContentProofSignFailed: the enclave could not make the signature.
	ContentProofSignFailed = "sign_failed"
	// ContentProofMissing: the enclave gave no reason, or one this library does not
	// know.
	ContentProofMissing = "missing"
)

// NoContentProofReason is why s has no content proof, one of the constants above, or ""
// when it has one. It does not verify the proof.
func (s ChatSignature) NoContentProofReason() string {
	if p := s.ContentProof; p != nil && p.Text != "" && p.Signature != "" {
		return ""
	}
	switch s.ContentProofError {
	case ContentProofNotCanonical, ContentProofIncomplete, ContentProofSignFailed:
		return s.ContentProofError
	}
	return ContentProofMissing
}

// ContentProof is the content signature the broker returns as `content_proof`
// next to the ciphertext signature. It is signed the same way, with the same key.
type ContentProof struct {
	Text      string `json:"text"`
	Signature string `json:"signature"`
}

// ContentRequestHash is reqH. The broker calls it on the opened request after
// taking `_proof` and `_bind` out and before changing anything else; a verifier
// calls it on the request the person sent.
func ContentRequestHash(salt string, req map[string]json.RawMessage) ([32]byte, error) {
	if err := wire.ValidateContentSalt(salt); err != nil {
		return [32]byte{}, fmt.Errorf("proof: %w", err)
	}
	canonical, err := contentJSON(req, contentRequestOmitted)
	if err != nil {
		return [32]byte{}, fmt.Errorf("proof: content request: %w", err)
	}
	h := sha256.New()
	io.WriteString(h, salt)
	h.Write(canonical)
	return [32]byte(h.Sum(nil)), nil
}

// ContentResponseHasher computes respH one JSON at a time, so a stream need not
// be kept. The broker adds each frame as it is before sealing, its own closing
// frame included. Not safe for concurrent use.
type ContentResponseHasher struct {
	h     hash.Hash
	added bool
	err   error
}

// NewContentResponseHasher starts respH with the request's salt.
func NewContentResponseHasher(salt string) (*ContentResponseHasher, error) {
	if err := wire.ValidateContentSalt(salt); err != nil {
		return nil, fmt.Errorf("proof: %w", err)
	}
	h := sha256.New()
	io.WriteString(h, salt)
	return &ContentResponseHasher{h: h}, nil
}

// Add adds the next response JSON: the whole body of a non-streaming response,
// or one frame of a stream, in order. Anthropic's {"type":"ping"} is skipped,
// because SDKs drop it and the person never sees it. A ping that says anything else
// is hashed like any other object: an OpenAI client would show its content.
//
// An error is kept: Sum returns it too, so a frame that could not be hashed
// cannot be left out of a signature by mistake.
func (c *ContentResponseHasher) Add(frame map[string]json.RawMessage) error {
	if c.err != nil {
		return c.err
	}
	canonical, err := contentJSON(frame, contentResponseOmitted)
	if err != nil {
		c.err = fmt.Errorf("proof: content response: %w", err)
		return c.err
	}
	if string(canonical) == `{"type":"ping"}` {
		return nil
	}
	// The JCS form of an array is its elements' JCS forms, comma-separated, in
	// brackets.
	if c.added {
		io.WriteString(c.h, ",")
	} else {
		io.WriteString(c.h, "[")
	}
	c.added = true
	c.h.Write(canonical)
	return nil
}

// Sum finishes respH; the hasher takes no more frames after it. A response with
// no JSON in it is refused.
func (c *ContentResponseHasher) Sum() ([32]byte, error) {
	if c.err != nil {
		return [32]byte{}, c.err
	}
	if !c.added {
		return [32]byte{}, errors.New("proof: content response: no JSON to hash")
	}
	io.WriteString(c.h, "]")
	c.err = errors.New("proof: content response: already finished")
	return [32]byte(c.h.Sum(nil)), nil
}

// ContentResponseHash is respH over a complete response, for a caller that holds
// all of it.
func ContentResponseHash(salt string, frames []map[string]json.RawMessage) ([32]byte, error) {
	c, err := NewContentResponseHasher(salt)
	if err != nil {
		return [32]byte{}, err
	}
	for _, f := range frames {
		if err := c.Add(f); err != nil {
			return [32]byte{}, err
		}
	}
	return c.Sum()
}

// SignedTextContent is the exact text the broker signs.
func SignedTextContent(reqH, respH [32]byte) string {
	return formatText(SchemeContent, reqH, respH)
}

// contentJSON is the JCS form of obj without its omitted members.
func contentJSON(obj map[string]json.RawMessage, omitted []string) ([]byte, error) {
	for _, f := range protocolFields {
		if _, ok := obj[f]; ok {
			return nil, fmt.Errorf("carries the protocol field %q", f)
		}
	}
	return wire.CanonicalJSON(hashedMembers(obj, omitted))
}

// hashedMembers is obj without its omitted members.
func hashedMembers(obj map[string]json.RawMessage, omitted []string) map[string]json.RawMessage {
	kept := make(map[string]json.RawMessage, len(obj))
	maps.Copy(kept, obj)
	for _, f := range omitted {
		delete(kept, f)
	}
	return kept
}

// InexactNumbers returns the numbers in the content that the hashes fix only to
// about 16 digits, as the content writes them. JCS writes every number as a double,
// so one with more digits hashes like its neighbours, and one of them can be put in
// its place. A tool should name them beside a result that is good.
func InexactNumbers(req map[string]json.RawMessage, resp []map[string]json.RawMessage) ([]string, error) {
	objects := []map[string]json.RawMessage{hashedMembers(req, contentRequestOmitted)}
	for _, frame := range resp {
		objects = append(objects, hashedMembers(frame, contentResponseOmitted))
	}
	b, err := json.Marshal(objects) // keeps the digits
	if err != nil {
		return nil, fmt.Errorf("proof: content: %w", err)
	}
	var found []string
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	for {
		token, err := dec.Token()
		if err == io.EOF {
			return found, nil
		} else if err != nil {
			return nil, fmt.Errorf("proof: content: %w", err)
		}
		if n, ok := token.(json.Number); ok {
			// From 2^53 up two whole numbers can be one double. Below it a number is
			// at risk when it says more than its double does.
			f, _ := n.Float64()
			if math.Abs(f) >= 1<<53 || digits(n.String()) != digits(strconv.FormatFloat(f, 'e', -1, 64)) {
				found = append(found, n.String())
			}
		}
	}
}

// digits is the significant digits of number, a decimal one: 0.0120e5 gives 12.
func digits(number string) string {
	if i := strings.IndexAny(number, "eE"); i >= 0 {
		number = number[:i]
	}
	number = strings.NewReplacer("-", "", ".", "").Replace(number)
	return strings.Trim(number, "0")
}

// ParseContentRequest reads the request body a person sent.
//
// Like ParseContentResponse it refuses an object that names a member twice, with
// ErrRepeatedMember. Readers disagree on which of the two counts, so such a file
// could show one thing and verify as another.
func ParseContentRequest(body []byte) (map[string]json.RawMessage, error) {
	var raw json.RawMessage
	if err := json.Unmarshal(withoutBOM(body), &raw); err != nil {
		return nil, fmt.Errorf("proof: content request: %w", err)
	}
	req, err := decodeObject(raw)
	if err != nil {
		return nil, fmt.Errorf("proof: content request: %w", err)
	}
	return req, nil
}

// decodeObject decodes raw, one valid JSON value, as an object of members with
// different names. Objects further in are checked when they are hashed: JCS refuses a
// repeated name too, but a map has dropped the outermost ones by then.
func decodeObject(raw []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if t, err := dec.Token(); err != nil {
		return nil, err
	} else if t != json.Delim('{') {
		return nil, errors.New("not a JSON object")
	}
	obj := map[string]json.RawMessage{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, err
		}
		name, _ := t.(string) // the decoder takes no other token here
		if _, ok := obj[name]; ok {
			return nil, fmt.Errorf("%w: %.40q", ErrRepeatedMember, name)
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, err
		}
		obj[name] = v
	}
	return obj, nil
}

// ParseContentResponse reads the response body a person received and returns its
// JSON objects in order. It takes a JSON body, the raw text of an event stream,
// or a stream's objects saved one after another without the event lines.
//
// Only the JSON is signed, so an event stream is taken in no other form than a gateway
// writes it in (eventStreamData). An edit of the rest could otherwise hide a part of
// the answer from somebody who replays the file with an SDK, and it would still verify.
func ParseContentResponse(body []byte) ([]map[string]json.RawMessage, error) {
	if text := withoutBOM(body); bytes.HasPrefix(bytes.TrimLeft(text, " \t\r\n"), []byte("{")) {
		body = text
	} else {
		var err error
		if body, err = eventStreamData(body); err != nil {
			return nil, fmt.Errorf("proof: content response: %w", err)
		}
	}
	var frames []map[string]json.RawMessage
	for dec := json.NewDecoder(bytes.NewReader(body)); ; {
		var raw json.RawMessage
		err := dec.Decode(&raw)
		if err == io.EOF {
			break
		}
		var frame map[string]json.RawMessage
		if err == nil {
			frame, err = decodeObject(raw)
		}
		if err != nil {
			return nil, fmt.Errorf("proof: content response: JSON %d: %w", len(frames)+1, err)
		}
		frames = append(frames, frame)
	}
	if len(frames) == 0 {
		return nil, errors.New("proof: content response: no JSON found; for a stream, keep the raw event stream")
	}
	return frames, nil
}

// withoutBOM drops the byte order mark an editor may have saved a JSON file with.
func withoutBOM(body []byte) []byte {
	return bytes.TrimPrefix(body, []byte("\xef\xbb\xbf"))
}

// eventStreamData returns the data of an event stream, one JSON object a line, without
// the closing [DONE].
//
// The stream must be exactly what a gateway writes (SPEC §8.3): events of an optional
// line `event: <type>`, a line `data: <JSON object>` and an empty line. Every event has
// a name, which is its object's top-level `type`, or none has a name or a `type`. Two
// things that happen to a saved file are allowed: CRLF line ends, and no empty lines at
// its end. A client may then drop the last frame, which has no text.
func eventStreamData(body []byte) ([]byte, error) {
	switch {
	case bytes.HasPrefix(body, []byte("\xef\xbb\xbf")):
		return nil, errors.New("the event stream starts with a byte order mark, which some clients take for a part of its first line: save it without one")
	case !utf8.Valid(body):
		return nil, errors.New("the event stream is not UTF-8")
	}
	body = bytes.TrimRight(bytes.ReplaceAll(body, []byte("\r\n"), []byte("\n")), "\n")

	var all []byte
	var allNamed, done bool
	n := 0
	for event := range bytes.SplitSeq(body, []byte("\n\n")) {
		n++
		name, named := "", false
		if rest, ok := bytes.CutPrefix(event, []byte("event: ")); ok {
			line, data, _ := bytes.Cut(rest, []byte("\n"))
			name, named, event = string(line), true, data
		}
		data, ok := bytes.CutPrefix(event, []byte("data: "))
		switch {
		case !ok || bytes.ContainsAny(data, "\r\n"):
			return nil, fmt.Errorf("event %d is not in the form a gateway writes: keep the stream exactly as received", n)
		case done:
			return nil, fmt.Errorf("event %d comes after the [DONE], where clients stop reading", n)
		case string(data) == "[DONE]" && !named:
			done = true
			continue
		}
		var frame map[string]json.RawMessage
		if err := json.Unmarshal(data, &frame); err != nil {
			return nil, fmt.Errorf("the data of event %d is not a JSON object", n)
		}
		raw, typed := frame["type"]
		var typ *string
		if named != typed || named && (json.Unmarshal(raw, &typ) != nil || typ == nil || *typ != name) {
			return nil, fmt.Errorf("the name of event %d, %.40q, is not the type in its JSON, and clients may drop it for that", n, name)
		}
		if n > 1 && named != allNamed {
			return nil, fmt.Errorf("event %d: some events have an event: name and some have none, and clients may drop those", n)
		}
		allNamed = named
		all = append(append(all, data...), '\n')
	}
	return all, nil
}

// Verify checks the content signature against the request and the response a
// person holds. salt comes from the proof ID; expectedSigner is the provider's
// on-chain teeSignerAddress, never an address the broker reports.
//
// It fails closed, and reports everything that does not match, joined, so a tool
// can say which part is wrong: ErrContentRequest, ErrContentResponse, ErrSigner.
//
// A nil error does not cover the members the scheme leaves out: `model` in either
// half, `stream_options` and `verify_tee` in the request, and `x_0g_trace` in the
// response. Nor does it cover the last digits of what InexactNumbers returns. A tool
// must not present them as proven.
func (p ContentProof) Verify(salt string, req map[string]json.RawMessage, resp []map[string]json.RawMessage, expectedSigner string, recover RecoverFunc) error {
	if recover == nil {
		return errors.New("proof: no recover function supplied")
	}
	if strings.TrimSpace(expectedSigner) == "" {
		return errors.New("proof: no expected on-chain signer")
	}
	scheme, err := parseScheme(p.Text)
	if err != nil {
		return err
	}
	if scheme != SchemeContent {
		return fmt.Errorf("proof: unexpected scheme %q (want %q)", scheme, SchemeContent)
	}
	reqH, err := ContentRequestHash(salt, req)
	if err != nil {
		return err
	}
	respH, err := ContentResponseHash(salt, resp)
	if err != nil {
		return err
	}
	// parseScheme has checked the shape: exactly three parts.
	signed := strings.Split(p.Text, ":")
	var errs []error
	if signed[1] != hex.EncodeToString(reqH[:]) {
		errs = append(errs, ErrContentRequest)
	}
	if signed[2] != hex.EncodeToString(respH[:]) {
		errs = append(errs, ErrContentResponse)
	}
	return errors.Join(append(errs, verifySigner(p.Text, p.Signature, expectedSigner, recover))...)
}

// contentProofIDPrefix versions the ID's format, apart from the scheme's.
const contentProofIDPrefix = "pf1"

// ContentProofID is what a person keeps to have a response checked later. As
// text it is pf1_<chatKey>_<provider address>_<salt>: where the signature is, and
// the salt to hash with. Nobody else stores it. It is as private as the content,
// since its salt lets a short text be guessed from the signed hashes.
type ContentProofID struct {
	// ChatKey is the ZG-Res-Key of the response, the key the signature is stored
	// under.
	ChatKey string
	// Provider is the provider's on-chain address, 0x and 40 lowercase hex. The
	// serving URL and the signer are looked up from it.
	Provider string
	// Salt is what the request carried in `_proof`.
	Salt string
}

// Encode returns the ID as text, or an error when a part cannot be in one.
func (id ContentProofID) Encode() (string, error) {
	id.Provider = strings.ToLower(id.Provider)
	if err := id.validate(); err != nil {
		return "", err
	}
	return strings.Join([]string{contentProofIDPrefix, id.ChatKey, id.Provider, id.Salt}, "_"), nil
}

// ParseContentProofID reads an ID. A provider address in mixed case is accepted
// and returned in lower case.
func ParseContentProofID(s string) (ContentProofID, error) {
	parts := strings.Split(s, "_")
	if parts[0] != contentProofIDPrefix {
		return ContentProofID{}, fmt.Errorf("proof: not a content proof ID: it must start with %s_", contentProofIDPrefix)
	}
	if len(parts) != 4 {
		return ContentProofID{}, fmt.Errorf("proof: a content proof ID has 4 parts separated by _, got %d", len(parts))
	}
	id := ContentProofID{ChatKey: parts[1], Provider: strings.ToLower(parts[2]), Salt: parts[3]}
	if err := id.validate(); err != nil {
		return ContentProofID{}, err
	}
	return id, nil
}

// maxChatKeyLen is well above the UUID a broker uses.
const maxChatKeyLen = 128

// validate limits the chat key to letters, digits and hyphens: a verifier puts it
// in a URL path, and an ID comes from whoever wants the content checked.
func (id ContentProofID) validate() error {
	if id.ChatKey == "" || len(id.ChatKey) > maxChatKeyLen || strings.Trim(id.ChatKey, "-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz") != "" {
		return errors.New("proof: content proof ID: the chat key must be letters, digits and hyphens")
	}
	addr, ok := strings.CutPrefix(id.Provider, "0x")
	if !ok || len(addr) != 40 || strings.Trim(addr, "0123456789abcdef") != "" {
		return errors.New("proof: content proof ID: the provider must be 0x and 40 hex characters")
	}
	if err := wire.ValidateContentSalt(id.Salt); err != nil {
		return fmt.Errorf("proof: content proof ID: %w", err)
	}
	return nil
}

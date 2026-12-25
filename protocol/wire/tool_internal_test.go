package wire

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/protocol/crypto"
)

// sealToolRequestWith seals a tool request whose `_e2ee` carries one member no
// sealer here writes, inside the AAD: what a third-party client may send. The
// enclave's Open does not read the member, so it accepts the request.
func sealToolRequestWith(t *testing.T, member, value string) (crypto.PrivateKey, Request) {
	t.Helper()
	priv, pub, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	enc, sealer, err := crypto.SetupSender(pub, []byte(SealInfo))
	if err != nil {
		t.Fatal(err)
	}
	e2ee := map[string]json.RawMessage{
		"v":              json.RawMessage(`1`),
		"kem_id":         mustJSON(t, KEMID),
		"key_id":         mustJSON(t, b64.EncodeToString(keyID(pub))),
		"signer_addr":    mustJSON(t, "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
		"client_eph_pub": mustJSON(t, b64.EncodeToString(realEphPub(t))),
		"enc":            mustJSON(t, b64.EncodeToString(enc)),
		"sealed_fields":  json.RawMessage(`["input"]`),
		member:           json.RawMessage(value),
	}
	env := Request{"tool": json.RawMessage(`"web-search"`), e2eeKey: mustJSON(t, e2ee)}
	aad, err := aadFromEnvelope(env)
	if err != nil {
		t.Fatal(err)
	}
	ct, err := sealer.Seal([]byte(`{"input":{"query":"q"}}`), aad)
	if err != nil {
		t.Fatal(err)
	}
	e2ee["ciphertext"] = mustJSON(t, b64.EncodeToString(ct))
	env[e2eeKey] = mustJSON(t, e2ee)
	return priv, env
}

// realEphPub is a client ephemeral key a response can be sealed to.
func realEphPub(t *testing.T) []byte {
	t.Helper()
	_, pub, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func mustJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A request's `_e2ee` has no `final`, and the enclave ignores one. The router's
// check must ignore it too: refusing a request the enclave accepted and ran
// would fail a provider for the caller's doing.
func TestMatchToolResponseIgnoresMembersTheRequestDoesNotDefine(t *testing.T) {
	_, respPub, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	frame, err := SealResponseFor(ProfileTool, respPub, Response{
		"tool":   json.RawMessage(`"web-search"`),
		"output": json.RawMessage(`{}`),
		"usage":  json.RawMessage(`{"units":1}`),
	}, nil, "x_0g_trace")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []struct{ member, value string }{
		{"final", `"yes"`},
		{"final", `{}`},
		{"x_extra", `[1,2]`},
	} {
		t.Run(m.member+"="+m.value, func(t *testing.T) {
			priv, env := sealToolRequestWith(t, m.member, m.value)
			if _, err := OpenRequestFor(ProfileTool, priv, env); err != nil {
				t.Fatalf("premise: the enclave refused it: %v", err)
			}
			if err := MatchToolResponse(env, frame); err != nil {
				t.Errorf("MatchToolResponse refused a request the enclave accepts: %v", err)
			}
		})
	}
}

// b64Shape accepts exactly what b64.DecodeString does, for the JSON string
// holding it, and records the length it decodes to — escapes included, which it
// reads in place.
func TestB64ShapeAgreesWithTheDecoder(t *testing.T) {
	alphabet := []byte("ABab09-_=+/ &\n\r\t\b\f")
	short := map[byte]string{'\n': `\n`, '\r': `\r`, '\t': `\t`, '\b': `\b`, '\f': `\f`}
	rng := rand.New(rand.NewSource(1))
	for i := 0; i < 50000; i++ {
		s := make([]byte, rng.Intn(13))
		for j := range s {
			s[j] = alphabet[rng.Intn(len(alphabet))]
		}
		// Write the JSON string by hand, escaping some characters as \u00XX
		// (as a hostile sender may) and the rest as json.Marshal would.
		raw := []byte{'"'}
		for _, c := range s {
			esc, control := short[c]
			if rng.Intn(4) == 0 || control {
				if control && rng.Intn(2) == 0 {
					raw = append(raw, esc...)
					continue
				}
				// Either case of hex digit, as a sender may write either.
				format := `\u%04x`
				if rng.Intn(2) == 0 {
					format = `\u%04X`
				}
				raw = append(raw, []byte(fmt.Sprintf(format, c))...)
				continue
			}
			raw = append(raw, c)
		}
		raw = append(raw, '"')
		var str string
		if err := json.Unmarshal(raw, &str); err != nil {
			t.Fatalf("%s: not valid JSON: %v", raw, err)
		}
		var shape b64Shape
		gotErr := shape.UnmarshalJSON(raw)
		dec, wantErr := b64.DecodeString(str)
		if (gotErr == nil) != (wantErr == nil) {
			t.Fatalf("%s: b64Shape err = %v, decoder err = %v", raw, gotErr, wantErr)
		}
		if gotErr == nil && shape.n != len(dec) {
			t.Fatalf("%s: b64Shape length %d, decoder %d", raw, shape.n, len(dec))
		}
	}
	var shape b64Shape
	if err := shape.UnmarshalJSON([]byte(`null`)); err != nil || shape.n != 0 {
		t.Errorf("null: %v, n = %d", err, shape.n)
	}
	// An escape above ASCII whose low byte is an alphabet character.
	for _, raw := range []string{`"\u0141AAA"`, `"\u2d41AAA"`} {
		if err := shape.UnmarshalJSON([]byte(raw)); err == nil {
			t.Errorf("%s accepted", raw)
		}
	}
	for _, raw := range []string{`5`, `[]`, `{}`, `true`, `"\/AAA"`, `"\ud800\udc00AA"`, `"AA\"`} {
		if err := shape.UnmarshalJSON([]byte(raw)); err == nil {
			t.Errorf("%s accepted", raw)
		}
	}
}

// toolEnvCase is a tool request sealed properly, with its AAD computed over the
// edited envelope, so the enclave can only refuse it for its form, never for a
// broken AEAD.
type toolEnvCase struct {
	clear  map[string]string // top-level cleartext fields; "" deletes
	sealed map[string]string // sealed object; nil = {"input":{"query":"q"}}
	e2ee   map[string]string // `_e2ee` member edits; "" deletes
	ct     string            // raw `ciphertext` value to put in place of the real one
	pt     string            // raw plaintext to seal in place of the sealed object
}

func (c toolEnvCase) build(t *testing.T) (crypto.PrivateKey, Request) {
	t.Helper()
	priv, pub, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	enc, sealer, err := crypto.SetupSender(pub, []byte(SealInfo))
	if err != nil {
		t.Fatal(err)
	}
	sealed := c.sealed
	if sealed == nil {
		sealed = map[string]string{"input": `{"query":"q"}`}
	}
	names := make([]string, 0, len(sealed))
	pt := make(map[string]json.RawMessage, len(sealed))
	for k, v := range sealed {
		names = append(names, k)
		pt[k] = json.RawMessage(v)
	}
	e2ee := map[string]json.RawMessage{
		"v":              json.RawMessage(`1`),
		"kem_id":         mustJSON(t, KEMID),
		"key_id":         mustJSON(t, b64.EncodeToString(keyID(pub))),
		"signer_addr":    mustJSON(t, "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
		"client_eph_pub": mustJSON(t, b64.EncodeToString(realEphPub(t))),
		"enc":            mustJSON(t, b64.EncodeToString(enc)),
		"sealed_fields":  mustJSON(t, names),
	}
	for k, v := range c.e2ee {
		if v == "" {
			delete(e2ee, k)
		} else {
			e2ee[k] = json.RawMessage(v)
		}
	}
	env := Request{"tool": json.RawMessage(`"web-search"`)}
	for k, v := range c.clear {
		if v == "" {
			delete(env, k)
		} else {
			env[k] = json.RawMessage(v)
		}
	}
	env[e2eeKey] = rawJSON(t, e2ee)
	ptRaw := rawJSON(t, pt)
	if c.pt != "" {
		ptRaw = json.RawMessage(c.pt)
	}
	aad, err := aadFromEnvelope(env)
	if err != nil {
		// An envelope whose AAD cannot be computed: no sealer could have made
		// it, so it carries a dummy ciphertext.
		e2ee["ciphertext"] = mustJSON(t, b64.EncodeToString(make([]byte, 32)))
		env[e2eeKey] = rawJSON(t, e2ee)
		return priv, env
	}
	ct, err := sealer.Seal(ptRaw, aad)
	if err != nil {
		t.Fatal(err)
	}
	e2ee["ciphertext"] = mustJSON(t, b64.EncodeToString(ct))
	if c.ct != "" {
		e2ee["ciphertext"] = json.RawMessage(c.ct)
	}
	env[e2eeKey] = rawJSON(t, e2ee)
	return priv, env
}

// rawJSON marshals a map of raw values keeping each value's bytes as given
// (json.Marshal would compact and validate them, and refuse a duplicate-key
// object no more than this does).
func rawJSON(t *testing.T, m map[string]json.RawMessage) json.RawMessage {
	t.Helper()
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b []byte
	b = append(b, '{')
	for i, k := range keys {
		if i > 0 {
			b = append(b, ',')
		}
		kb, _ := json.Marshal(k)
		b = append(b, kb...)
		b = append(b, ':')
		b = append(b, m[k]...)
	}
	return append(b, '}')
}

var toolEnvCases = map[string]toolEnvCase{
	"honest":                 {},
	"final a string":         {e2ee: map[string]string{"final": `"yes"`}},
	"unknown member":         {e2ee: map[string]string{"x_extra": `[1]`}},
	"unbound model":          {e2ee: map[string]string{"unbound_fields": `["model"]`}},
	"unbound empty":          {e2ee: map[string]string{"unbound_fields": `[]`}},
	"extra cleartext field":  {clear: map[string]string{"note": `"x"`}},
	"v 2":                    {e2ee: map[string]string{"v": `2`}},
	"v a string":             {e2ee: map[string]string{"v": `"1"`}},
	"v missing":              {e2ee: map[string]string{"v": ""}},
	"kem_id other":           {e2ee: map[string]string{"kem_id": `"0x0021"`}},
	"kem_id a number":        {e2ee: map[string]string{"kem_id": `32`}},
	"key_id a number":        {e2ee: map[string]string{"key_id": `1`}},
	"signer_addr a number":   {e2ee: map[string]string{"signer_addr": `1`}},
	"client_eph_pub a list":  {e2ee: map[string]string{"client_eph_pub": `[]`}},
	"enc not base64url":      {e2ee: map[string]string{"enc": `"a+b/"`}},
	"enc short":              {e2ee: map[string]string{"enc": `"AAAA"`}},
	"enc zero point":         {e2ee: map[string]string{"enc": `"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"`}},
	"enc missing":            {e2ee: map[string]string{"enc": ""}},
	"ciphertext a number":    {ct: `5`},
	"ciphertext padded":      {ct: `"AAAA=="`},
	"ciphertext bad length":  {ct: `"AAAAA"`},
	"sealed without input":   {sealed: map[string]string{"note": `"x"`}, clear: map[string]string{}},
	"sealed tool":            {sealed: map[string]string{"input": `{}`, "tool": `"web-search"`}, clear: map[string]string{"tool": ""}},
	"sealed Input too":       {sealed: map[string]string{"input": `{}`, "Input": `{}`}},
	"sealed _e2ee":           {sealed: map[string]string{"input": `{}`, "_e2ee": `{}`}},
	"sealed set duplicated":  {e2ee: map[string]string{"sealed_fields": `["input","input"]`}},
	"sealed set empty":       {e2ee: map[string]string{"sealed_fields": `[]`}},
	"sealed set a string":    {e2ee: map[string]string{"sealed_fields": `"input"`}},
	"input in cleartext":     {clear: map[string]string{"input": `{}`}, sealed: map[string]string{"input": `{}`}},
	"bind in cleartext":      {clear: map[string]string{"_bind": `"AAAA"`}},
	"tool missing":           {clear: map[string]string{"tool": ""}},
	"tool empty":             {clear: map[string]string{"tool": `""`}},
	"tool a number":          {clear: map[string]string{"tool": `7`}},
	"tool unbound":           {e2ee: map[string]string{"unbound_fields": `["tool"]`}},
	"unbound a string":       {e2ee: map[string]string{"unbound_fields": `"tool"`}},
	"Tool beside tool":       {clear: map[string]string{"Tool": `"web-fetch"`}},
	"Unbound_fields member":  {e2ee: map[string]string{"Unbound_fields": `[]`}},
	"Sealed_fields member":   {e2ee: map[string]string{"Sealed_fields": `["input"]`}},
	"_E2EE beside _e2ee":     {clear: map[string]string{"_E2EE": `{}`}},
	"sealed and cleartext":   {clear: map[string]string{"note": `"x"`}, sealed: map[string]string{"input": `{}`, "note": `"y"`}},
	"duplicate key in field": {clear: map[string]string{"note": `{"a":1,"a":2}`}},
	"lone surrogate":         {clear: map[string]string{"note": `"\ud800"`}},
	"number out of range":    {clear: map[string]string{"note": `1e400`}},
	"ciphertext empty":       {ct: `""`},
	"ciphertext null":        {ct: `null`},
	"ciphertext short":       {ct: `"AAAA"`},
	// The smallest plaintext `{"input":0}` is 11 bytes: with the tag, 27.
	"smallest plaintext":   {sealed: map[string]string{"input": `0`}},
	"ciphertext tag only":  {ct: `"` + b64.EncodeToString(make([]byte, 16)) + `"`},
	"ciphertext one short": {ct: `"` + b64.EncodeToString(make([]byte, 26)) + `"`},
	// A name of one invalid byte decodes to U+FFFD (3 bytes): the smallest
	// plaintext holding it is shorter than the decoded name suggests.
	"invalid-UTF-8 name":           {sealed: map[string]string{"input": `0`, "\uFFFD": `0`}, pt: "{\"input\":0,\"\xff\":0}"},
	"invalid-UTF-8 name one short": {sealed: map[string]string{"input": `0`, "\uFFFD": `0`}, ct: `"` + b64.EncodeToString(make([]byte, 16+len("{\"input\":0,\"\xff\":0}")-1)) + `"`},
	"two invalid bytes":            {sealed: map[string]string{"input": `0`, "\uFFFD\uFFFD": `0`}, pt: "{\"input\":0,\"\xff\xff\":0}"},
	"two invalid bytes one short":  {sealed: map[string]string{"input": `0`, "\uFFFD\uFFFD": `0`}, ct: `"` + b64.EncodeToString(make([]byte, 16+len("{\"input\":0,\"\xff\xff\":0}")-1)) + `"`},
	"quote name":                   {sealed: map[string]string{"input": `0`, `"`: `0`}, pt: `{"input":0,"\"":0}`},
	"quote name one short":         {sealed: map[string]string{"input": `0`, `"`: `0`}, ct: `"` + b64.EncodeToString(make([]byte, 16+len(`{"input":0,"\"":0}`)-1)) + `"`},
	"control name":                 {sealed: map[string]string{"input": `0`, "\x01": `0`}, pt: `{"input":0,"\u0001":0}`},
	"control name one short":       {sealed: map[string]string{"input": `0`, "\x01": `0`}, ct: `"` + b64.EncodeToString(make([]byte, 16+len(`{"input":0,"\u0001":0}`)-1)) + `"`},
	"newline name":                 {sealed: map[string]string{"input": `0`, "\n": `0`}, pt: `{"input":0,"\n":0}`},
	"newline name one short":       {sealed: map[string]string{"input": `0`, "\n": `0`}, ct: `"` + b64.EncodeToString(make([]byte, 16+len(`{"input":0,"\n":0}`)-1)) + `"`},
	"fullwidth name":               {sealed: map[string]string{"input": `0`, "ｉ": `0`}, pt: `{"input":0,"ｉ":0}`},
	"fullwidth name one short":     {sealed: map[string]string{"input": `0`, "ｉ": `0`}, ct: `"` + b64.EncodeToString(make([]byte, 16+len(`{"input":0,"ｉ":0}`)-1)) + `"`},
	// A multi-byte name counts at its bytes: `{"input":0,"ſ":0}` is 18.
	"multi-byte name":           {sealed: map[string]string{"input": `0`, "ſ": `0`}},
	"multi-byte name one short": {sealed: map[string]string{"input": `0`, "ſ": `0`}, ct: `"` + b64.EncodeToString(make([]byte, 16+len(`{"input":0,"ſ":0}`)-1)) + `"`},
	// A top-level field named "" counts toward the bound like any other,
	// declared unbound or not.
	"empty name":           {clear: map[string]string{"": `"` + strings.Repeat("a", 17<<10) + `"`}},
	"unbound empty name":   {clear: map[string]string{"": `"` + strings.Repeat("a", 17<<10) + `"`}, e2ee: map[string]string{"unbound_fields": `[null]`}},
	"ciphertext 15 bytes":  {ct: `"AAAAAAAAAAAAAAAAAAAA"`},
	"ciphertext escaped":   {ct: `"\u0041AAA"`},
	"ciphertext newline":   {ct: `"AA\nAA"`},
	"client_eph_pub zero":  {e2ee: map[string]string{"client_eph_pub": `"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"`}},
	"client_eph_pub short": {e2ee: map[string]string{"client_eph_pub": `"AAAA"`}},
	"key_id long":          {e2ee: map[string]string{"key_id": `"` + b64.EncodeToString(make([]byte, 9)) + `"`}},
	// A request has no router-added trace: declared unbound, it still counts.
	"big unbound trace": {clear: map[string]string{"x_0g_trace": `"` + strings.Repeat("a", 17<<10) + `"`}, e2ee: map[string]string{"unbound_fields": `["x_0g_trace"]`}},
	// Names count as well as values.
	"long name":             {clear: map[string]string{strings.Repeat("n", 17<<10): `0`}},
	"client_eph_pub bad":    {e2ee: map[string]string{"client_eph_pub": `"!!"`}},
	"signer_addr bad":       {e2ee: map[string]string{"signer_addr": `"0x12"`}},
	"key_id bad":            {e2ee: map[string]string{"key_id": `"AAAA"`}},
	"_BIND beside":          {clear: map[string]string{"_BIND": `"x"`}},
	"sealed set empty name": {e2ee: map[string]string{"sealed_fields": `["input",""]`}},
	"unbound null entry":    {e2ee: map[string]string{"unbound_fields": `[null]`}},
	"v null":                {e2ee: map[string]string{"v": `null`}},
	"kem_id null":           {e2ee: map[string]string{"kem_id": `null`}},
	"sealed_fields null":    {e2ee: map[string]string{"sealed_fields": `null`}},
	"cleartext near limit":  {clear: map[string]string{"note": `"` + strings.Repeat("a", 15<<10) + `"`}},
	"cleartext over limit":  {clear: map[string]string{"note": `"` + strings.Repeat("a", 17<<10) + `"`}},
	"wide object":           {clear: map[string]string{"note": wideObject(5000)}},
	"junk _e2ee members":    {e2ee: map[string]string{"x_junk": `"` + strings.Repeat("a", 17<<10) + `"`}},
	"long unbound list":     {e2ee: map[string]string{"unbound_fields": `[` + strings.Repeat(`"model",`, 3000) + `"model"]`}},
}

// wideObject is a JSON object with n members: cheap to send, and slow to put in
// canonical form without the size bound.
func wideObject(n int) string {
	var b strings.Builder
	b.WriteByte('{')
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `"k%d":1`, i)
	}
	b.WriteByte('}')
	return b.String()
}

// toolEnvAccepted are the only cases a conforming enclave accepts.
var toolEnvAccepted = map[string]bool{
	"honest": true, "final a string": true, "unknown member": true,
	"unbound model": true, "unbound empty": true, "extra cleartext field": true,
	"cleartext near limit": true, "smallest plaintext": true,
	"invalid-UTF-8 name": true, "multi-byte name": true, "two invalid bytes": true,
	"quote name": true, "control name": true, "newline name": true, "fullwidth name": true,
	// `[null]` decodes to an empty name, which frees nothing; the enclave does
	// not check unbound names at open time, on any profile.
	"unbound null entry": true,
}

// Kai's two rules for CheckToolRequest (SPEC §7.8):
//  1. a request the enclave's OpenRequestFor refuses for its form, CheckToolRequest refuses;
//     and it refuses nothing the enclave accepts;
//  2. a request CheckToolRequest accepts, MatchToolResponse does not refuse for the request.
//
// Every case is sealed properly, so the enclave's refusals are all about form.
func TestCheckToolRequestAgreesWithTheEnclave(t *testing.T) {
	_, respPub, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	frame, err := SealResponseFor(ProfileTool, respPub, Response{
		"tool":   json.RawMessage(`"web-search"`),
		"output": json.RawMessage(`{}`),
		"usage":  json.RawMessage(`{"units":1}`),
	}, nil, "x_0g_trace")
	if err != nil {
		t.Fatal(err)
	}
	accepted := 0
	for name, c := range toolEnvCases {
		t.Run(name, func(t *testing.T) {
			priv, env := c.build(t)
			_, openErr := OpenRequestFor(ProfileTool, priv, env)
			checkErr := CheckToolRequest(env)
			if (openErr == nil) != (checkErr == nil) {
				t.Fatalf("enclave err = %v, CheckToolRequest err = %v", openErr, checkErr)
			}
			// Agreement alone would pass a rule weakened on both sides at once.
			if want := toolEnvAccepted[name]; (openErr == nil) != want {
				t.Fatalf("accepted = %v, want %v (enclave err = %v)", openErr == nil, want, openErr)
			}
			if checkErr != nil {
				return
			}
			accepted++
			if err := MatchToolResponse(env, frame); err != nil {
				t.Errorf("MatchToolResponse refused a request CheckToolRequest accepts: %v", err)
			}
		})
	}
	if accepted < 5 {
		t.Errorf("only %d cases accepted: the corpus no longer tests rule 2", accepted)
	}
}

func TestCheckToolRequestRefusesAnUnsealedRequest(t *testing.T) {
	if err := CheckToolRequest(Request{"tool": json.RawMessage(`"web-search"`), "input": json.RawMessage(`{}`)}); err == nil {
		t.Error("accepted a request without _e2ee")
	}
}

// e2eeMemberNames must list every `_e2ee` member E2EE and ResponseE2EE decode,
// or a new member escapes the case-variant rule.
func TestE2EEMemberNamesCoverTheStructs(t *testing.T) {
	want := map[string]bool{}
	for _, v := range []any{E2EE{}, ResponseE2EE{}, requestE2EEMeta{}, responseE2EEMeta{}} {
		ty := reflect.TypeOf(v)
		for i := 0; i < ty.NumField(); i++ {
			name, _, _ := strings.Cut(ty.Field(i).Tag.Get("json"), ",")
			if name != "" && name != "-" {
				want[name] = true
			}
		}
	}
	for name := range want {
		if !slices.Contains(e2eeMemberNames, name) {
			t.Errorf("e2eeMemberNames misses %q", name)
		}
	}
	for _, name := range e2eeMemberNames {
		if !want[name] {
			t.Errorf("e2eeMemberNames lists %q, which no struct decodes", name)
		}
	}
}

// toolFrameCase is a tool response frame sealed properly, its AAD computed over
// the edited frame, so the client's opener can refuse it only for its form.
type toolFrameCase struct {
	clear  map[string]string // cleartext fields; "" deletes
	sealed map[string]string // sealed object; nil = {"output":{}}
	e2ee   map[string]string // `_e2ee` member edits; "" deletes
	ct     string            // raw `ciphertext` to put in place of the real one
	after  map[string]string // fields added after sealing (an intermediary's)
	pt     string            // raw plaintext to seal in place of the sealed object
}

func (c toolFrameCase) build(t *testing.T) (crypto.PrivateKey, Response) {
	t.Helper()
	priv, pub, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	enc, sealer, err := crypto.SetupSender(pub, []byte(RespInfo))
	if err != nil {
		t.Fatal(err)
	}
	sealed := c.sealed
	if sealed == nil {
		sealed = map[string]string{"output": `{}`}
	}
	names := make([]string, 0, len(sealed))
	pt := make(map[string]json.RawMessage, len(sealed))
	for k, v := range sealed {
		names = append(names, k)
		pt[k] = json.RawMessage(v)
	}
	sort.Strings(names)
	e2ee := map[string]json.RawMessage{
		"v":              json.RawMessage(`1`),
		"enc":            mustJSON(t, b64.EncodeToString(enc)),
		"sealed_fields":  mustJSON(t, names),
		"unbound_fields": json.RawMessage(`["x_0g_trace"]`),
		"final":          json.RawMessage(`true`),
	}
	for k, v := range c.e2ee {
		if v == "" {
			delete(e2ee, k)
		} else {
			e2ee[k] = json.RawMessage(v)
		}
	}
	frame := Response{"tool": json.RawMessage(`"web-search"`), "usage": json.RawMessage(`{"units":1}`)}
	for k, v := range c.clear {
		if v == "" {
			delete(frame, k)
		} else {
			frame[k] = json.RawMessage(v)
		}
	}
	frame[e2eeKey] = rawJSON(t, e2ee)
	aad, err := aadFromEnvelope(frame)
	if err != nil {
		e2ee["ciphertext"] = mustJSON(t, b64.EncodeToString(make([]byte, 32)))
	} else {
		ptRaw := rawJSON(t, pt)
		if c.pt != "" {
			ptRaw = json.RawMessage(c.pt)
		}
		ct, err := sealer.Seal(ptRaw, aad)
		if err != nil {
			t.Fatal(err)
		}
		e2ee["ciphertext"] = mustJSON(t, b64.EncodeToString(ct))
	}
	if c.ct != "" {
		e2ee["ciphertext"] = json.RawMessage(c.ct)
	}
	frame[e2eeKey] = rawJSON(t, e2ee)
	for k, v := range c.after {
		frame[k] = json.RawMessage(v)
	}
	return priv, frame
}

var toolFrameCases = map[string]toolFrameCase{
	"honest":                {},
	"trace added":           {after: map[string]string{"x_0g_trace": `{"request_id":"r"}`}},
	"zero units":            {clear: map[string]string{"usage": `{"units":0}`}},
	"extra cleartext field": {clear: map[string]string{"note": `"x"`}},
	"extra sealed field":    {sealed: map[string]string{"output": `{}`, "note": `"x"`}},
	"unknown member":        {e2ee: map[string]string{"x_extra": `[1]`}},
	"no unbound set":        {e2ee: map[string]string{"unbound_fields": ""}},
	"v 2":                   {e2ee: map[string]string{"v": `2`}},
	"v a string":            {e2ee: map[string]string{"v": `"1"`}},
	"enc not base64url":     {e2ee: map[string]string{"enc": `"a+b/"`}},
	"enc zero point":        {e2ee: map[string]string{"enc": `"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"`}},
	"enc short":             {e2ee: map[string]string{"enc": `"AAAA"`}},
	"enc missing":           {e2ee: map[string]string{"enc": ""}},
	"ciphertext empty":      {ct: `""`},
	"ciphertext null":       {ct: `null`},
	"ciphertext short":      {ct: `"AAAA"`},
	// `{"output":0}` is 12 bytes; `{"note":0,"output":0}` is 21.
	"smallest plaintext":           {sealed: map[string]string{"output": `0`}},
	"smallest two fields":          {sealed: map[string]string{"output": `0`, "note": `0`}},
	"ciphertext tag only":          {ct: `"` + b64.EncodeToString(make([]byte, 16)) + `"`},
	"ciphertext one short":         {ct: `"` + b64.EncodeToString(make([]byte, 27)) + `"`},
	"invalid-UTF-8 name":           {sealed: map[string]string{"output": `0`, "\uFFFD": `0`}, pt: "{\"output\":0,\"\xff\":0}"},
	"invalid-UTF-8 name one short": {sealed: map[string]string{"output": `0`, "\uFFFD": `0`}, ct: `"` + b64.EncodeToString(make([]byte, 16+len("{\"output\":0,\"\xff\":0}")-1)) + `"`},
	"two invalid bytes":            {sealed: map[string]string{"output": `0`, "\uFFFD\uFFFD": `0`}, pt: "{\"output\":0,\"\xff\xff\":0}"},
	"two invalid bytes one short":  {sealed: map[string]string{"output": `0`, "\uFFFD\uFFFD": `0`}, ct: `"` + b64.EncodeToString(make([]byte, 16+len("{\"output\":0,\"\xff\xff\":0}")-1)) + `"`},
	"quote name":                   {sealed: map[string]string{"output": `0`, `"`: `0`}, pt: `{"output":0,"\"":0}`},
	"quote name one short":         {sealed: map[string]string{"output": `0`, `"`: `0`}, ct: `"` + b64.EncodeToString(make([]byte, 16+len(`{"output":0,"\"":0}`)-1)) + `"`},
	"control name":                 {sealed: map[string]string{"output": `0`, "\x01": `0`}, pt: `{"output":0,"\u0001":0}`},
	"control name one short":       {sealed: map[string]string{"output": `0`, "\x01": `0`}, ct: `"` + b64.EncodeToString(make([]byte, 16+len(`{"output":0,"\u0001":0}`)-1)) + `"`},
	"newline name":                 {sealed: map[string]string{"output": `0`, "\n": `0`}, pt: `{"output":0,"\n":0}`},
	"newline name one short":       {sealed: map[string]string{"output": `0`, "\n": `0`}, ct: `"` + b64.EncodeToString(make([]byte, 16+len(`{"output":0,"\n":0}`)-1)) + `"`},
	"fullwidth name":               {sealed: map[string]string{"output": `0`, "ｉ": `0`}, pt: `{"output":0,"ｉ":0}`},
	"fullwidth name one short":     {sealed: map[string]string{"output": `0`, "ｉ": `0`}, ct: `"` + b64.EncodeToString(make([]byte, 16+len(`{"output":0,"ｉ":0}`)-1)) + `"`},
	"multi-byte name":              {sealed: map[string]string{"output": `0`, "ſ": `0`}},
	"multi-byte name one short":    {sealed: map[string]string{"output": `0`, "ſ": `0`}, ct: `"` + b64.EncodeToString(make([]byte, 16+len(`{"output":0,"ſ":0}`)-1)) + `"`},
	"empty name":                   {clear: map[string]string{"": `"` + strings.Repeat("a", 17<<10) + `"`}},
	"two fields one short":         {sealed: map[string]string{"output": `0`, "note": `0`}, ct: `"` + b64.EncodeToString(make([]byte, 36)) + `"`},
	"ciphertext padded":            {ct: `"AAAA=="`},
	"ciphertext a number":          {ct: `5`},
	"not final":                    {e2ee: map[string]string{"final": `false`}},
	"final a string":               {e2ee: map[string]string{"final": `"yes"`}},
	"usage unbound":                {e2ee: map[string]string{"unbound_fields": `["usage","x_0g_trace"]`}},
	"tool unbound":                 {e2ee: map[string]string{"unbound_fields": `["tool","x_0g_trace"]`}},
	"other unbound":                {e2ee: map[string]string{"unbound_fields": `["note","x_0g_trace"]`}},
	"usage sealed":                 {sealed: map[string]string{"output": `{}`, "usage": `{"units":1}`}, clear: map[string]string{"usage": ""}},
	"tool sealed":                  {sealed: map[string]string{"output": `{}`, "tool": `"web-search"`}, clear: map[string]string{"tool": ""}},
	"output not sealed":            {sealed: map[string]string{"note": `"x"`}, clear: map[string]string{"output": `{}`}},
	"output both":                  {clear: map[string]string{"output": `{}`}},
	"tool missing":                 {clear: map[string]string{"tool": ""}},
	"units missing":                {clear: map[string]string{"usage": `{}`}},
	"units fractional":             {clear: map[string]string{"usage": `{"units":0.5}`}},
	"Tool beside tool":             {clear: map[string]string{"Tool": `"web-fetch"`}},
	"Units beside units":           {clear: map[string]string{"usage": `{"units":1,"Units":-7}`}},
	"sealed Tool":                  {sealed: map[string]string{"output": `{}`, "Tool": `"web-fetch"`}},
	"Unbound_fields member":        {e2ee: map[string]string{"Unbound_fields": `["x_0g_trace"]`}},
	"duplicate key in field":       {clear: map[string]string{"note": `{"a":1,"a":2}`}},
	"lone surrogate":               {clear: map[string]string{"note": `"\ud800"`}},
	"number out of range":          {clear: map[string]string{"note": `1e400`}},
	"big trace added":              {after: map[string]string{"x_0g_trace": `"` + strings.Repeat("a", 100<<10) + `"`}},
	"small bound trace":            {clear: map[string]string{"x_0g_trace": `{"a":1}`}, e2ee: map[string]string{"unbound_fields": ""}},
	"big bound trace":              {clear: map[string]string{"x_0g_trace": wideObject(5000)}, e2ee: map[string]string{"unbound_fields": ""}},
	"Unbound_fields frees trace":   {clear: map[string]string{"x_0g_trace": wideObject(5000)}, e2ee: map[string]string{"unbound_fields": `[]`, "Unbound_fields": `["x_0g_trace"]`}},
	"sealed set duplicated":        {e2ee: map[string]string{"sealed_fields": `["output","output"]`}},
	"sealed set empty name":        {e2ee: map[string]string{"sealed_fields": `["output",""]`}},
	"sealed set empty":             {e2ee: map[string]string{"sealed_fields": `[]`}},
	"sealed set a string":          {e2ee: map[string]string{"sealed_fields": `"output"`}},
	"sealed _e2ee":                 {sealed: map[string]string{"output": `{}`, "_e2ee": `{}`}},
	"unbound null entry":           {e2ee: map[string]string{"unbound_fields": `[null]`}},
	"X_0g_trace beside":            {clear: map[string]string{"X_0g_trace": `{}`}},
	"v null":                       {e2ee: map[string]string{"v": `null`}},
	"final null":                   {e2ee: map[string]string{"final": `null`}},
	"cleartext near limit":         {clear: map[string]string{"note": `"` + strings.Repeat("a", 15<<10) + `"`}},
	"cleartext over limit":         {clear: map[string]string{"note": `"` + strings.Repeat("a", 17<<10) + `"`}},
	"wide object":                  {clear: map[string]string{"note": wideObject(5000)}},
	"junk _e2ee members":           {e2ee: map[string]string{"x_junk": `"` + strings.Repeat("a", 17<<10) + `"`}},
}

// toolFrameAccepted are the only cases a conforming client accepts.
var toolFrameAccepted = map[string]bool{
	"honest": true, "trace added": true, "zero units": true, "extra cleartext field": true,
	"extra sealed field": true, "unknown member": true, "no unbound set": true,
	"big trace added": true, "cleartext near limit": true, "small bound trace": true,
	"smallest plaintext": true, "smallest two fields": true,
	"invalid-UTF-8 name": true, "multi-byte name": true, "two invalid bytes": true,
	"quote name": true, "control name": true, "newline name": true, "fullwidth name": true,
}

// MatchToolResponse refuses a sealed response exactly when the client's opener
// would, for its form, given the response names the requested tool.
func TestMatchToolResponseAgreesWithTheOpener(t *testing.T) {
	req := Request{"tool": json.RawMessage(`"web-search"`), "input": json.RawMessage(`{}`)}
	accepted := 0
	for name, c := range toolFrameCases {
		t.Run(name, func(t *testing.T) {
			priv, frame := c.build(t)
			_, openErr := OpenResponseFor(ProfileTool, priv, frame)
			matchErr := MatchToolResponse(req, frame)
			if (openErr == nil) != (matchErr == nil) {
				t.Fatalf("opener err = %v, MatchToolResponse err = %v", openErr, matchErr)
			}
			if want := toolFrameAccepted[name]; (openErr == nil) != want {
				t.Fatalf("accepted = %v, want %v (opener err = %v)", openErr == nil, want, openErr)
			}
			if openErr == nil {
				accepted++
			}
		})
	}
	if accepted < 5 {
		t.Errorf("only %d cases accepted: the corpus no longer tests agreement", accepted)
	}
}

// toolCleartextCount counts a message the way SPEC §7.8 defines the bound,
// independently of validateToolCleartextSize: every top-level name and raw
// value, less the raw `ciphertext` value inside `_e2ee`.
func toolCleartextCount(t *testing.T, msg map[string]json.RawMessage) int {
	t.Helper()
	n := 0
	for k, v := range msg {
		n += len(k) + len(v)
	}
	var e map[string]json.RawMessage
	if err := json.Unmarshal(msg[e2eeKey], &e); err != nil {
		t.Fatal(err)
	}
	return n - len(e["ciphertext"])
}

// The bound is inclusive at 16 KiB, and it is the same at the enclave and the
// router.
func TestToolCleartextBoundIsExact(t *testing.T) {
	_, base := toolEnvCase{clear: map[string]string{"note": `""`}}.build(t)
	// 16 KiB, as SPEC §7.8 writes it, not maxToolCleartext: the bound itself
	// is what is tested.
	const bound = 16384
	pad := bound - toolCleartextCount(t, base)
	for _, tc := range []struct {
		pad    int
		accept bool
	}{{pad, true}, {pad + 1, false}} {
		priv, env := toolEnvCase{clear: map[string]string{"note": `"` + strings.Repeat("a", tc.pad) + `"`}}.build(t)
		if got := toolCleartextCount(t, env); got != bound+tc.pad-pad {
			t.Fatalf("premise: count %d", got)
		}
		_, openErr := OpenRequestFor(ProfileTool, priv, env)
		checkErr := CheckToolRequest(env)
		if (openErr == nil) != tc.accept || (checkErr == nil) != tc.accept {
			t.Errorf("count %d: enclave err = %v, check err = %v, want accepted = %v", toolCleartextCount(t, env), openErr, checkErr, tc.accept)
		}
	}
}

// A trace the AAD covers counts toward the cleartext bound even when `_e2ee`
// repeats `unbound_fields`: the first list names the trace, the last one, which
// is the one the AAD reads, does not.
func TestToolBoundCountsATraceTheAADBinds(t *testing.T) {
	_, pub, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	ephPub := realEphPub(t)
	req, err := SealRequestFor(ProfileTool, pub, Request{
		"tool": json.RawMessage(`"web-search"`), "input": json.RawMessage(`{}`),
	}, nil, "0x"+strings.Repeat("ab", 20), ephPub)
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewResponseSealerFor(ProfileTool, ephPub, fieldTrace)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := s.SealFrame(Response{
		"tool": json.RawMessage(`"web-search"`), "usage": json.RawMessage(`{"units":1}`), "output": json.RawMessage(`{}`),
	}, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	e2ee := string(resp[e2eeKey])
	resp[e2eeKey] = json.RawMessage(e2ee[:len(e2ee)-1] + `,"unbound_fields":[null]}`)
	resp[fieldTrace] = json.RawMessage(`"` + strings.Repeat("a", maxToolCleartext) + `"`)
	// The size check itself, before the one on repeated members.
	if err := validateToolCleartextSize(ProfileTool, "response frame", resp, fieldTrace); err == nil {
		t.Error("the size check left out a trace the AAD covers")
	}
	if err := MatchToolResponse(req, resp); err == nil {
		t.Error("accepted a bound trace over maxToolCleartext")
	}
}

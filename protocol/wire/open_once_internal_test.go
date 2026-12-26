package wire

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/protocol/crypto"
)

// The implementations before the open read `_e2ee` once, kept as references:
// the new ones must decide and compute exactly as these did.

func aadFromEnvelopeReference(env map[string]json.RawMessage) ([]byte, error) {
	out := make(map[string]json.RawMessage, len(env))
	for k, v := range env {
		out[k] = v
	}
	rawE2EE, ok := out[e2eeKey]
	if !ok {
		return nil, fmt.Errorf("envelope missing %q", e2eeKey)
	}
	var e2ee map[string]json.RawMessage
	if err := json.Unmarshal(rawE2EE, &e2ee); err != nil {
		return nil, fmt.Errorf("decode %q for aad: %w", e2eeKey, err)
	}
	// Exclude the intermediary-mutable fields from the AAD (SPEC §5.2). The
	// `unbound_fields` list itself stays inside `_e2ee` (restored below), so it
	// remains bound — an attacker cannot enlarge the set without changing the
	// AAD. Strict (H1): it MUST be a JSON array of strings; anything else (a
	// string, number, object) fails closed here, before Open. Absent/`null` →
	// exclude nothing. `_e2ee` itself is never excludable (re-added below).
	if rawUnbound, ok := e2ee["unbound_fields"]; ok {
		var unbound []string
		if err := json.Unmarshal(rawUnbound, &unbound); err != nil {
			return nil, fmt.Errorf("unbound_fields must be an array of strings: %w", err)
		}
		for _, f := range unbound {
			delete(out, f)
		}
	}
	delete(e2ee, "ciphertext")
	cleaned, err := json.Marshal(e2ee)
	if err != nil {
		return nil, err
	}
	out[e2eeKey] = cleaned
	return canonicalJSON(out)
}

func frameBindingReference(env map[string]json.RawMessage) (aad, ct []byte, err error) {
	aad, err = aadFromEnvelopeReference(env)
	if err != nil {
		return nil, nil, err
	}
	rawE2EE, ok := env[e2eeKey]
	if !ok {
		return nil, nil, fmt.Errorf("envelope missing %q", e2eeKey)
	}
	var meta struct {
		Ciphertext string `json:"ciphertext"`
	}
	if err := json.Unmarshal(rawE2EE, &meta); err != nil {
		return nil, nil, fmt.Errorf("decode %q for binding: %w", e2eeKey, err)
	}
	if meta.Ciphertext == "" {
		return nil, nil, fmt.Errorf("envelope %q carries no ciphertext to bind", e2eeKey)
	}
	ct, err = b64.DecodeString(meta.Ciphertext)
	if err != nil {
		return nil, nil, fmt.Errorf("decode ciphertext for binding: %w", err)
	}
	return aad, ct, nil
}

// e2eeVariants are `_e2ee` values, conforming and not, around the ciphertext:
// how it is written, its type, its name.
var e2eeVariants = []string{
	`{"v":1,"ciphertext":"QUJD"}`,
	`{"v":1,"ciphertext":"QUJDRA"}`,
	`{"v":1,"ciphertext":"-_-_"}`,
	`{"v":1,"ciphertext":""}`,
	`{"v":1,"ciphertext":"QU\u004aD"}`,
	`{"v":1,"ciphertext":"QUJD\n"}`,
	`{"v":1,"ciphertext":"QUJD\/"}`,
	`{"v":1,"ciphertext":"QUJD="}`,
	`{"v":1,"ciphertext":"QUJ+"}`,
	`{"v":1,"ciphertext":"Q"}`,
	`{"v":1,"ciphertext":"QU` + "\xff" + `D"}`,
	`{"v":1,"ciphertext":"QU\uFFFDD"}`,
	`{"v":1,"ciphertext":null}`,
	`{"v":1,"ciphertext":1}`,
	`{"v":1,"ciphertext":true}`,
	`{"v":1,"ciphertext":{}}`,
	`{"v":1,"ciphertext":["QUJD"]}`,
	`{"v":1}`,
	`{"v":1,"Ciphertext":"QUJD"}`,
	`{"v":1,"CIPHERTEXT":"QUJD","ciphertext":"QUFB"}`,
	`{"v":1,"ciphertext":"QUFB","CIPHERTEXT":"QUJD"}`,
	`{"v":1,"ciphertext":"QUFB","ciphertext":"QUJD"}`,
	`{"v":1,"ciphertext":"QUFB","ciphertext":1}`,
	`{"v":1,"ciphertext":1,"ciphertext":"QUJD"}`,
	`{"v":1,"ciphertext":{},"ciphertext":"QUJD"}`,
	`{"v":1,"ciphertext":true,"ciphertext":"QUJD"}`,
	`{"v":1,"ciphertext":[],"ciphertext":"QUJD"}`,
	`{"v":1,"Ciphertext":1,"ciphertext":"QUJD"}`,
	`{"v":1,"ciphertext":"QUJD","ciphertext":null}`,
	`{"v":1,"ciphertext":null,"ciphertext":"QUJD"}`,
	`{"v":1,"ciphertext":"QU\u004aD","ciphertext":null}`,
	`{"v":1,"ciphertext":"QUJD","Ciphertext":null}`,
	`{"v":"1","ciphertext":"QUJD"}`,
	`{"v":1,"sealed_fields":"input","ciphertext":"QUJD"}`,
	`{"v":1,"sealed_fields":["input"],"unbound_fields":["model"],"ciphertext":"QUJD","kem_id":"x","enc":"AA"}`,
	`{"v":1,"unbound_fields":"model","ciphertext":"QUJD"}`,
	`{"v":1,"unbound_fields":null,"ciphertext":"QUJD"}`,
	`{"v":1,"ciphertext":"QUJD","extra":{"a":[1,2]},"n":null}`,
	`null`,
	`[]`,
	`"x"`,
	`1`,
}

func TestReadRequestMetaDecodesAsE2EE(t *testing.T) {
	for _, raw := range e2eeVariants {
		t.Run(raw, func(t *testing.T) {
			env := Request{e2eeKey: json.RawMessage(raw)}
			want, wantErr := env.E2EE()
			got, gotErr := readRequestMeta(env)
			if (wantErr == nil) != (gotErr == nil) {
				t.Fatalf("E2EE() err = %v, readRequestMeta err = %v", wantErr, gotErr)
			}
			if wantErr != nil {
				return
			}
			wantCT, wantCTErr := b64.DecodeString(want.Ciphertext)
			gotCT, gotCTErr := got.ciphertext()
			if (wantCTErr == nil) != (gotCTErr == nil) || !bytes.Equal(wantCT, gotCT) {
				t.Fatalf("ciphertext = %x, %v; want %x, %v", gotCT, gotCTErr, wantCT, wantCTErr)
			}
			// Everything but the ciphertext, which got may hold as a slice.
			gotE, wantE := got.E2EE, want
			gotE.Ciphertext, wantE.Ciphertext = "", ""
			if !reflect.DeepEqual(gotE, wantE) {
				t.Fatalf("decoded %+v, want %+v", gotE, wantE)
			}
		})
	}
	if _, err := readRequestMeta(Request{}); err == nil {
		t.Fatal("an envelope without _e2ee was read")
	}
}

func TestAADAndFrameBindingAsBefore(t *testing.T) {
	for _, raw := range e2eeVariants {
		for _, extra := range []string{``, `"model":"m",`, `"model":null,`} {
			body := `{` + extra + `"tool":"web-search","_e2ee":` + raw + `}`
			t.Run(body, func(t *testing.T) {
				var env map[string]json.RawMessage
				if err := json.Unmarshal([]byte(body), &env); err != nil {
					t.Skip("not an object")
				}
				wantAAD, wantErr := aadFromEnvelopeReference(env)
				gotAAD, gotErr := aadFromEnvelope(env)
				if (wantErr == nil) != (gotErr == nil) || !bytes.Equal(wantAAD, gotAAD) {
					t.Fatalf("aad = %q, %v; want %q, %v", gotAAD, gotErr, wantAAD, wantErr)
				}
				wa, wc, wantErr := frameBindingReference(env)
				ga, gc, gotErr := FrameBinding(env)
				if (wantErr == nil) != (gotErr == nil) || !bytes.Equal(wa, ga) || !bytes.Equal(wc, gc) {
					t.Fatalf("FrameBinding = %q %x %v; want %q %x %v", ga, gc, gotErr, wa, wc, wantErr)
				}
			})
		}
	}
}

// The opened request's values alias the decrypted plaintext; appending to one
// must not write over another. The decoder of the pinned toolchain already caps
// the slices it hands out, so there this holds without openRequest's own cap;
// a decoder that does not cap them would fail it without that cap.
func TestOpenedValuesDoNotOverlap(t *testing.T) {
	priv, pub, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	req := Request{
		"model":       json.RawMessage(`"m"`),
		"messages":    json.RawMessage(`[{"role":"user","content":"hi"}]`),
		"tools":       json.RawMessage(`[{"type":"function","function":{"name":"f"}}]`),
		"tool_choice": json.RawMessage(`"auto"`),
	}
	env, err := SealRequestFor(ProfileChat, pub, req, []string{"messages", "tools", "tool_choice"}, "0x"+fmt.Sprintf("%040x", 0xaa), realEphPub(t))
	if err != nil {
		t.Fatal(err)
	}
	opened, err := OpenRequestFor(ProfileChat, priv, env)
	if err != nil {
		t.Fatal(err)
	}
	before := map[string]string{}
	for k, v := range opened {
		before[k] = string(v)
	}
	for k := range opened {
		_ = append(opened[k], "XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX"...)
	}
	for k, v := range opened {
		if string(v) != before[k] {
			t.Errorf("%q changed to %s after appending to the others", k, v)
		}
	}
}

// OpenRequestFor reads the pins against the right `_e2ee` list: a pinned field
// declared unbound is refused as unbound, one sealed is refused as sealed.
func TestOpenRequestForReadsPinsAgainstTheRightList(t *testing.T) {
	priv, pub, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	req := Request{
		"model":           json.RawMessage(`"m"`),
		"prompt":          json.RawMessage(`"a cat"`),
		"response_format": json.RawMessage(`"b64_json"`),
	}
	signer := "0x" + fmt.Sprintf("%040x", 0xaa)
	for _, c := range []struct {
		name            string
		sealed, unbound []string
		want            string
	}{
		{"unbound", []string{"prompt"}, []string{"response_format"}, "cannot be unbound"},
		{"sealed", []string{"prompt", "response_format"}, nil, "must stay CLEARTEXT"},
	} {
		t.Run(c.name, func(t *testing.T) {
			env := sealRaw(t, pub, req, c.sealed, c.unbound, signer)
			_, err = OpenRequestFor(ProfileImage, priv, env)
			if err == nil || !bytes.Contains([]byte(err.Error()), []byte(c.want)) {
				t.Fatalf("err = %v, want one containing %q", err, c.want)
			}
		})
	}
}

// sealRaw seals req with exactly the given sets, running no checks: what a
// third-party sender may build.
func sealRaw(t *testing.T, pub crypto.PublicKey, req Request, sealed, unbound []string, signer string) Request {
	t.Helper()
	enc, sealer, err := crypto.SetupSender(pub, []byte(SealInfo))
	if err != nil {
		t.Fatal(err)
	}
	env, inner := Request{}, Request{}
	for k, v := range req {
		env[k] = v
	}
	for _, f := range sealed {
		inner[f] = req[f]
		delete(env, f)
	}
	e := E2EE{
		V: Version, KEMID: KEMID, KeyID: b64.EncodeToString(keyID(pub)), SignerAddr: signer,
		ClientEphPub: b64.EncodeToString(realEphPub(t)), Enc: b64.EncodeToString(enc),
		SealedFields: sealed, UnboundFields: unbound,
	}
	if err := env.setE2EE(e); err != nil {
		t.Fatal(err)
	}
	aad, err := aadFromEnvelope(env)
	if err != nil {
		t.Fatal(err)
	}
	ct, err := sealer.Seal(mustJSON(t, inner), aad)
	if err != nil {
		t.Fatal(err)
	}
	e.Ciphertext = b64.EncodeToString(ct)
	if err := env.setE2EE(e); err != nil {
		t.Fatal(err)
	}
	return env
}

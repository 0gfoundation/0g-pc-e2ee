package wire_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/protocol/crypto"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// acceptingChatRequest seals a bound chat request that also accepts row
// refusals (default sealed set), and returns the envelope and both ends' keys.
func acceptingChatRequest(t *testing.T) (env wire.Request, encPriv, ephPriv crypto.PrivateKey, ephPub crypto.PublicKey) {
	t.Helper()
	encPriv, encPub, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	ephPriv, ephPub, err = crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	req := wire.Request{
		"model":    json.RawMessage(`"m"`),
		"messages": json.RawMessage(`[{"role":"user","content":"hi"}]`),
		"stop":     json.RawMessage(`["END"]`),
	}
	if req, err = wire.AttachResponseBind(wire.ProfileChat, req, ephPriv); err != nil {
		t.Fatal(err)
	}
	if req, err = wire.AttachAccept(wire.ProfileChat, req, wire.FeatureRowRefusal); err != nil {
		t.Fatal(err)
	}
	env, err = wire.SealRequestFor(wire.ProfileChat, encPub, req, nil, testProvider, ephPub)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	return env, encPriv, ephPriv, ephPub
}

// The whole path: the sender attaches `_bind` and `_accept`, the enclave sees
// both and strips both before upstream, seals a refusal, and the sender opens
// it.
func TestRowRefusalRoundTrip(t *testing.T) {
	env, encPriv, ephPriv, ephPub := acceptingChatRequest(t)
	if _, ok := env["_accept"]; ok {
		t.Fatal("_accept is in the envelope's cleartext half")
	}
	opened, err := wire.OpenRequestFor(wire.ProfileChat, encPriv, env)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	bind, fwd, err := wire.TakeResponseBind(wire.ProfileChat, opened)
	if err != nil {
		t.Fatal(err)
	}
	accepts, fwd, err := wire.TakeAccept(fwd, bind)
	if err != nil {
		t.Fatal(err)
	}
	if !accepts {
		t.Fatal("a bound request naming row-refusal was read as not accepting")
	}
	for _, k := range []string{"_bind", "_accept"} {
		if _, ok := fwd[k]; ok {
			t.Fatalf("the request forwarded upstream still carries %s", k)
		}
	}
	if _, ok := fwd["stop"]; !ok {
		t.Fatal("TakeAccept dropped a model parameter")
	}

	reqE2EE, err := env.E2EE()
	if err != nil {
		t.Fatal(err)
	}
	want := wire.Refusal{Code: wire.RefusalRowUnsupportedParameter, Param: "stop"}
	frame, err := wire.SealRefusal(ephPub, bind, reqE2EE.Enc, want)
	if err != nil {
		t.Fatal(err)
	}
	if len(frame) != 1 {
		t.Fatalf("refusal frame carries cleartext: %v", frame)
	}
	body, err := json.Marshal(frame)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "stop") || strings.Contains(string(body), wire.RefusalRowUnsupportedParameter) {
		t.Fatalf("refusal body shows its content in the clear: %s", body)
	}
	got, err := wire.OpenRefusal(ephPriv, body, reqE2EE.Enc)
	if err != nil {
		t.Fatalf("open refusal: %v", err)
	}
	want.Request = reqE2EE.Enc
	if *got != want {
		t.Fatalf("refusal = %+v, want %+v", *got, want)
	}
}

// What anyone holding only the request's cleartext can build — a base-mode
// seal to client_eph_pub, or a bound seal with a different value — must not
// open as a refusal.
func TestRowRefusalForgeriesFail(t *testing.T) {
	_, _, ephPriv, ephPub := acceptingChatRequest(t)
	r := wire.Refusal{Code: wire.RefusalRowUnsupportedParameter, Param: "stop"}

	t.Run("wrong binding value", func(t *testing.T) {
		other := make([]byte, 32)
		frame, err := wire.SealRefusal(ephPub, other, testReqEnc, r)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := json.Marshal(frame)
		if _, err := wire.OpenRefusal(ephPriv, body, testReqEnc); err == nil {
			t.Fatal("a refusal sealed under another binding value opened")
		}
	})

	t.Run("base mode, refusal shape", func(t *testing.T) {
		// The router's best attempt: base-mode HPKE to the cleartext
		// client_eph_pub, in exactly the refusal frame's shape.
		frame, err := wire.SealBaseModeRefusalForTest(ephPub, r)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := json.Marshal(frame)
		if _, err := wire.OpenRefusal(ephPriv, body, testReqEnc); err == nil {
			t.Fatal("a base-mode refusal opened: the router could forge one")
		}
	})
}

// Only the exact shape opens: cleartext beside `_e2ee`, an unbound set, a
// non-final frame, another sealed set, or a body that is not JSON.
func TestOpenRefusalShape(t *testing.T) {
	_, encPriv, ephPriv, ephPub := acceptingChatRequest(t)
	_ = encPriv
	bind, err := wire.DeriveResponseBind(ephPriv)
	if err != nil {
		t.Fatal(err)
	}
	good, err := wire.SealRefusal(ephPub, bind, testReqEnc, wire.Refusal{Code: wire.RefusalRowUnsupportedParameter})
	if err != nil {
		t.Fatal(err)
	}
	edit := func(f func(frame wire.Response, e map[string]json.RawMessage)) []byte {
		frame := wire.Response{}
		for k, v := range good {
			frame[k] = v
		}
		var e map[string]json.RawMessage
		_ = json.Unmarshal(frame["_e2ee"], &e)
		f(frame, e)
		frame["_e2ee"], _ = json.Marshal(e)
		b, _ := json.Marshal(frame)
		return b
	}
	for name, body := range map[string][]byte{
		"cleartext member": edit(func(fr wire.Response, _ map[string]json.RawMessage) { fr["x_0g_trace"] = json.RawMessage(`{}`) }),
		"unbound set":      edit(func(_ wire.Response, e map[string]json.RawMessage) { e["unbound_fields"] = json.RawMessage(`["x"]`) }),
		"not final":        edit(func(_ wire.Response, e map[string]json.RawMessage) { e["final"] = json.RawMessage(`false`) }),
		"other sealed set": edit(func(_ wire.Response, e map[string]json.RawMessage) {
			e["sealed_fields"] = json.RawMessage(`["choices"]`)
		}),
		"tampered ciphertext": edit(func(_ wire.Response, e map[string]json.RawMessage) { e["ciphertext"] = json.RawMessage(`"AAAA"`) }),
		"not JSON":            []byte(`<html>`),
		"broker string":       []byte(`{"error":"e2ee: open failed"}`),
	} {
		if _, err := wire.OpenRefusal(ephPriv, body, testReqEnc); err == nil {
			t.Errorf("%s: opened as a refusal", name)
		}
	}
	gb, _ := json.Marshal(good)
	if _, err := wire.OpenRefusal(ephPriv, gb, testReqEnc); err != nil {
		t.Fatalf("the unedited frame failed to open: %v", err)
	}
}

// `_accept` needs `_bind`, must be sealed, and is acted on only when bound.
func TestAcceptRules(t *testing.T) {
	req := wire.Request{"model": json.RawMessage(`"m"`), "messages": json.RawMessage(`[]`)}
	if _, err := wire.AttachAccept(wire.ProfileChat, req, wire.FeatureRowRefusal); err == nil {
		t.Fatal("_accept attached to a request without _bind")
	}

	ephPriv, ephPub, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	_, encPub, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	bound, err := wire.AttachResponseBind(wire.ProfileChat, req, ephPriv)
	if err != nil {
		t.Fatal(err)
	}
	acc, err := wire.AttachAccept(wire.ProfileChat, bound, wire.FeatureRowRefusal)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wire.AttachAccept(wire.ProfileChat, bound); err == nil {
		t.Fatal("_accept attached with no features")
	}
	if _, err := wire.AttachAccept(wire.ProfileChat, acc, wire.FeatureRowRefusal); err == nil {
		t.Fatal("a second _accept was attached")
	}
	if _, err := wire.SealRequestFor(wire.ProfileChat, encPub, acc, []string{"messages", "_bind"}, testProvider, ephPub); err == nil ||
		!strings.Contains(err.Error(), "_accept") {
		t.Fatalf("sealing with _accept in the clear: err = %v", err)
	}

	// Enclave side: no bind → not accepted, but still stripped.
	ok, fwd, err := wire.TakeAccept(wire.Request{"_accept": json.RawMessage(`["row-refusal"]`), "messages": json.RawMessage(`[]`)}, nil)
	if err != nil || ok {
		t.Fatalf("unbound request: accepts = %v, err = %v; want false, nil", ok, err)
	}
	if _, has := fwd["_accept"]; has {
		t.Fatal("_accept forwarded upstream")
	}
	// A feature list without row-refusal.
	if ok, _, _ := wire.TakeAccept(wire.Request{"_accept": json.RawMessage(`["other"]`)}, make([]byte, 32)); ok {
		t.Fatal("a list without row-refusal was read as accepting")
	}
	// Not an array of strings.
	for _, bad := range []string{`"row-refusal"`, `null`, `[1]`} {
		if _, _, err := wire.TakeAccept(wire.Request{"_accept": json.RawMessage(bad)}, make([]byte, 32)); err == nil {
			t.Fatalf("_accept %s was accepted", bad)
		}
	}
	// Absent → unchanged.
	in := wire.Request{"messages": json.RawMessage(`[]`)}
	if ok, fwd, err := wire.TakeAccept(in, make([]byte, 32)); ok || err != nil || len(fwd) != 1 {
		t.Fatalf("absent _accept: accepts = %v, fwd = %v, err = %v", ok, fwd, err)
	}
}

func TestSealRefusalRefuses(t *testing.T) {
	_, ephPub, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wire.SealRefusal(ephPub, nil, testReqEnc, wire.Refusal{Code: "x"}); err == nil {
		t.Fatal("an unbound refusal was sealed")
	}
	if _, err := wire.SealRefusal(ephPub, make([]byte, 64), testReqEnc, wire.Refusal{Code: "x"}); err == nil {
		t.Fatal("a refusal was sealed under a value of the wrong length")
	}
	if _, err := wire.SealRefusal(ephPub, make([]byte, 32), testReqEnc, wire.Refusal{}); err == nil {
		t.Fatal("a refusal without a code was sealed")
	}
	if _, err := wire.SealRefusal(ephPub, make([]byte, 32), testReqEnc, wire.Refusal{Code: "x", Param: strings.Repeat("p", 513)}); err == nil {
		t.Fatal("an oversized param was sealed")
	}
	if _, err := wire.SealRefusal(ephPub, make([]byte, 32), strings.Repeat("r", 513), wire.Refusal{Code: "x"}); err == nil {
		t.Fatal("an oversized request was sealed")
	}
}

// Frames that open cryptographically — sealed under the genuine binding value —
// but break the §7.8 shape. Only OpenRefusal's shape checks stand between them
// and the sender, so each must be refused on its own.
func TestOpenRefusalShapeChecksStandAlone(t *testing.T) {
	_, _, ephPriv, ephPub := acceptingChatRequest(t)
	bind, err := wire.DeriveResponseBind(ephPriv)
	if err != nil {
		t.Fatal(err)
	}
	r := wire.Refusal{Code: wire.RefusalRowUnsupportedParameter}
	for name, alter := range map[string]func(wire.Response, *wire.ResponseE2EE){
		"cleartext member": func(f wire.Response, _ *wire.ResponseE2EE) { f["model"] = json.RawMessage(`"m"`) },
		"unbound set":      func(f wire.Response, e *wire.ResponseE2EE) { e.UnboundFields = []string{"x_0g_trace"} },
		"not final":        func(_ wire.Response, e *wire.ResponseE2EE) { e.Final = false },
		"other version":    func(_ wire.Response, e *wire.ResponseE2EE) { e.V = wire.Version + 1 },
	} {
		frame, err := wire.SealOddRefusalForTest(ephPub, bind, testReqEnc, r, alter)
		if err != nil {
			t.Fatalf("%s: build: %v", name, err)
		}
		body, _ := json.Marshal(frame)
		if _, err := wire.OpenRefusal(ephPriv, body, testReqEnc); err == nil {
			t.Errorf("%s: a validly sealed frame of the wrong shape opened as a refusal", name)
		}
	}
	// Control: with nothing altered, the same builder's frame opens.
	frame, err := wire.SealOddRefusalForTest(ephPub, bind, testReqEnc, r, func(wire.Response, *wire.ResponseE2EE) {})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(frame)
	if _, err := wire.OpenRefusal(ephPriv, body, testReqEnc); err != nil {
		t.Fatalf("control frame did not open: %v", err)
	}
}

// The sealed object itself: frames sealed under the genuine binding value whose
// plaintext a conforming enclave would never produce.
func TestOpenRefusalSealedContent(t *testing.T) {
	_, _, ephPriv, ephPub := acceptingChatRequest(t)
	bind, err := wire.DeriveResponseBind(ephPriv)
	if err != nil {
		t.Fatal(err)
	}
	good, _ := json.Marshal(wire.Refusal{Code: wire.RefusalRowUnsupportedParameter, Request: testReqEnc})
	noCode, _ := json.Marshal(wire.Refusal{Request: testReqEnc})
	extra := json.RawMessage(`1`)
	keep := func(wire.Response, *wire.ResponseE2EE) {}
	for name, tc := range map[string]struct {
		sealed map[string]json.RawMessage
		alter  func(wire.Response, *wire.ResponseE2EE)
	}{
		// sealed_fields agrees with the plaintext, but is not exactly ["error"].
		"two sealed fields": {map[string]json.RawMessage{"error": good, "x": extra},
			func(_ wire.Response, e *wire.ResponseE2EE) { e.SealedFields = []string{"error", "x"} }},
		// sealed_fields is ["error"], the plaintext carries more.
		"undeclared sealed member": {map[string]json.RawMessage{"error": good, "x": extra}, keep},
		// An invalid refusal (no code).
		"invalid refusal": {map[string]json.RawMessage{"error": noCode}, keep},
	} {
		frame, err := wire.SealRawRefusalForTest(ephPub, bind, tc.sealed, tc.alter)
		if err != nil {
			t.Fatalf("%s: build: %v", name, err)
		}
		body, _ := json.Marshal(frame)
		if _, err := wire.OpenRefusal(ephPriv, body, testReqEnc); err == nil {
			t.Errorf("%s: opened as a refusal", name)
		}
	}
	// Control.
	frame, err := wire.SealRawRefusalForTest(ephPub, bind, map[string]json.RawMessage{"error": good}, keep)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(frame)
	if _, err := wire.OpenRefusal(ephPriv, body, testReqEnc); err != nil {
		t.Fatalf("control frame did not open: %v", err)
	}
}

// testReqEnc stands in for a request envelope's `_e2ee.enc`.
const testReqEnc = "cmVxdWVzdC1lbmM"

// A genuine refusal opens only against the envelope it names: one attempt's
// refusal cannot answer another attempt of the same walk, though both share
// the binding value.
func TestOpenRefusalNamesItsRequest(t *testing.T) {
	_, _, ephPriv, ephPub := acceptingChatRequest(t)
	bind, err := wire.DeriveResponseBind(ephPriv)
	if err != nil {
		t.Fatal(err)
	}
	frame, err := wire.SealRefusal(ephPub, bind, testReqEnc, wire.Refusal{Code: wire.RefusalRowUnsupportedParameter, Request: "ignored"})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(frame)
	if _, err := wire.OpenRefusal(ephPriv, body, testReqEnc); err != nil {
		t.Fatalf("the named request: %v", err)
	}
	for _, other := range []string{"b3RoZXI", ""} {
		if _, err := wire.OpenRefusal(ephPriv, body, other); err == nil {
			t.Errorf("opened against request %q", other)
		}
	}
	if _, err := wire.SealRefusal(ephPub, bind, "", wire.Refusal{Code: "x"}); err == nil {
		t.Error("a refusal naming no request was sealed")
	}
}

// The sealed plaintext is padded to one fixed length, so every refusal's
// ciphertext is the same size whatever parameter it names, and an unpadded
// one — what an enclave skipping §7.8's padding would send — does not open.
func TestRefusalLengthIsFixed(t *testing.T) {
	_, _, ephPriv, ephPub := acceptingChatRequest(t)
	bind, err := wire.DeriveResponseBind(ephPriv)
	if err != nil {
		t.Fatal(err)
	}
	size := -1
	for _, param := range []string{"", "n", "stop", "logit_bias", strings.Repeat("p", 512)} {
		frame, err := wire.SealRefusal(ephPub, bind, testReqEnc, wire.Refusal{Code: wire.RefusalRowUnsupportedParameter, Param: param})
		if err != nil {
			t.Fatalf("param %q: %v", param, err)
		}
		body, _ := json.Marshal(frame)
		if size == -1 {
			size = len(body)
		} else if len(body) != size {
			t.Errorf("param %q: body is %d bytes, another refusal's is %d", param, len(body), size)
		}
		if _, err := wire.OpenRefusal(ephPriv, body, testReqEnc); err != nil {
			t.Errorf("param %q: %v", param, err)
		}
	}
	frame, err := wire.SealUnpaddedRefusalForTest(ephPub, bind, testReqEnc, wire.Refusal{Code: wire.RefusalRowUnsupportedParameter, Param: "stop"})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(frame)
	if _, err := wire.OpenRefusal(ephPriv, body, testReqEnc); err == nil {
		t.Error("an unpadded refusal opened")
	}
	// Within every field's bound, but over the padded length once escaped.
	if _, err := wire.SealRefusal(ephPub, bind, testReqEnc, wire.Refusal{Code: strings.Repeat("\x01", 512), Param: strings.Repeat("\x01", 512)}); err == nil {
		t.Error("a refusal over the padded length was sealed")
	}
}

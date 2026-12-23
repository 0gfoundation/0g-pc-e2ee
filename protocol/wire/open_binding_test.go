package wire_test

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/protocol/proof"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// On every profile, the hash OpenRequestForWithBinding returns is the one
// proof.FrameBindingHash computes from the envelope, byte for byte, and the
// request it opens is the one OpenRequestFor opens: with nothing unbound, and
// with `model` unbound and changed in transit, which the AAD leaves out.
func TestOpenRequestForWithBindingMatchesFrameBindingHash(t *testing.T) {
	priv, encPub, ephPub := toolsKeys(t)
	bodies := everyProfileBody()
	for _, p := range wire.Profiles() {
		body, ok := bodies[p]
		if !ok {
			t.Errorf("profile %q has no body", p)
			continue
		}
		for _, unbound := range [][]string{nil, {"model"}} {
			t.Run(fmt.Sprintf("%s/%v", p, unbound), func(t *testing.T) {
				env, err := wire.SealRequestFor(p, encPub, mustReq(t, body), nil, testProvider, ephPub, unbound...)
				if err != nil {
					if unbound != nil {
						t.Skipf("the profile does not unbind %v: %v", unbound, err)
					}
					t.Fatal(err)
				}
				if unbound != nil {
					env["model"] = json.RawMessage(`"rerouted"`)
				}
				want, err := proof.FrameBindingHash(env)
				if err != nil {
					t.Fatal(err)
				}
				opened, got, err := wire.OpenRequestForWithBinding(p, priv, env)
				if err != nil {
					t.Fatal(err)
				}
				if got != want {
					t.Fatalf("hash = %x, FrameBindingHash = %x", got, want)
				}
				plain, err := wire.OpenRequestFor(p, priv, env)
				if err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(opened, plain) {
					t.Fatalf("opened %v, OpenRequestFor opened %v", opened, plain)
				}
			})
		}
	}
}

// What OpenRequestFor refuses, so does OpenRequestForWithBinding, with a zero
// hash.
func TestOpenRequestForWithBindingRefusesWhatOpenRequestForRefuses(t *testing.T) {
	priv, encPub, ephPub := toolsKeys(t)
	otherPriv, _, _ := toolsKeys(t)
	env, err := wire.SealRequestFor(wire.ProfileTool, encPub, mustReq(t, sampleToolReq), nil, testProvider, ephPub)
	if err != nil {
		t.Fatal(err)
	}
	tampered := wire.Request{}
	for k, v := range env {
		tampered[k] = v
	}
	tampered["tool"] = json.RawMessage(`"web-fetch"`)
	for name, c := range map[string]struct {
		profile wire.Profile
		wrong   bool
		env     wire.Request
	}{
		"wrong key":       {wire.ProfileTool, true, env},
		"tampered":        {wire.ProfileTool, false, tampered},
		"other profile":   {wire.ProfileChat, false, env},
		"unknown profile": {wire.Profile("nope"), false, env},
		"unsealed":        {wire.ProfileTool, false, mustReq(t, sampleToolReq)},
	} {
		t.Run(name, func(t *testing.T) {
			key := priv
			if c.wrong {
				key = otherPriv
			}
			_, plainErr := wire.OpenRequestFor(c.profile, key, c.env)
			opened, h, err := wire.OpenRequestForWithBinding(c.profile, key, c.env)
			if plainErr == nil || err == nil {
				t.Fatalf("OpenRequestFor err = %v, OpenRequestForWithBinding err = %v; want both refused", plainErr, err)
			}
			if opened != nil || h != ([32]byte{}) {
				t.Fatalf("refused, yet returned %v and %x", opened, h)
			}
		})
	}
}

// The package restates proof.BindingHash, which it cannot import.
func TestOpenBindingHashIsProofBindingHash(t *testing.T) {
	priv, encPub, ephPub := toolsKeys(t)
	r := rand.New(rand.NewSource(1))
	for i := 0; i < 50; i++ {
		q := make([]byte, r.Intn(3000))
		r.Read(q)
		body, _ := json.Marshal(map[string]any{"tool": "web-search", "input": map[string]string{"query": fmt.Sprintf("%x", q)}})
		env, err := wire.SealRequestFor(wire.ProfileTool, encPub, mustReq(t, string(body)), nil, testProvider, ephPub)
		if err != nil {
			t.Fatal(err)
		}
		aad, ct, err := wire.FrameBinding(env)
		if err != nil {
			t.Fatal(err)
		}
		_, got, err := wire.OpenRequestForWithBinding(wire.ProfileTool, priv, env)
		if err != nil {
			t.Fatal(err)
		}
		if want := proof.BindingHash(aad, ct); got != want {
			t.Fatalf("hash = %x, proof.BindingHash = %x", got, want)
		}
	}
}

// An enclave opening a large tool request holds the envelope, the decoded
// ciphertext and the plaintext; nothing else that grows with it. Measured
// against the body the envelope was decoded from.
func TestOpenRequestForWithBindingAllocation(t *testing.T) {
	if testing.Short() {
		t.Skip("seals a 12 MB request")
	}
	priv, pub, ephPub := speechKeys(t)
	big := `{"tool":"web-search","input":{"q":"` + strings.Repeat("a", 12<<20) + `"}}`
	env, err := wire.SealRequestFor(wire.ProfileTool, pub, mustReq(t, big), nil, testProvider, ephPub)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	// The same ciphertext with one character escaped: decoded the slow way.
	escaped := wire.Request{}
	for k, v := range env {
		escaped[k] = v
	}
	raw := string(env["_e2ee"])
	at := strings.Index(raw, `"ciphertext":"`) + len(`"ciphertext":"`)
	escaped["_e2ee"] = json.RawMessage(raw[:at] + fmt.Sprintf(`\u%04x`, raw[at]) + raw[at+1:])

	n := float64(len(body))
	for _, c := range []struct {
		name  string
		limit float64
		f     func() error
	}{
		{"OpenRequestForWithBinding", 2, func() error {
			_, _, err := wire.OpenRequestForWithBinding(wire.ProfileTool, priv, env)
			return err
		}},
		{"OpenRequestFor", 2, func() error {
			_, err := wire.OpenRequestFor(wire.ProfileTool, priv, env)
			return err
		}},
		// The string is unescaped into a buffer, then copied into a string,
		// before it is decoded: 2x more than the plain case. No sealer here
		// escapes it.
		{"OpenRequestForWithBinding, escaped", 4, func() error {
			_, _, err := wire.OpenRequestForWithBinding(wire.ProfileTool, priv, escaped)
			return err
		}},
		{"FrameBindingHash", 1, func() error {
			_, err := proof.FrameBindingHash(env)
			return err
		}},
	} {
		var err error
		got := float64(allocatedBy(func() { err = c.f() }))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		limit := c.limit
		if raceEnabled {
			limit++
		}
		if got > limit*n {
			t.Errorf("%s allocated %.2fx the %d-byte body, want at most %.1fx", c.name, got/n, len(body), limit)
		}
	}
}

// The binding hash is computed after the cleartext bound: a wide cleartext
// is refused by size, quickly, before any canonicalization.
func TestOpenRequestForWithBindingBoundsFirst(t *testing.T) {
	priv, pub, ephPub := speechKeys(t)
	env, err := wire.SealRequestFor(wire.ProfileTool, pub, mustReq(t, sampleToolReq), nil, testProvider, ephPub)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	b.WriteByte('{')
	for i := 0; i < 60000; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `"k%d":1`, i)
	}
	b.WriteByte('}')
	env["note"] = json.RawMessage(b.String())
	start := time.Now()
	_, _, err = wire.OpenRequestForWithBinding(wire.ProfileTool, priv, env)
	if err == nil || !strings.Contains(err.Error(), "outside its ciphertext") {
		t.Fatalf("err = %v, want the size refusal", err)
	}
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Errorf("took %v", d)
	}
}

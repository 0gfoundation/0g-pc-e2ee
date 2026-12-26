package wire

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/protocol/crypto"
)

// canonicalWideObject is an object of n members, their names in ascending order or, if
// shuffled, in a fixed random one. Each member is 11 bytes.
func canonicalWideObject(n int, shuffled bool) json.RawMessage {
	order := make([]int, n)
	for i := range order {
		order[i] = i
	}
	if shuffled {
		rand.New(rand.NewSource(1)).Shuffle(n, func(i, j int) { order[i], order[j] = order[j], order[i] })
	}
	var b bytes.Buffer
	b.WriteByte('{')
	for i, k := range order {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `"%06x":1`, k)
	}
	b.WriteByte('}')
	return b.Bytes()
}

// canonicalNestedString is a string of n bytes inside depth arrays.
func canonicalNestedString(n, depth int) json.RawMessage {
	return json.RawMessage(strings.Repeat("[", depth) + `"` + strings.Repeat("a", n) + `"` + strings.Repeat("]", depth))
}

// The AAD is canonicalized before the AEAD has authenticated anything, over
// cleartext whoever sent the envelope chose. Its cost must follow the size of
// that cleartext, not the number of members in one object.
//
// The bound is far from both sides: sealing and opening take a second or two
// here under the race detector. When members were insertion-sorted (jcs v1.0.1),
// a single canonicalization of this size took some 20 seconds without it.
func TestCanonicalizingAWideObjectIsNotQuadratic(t *testing.T) {
	const bound = 10 * time.Second
	for name, shuffled := range map[string]bool{"ascending names": false, "shuffled names": true} {
		t.Run(name, func(t *testing.T) {
			encPriv, encPub, err := crypto.GenerateRecipientKey()
			if err != nil {
				t.Fatal(err)
			}
			_, ephPub, err := crypto.GenerateRecipientKey()
			if err != nil {
				t.Fatal(err)
			}
			req := Request{
				"model":    json.RawMessage(`"m"`),
				"messages": json.RawMessage(`[]`),
				"metadata": canonicalWideObject(100_000, shuffled),
			}
			// Buffered, so that a run over the bound can still finish.
			done := make(chan error, 1)
			go func() {
				// metadata stays in the clear: only messages is sealed.
				env, err := SealRequest(encPub, req, []string{"messages"}, benchSignerAddr, ephPub)
				if err == nil {
					_, err = OpenRequest(encPriv, env)
				}
				done <- err
			}()
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(bound):
				t.Fatalf("sealing and opening %d bytes of cleartext took over %v", len(req["metadata"]), bound)
			}
		})
	}
}

// Nor may the cost grow with nesting: jcs v1.0.1 copied a value once for every
// level around it. That shows in the bytes allocated, which unlike time do not
// depend on the machine.
func TestCanonicalizingNestedValuesDoesNotCopyPerLevel(t *testing.T) {
	const size = 64 << 10
	allocated := func(depth int) uint64 {
		in := canonicalNestedString(size, depth)
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		if _, err := canonicalJSON(in); err != nil {
			t.Fatal(err)
		}
		runtime.ReadMemStats(&after)
		return after.TotalAlloc - before.TotalAlloc
	}
	const depth = 1_000
	shallow, deep := allocated(1), allocated(depth)
	t.Logf("depth 1: %d bytes, depth %d: %d bytes", shallow, depth, deep)
	// One copy per level would be depth*size = 64 MB more. A few hundred bytes
	// of bookkeeping per level is fine.
	if limit := shallow + depth*1024; deep > limit {
		t.Fatalf("canonicalizing %d bytes at depth %d allocated %d bytes, against %d at depth 1", size, depth, deep, shallow)
	}
}

// A member whose name holds an unpaired surrogate must not vanish from the AAD:
// jcs v1.0.1 ended the object there without an error, so a relay could add such
// a member to bound cleartext and the envelope still opened.
func TestOpenRefusesAMemberAddedUnderAnIllFormedName(t *testing.T) {
	encPriv, encPub, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	_, ephPub, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	env, err := SealRequest(encPub, Request{
		"model":          json.RawMessage(`"m"`),
		"messages":       json.RawMessage(`[]`),
		"stream_options": json.RawMessage(`{"include_usage":true}`),
	}, []string{"messages"}, benchSignerAddr, ephPub)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenRequest(encPriv, env); err != nil {
		t.Fatalf("the untouched envelope must open: %v", err)
	}

	env["stream_options"] = json.RawMessage(`{"include_usage":true,"\ud800\",":null}`)
	if !json.Valid(env["stream_options"]) {
		t.Fatal("the tampered value must be valid JSON, or the test proves nothing")
	}
	if got, err := OpenRequest(encPriv, env); err == nil {
		t.Fatalf("opened with a member the sender never bound: stream_options = %s", got["stream_options"])
	}
}

// The canonical form is a wire contract: peers built against different releases
// of this module must compute the same AAD, so its bytes are pinned here.
func TestCanonicalJSONIsPinned(t *testing.T) {
	for _, tc := range []struct{ name, in, want string }{
		{"members are sorted at every level", `{"b":{"d":1,"c":[{"z":1,"y":2}]},"a":0}`, `{"a":0,"b":{"c":[{"y":2,"z":1}],"d":1}}`},
		{"array order is kept", `[3,1,2]`, `[3,1,2]`},
		// U+1F600 starts with the code unit D83D, so it sorts before U+E000,
		// which UTF-8 byte order would put first.
		{"names sort by UTF-16 code unit", "{\"\ue000\":1,\"\U0001F600\":2}", "{\"\U0001F600\":2,\"\ue000\":1}"},
		{"a shorter name sorts first", `{"ab":1,"a":2,"":3}`, `{"":3,"a":2,"ab":1}`},
		{"only the required escapes remain", `"\u003c\u00e9\/\u0007\n\ud83d\ude00"`, "\"<é/\\u0007\\n\U0001F600\""},
		{"numbers take the ECMAScript form", `[1.0,-0,1E+2,1e21,0.000001,1e-7,333333333.33333329]`, `[1,0,100,1e+21,0.000001,1e-7,333333333.3333333]`},
		{"empty containers", `{"b":[],"a":{}}`, `{"a":{},"b":[]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := canonicalJSON(json.RawMessage(tc.in))
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tc.want {
				t.Fatalf("canonicalJSON(%s)\n got %s\nwant %s", tc.in, got, tc.want)
			}
		})
	}
}

// RFC 8785 §3.2.2.2 has ill-formed text refused. encoding/json lets it through,
// so nothing before the canonicalizer does.
func TestCanonicalJSONRefusesIllFormedText(t *testing.T) {
	for name, in := range map[string]string{
		"invalid UTF-8":               "\"\xff\"",
		"high surrogate alone":        `"\ud800"`,
		"low surrogate alone":         `"\udc00"`,
		"high surrogate, then not":    `"\ud800\u0041"`,
		"surrogates in wrong order":   `"\udc00\ud800"`,
		"ill-formed name of a member": `{"a":1,"\ud800\",":null}`,
	} {
		t.Run(name, func(t *testing.T) {
			if !json.Valid([]byte(in)) {
				t.Fatal("must be valid to encoding/json, or the test proves nothing")
			}
			if got, err := canonicalJSON(json.RawMessage(in)); err == nil {
				t.Fatalf("canonicalJSON(%q) = %q, want an error", in, got)
			}
		})
	}
}

// BenchmarkCanonicalJSON measures the canonicalizer alone on the two shapes a
// poor one is slow on. MB/s should hold roughly steady down each group; if it
// falls in step with the member count or the depth, the cost is quadratic.
func BenchmarkCanonicalJSON(b *testing.B) {
	run := func(name string, in json.RawMessage) {
		b.Run(name, func(b *testing.B) {
			b.SetBytes(int64(len(in)))
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if _, err := canonicalJSON(in); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
	for _, n := range []int{100, 1_000, 10_000, 100_000} {
		run(fmt.Sprintf("members=%d", n), canonicalWideObject(n, true))
	}
	for _, depth := range []int{1, 100, 9_000} {
		run(fmt.Sprintf("1MiB/depth=%d", depth), canonicalNestedString(1<<20, depth))
	}
}

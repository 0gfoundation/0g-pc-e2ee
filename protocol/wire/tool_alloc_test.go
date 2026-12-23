package wire_test

import (
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// A router calls CheckToolRequest and MatchToolResponse on every tool call,
// holding a sealed request whose ciphertext may be many megabytes. They scan the
// ciphertext in place and bound everything else (maxToolCleartext), so their
// allocation must not grow with the ciphertext.
func TestMatchToolResponseDoesNotCopyTheCiphertext(t *testing.T) {
	if testing.Short() {
		t.Skip("seals a 12 MB request")
	}
	_, pub, ephPub := speechKeys(t)
	_, respPub := ephKeys(t)
	big := `{"tool":"web-search","input":{"q":"` + strings.Repeat("a", 12<<20) + `"}}`
	env, err := wire.SealRequestFor(wire.ProfileTool, pub, mustReq(t, big), nil, testProvider, ephPub)
	if err != nil {
		t.Fatal(err)
	}
	frame, err := wire.SealResponseFor(wire.ProfileTool, respPub, mustResp(t, sampleToolResp), nil, "x_0g_trace")
	if err != nil {
		t.Fatal(err)
	}
	if n := len(env["_e2ee"]); n < 12<<20 {
		t.Fatalf("premise: _e2ee is %d bytes, want the ciphertext in it", n)
	}

	const limit = 1 << 20
	if got := allocatedBy(func() {
		if err := wire.MatchToolResponse(env, frame); err != nil {
			t.Fatal(err)
		}
	}); got > limit {
		t.Errorf("MatchToolResponse allocated %d bytes on a 12 MB request, want under %d", got, limit)
	}
	if got := allocatedBy(func() {
		if err := wire.CheckToolRequest(env); err != nil {
			t.Fatal(err)
		}
	}); got > limit {
		t.Errorf("CheckToolRequest allocated %d bytes on a 12 MB request, want under %d", got, limit)
	}
	// A hostile sender escapes one character of the ciphertext: the same bytes
	// once decoded, and still no copy.
	escaped := wire.Request{}
	for k, v := range env {
		escaped[k] = v
	}
	raw := string(env["_e2ee"])
	at := strings.Index(raw, `"ciphertext":"`) + len(`"ciphertext":"`)
	escaped["_e2ee"] = json.RawMessage(raw[:at] + fmt.Sprintf(`\u%04x`, raw[at]) + raw[at+1:])
	if got := allocatedBy(func() {
		if err := wire.CheckToolRequest(escaped); err != nil {
			t.Fatal(err)
		}
	}); got > limit {
		t.Errorf("CheckToolRequest allocated %d bytes on an escaped 12 MB request, want under %d", got, limit)
	}
	// What a full decode of `_e2ee` costs, for contrast: the premise that the
	// limit above can tell a copy from none.
	if got := allocatedBy(func() {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(env["_e2ee"], &m); err != nil {
			t.Fatal(err)
		}
	}); got <= limit {
		t.Fatalf("premise: a full decode allocated only %d bytes", got)
	}
}

func allocatedBy(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// The same for a large sealed response: web-fetch and file-parse outputs can be
// big, and the router checks the frame before it bills.
func TestMatchToolResponseDoesNotCopyTheResponseCiphertext(t *testing.T) {
	if testing.Short() {
		t.Skip("seals a 12 MB response")
	}
	_, respPub := ephKeys(t)
	big := `{"tool":"web-search","output":{"text":"` + strings.Repeat("a", 12<<20) + `"},"usage":{"units":1}}`
	frame, err := wire.SealResponseFor(wire.ProfileTool, respPub, mustResp(t, big), nil, "x_0g_trace")
	if err != nil {
		t.Fatal(err)
	}
	req := mustReq(t, sampleToolReq)
	const limit = 1 << 20
	if got := allocatedBy(func() {
		if err := wire.MatchToolResponse(req, frame); err != nil {
			t.Fatal(err)
		}
	}); got > limit {
		t.Errorf("MatchToolResponse allocated %d bytes on a 12 MB response, want under %d", got, limit)
	}
}

// A cleartext object with many members is refused by its size before the AAD,
// whose canonical form slows down faster than linearly with them, is computed.
func TestToolChecksRefuseAWideCleartextQuickly(t *testing.T) {
	_, pub, ephPub := speechKeys(t)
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
	err = wire.CheckToolRequest(env)
	if err == nil || !strings.Contains(err.Error(), "outside its ciphertext") {
		t.Fatalf("CheckToolRequest err = %v, want the size refusal", err)
	}
	// Unbounded, this took seconds; refused by size it takes a scan.
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Errorf("CheckToolRequest took %v", d)
	}
}

// A frame that binds its `x_0g_trace` has the trace counted: a wide bound trace
// is refused by size, quickly, by the router's check and the client's opener
// alike, before either canonicalizes it.
func TestToolChecksCountABoundTrace(t *testing.T) {
	ephPriv, respPub := ephKeys(t)
	var b strings.Builder
	b.WriteByte('{')
	for i := 0; i < 3000; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `"k%07d":1`, i)
	}
	b.WriteByte('}')
	resp := toolResp(t, "x_0g_trace", b.String())
	// Sealed without declaring the trace unbound, so the AAD covers it.
	frame, err := wire.SealResponseNonConforming(respPub, resp, []string{"output"})
	if err != nil {
		t.Fatal(err)
	}
	for name, check := range map[string]func() error{
		"MatchToolResponse": func() error { return wire.MatchToolResponse(mustReq(t, sampleToolReq), frame) },
		"OpenResponseFor": func() error {
			_, err := wire.OpenResponseFor(wire.ProfileTool, ephPriv, frame)
			return err
		},
	} {
		start := time.Now()
		err := check()
		if err == nil || !strings.Contains(err.Error(), "outside its ciphertext") {
			t.Errorf("%s err = %v, want the size refusal", name, err)
		}
		if d := time.Since(start); d > 500*time.Millisecond {
			t.Errorf("%s took %v", name, d)
		}
	}
}

// MatchToolResponse checks a sealed frame's size before it decodes any of its
// fields, so a hostile `usage` with many keys costs it nothing.
func TestMatchToolResponseChecksSizeFirst(t *testing.T) {
	_, respPub := ephKeys(t)
	frame, err := wire.SealResponseFor(wire.ProfileTool, respPub, mustResp(t, sampleToolResp), nil, "x_0g_trace")
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	b.WriteString(`{"units":1`)
	for i := 0; i < 200000; i++ {
		fmt.Fprintf(&b, `,"k%d":1`, i)
	}
	b.WriteByte('}')
	frame["usage"] = json.RawMessage(b.String())
	req := mustReq(t, sampleToolReq)
	const limit = 1 << 20
	var err2 error
	if got := allocatedBy(func() { err2 = wire.MatchToolResponse(req, frame) }); got > limit {
		t.Errorf("MatchToolResponse allocated %d bytes on a %d-byte usage, want under %d", got, b.Len(), limit)
	}
	if err2 == nil || !strings.Contains(err2.Error(), "outside its ciphertext") {
		t.Errorf("err = %v, want the size refusal", err2)
	}
}

// A long unbound list is counted, not decoded, by the size check.
func TestToolSizeCheckDoesNotDecodeALongUnboundList(t *testing.T) {
	_, respPub := ephKeys(t)
	frame, err := wire.SealResponseFor(wire.ProfileTool, respPub, mustResp(t, sampleToolResp), nil, "x_0g_trace")
	if err != nil {
		t.Fatal(err)
	}
	var e map[string]json.RawMessage
	if err := json.Unmarshal(frame["_e2ee"], &e); err != nil {
		t.Fatal(err)
	}
	e["unbound_fields"] = json.RawMessage(`[` + strings.Repeat(`"x_0g_trace",`, 200000) + `"x_0g_trace"]`)
	raw, _ := json.Marshal(e)
	frame["_e2ee"] = raw
	req := mustReq(t, sampleToolReq)
	var err2 error
	if got := allocatedBy(func() { err2 = wire.MatchToolResponse(req, frame) }); got > 1<<20 {
		t.Errorf("MatchToolResponse allocated %d bytes on a %d-byte unbound list", got, len(e["unbound_fields"]))
	}
	if err2 == nil || !strings.Contains(err2.Error(), "outside its ciphertext") {
		t.Errorf("err = %v, want the size refusal", err2)
	}
}

// The sealers measure the cleartext before they compute the AAD, so a caller's
// wide object costs a sealing gateway a scan, not a canonicalization.
func TestToolSealersRefuseAWideCleartextQuickly(t *testing.T) {
	_, pub, ephPub := speechKeys(t)
	_, respPub := ephKeys(t)
	wide := wideObjectJSON(60000)
	req := mustReq(t, sampleToolReq)
	req["note"] = json.RawMessage(wide)
	start := time.Now()
	_, err := wire.SealRequestFor(wire.ProfileTool, pub, req, nil, testProvider, ephPub)
	if err == nil || !strings.Contains(err.Error(), "outside its ciphertext") {
		t.Fatalf("SealRequestFor err = %v, want the size refusal", err)
	}
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Errorf("SealRequestFor took %v", d)
	}
	start = time.Now()
	_, err = wire.SealResponseFor(wire.ProfileTool, respPub, toolResp(t, "note", wide), nil, "x_0g_trace")
	if err == nil || !strings.Contains(err.Error(), "outside its ciphertext") {
		t.Fatalf("SealResponseFor err = %v, want the size refusal", err)
	}
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Errorf("SealResponseFor took %v", d)
	}
}

// A frame refused by size leaves the stream sealer usable: the next frame
// still opens.
func TestToolSealerSurvivesASizeRefusal(t *testing.T) {
	ephPriv, respPub := ephKeys(t)
	rs, err := wire.NewResponseSealerFor(wire.ProfileTool, respPub, "x_0g_trace")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rs.SealFrame(toolResp(t, "note", `"`+strings.Repeat("a", 17<<10)+`"`), nil, true); err == nil {
		t.Fatal("oversized frame sealed")
	}
	frame, err := rs.SealFrame(mustResp(t, sampleToolResp), nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wire.OpenResponseFor(wire.ProfileTool, ephPriv, frame); err != nil {
		t.Errorf("frame after a refused one: %v", err)
	}
}

func wideObjectJSON(n int) string {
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

// Many small `_e2ee` members are refused by size without being decoded one by
// one: allocation does not grow with their number.
func TestCheckToolRequestDoesNotDecodeManyE2EEMembers(t *testing.T) {
	_, pub, ephPub := speechKeys(t)
	env, err := wire.SealRequestFor(wire.ProfileTool, pub, mustReq(t, sampleToolReq), nil, testProvider, ephPub)
	if err != nil {
		t.Fatal(err)
	}
	raw := strings.TrimSuffix(strings.TrimSpace(string(env["_e2ee"])), "}")
	var b strings.Builder
	b.WriteString(raw)
	for i := 0; i < 200000; i++ {
		fmt.Fprintf(&b, `,"x%d":0`, i)
	}
	b.WriteByte('}')
	env["_e2ee"] = json.RawMessage(b.String())
	var got error
	if n := allocatedBy(func() { got = wire.CheckToolRequest(env) }); n > 1<<20 {
		t.Errorf("CheckToolRequest allocated %d bytes on %d members", n, 200000)
	}
	if got == nil || !strings.Contains(got.Error(), "outside its ciphertext") {
		t.Errorf("err = %v, want the size refusal", got)
	}
}

// A router runs CheckToolMembers on the raw body before decoding it, so what it
// allocates must not grow with the body: not with its size, nor its members,
// nor its nesting.
func TestCheckToolMembersDoesNotAllocateWithTheBody(t *testing.T) {
	member := func(n int, m string) []byte {
		return []byte("{" + strings.Repeat(m+",", n-1) + m + "}")
	}
	for _, body := range [][]byte{
		member(16384, `"a":[{"b":"c,\"d"}]`),
		[]byte(`{"a":"` + strings.Repeat("x", 8<<20) + `"}`),
		[]byte(`{"a":` + strings.Repeat("[", 9000) + strings.Repeat("]", 9000) + `}`),
		member(1<<20, `"":0`),
	} {
		const limit = 64 << 10
		if got := allocatedBy(func() { _ = wire.CheckToolMembers(body) }); got > limit {
			t.Errorf("CheckToolMembers allocated %d bytes on a %d-byte body, want under %d", got, len(body), limit)
		}
	}
}

// A tool frame whose `_e2ee` carries millions of list entries is refused by its
// size before any opener entry point decodes `_e2ee`: decoded first, it cost
// tens of times its size.
func TestToolResponseOpenersBoundBeforeDecoding(t *testing.T) {
	ephPriv, respPub := ephKeys(t)
	frame, err := wire.SealResponseFor(wire.ProfileTool, respPub, mustResp(t, sampleToolResp), nil, "x_0g_trace")
	if err != nil {
		t.Fatal(err)
	}
	raw := string(frame["_e2ee"])
	at := strings.Index(raw, `"sealed_fields":[`) + len(`"sealed_fields":[`)
	if at < len(`"sealed_fields":[`) {
		t.Fatalf("premise: no sealed_fields in %s", raw)
	}
	wide := wire.Response{}
	for k, v := range frame {
		wide[k] = v
	}
	wide["_e2ee"] = json.RawMessage(raw[:at] + strings.Repeat(`"",`, 2<<20) + raw[at:])
	const limit = 1 << 20
	// An opener set up on a conforming first frame, handed the wide one.
	ro, err := wire.NewResponseOpenerFor(wire.ProfileTool, ephPriv, frame)
	if err != nil {
		t.Fatal(err)
	}
	for name, open := range map[string]func() error{
		"OpenFrame": func() error {
			_, err := ro.OpenFrame(wide)
			return err
		},
		"OpenResponseFor": func() error {
			_, err := wire.OpenResponseFor(wire.ProfileTool, ephPriv, wide)
			return err
		},
		"NewResponseOpenerFor": func() error {
			_, err := wire.NewResponseOpenerFor(wire.ProfileTool, ephPriv, wide)
			return err
		},
		"OpenBoundResponseFor": func() error {
			_, err := wire.OpenBoundResponseFor(wire.ProfileTool, ephPriv, wide)
			return err
		},
		"NewBoundResponseOpenerFor": func() error {
			_, err := wire.NewBoundResponseOpenerFor(wire.ProfileTool, ephPriv, wide)
			return err
		},
		"MatchToolResponse": func() error { return wire.MatchToolResponse(mustReq(t, sampleToolReq), wide) },
	} {
		var err error
		if got := allocatedBy(func() { err = open() }); got > limit {
			t.Errorf("%s allocated %d bytes on a %d-byte _e2ee, want under %d", name, got, len(wide["_e2ee"]), limit)
		}
		if err == nil || !strings.Contains(err.Error(), "outside its ciphertext") {
			t.Errorf("%s err = %v, want the size refusal", name, err)
		}
	}
}

package wire

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/protocol/crypto"
)

// members returns an object of n members, each written as member.
func members(n int, member string) []byte {
	if n == 0 {
		return []byte(`{}`)
	}
	return []byte("{" + strings.Repeat(member+",", n-1) + member + "}")
}

func TestCheckToolMembers(t *testing.T) {
	over := strings.Repeat(`,"":0`, maxToolMembers) // maxToolMembers more members
	for _, c := range []struct {
		name string
		body []byte
		ok   bool
		// notObject: refused as not a JSON object (ErrNotJSONObject).
		notObject bool
	}{
		{"empty object", []byte(`{}`), true, false},
		{"one member", []byte(`{"a":1}`), true, false},
		{"16384 members", members(16384, `"":0`), true, false},
		{"16385 members", members(16385, `"":0`), false, false},
		{"at the limit, one name repeated", members(maxToolMembers, `"":0`), true, false},
		{"one over, one name repeated", members(maxToolMembers+1, `"":0`), false, false},
		{"one over, a real name repeated", members(maxToolMembers+1, `"tool":"web-search"`), false, false},
		{"far over", members(4*maxToolMembers, `"":0`), false, false},
		{"commas in a nested array", []byte(`{"a":[` + strings.Repeat("0,", 2*maxToolMembers) + `0],"b":1}`), true, false},
		{"commas in a nested object", []byte(`{"a":{` + strings.Repeat(`"":0,`, 2*maxToolMembers) + `"":0},"b":1}`), true, false},
		{"commas in a string", []byte(`{"a":"` + strings.Repeat(",", 2*maxToolMembers) + `"}`), true, false},
		{"escaped quote in a string", []byte(`{"a":"\",` + strings.Repeat(",", 2*maxToolMembers) + `"}`), true, false},
		{"brackets in a string", []byte(`{"a":"[[{{",` + strings.Repeat(`"":0,`, maxToolMembers) + `"":0}`), false, false},
		{"escaped backslash ends a string", []byte(`{"a":"\\"` + over + `}`), false, false},
		{"escaped backslash, then more string", []byte(`{"a":"\\\",` + strings.Repeat(",", 2*maxToolMembers) + `"}`), true, false},
		{"after a closed array", []byte(`{"a":[1,2]` + over + `}`), false, false},
		{"after a closed object", []byte(`{"a":{"b":1,"c":2}` + over + `}`), false, false},
		{"space first", []byte(` {"a":1}`), true, false},
		{"tab first", []byte("\t{\"a\":1}"), true, false},
		{"newline first", []byte("\n{\"a\":1}"), true, false},
		{"return first", []byte("\r{\"a\":1}"), true, false},
		{"whitespace first, over", append([]byte(" \t\r\n"), members(maxToolMembers+1, `"":0`)...), false, false},
		{"empty", nil, false, true},
		{"only whitespace", []byte(" \n"), false, true},
		{"array", []byte(`[1,2]`), false, true},
		{"string", []byte(`"{}"`), false, true},
		{"null", []byte(`null`), false, true},
		{"form feed first", []byte("\f{}"), false, true},
		{"byte order mark first", []byte("\xef\xbb\xbf{}"), false, true},
		{"form feed first, over", append([]byte("\f"), members(maxToolMembers+1, `"":0`)...), false, true},
		{"commas after the object", []byte(`{}` + strings.Repeat(",", 2*maxToolMembers)), false, true},
		{"stray close, then commas", []byte(`{]` + strings.Repeat(",", 2*maxToolMembers) + `}`), false, true},
		{"trailing comma", []byte(`{"a":1,}`), false, true},
		{"unclosed", []byte(`{"a":1`), false, true},
		{"two objects", []byte(`{}{}`), false, true},
		{"unquoted name", []byte(`{a:1}`), false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := CheckToolMembers(c.body)
			if (err == nil) != c.ok {
				t.Fatalf("err = %v, want ok = %v", err, c.ok)
			}
			if got := errors.Is(err, ErrNotJSONObject); got != c.notObject {
				t.Fatalf("errors.Is(err, ErrNotJSONObject) = %v, want %v (err = %v)", got, c.notObject, err)
			}
			// What it accepts, the decoder takes as an object.
			if c.ok {
				var m map[string]json.RawMessage
				if err := json.Unmarshal(c.body, &m); err != nil || m == nil {
					t.Fatalf("accepted a body the decoder does not take as an object: %v", err)
				}
			}
		})
	}
}

// The count refuses no message without repeated names that the cleartext bound
// would accept: the cheapest distinct names are one empty name, then 1-byte
// names, then 2-byte ones, each with a 1-byte value, and even those, one past
// maxToolMembers, exceed maxToolCleartext — with or without an unbound trace
// left out of the count.
func TestToolMemberBoundIsLooserThanTheCleartextBound(t *testing.T) {
	msg := map[string]json.RawMessage{}
	add := func(name string) {
		if len(msg) <= maxToolMembers {
			msg[name] = json.RawMessage(`0`)
		}
	}
	add("")
	for a := 0; a < 128; a++ {
		add(string(rune(a)))
	}
	for a := 0; a < 128; a++ {
		for b := 0; b < 128; b++ {
			add(string([]rune{rune(a), rune(b)}))
		}
	}
	if len(msg) != maxToolMembers+1 {
		t.Fatalf("premise: built %d members, want %d", len(msg), maxToolMembers+1)
	}
	if err := validateToolCleartextSize(ProfileTool, "request", msg, ""); err == nil {
		t.Fatalf("%d distinct members passed the cleartext bound", len(msg))
	}
	// A response may leave its trace out of the count: one member fewer counted.
	delete(msg, "\x00\x00")
	msg[fieldTrace] = json.RawMessage(`"t"`)
	msg[e2eeKey] = json.RawMessage(`{"unbound_fields":["x_0g_trace"]}`)
	delete(msg, "\x00\x01")
	if len(msg) != maxToolMembers+1 {
		t.Fatalf("premise: built %d members, want %d", len(msg), maxToolMembers+1)
	}
	if err := validateToolCleartextSize(ProfileTool, "response frame", msg, fieldTrace); err == nil {
		t.Fatalf("%d distinct members passed the cleartext bound with the trace left out", len(msg))
	}
}

// Every message the corpus accepts passes the count on its bytes, as sent.
func TestCheckToolMembersAcceptsTheCorpus(t *testing.T) {
	for name, c := range toolEnvCases {
		if !toolEnvAccepted[name] {
			continue
		}
		_, env := c.build(t)
		if err := CheckToolMembers(mustJSON(t, env)); err != nil {
			t.Errorf("request %q: %v", name, err)
		}
	}
	for name, c := range toolFrameCases {
		if !toolFrameAccepted[name] {
			continue
		}
		_, frame := c.build(t)
		if err := CheckToolMembers(mustJSON(t, frame)); err != nil {
			t.Errorf("frame %q: %v", name, err)
		}
	}
}

// The reason the count runs on bytes: decoded, a request repeating a name is
// one the map-based checks accept.
func TestCheckToolMembersSeesWhatDecodingMerges(t *testing.T) {
	_, pub, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	env, err := SealRequestFor(ProfileTool, pub, Request{
		"tool":  json.RawMessage(`"web-search"`),
		"input": json.RawMessage(`{"query":"q"}`),
	}, nil, "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", realEphPub(t))
	if err != nil {
		t.Fatal(err)
	}
	raw := string(mustJSON(t, env))
	body := []byte(`{` + strings.Repeat(`"tool":"web-search",`, maxToolMembers) + raw[1:])
	var decoded Request
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatal(err)
	}
	if err := CheckToolRequest(decoded); err != nil {
		t.Fatalf("premise: the decoded request is refused: %v", err)
	}
	if err := CheckToolMembers(body); err == nil || errors.Is(err, ErrNotJSONObject) {
		t.Fatalf("err = %v, want too many members", err)
	}
}

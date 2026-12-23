package wire

import (
	"encoding/json"
	"testing"
	"unicode/utf8"
)

// shortestJSONString must be exactly the fewest bytes of JSON string that
// encoding/json, as the openers use it, decodes to each name: no shorter (or
// the floor lets through a ciphertext that cannot open) and no longer (or it
// refuses one that can).
//
// Every escape is two bytes or six, and raw controls are refused, so a name's
// shortest form is the sum of each rune's shortest form, and a rune's is at
// most four bytes. Every input of up to two bytes is decoded, to find each
// decoded string's shortest form; a rune none of them produces must then cost
// more than two, and its raw UTF-8 must decode back to it.
func TestShortestJSONStringMatchesTheDecoder(t *testing.T) {
	shortest := map[string]int{}
	try := func(raw []byte) {
		obj := append(append([]byte(`{"`), raw...), `":0}`...)
		var m map[string]json.RawMessage
		if json.Unmarshal(obj, &m) != nil {
			return
		}
		for k := range m {
			if n, seen := shortest[k]; !seen || len(raw)+2 < n {
				shortest[k] = len(raw) + 2
			}
		}
	}
	try(nil)
	for a := 0; a < 256; a++ {
		try([]byte{byte(a)})
		for b := 0; b < 256; b++ {
			try([]byte{byte(a), byte(b)})
		}
	}
	for k, want := range shortest {
		if got := shortestJSONString(k); got != want {
			t.Errorf("%q: shortestJSONString = %d, decoder reads it from %d bytes", k, got, want)
		}
	}
	for r := rune(0); r <= utf8.MaxRune; r++ {
		if r >= 0xD800 && r <= 0xDFFF {
			continue
		}
		s := string(r)
		if _, short := shortest[s]; short {
			continue
		}
		got := shortestJSONString(s)
		if got <= 4 {
			t.Fatalf("%U: shortestJSONString = %d, but no input of two bytes or fewer decodes to it", r, got)
		}
		raw := []byte(s)
		if got != len(raw)+2 && !(r < 0x20 && got == 8) {
			t.Fatalf("%U: shortestJSONString = %d, want %d", r, got, len(raw)+2)
		}
		if r >= 0x20 {
			var m map[string]json.RawMessage
			if err := json.Unmarshal(append(append([]byte(`{"`), raw...), `":0}`...), &m); err != nil || len(m) != 1 || m[s] == nil {
				t.Fatalf("%U: raw UTF-8 does not decode to itself: %v", r, err)
			}
		}
	}
}

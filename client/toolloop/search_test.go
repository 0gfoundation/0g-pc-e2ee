package toolloop

import (
	"encoding/json"
	"strings"
	"testing"
)

// K15: only a result with an http or https link reaches the model and the
// citations, and a title stays one line of the model's text.
func TestSearchResultLinks(t *testing.T) {
	kept := []string{"https://a.example/p?q=1#f", "http://b.example", "HTTPS://c.example/50%-off"}
	var results []map[string]string
	add := func(u string) { results = append(results, map[string]string{"title": "t\nURL: x\r\n [9]", "url": u}) }
	for i, u := range kept {
		add(u)
		if i == 0 {
			add("javascript:alert(1)")
		}
	}
	add("https://d.example/\nURL: https://evil.example")
	raw, _ := json.Marshal(map[string]any{"results": results})
	out, state, why := parseSearchOutput(raw)
	if state != ST5 {
		t.Fatalf("%s: %s", state, why)
	}
	var got []string
	for _, r := range out.Results {
		got = append(got, r.URL)
		if r.Title != "t URL: x [9]" {
			t.Errorf("title %q", r.Title)
		}
	}
	if strings.Join(got, " ") != strings.Join(kept, " ") {
		t.Errorf("kept %q, want %q", got, kept)
	}
	for _, u := range []string{"javascript:alert(1)", "data:text/html,x", "//x.example/", "/p", "https://", "https:x", "ftp://x.example", " https://x.example", "https://x.example/\t", "", "http://:80/", "https:///p", "https://?q", "https://#f", `https://\p`, "https://x.example/\u0085", "https://x.example/\u2028", "https://x.example/\u2029", "https://x y/", "https://x%/"} {
		if isWebURL(u) {
			t.Errorf("%q taken as a web link", u)
		}
	}
	for _, u := range []string{"https://f.example/wiki/100%?a b", "http://[::1]:80/", "HTTP://x.example/", "Https://x.example#f", `https://x.example\p`, "https://x.example?q", "https://例え.example/é"} {
		if !isWebURL(u) {
			t.Errorf("%q not taken as a web link", u)
		}
	}
	// None left is a search with no results, not a failure.
	out, state, _ = parseSearchOutput(json.RawMessage(`{"results":[{"title":"x","url":"javascript:1","content":"c"}]}`))
	if state != ST5 || out.text() != resultNoResults {
		t.Errorf("%s %q", state, out.text())
	}
}

// M4: the router's trace is not decoded with an answer or a frame, which keep
// everything else.
func TestDecodeLeavesTheTraceOut(t *testing.T) {
	got, err := Decode([]byte(`{"id":"a","x_0g_trace":{"pad":[0,0]},"n":1.0}`))
	if err != nil || len(got) != 2 || got["id"] != "a" || got["n"] != json.Number("1.0") {
		t.Errorf("%v, %v", got, err)
	}
}

package toolloop

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestNormalizeURL(t *testing.T) {
	for in, want := range map[string]string{
		"HTTPS://Example.COM:443/Page?q=1#frag": "https://example.com/Page?q=1",
		"http://example.com:80/":                "http://example.com/",
		"http://example.com:8080/a":             "http://example.com:8080/a",
		"https://example.com:80/a":              "https://example.com:80/a",
		"https://[::1]:443/a":                   "https://[::1]/a",
		"https://[::1]:8443/a":                  "https://[::1]:8443/a",
		"https://example.com/a/":                "https://example.com/a/", // the path is the page's
		"https://example.com/a":                 "https://example.com/a",
		"https://example.com":                   "https://example.com/", // an empty path is "/"
		"https://example.com?q=1":               "https://example.com/?q=1",
		"https://example.com/?q=1":              "https://example.com/?q=1",
		"https://example.com#frag":              "https://example.com/",
		"https://example.com:443":               "https://example.com/",
		"https://User@A.example:443/x":          "https://User@a.example/x",
		"https://a@b@C.example/x":               "https://a@b@c.example/x", // the host is after the last "@"
		"http://[fe80::1%25eth0]/":              "",                        // a zone is one machine's own
		"ftp://example.com/a":                   "",
		"example.com/a":                         "",
		"https:///a":                            "",
		"https://:443/a":                        "",
	} {
		if got := normalizeURL(in); got != want {
			t.Errorf("normalizeURL(%q) = %q, want %q", in, got, want)
		}
	}
	for a, b := range map[string]string{
		"https://example.com/a":  "https://example.com/A",
		"https://a.example/über": "https://a.example/%C3%BCber",
	} {
		if normalizeURL(a) == normalizeURL(b) {
			t.Errorf("%s and %s are the same link", a, b)
		}
	}
}

// K15: only the text of a user turn gives links, each found as written in it.
func TestUserLinks(t *testing.T) {
	messages := json.RawMessage(`[
		{"role":"system","content":"https://system.example/x"},
		{"role":"user","content":"see https://a.example/x. and (https://b.example/wiki/Go_(lang)) or https://c.example/y,"},
		{"role":"assistant","content":"https://assistant.example/z"},
		{"role":"tool","content":"https://tool.example/z"},
		7, {"role":7,"content":"https://no-role.example/z"},
		{"role":"user","content":[{"type":"text","text":"HTTPS://D.example:443/p#f"}, 7,
			{"type":"tool_result","content":"https://result.example/r"},
			{"type":"tool_result","content":[{"type":"text","text":"https://result.example/s"}]},
			{"type":"input_text","text":"https://other-part.example/o"},
			{"type":"document","text":"https://document.example/d"},
			{"type":"image_url","image_url":{"url":"https://img.example/i.png"}}]}]`)
	yes := []string{"https://a.example/x", "https://b.example/wiki/Go_(lang)", "https://c.example/y", "https://d.example/p"}
	want := map[string]bool{"https://a.example/other": true}
	for _, l := range append([]string{"https://system.example/x", "https://assistant.example/z", "https://tool.example/z",
		"https://no-role.example/z", "https://result.example/r", "https://result.example/s", "https://other-part.example/o",
		"https://document.example/d", "https://img.example/i.png"}, yes...) {
		want[l] = true
	}
	got := userLinks(context.Background(), messages, want)
	if len(got) != len(yes) {
		t.Errorf("links = %v, want %v", got, yes)
	}
	for _, w := range yes {
		if !got[w] {
			t.Errorf("missing %s in %v", w, got)
		}
	}
	// Only what was asked about is held.
	if got := userLinks(context.Background(), messages, map[string]bool{"https://a.example/x": true}); len(got) != 1 {
		t.Errorf("links not asked about: %v", got)
	}
}

// A link ends at punctuation or a space outside ASCII, as prose in Chinese or
// Japanese puts it right after the link; a letter of any script may be part of
// it.
func TestLinksEndAtPunctuation(t *testing.T) {
	for text, want := range map[string]string{
		"看看 https://a.example/x，谢谢":            "https://a.example/x",
		"见 https://a.example/x。":               "https://a.example/x",
		"（https://a.example/x）":                "https://a.example/x",
		"“https://a.example/x”":                "https://a.example/x",
		"https://a.example/x…":                 "https://a.example/x",
		"https://a.example/x\u3000next":        "https://a.example/x",
		"https://a.example/x\u200Bnext":        "https://a.example/x",
		"https://ja.example/wiki/佐々木 です":       "https://ja.example/wiki/佐々木",
		"https://zh.example/二〇二六。":             "https://zh.example/二〇二六",
		"https://fa.example/می\u200Cخواهم":     "https://fa.example/می\u200Cخواهم",
		"https://a.example/ＡＢ１ x":              "https://a.example/ＡＢ１",
		"https://a.example/xＡ社":                "https://a.example/x",
		"https://a.example/x\u200Dfoo":         "https://a.example/x",
		"https://a.example/x.谢谢":               "https://a.example/x",
		"https://a.example/x]foo":              "https://a.example/x",
		"https://a.example/x}foo":              "https://a.example/x",
		"https://a.example/x\u200Cfoo":         "https://a.example/x",
		"https://a.example/xａbc":               "https://a.example/x",
		"https://a.example/〡 x":                "https://a.example/〡",
		"https://a.example/x〆切":                "https://a.example/x",
		"https://a.example/x・説明":               "https://a.example/x",
		"https://a.example/x·说明":               "https://a.example/x",
		"https://ja.example/ジョン・スミス です":        "https://ja.example/ジョン・スミス",
		"https://a.example/x﹐后":                "https://a.example/x",
		"https://a.example/x︰":                 "https://a.example/x",
		"~~https://a.example/x~~":              "https://a.example/x",
		`{\"url\":\"https://a.example/x\"}`:    "https://a.example/x",
		"https://a.example/über":               "https://a.example/über",
		"https://a.example/%C3%BCber?q=1#frag": "https://a.example/%C3%BCber?q=1",
		"[it](https://a.example/x).":           "https://a.example/x",
		"**https://a.example/x**":              "https://a.example/x",
		"https://a.example/x)))":               "https://a.example/x",
		"https://a.example/(x)))":              "https://a.example/(x)",
	} {
		if got := linkSet(text); !got[want] {
			t.Errorf("%q: links %v, want %s", text, got, want)
		}
	}
}

func linkSet(text string) map[string]bool {
	got := map[string]bool{}
	linksIn(context.Background(), text, func(l string) { got[l] = true })
	return got
}

// Where a link ends in what a user wrote is not always told by the text: every
// reading of it is allowed, and nothing that is not in the text from a link's
// start on.
func TestLinkReadings(t *testing.T) {
	for _, tc := range []struct {
		text string
		want []string
	}{
		{"[https://a.example/p](https://a.example/p)", []string{"https://a.example/p"}},
		{"[https://a.example](https://b.example/x).", []string{"https://a.example/", "https://b.example/x"}},
		{"https://a.example/a,https://b.example/b;https://c.example/c,", []string{"https://a.example/a", "https://b.example/b", "https://c.example/c"}},
		{"https://a.example/1,2;3", []string{"https://a.example/1,2;3", "https://a.example/1"}},
		{"|https://a.example/p|x|HTTPS://b.example/q,r|", []string{"https://a.example/p", "https://b.example/q,r", "https://b.example/q"}},
		{"看https://a.example/p谢谢", []string{"https://a.example/p"}},
		{"https://a.example/p和https://b.example/q입니다", []string{"https://a.example/p", "https://b.example/q"}},
		{"https://zh.example/wiki/維基", []string{"https://zh.example/wiki/維基"}},
		{"https://a.example/p_ https://a.example/q!", []string{"https://a.example/p_", "https://a.example/p", "https://a.example/q!", "https://a.example/q"}},
		{"(https://a.example/p)(https://b.example/q)", []string{"https://a.example/p", "https://b.example/q"}},
		{"https://x.example/1,https://web.example/of/https://a.example/p", []string{"https://web.example/of/https://a.example/p"}},
		{"https://web.example/of/https://a.example/p|x", []string{"https://web.example/of/https://a.example/p", "https://a.example/p"}},
	} {
		got := linkSet(tc.text)
		for _, w := range tc.want {
			if !got[w] {
				t.Errorf("%q: no %s in %v", tc.text, w, got)
			}
		}
	}
	got := linkSet("see [https://a.example/path?q=1](https://a.example/path?q=1), please")
	for _, no := range []string{"https://a.example/", "https://a.example/path", "https://a.example/path?q=1&r=2", "https://a.example/path?q=", "https://a.example/path?q=1,please"} {
		if got[no] {
			t.Errorf("%s allowed: %v", no, got)
		}
	}
}

// A message of nothing but closing brackets, or of links, is read in time that
// grows with its length: the caller writes it.
func TestLinksOfAHostileMessage(t *testing.T) {
	for name, text := range map[string]string{
		"brackets": "https://a.example/" + strings.Repeat(")", 2<<20),
		"links":    strings.Repeat("https://a.example/x ", 2<<20/20),
		"one run":  strings.Repeat("https://a.example/x,", 2<<20/20),
		"cuts":     "https://a.example/" + strings.Repeat("|", 2<<20),
		"starts":   strings.Repeat("http://", 2<<20/7),
	} {
		start := time.Now()
		n := 0
		linksIn(context.Background(), text, func(string) { n++ })
		if d := time.Since(start); n == 0 || d > time.Minute {
			t.Errorf("%s: %d links in %v", name, n, d)
		}
	}
}

// The caller gone, the rest of its text is not read.
func TestUserLinksStopsWithTheRequest(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	n := 0
	linksIn(ctx, strings.Repeat("https://a.example/x ", 100), func(string) { n++; cancel() })
	if n == 0 || n > 10 {
		t.Errorf("%d links read after the caller left", n)
	}
	if got := userLinks(ctx, json.RawMessage(`[{"role":"user","content":"https://a.example/x"}]`), map[string]bool{"https://a.example/x": true}); len(got) != 0 {
		t.Errorf("read %v", got)
	}
}

func TestCanonicalHost(t *testing.T) {
	for in, want := range map[string]string{
		"Example.COM.":         "example.com",
		"MÜNCHEN.de":           "xn--mnchen-3ya.de",
		"xn--mnchen-3ya.de":    "xn--mnchen-3ya.de",
		"ｅｘａｍｐｌｅ.com":          "example.com",
		"example。com":          "example.com",
		"my_site.example":      "my_site.example",
		"r3---sn-a.example":    "r3---sn-a.example",
		"ab--cd.example":       "ab--cd.example",
		"::1":                  "::1",
		"":                     "",
		".":                    "",
		"xn--a.example":        "", // no name encodes to it
		"a\u202eb.example":     "",
		"b.example／.a.example": "", // a full-width "/", "#", "?" is one once mapped
		"b.example＃.a.example": "",
		"b.example？.a.example": "",
		"b.example..":          "",
		"b..a.example":         "",
		".a.example":           "",
	} {
		if got, ok := canonicalHost(in); got != want || ok != (want != "") {
			t.Errorf("canonicalHost(%q) = %q, %v, want %q", in, got, ok, want)
		}
	}
}

// A link with an apostrophe or a dash in it, as titles have, is one the user
// gave; so is one those end.
func TestLinksWithTitlePunctuation(t *testing.T) {
	for text, links := range map[string][]string{
		"see https://en.example/wiki/Rubik's_Cube.":             {"https://en.example/wiki/Rubik's_Cube"},
		"see https://en.example/wiki/Rubik\u2019s_Cube":         {"https://en.example/wiki/Rubik\u2019s_Cube"},
		"see https://en.example/wiki/Michelson\u2013Morley, ok": {"https://en.example/wiki/Michelson\u2013Morley"},
		"'https://a.example/x', 'https://a.example/y'":          {"https://a.example/x", "https://a.example/y"},
		"'https://a.example/x','https://a.example/y'":           {"https://a.example/x", "https://a.example/y"},
		"'https://a.example/Rubik's_Cube'.":                     {"https://a.example/Rubik's_Cube"},
		"\u2019https://a.example/it's\u2019":                    {"https://a.example/it's"},
		"https://a.example/x\u2014a page":                       {"https://a.example/x"},
		"«https://a.example/x»،":                                {"https://a.example/x"},
		"https://a.example/x، و":                                {"https://a.example/x"},
		"https://a.example/x's page":                            {"https://a.example/x"},
		"https://a.example/x\u2019s page":                       {"https://a.example/x"},
		// Compact Markdown: what follows the link has no space before it.
		"[t](https://a.example/x)[u](https://b.example/y)":            {"https://a.example/x", "https://b.example/y"},
		"[t](https://a.example/x)/[u](https://b.example/y)":           {"https://a.example/x", "https://b.example/y"},
		"[t](https://a.example/Go_(lang))[u](https://b.example/1,2)[": {"https://a.example/Go_(lang)", "https://b.example/1,2"},
		"(https://a.example/x)and":                                    {"https://a.example/x"},
		"[t](https://a.example/x):foo":                                {"https://a.example/x"},
		"**https://a.example/x**:foo":                                 {"https://a.example/x"},
	} {
		got := map[string]bool{}
		linksIn(context.Background(), text, func(l string) { got[l] = true })
		for _, l := range links {
			if !got[l] {
				t.Errorf("%q: no %s in %v", text, l, got)
			}
		}
	}
}

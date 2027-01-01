package toolloop

import (
	"context"
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

// Where a page the model asks for may come from (contract v2 §5.4, design v3
// K15): a link in the text of one of this request's user messages, or a result
// of one of its searches. Nothing else: not a link in a fetched page, in a
// file, in an assistant turn or in a tool result, any of which a hostile page
// can have put there to carry the conversation out in a URL.
//
// Links are compared whole after normalizeURL, which changes only what does
// not change the page asked for: scheme and host case, a default port, an
// empty path (it is "/", RFC 3986 §6.2.3), the fragment.

// normalizeURL is raw in the form links are compared in, or "" when it is not
// an absolute http(s) URL. The rest of raw is kept as written: a path and
// query are not escaped again, so /ü and /%C3%BC are two links.
func normalizeURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.Hostname() == "" {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	if strings.Contains(host, "%") { // an IPv6 zone: an address of one machine's own
		return ""
	}
	port := u.Port()
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	if strings.Contains(host, ":") { // an IPv6 literal
		host = "[" + host + "]"
	}
	if port != "" {
		host += ":" + port
	}
	// raw is scheme "://" authority rest; the authority ends at the first
	// '/', '?' or '#' after it.
	_, after, ok := strings.Cut(raw, "://")
	if !ok {
		return ""
	}
	authority, rest := after, ""
	if i := strings.IndexAny(after, "/?#"); i >= 0 {
		authority, rest = after[:i], after[i:]
	}
	userinfo := ""
	if i := strings.LastIndex(authority, "@"); i >= 0 {
		userinfo = authority[:i+1]
	}
	rest, _, _ = strings.Cut(rest, "#")
	if !strings.HasPrefix(rest, "/") {
		rest = "/" + rest
	}
	return scheme + "://" + userinfo + host + rest
}

// linkPattern finds runs of text that hold a link; readings then says which
// links a run may be. A run ends at a space of any script and at punctuation
// that no link is written with (CJK, small and full-width punctuation, but not
// 々, 〇 and the other letters and numerals among it, double quotes, an
// ellipsis): "看看 https://a.example/x，谢谢" names https://a.example/x. An
// apostrophe, a dash (U+2010 to U+2015, U+2019), a middle dot (U+00B7, U+30FB)
// and a zero-width joiner or non-joiner (U+200C, U+200D), which titles in links
// have, do not end it: nextCut reads them both ways.
var linkPattern = regexp.MustCompile(`(?i)https?://[^\s\p{Z}<>"` + "`" +
	`\x{2000}-\x{200B}\x{200E}\x{200F}\x{2016}-\x{2018}\x{201A}-\x{206F}` +
	`\x{FE30}-\x{FE4F}\x{FE50}-\x{FE6F}\x{3000}-\x{3004}\x{3008}-\x{3020}\x{3030}\x{3036}\x{3037}\x{303D}-\x{303F}` +
	`\x{FF00}-\x{FF0F}\x{FF1A}-\x{FF20}\x{FF3B}-\x{FF40}\x{FF5B}-\x{FF65}]+`)

// trimLink drops the punctuation a sentence or markup leaves at a link's end:
// "see https://a.example/x.", "(https://a.example/x)", "~~https://a.example/x~~"
// or the backslash of JSON written in a string. A closing bracket is
// kept when the link opened one of its own, as in a Wikipedia title. The
// brackets are counted once: s may be megabytes of them.
func trimLink(s string) string {
	var n [256]int
	for i := 0; i < len(s); i++ {
		n[s[i]]++
	}
	for len(s) > 0 {
		if t, ok := strings.CutSuffix(s, "\u2019"); ok {
			s = t
			continue
		}
		last := s[len(s)-1]
		switch last {
		case '.', ',', ';', ':', '!', '?', '*', '_', '~', '\\', '\'':
		case ')', ']', '}':
			open := map[byte]byte{')': '(', ']': '[', '}': '{'}[last]
			if n[open] >= n[last] {
				return s
			}
		default:
			return s
		}
		n[last]--
		s = s[:len(s)-1]
	}
	return s
}

// linkStart is where the first link in s starts, or -1.
func linkStart(s string) int {
	for from := 0; ; {
		i := strings.Index(s[from:], "://")
		if i < 0 {
			return -1
		}
		i += from
		for _, scheme := range []string{"https", "http"} {
			if at := i - len(scheme); at >= from && strings.EqualFold(s[at:i], scheme) {
				return at
			}
		}
		from = i + len("://")
	}
}

// nextCut is the first place in s where a link may end: at a "|", or where
// Markdown closes one bracket and opens another, "](" or ")("; with all, at a
// comma, a semicolon, a "*", an apostrophe, a dash other than "-", a middle dot,
// a zero-width joiner or non-joiner or a "»" too, which may also be part of it.
// size is how much is no part of a link; at is -1 when there is none.
func nextCut(s string, all bool) (at, size int) {
	for i, r := range s {
		switch r {
		case '|':
			return i, 1
		case ',', ';', '*', '\'', '\u200C', '\u200D', '»', '·', '・', '،', '؛', '\u2010', '\u2011', '\u2012', '\u2013', '\u2014', '\u2015', '\u2019':
			if all {
				return i, utf8.RuneLen(r)
			}
		case ']', ')':
			if i+1 < len(s) && s[i+1] == '(' {
				return i, 2
			}
		}
	}
	return -1, 0
}

// closedAt is where the first bracket s closes and did not open is, or -1: in
// "https://a.example/x)[u](https://b.example/y)", which Markdown wrote, the link
// ends there.
func closedAt(s string) int {
	var open [3]int
	for i := 0; i < len(s); i++ {
		if k := strings.IndexByte("([{", s[i]); k >= 0 {
			open[k]++
		} else if k := strings.IndexByte(")]}", s[i]); k >= 0 {
			if open[k]--; open[k] < 0 {
				return i
			}
		}
	}
	return -1
}

// unspacedAt is where the first letter of a script written with no space after a
// link, or a full-width letter or digit, is in s, or -1.
func unspacedAt(s string) int {
	return strings.IndexFunc(s, func(r rune) bool {
		return r >= 0x1100 && (unicode.In(r, unicode.Han, unicode.Hiragana, unicode.Katakana, unicode.Hangul) ||
			r >= '\u3000' && r <= '\u303F' || r >= '\uFF01' && r <= '\uFF5A')
	})
}

// readings calls fn with every link a run of linkPattern may have been written
// to name, normalized, a link possibly more than once. Where one ends cannot be
// told: "https://a.example/x,https://b.example/y" is two, and
// "https://a.example/1,2" is one; the same holds for the apostrophe of
// "'https://a.example/x'" and "https://a.example/Rubik's_Cube", for a table's
// "|", for a bracket the link did not open, for
// "[https://a.example](https://a.example)", for a last "_" or "!", and for
// "https://a.example/x谢谢" beside "https://a.example/维基". So each reading
// counts. All of them are the user's own words from a link's start on, so none
// is a link a page or a file could have put there. Each pass goes over the
// run once: the caller writes it, and it may be megabytes.
func readings(run string, fn func(string)) {
	emit := func(s string) {
		if n := normalizeURL(s); n != "" {
			fn(n)
		}
	}
	read := func(s string) {
		emit(s)
		if t := trimLink(s); t != s {
			emit(t)
		}
		if at := unspacedAt(s); at >= 0 {
			emit(trimLink(s[:at]))
		}
	}
	read(run)
	for _, all := range []bool{false, true} {
		at, size := nextCut(run, all)
		for rest := run; at >= 0; {
			part := rest[:at]
			rest = rest[at+size:]
			if i := linkStart(part); i >= 0 {
				read(part[i:])
			}
			if at, size = nextCut(rest, all); at < 0 {
				if i := linkStart(rest); i >= 0 {
					read(rest[i:])
				}
			}
		}
	}
	// One link right after another, or in another: from each start to the next.
	for rest := run; ; {
		part := rest
		next := linkStart(rest[1:])
		if next >= 0 {
			part, rest = rest[:1+next], rest[1+next:]
			read(part)
		} else if len(rest) < len(run) {
			read(part)
		}
		if at, _ := nextCut(part, true); at >= 0 {
			read(part[:at])
		}
		if at := closedAt(part); at >= 0 {
			read(part[:at])
		}
		if next < 0 {
			return
		}
	}
}

// linksIn calls fn with every link in text, in every reading of it (readings),
// normalized. It stops when ctx ends, between runs: the text may be megabytes,
// and one with no space in it is read to its end (a second or so for 10 MB).
func linksIn(ctx context.Context, text string, fn func(string)) {
	for ctx.Err() == nil {
		at := linkPattern.FindStringIndex(text)
		if at == nil {
			return
		}
		readings(text[at[0]:at[1]], fn)
		text = text[at[1]:]
	}
}

// userLinks returns which of want, links as normalizeURL gives them, are in the
// text of messages' user turns: a string content, or its text parts (OpenAI
// "text", Anthropic "text" blocks). A file, a tool_result block or an image is
// not the user's text and is not read.
//
// It answers for the links asked about instead of collecting the request's: a
// request can hold a million links, and the loop would hold them to its end.
// The turns are read one at a time (eachEntry), as the caller wrote them. Once
// ctx ends the rest is not read, and what it returns may lack some.
func userLinks(ctx context.Context, messages json.RawMessage, want map[string]bool) map[string]bool {
	found := map[string]bool{}
	if len(want) == 0 {
		return found
	}
	add := func(text string) {
		linksIn(ctx, text, func(l string) {
			if want[l] {
				found[l] = true
			}
		})
	}
	eachEntry(messages, func(raw json.RawMessage) {
		if ctx.Err() != nil {
			return
		}
		var m map[string]json.RawMessage
		var role string
		if json.Unmarshal(raw, &m) != nil || json.Unmarshal(m["role"], &role) != nil || role != "user" {
			return
		}
		var text string
		if json.Unmarshal(m["content"], &text) == nil {
			add(text)
			return
		}
		eachEntry(m["content"], func(raw json.RawMessage) {
			var p map[string]json.RawMessage
			var typ, text string
			if json.Unmarshal(raw, &p) != nil || json.Unmarshal(p["type"], &typ) != nil || typ != "text" ||
				json.Unmarshal(p["text"], &text) != nil {
				return
			}
			add(text)
		})
	})
	return found
}

// hostProfile maps a host name as it is before it is looked up, but takes one
// with an underscore, or with hyphens where IDNA has none ("r3---sn-x"), which
// real hosts have.
var hostProfile = idna.New(idna.MapForLookup(), idna.Transitional(false), idna.StrictDomainName(false), idna.CheckHyphens(false))

// canonicalHost is host as domain filters compare it (design v3 K17): in lower
// case, in its ASCII (punycode) form, without a dot at its end. ok is false for
// a name with no such form.
func canonicalHost(host string) (string, bool) {
	host = strings.ToLower(host)
	if !strings.Contains(host, ":") { // not an IPv6 literal
		a, err := hostProfile.ToASCII(host)
		if err != nil {
			return "", false
		}
		host = a
		// A name with an empty label ("a.example.."), or one the mapping made
		// of a delimiter ("evil.example／.a.example"), is read as another host
		// by whoever fetches it, or as none.
		if strings.Contains("."+host, "..") ||
			strings.ContainsFunc(host, func(r rune) bool {
				return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.')
			}) {
			return "", false
		}
	}
	host = strings.TrimSuffix(host, ".")
	return host, host != ""
}

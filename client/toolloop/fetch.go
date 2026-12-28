package toolloop

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"unicode/utf8"
)

// fetchSpec is the caller's web_fetch options.
type fetchSpec struct {
	maxUses  int // pages per request
	maxChars int // characters of text per page
	allowed  []string
	blocked  []string
}

// parseFetchOptions reads max_uses, max_content_tokens (about four characters
// a token) and the domain filters from a web_fetch entry, clamped to the
// router's limits; a malformed value is the default (router
// parseWebFetchOptions, ported as written). The options are under "parameters"
// whenever that is there at all, else beside the type (extractWebFetchTool).
// "Malformed is the default" holds for the filters too, as on the router: an
// allowed_domains that is not a list restricts nothing (the links that may be
// fetched stay the user's and the searches', whatever it says), and of a list the
// entries that are not strings are passed over.
func parseFetchOptions(entry json.RawMessage) *fetchSpec {
	var o struct {
		MaxUses          json.Number `json:"max_uses"`
		MaxContentTokens json.Number `json:"max_content_tokens"`
		AllowedDomains   []string    `json:"allowed_domains"`
		BlockedDomains   []string    `json:"blocked_domains"`
	}
	_ = json.Unmarshal(entryOptions(entry), &o)
	s := &fetchSpec{maxUses: webFetchDefaultUses, maxChars: webFetchDefaultChars,
		allowed: normalizeDomains(o.AllowedDomains), blocked: normalizeDomains(o.BlockedDomains)}
	if n, ok := jsonInt(o.MaxUses); ok {
		s.maxUses = min(max(n, 1), webFetchMaxUses)
	}
	if n, ok := jsonInt(o.MaxContentTokens); ok {
		s.maxChars = min(max(n, 1)*4, webFetchMaxChars)
	}
	return s
}

// entryOptions is where a server-tool entry has its options: its "parameters"
// whenever that is there at all, else the entry itself (extractWebFetchTool).
func entryOptions(entry json.RawMessage) json.RawMessage {
	var h struct {
		Parameters json.RawMessage `json:"parameters"`
	}
	if json.Unmarshal(entry, &h) == nil && len(h.Parameters) > 0 {
		return h.Parameters
	}
	return entry
}

func jsonInt(n json.Number) (int, bool) {
	if i, err := n.Int64(); err == nil {
		return int(min(max(i, -1), 1<<30)), true
	}
	if f, err := n.Float64(); err == nil {
		return int(min(max(f, -1), 1<<30)), true
	}
	return 0, false
}

// normalizeDomains reads a domain filter as the router does, each name then in
// the form hosts are compared in (canonicalHost). A name with no such form is
// kept as written: dropped, an allowed_domains of it alone would allow
// everything.
func normalizeDomains(ds []string) []string {
	var out []string
	for _, d := range ds {
		if d = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(d)), "."); d == "" {
			continue
		}
		if c, ok := canonicalHost(d); ok {
			d = c
		}
		out = append(out, d)
	}
	return out
}

// domainIn reports whether host is one of domains or a subdomain of one.
func domainIn(host string, domains []string) bool {
	for _, d := range domains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

// checkURL returns why the gateway will not fetch raw, or "" when it will, as
// far as the caller's options go: scheme, length in Unicode code points (design
// v3 K16a) of the link as it is sent (normalizeURL), domain filters (router
// checkFetchURL). Where the link came from is checked apart (state.allowed,
// contract v2 §5.4).
func (s *fetchSpec) checkURL(raw string) string {
	sent := normalizeURL(raw)
	if sent == "" {
		sent = raw // refused below, unless for its length
	}
	if utf8.RuneCountInString(sent) > webFetchMaxURLChars {
		return fmt.Sprintf("the url is longer than %d characters", webFetchMaxURLChars)
	}
	u, err := url.Parse(raw)
	if err != nil && linkStart(raw) == 0 {
		return "the url is not valid" // such as one with a bare "%" in its path
	}
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return "not an http or https url"
	}
	if len(s.allowed) == 0 && len(s.blocked) == 0 {
		return ""
	}
	// A host with no canonical form cannot be told from a blocked one.
	host, ok := canonicalHost(u.Hostname())
	if len(s.allowed) > 0 && (!ok || !domainIn(host, s.allowed)) {
		return "this domain is not in the allowed domains"
	}
	if !ok || domainIn(host, s.blocked) {
		return "this domain is blocked"
	}
	return ""
}

// pageCutNote ends a page's text that is not all of it: cut by the tool server
// (max_content_tokens) or at maxResultBytes. Without it the model would answer
// as if it had read the whole page.
const pageCutNote = "\n[... truncated: the page has more text than is shown here]"

// parseFetchOutput reads a verified web-fetch output and makes the model's
// result of it, for link, the link that was asked for. why is "" when it is
// shaped as one: `text` a string, `title`, `url` and `fetch_error` strings when
// present (design v3 ST7). A fetch_error is a usable answer that says the page
// could not be read; its words are not passed on (K14).
func parseFetchOutput(raw json.RawMessage, link string) (r result, why string) {
	var o struct {
		Text       *string `json:"text"`
		Title      string  `json:"title"`
		URL        string  `json:"url"`
		FetchError string  `json:"fetch_error"`
		// Read apart: a value of another type is no reason to refuse the page.
		Truncated json.RawMessage `json:"truncated"`
	}
	if json.Unmarshal(raw, &o) != nil {
		return result{}, "not an object of strings"
	}
	if o.FetchError != "" {
		return result{text: resultPageUnread, isErr: true}, ""
	}
	if o.Text == nil {
		return result{}, "no text"
	}
	// The title is one line, as a search result's (parseSearchOutput).
	title := strings.Join(strings.Fields(o.Title), " ")
	text := fmt.Sprintf("URL: %s\nTitle: %s\n\n%s", link, title, *o.Text)
	if len(text) > maxResultBytes || string(o.Truncated) == "true" {
		text = strings.ToValidUTF8(text[:min(len(text), maxResultBytes-len(pageCutNote))], "") + pageCutNote
	}
	return result{text: text, page: true}, ""
}

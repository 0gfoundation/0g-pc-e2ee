package toolloop

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// searchResult is one result of a web-search answer (tool-server
// internal/websearch).
type searchResult struct {
	Title     string `json:"title"`
	URL       string `json:"url"`
	Content   string `json:"content"`
	Published string `json:"published_date"`
}

// searchOutput is a web-search answer's `output`.
type searchOutput struct {
	Results    []searchResult
	SentQuery  string
	Redactions json.RawMessage
}

// The bounds of a web-search output (design v3 F13, contract §3): at most
// maxSearchResults results, each title, content and url at most so many
// Unicode code points. tool-server cuts and drops to keep within them, so an
// output past one is not tool-server's: it is refused, never cut.
const (
	maxSearchResults  = 5
	maxResultTitle    = 1000
	maxResultContent  = 800
	maxResultURLChars = 2048
)

// The bounds of a web-search output's other members (design v3 F13): a
// published_date, when there is one, is YYYY-MM-DD (tool-server keeps the
// date of the search engine's timestamp, or leaves the member out); sent_query
// at most maxSentQuery code points (tool-server's is the query, at most 400,
// with what it redacted taken out); at most maxRedactions redactions, each
// type at most maxRedactionType code points (tool-server has eight types).
const (
	maxSentQuery     = 2000
	maxRedactions    = 100
	maxRedactionType = 64
)

// parseSearchOutput reads a verified web-search output, and says what is
// wrong with it: ST5 and "" when nothing is. ST7 when it is not shaped as one
// (design v3 ST7): `results` must be a list of objects whose title, url,
// content and published_date are strings when present; sent_query a string
// and redactions a list of {type, count} when present. ST6 when it is shaped
// as one but past a bound (F13): more than maxSearchResults results, a title,
// content or url longer than its bound, a published_date not YYYY-MM-DD, a
// sent_query past maxSentQuery, more than maxRedactions redactions or a type
// past maxRedactionType. Either way the 2xx was charged
// and verified, and still cannot be given to the model or cited: the request
// ends (E15, E14).
func parseSearchOutput(raw json.RawMessage) (*searchOutput, State, string) {
	var o struct {
		Results    json.RawMessage `json:"results"`
		SentQuery  json.RawMessage `json:"sent_query"`
		Redactions json.RawMessage `json:"redactions"`
	}
	if err := json.Unmarshal(raw, &o); err != nil {
		return nil, ST7, "not an object"
	}
	out := &searchOutput{}
	if !isArray(o.Results) {
		return nil, ST7, "results is not a list"
	}
	var items []json.RawMessage
	_ = json.Unmarshal(o.Results, &items)
	for i, it := range items {
		var r searchResult
		var date struct {
			Published *string `json:"published_date"`
		}
		if !isObject(it) || json.Unmarshal(it, &r) != nil || json.Unmarshal(it, &date) != nil {
			return nil, ST7, fmt.Sprintf("result %d is not an object of strings", i)
		}
		if date.Published != nil && !isDay(*date.Published) {
			return nil, ST6, fmt.Sprintf("result %d's published_date is not YYYY-MM-DD", i)
		}
		out.Results = append(out.Results, r)
	}
	if len(o.SentQuery) > 0 && string(o.SentQuery) != "null" {
		if json.Unmarshal(o.SentQuery, &out.SentQuery) != nil {
			return nil, ST7, "sent_query is not a string"
		}
	}
	if len(o.Redactions) > 0 && string(o.Redactions) != "null" {
		var rs []struct {
			Type  string `json:"type"`
			Count int64  `json:"count"`
		}
		if !isArray(o.Redactions) || json.Unmarshal(o.Redactions, &rs) != nil {
			return nil, ST7, "redactions is not a list of {type, count}"
		}
		if len(rs) > maxRedactions {
			return nil, ST6, fmt.Sprintf("more than %d redactions", maxRedactions)
		}
		for i, r := range rs {
			if utf8.RuneCountInString(r.Type) > maxRedactionType {
				return nil, ST6, fmt.Sprintf("redaction %d's type is longer than %d characters", i, maxRedactionType)
			}
		}
		// Re-encoded from what was read, so nothing else in it reaches the caller.
		norm := make([]map[string]any, len(rs))
		for i, r := range rs {
			norm[i] = map[string]any{"type": r.Type, "count": r.Count}
		}
		out.Redactions, _ = json.Marshal(norm)
	}
	if utf8.RuneCountInString(out.SentQuery) > maxSentQuery {
		return nil, ST6, fmt.Sprintf("sent_query is longer than %d characters", maxSentQuery)
	}
	if why := overBounds(out.Results); why != "" {
		return nil, ST6, why
	}
	out.Results = slices.DeleteFunc(out.Results, func(r searchResult) bool { return r.URL != "" && !isWebURL(r.URL) })
	for i := range out.Results {
		// A title is one line of the model's text: a line break in it would read
		// as a line of the gateway's own (fullText).
		out.Results[i].Title = strings.Join(strings.Fields(out.Results[i].Title), " ")
	}
	return out, ST5, ""
}

// isWebURL reports whether s is an http or https link with a host name, and no
// control character or line break: a result with any other link
// ("javascript:…") is neither given to the model nor cited, since a caller
// shows a citation as a link (design v3 K15). One with no link at all is given
// to the model, and not cited (cite). What follows the host is not judged: a
// page's own link may have a bare "%" there, which url.Parse refuses.
func isWebURL(s string) bool {
	if strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) || r == '\u2028' || r == '\u2029' }) {
		return false
	}
	scheme, rest, ok := strings.Cut(s, "://")
	if !ok || !strings.EqualFold(scheme, "http") && !strings.EqualFold(scheme, "https") {
		return false
	}
	if i := strings.IndexAny(rest, `/?#\`); i >= 0 {
		rest = rest[:i]
	}
	u, err := url.Parse("https://" + rest)
	return err == nil && u.Hostname() != ""
}

// overBounds says which bound of F13 results are past ("" when none is),
// counting Unicode code points, as tool-server does.
func overBounds(results []searchResult) string {
	if len(results) > maxSearchResults {
		return fmt.Sprintf("more than %d results", maxSearchResults)
	}
	for i, r := range results {
		switch {
		case utf8.RuneCountInString(r.Title) > maxResultTitle:
			return fmt.Sprintf("result %d's title is longer than %d characters", i, maxResultTitle)
		case utf8.RuneCountInString(r.Content) > maxResultContent:
			return fmt.Sprintf("result %d's content is longer than %d characters", i, maxResultContent)
		case utf8.RuneCountInString(r.URL) > maxResultURLChars:
			return fmt.Sprintf("result %d's url is longer than %d characters", i, maxResultURLChars)
		}
	}
	return ""
}

// isDay reports whether s is a date as YYYY-MM-DD (time.Parse takes the
// layout's two-digit month and day, four-digit year, and nothing after).
func isDay(s string) bool {
	_, err := time.Parse(time.DateOnly, s)
	return err == nil
}

func isArray(raw json.RawMessage) bool {
	b := bytes.TrimSpace(raw)
	return len(b) > 0 && b[0] == '['
}

func isObject(raw json.RawMessage) bool {
	b := bytes.TrimSpace(raw)
	return len(b) > 0 && b[0] == '{'
}

// maxResultBytes bounds a tool's result as the model is given it (design v3
// K16): what is past it is cut, at a character boundary. Reading from the
// router is bounded apart (core, design v3 L5).
const maxResultBytes = 64 << 10

// capText is s cut to maxResultBytes, at a character boundary.
func capText(s string) string {
	if len(s) <= maxResultBytes {
		return s
	}
	return strings.ToValidUTF8(s[:maxResultBytes], "")
}

// text is the search's result for the model: each result numbered, its
// title, link, date and content, at most maxResultBytes.
func (o *searchOutput) text() string {
	return capText(o.fullText())
}

func (o *searchOutput) fullText() string {
	if len(o.Results) == 0 {
		return resultNoResults
	}
	var sb strings.Builder
	for i, r := range o.Results {
		fmt.Fprintf(&sb, "[%d] %s\nURL: %s\n", i+1, r.Title, r.URL)
		if r.Published != "" {
			fmt.Fprintf(&sb, "Published: %s\n", r.Published)
		}
		if r.Content != "" {
			sb.WriteString(r.Content)
			sb.WriteString("\n")
		}
		sb.WriteString("\n")
	}
	return strings.TrimSpace(sb.String())
}

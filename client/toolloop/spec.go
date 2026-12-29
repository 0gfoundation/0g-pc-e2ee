package toolloop

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// The server-tool entries a caller lists in `tools`, and the options they
// take. Spellings, defaults, limits and clamping follow the router's cleartext
// tools (router pkg/inference web_search_tool.go, web_fetch_tool.go, origin/main;
// design v3 K11, K18), so one request means the same thing sealed or not.
const (
	// WebSearchType is the only spelling of the search tool the router reads.
	WebSearchType = "0g:web_search"
	// WebFetchType and OpenRouterWebFetchType are the fetch tool's.
	// OpenRouter's takes its options under "parameters"; either spelling may.
	WebFetchType           = "0g:web_fetch"
	OpenRouterWebFetchType = "openrouter:web_fetch"
	// DatetimeType is the datetime tool's only spelling. The router has no such
	// tool.
	DatetimeType = "0g:datetime"

	webSearchDefaultUses = 1
	webSearchMaxUses     = 5

	webFetchDefaultUses  = 5
	webFetchMaxUses      = 20
	webFetchDefaultChars = 20000
	webFetchMaxChars     = 100000
	webFetchMaxURLChars  = 2048

	// MaxToolRounds is how many rounds may call a tool before the model is told
	// to answer (router webFetchMaxRounds, contract v2 §5.3).
	MaxToolRounds = 5
)

// The names of the server tools as -seal-models turns them on (`tool:<name>`)
// and as ListedTools reports them.
const (
	NameWebSearch = "web_search"
	NameWebFetch  = "web_fetch"
	// NameFileParse no request lists: it is for the files one attaches.
	NameFileParse = "file_parse"
	// NameFileOCR neither: it has the scanned pages of those files' PDFs read.
	NameFileOCR  = "file_ocr"
	NameDatetime = "datetime"
)

// The function tools the model sees in place of the server tools, described as
// the router describes them, but for the links web_fetch may follow (design v3
// K13).
const (
	webSearchFunction = "web_search"
	webFetchFunction  = "web_fetch"
	// Not "datetime", which a caller's own function is likelier to be named.
	datetimeFunction = "current_datetime"

	webSearchDescription = "Search the web for current information. Call it when the answer depends on recent events, live or changing data, or facts you are not sure of; do not call it for questions you can answer reliably on your own."
	// The router's, less "or one linked from a page you fetched": the gateway
	// fetches only links the user gave or a search found (contract v2 §5.3,
	// §5.4).
	webFetchDescription = "Fetch a web page by URL and return its text. Call it when the answer needs the content of a specific page: one the user gave, or one a search found."
	datetimeDescription = "Get the current date and time. Call it when the answer depends on what day or time it is now."
)

var (
	webSearchParameters = json.RawMessage(`{"type":"object","properties":{"query":{"type":"string","description":"A concise web search query"}},"required":["query"]}`)
	webFetchParameters  = json.RawMessage(`{"type":"object","properties":{"url":{"type":"string","description":"The http or https URL of the page"}},"required":["url"]}`)
	datetimeParameters  = json.RawMessage(`{"type":"object","properties":{}}`)
)

// spec is what the caller's server-tool entries ask for. A nil member is a
// tool the request did not list.
type spec struct {
	search   *searchSpec
	fetch    *fetchSpec
	datetime *datetimeSpec
}

func (s spec) any() bool { return s.search != nil || s.fetch != nil || s.datetime != nil }

// names are the tools s lists, as ListedTools has them.
func (s spec) names() map[string]bool {
	return map[string]bool{NameWebSearch: s.search != nil, NameWebFetch: s.fetch != nil, NameDatetime: s.datetime != nil}
}

type searchSpec struct {
	maxUses int
}

// ListedTools reports which server tools req's `tools` lists, by name
// (NameWebSearch, NameWebFetch, NameDatetime), in any spelling the loop reads:
// its trigger, and what a gateway with some tool on, but not that one, refuses
// (design v3 K6; with no tool on, nothing is refused, K6a). A `tools` that is
// not a list lists none.
//
// It runs for every sealed chat and messages request that has tools, before
// any slot, so it reads the entries one at a time (eachEntry).
func ListedTools(tools json.RawMessage) map[string]bool {
	var out map[string]bool
	eachEntry(tools, func(t json.RawMessage) {
		name := serverTool(t)
		if name == "" {
			return
		}
		if out == nil {
			out = map[string]bool{}
		}
		out[name] = true
	})
	return out
}

// eachEntry calls fn with each entry of tools, a JSON list (a request's tools, or
// its messages), in order, and says how many there are; list is false, and fn is
// never called, when json.Unmarshal of tools into a []json.RawMessage fails (tools is
// not valid JSON, or not a list; null is an empty list). It is that decode, one entry
// at a time: the entry passed to fn is reused for the next one, so what it
// holds does not grow with the number of entries.
func eachEntry(tools json.RawMessage, fn func(json.RawMessage)) (n int, list bool) {
	return eachEntryUntil(tools, func(e json.RawMessage) bool { fn(e); return true })
}

// eachEntryUntil is eachEntry, ending at the entry fn returns false for: n does
// not count that one, nor what follows.
func eachEntryUntil(tools json.RawMessage, fn func(json.RawMessage) bool) (n int, list bool) {
	if !json.Valid(tools) {
		return 0, false
	}
	dec := json.NewDecoder(bytes.NewReader(tools))
	tok, err := dec.Token()
	if err != nil {
		return 0, false
	}
	if tok == nil {
		return 0, true
	}
	if d, ok := tok.(json.Delim); !ok || d != '[' {
		return 0, false
	}
	var entry json.RawMessage
	for dec.More() {
		if dec.Decode(&entry) != nil {
			// Not reached: tools is valid JSON.
			return n, false
		}
		if !fn(entry) {
			break
		}
		n++
	}
	return n, true
}

// toolType is an entry's `type`, read as the router reads it (encoding/json:
// "Type" is the type too): "" when the entry does not decode into the
// router's struct, as a "Type" that is not a string makes it, since the
// router then takes the entry for no server tool of its (extractWebSearchTool
// requires json.Unmarshal to succeed; design v3 K18).
func toolType(raw json.RawMessage) string {
	var h struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(raw, &h) != nil {
		return ""
	}
	return h.Type
}

// serverTool is the server tool an entry of `tools` lists, by name, or "".
func serverTool(raw json.RawMessage) string {
	switch toolType(raw) {
	case WebSearchType:
		return NameWebSearch
	case WebFetchType, OpenRouterWebFetchType:
		return NameWebFetch
	case DatetimeType:
		return NameDatetime
	}
	return ""
}

// extractTools removes every server-tool entry from the conversation's `tools`
// and reads their options: of web_search's a later entry's readable max_uses
// replaces an earlier one's, of web_fetch's the last entry is the one read, as
// on the router; of datetime's the last too. When they were the only tools,
// `tools` and `tool_choice` go too, so the model sees a plain request.
//
// A caller tool already named as one of the function tools that take their
// place is refused (nameTaken; contract v2 §5.3, design v3 K12, E8a): the loop
// could not tell its calls from the model's calls of the loop's tools. The router
// drops the server tool instead; a sealed request is refused, in the router's
// words.
//
// Each entry is read, and kept, as the caller wrote it, one at a time
// (eachEntry): of keys the router reads alike ("type", "Type") the last one
// written wins there too (design v3 K18).
func (c *conversation) extractTools() (spec, error) {
	var s spec
	raw := c.members["tools"]
	searchUses, zone := webSearchDefaultUses, ""
	eachEntry(raw, func(t json.RawMessage) {
		switch serverTool(t) {
		case NameDatetime:
			s.datetime, zone = &datetimeSpec{}, zoneOption(t)
		case NameWebFetch:
			s.fetch = parseFetchOptions(t)
		case NameWebSearch:
			s.search = &searchSpec{}
			var u struct {
				MaxUses json.Number `json:"max_uses"`
			}
			if json.Unmarshal(t, &u) == nil {
				// As the router converts it, int() and all (router
				// extractWebSearchTool).
				if n, err := u.MaxUses.Int64(); err == nil {
					searchUses = int(n)
				} else if f, err := u.MaxUses.Float64(); err == nil {
					searchUses = int(f)
				}
			}
		}
	})
	if !s.any() {
		return s, nil
	}
	if s.search != nil {
		s.search.maxUses = min(max(searchUses, 1), webSearchMaxUses)
	}
	if s.datetime != nil {
		// Once, not for each entry: it may read a file.
		s.datetime.zone = loadZone(zone)
	}
	listed, taken := s.names(), ""
	kept := append(make(json.RawMessage, 0, len(raw)+1), '[')
	eachEntry(raw, func(t json.RawMessage) {
		if serverTool(t) != "" {
			return
		}
		if taken == "" {
			taken = nameTaken(t, listed)
		}
		if len(kept) > 1 {
			kept = append(kept, ',')
		}
		kept = append(kept, t...)
	})
	if taken != "" {
		return s, nameConflict(taken)
	}
	delete(c.members, "tools")
	if c.tools = newRawList(append(kept, ']')); c.tools.headEmpty() {
		delete(c.members, "tool_choice")
	}
	return s, nil
}

// nameConflict refuses a caller tool named as a function tool of the loop's
// (E8a).
func nameConflict(name string) *Refusal {
	return &Refusal{Status: http.StatusBadRequest, Type: "invalid_request_error", Code: "tool_name_conflict",
		Message: fmt.Sprintf("a caller tool is already named %q", name)}
}

// nameTaken is which function tool of the loop's, of the server tools listed, a
// caller's entry is already named as, by its name or its function.name, or ""
// (design v3 K12). For web_search it is the router's check
// (webSearchProbeBody), which takes an entry its struct does not read for one
// with no name; with web_fetch listed the names of such an entry are read too,
// for either tool. datetime, which the router does not have, reads them always.
// Either of the two names is enough: the router's
// webFetchConversation looks at function.name alone when there is one.
func nameTaken(raw json.RawMessage, listed map[string]bool) string {
	var n struct {
		Name     string `json:"name"`
		Function struct {
			Name string `json:"name"`
		} `json:"function"`
	}
	// What does not fit the struct is left out; the names that do are read.
	err := json.Unmarshal(raw, &n)
	named := func(f string) bool { return n.Name == f || n.Function.Name == f }
	switch {
	case listed[NameWebFetch] && named(webFetchFunction):
		return webFetchFunction
	case listed[NameWebSearch] && (err == nil || listed[NameWebFetch]) && named(webSearchFunction):
		return webSearchFunction
	case listed[NameDatetime] && named(datetimeFunction):
		return datetimeFunction
	}
	return ""
}

// Refusal refuses the whole request before any model round is sent: the
// caller gets Status with {"error": {"message": Message, "type": Type, "code":
// Code}}.
type Refusal struct {
	Status  int
	Type    string
	Code    string
	Message string
}

func (e *Refusal) Error() string { return e.Message }

// Check refuses what Run would refuse before any round (design v3 E8a), so a
// caller can answer it before taking a loop slot. It returns nil, a *Refusal, or
// the error of encoding req (which a member that is not valid JSON causes).
//
// It answers as Run would on what an HTTP request can carry, but reads only
// `tools`, one entry at a time and twice over (eachEntry): it runs before the
// slot, for any caller, so what it holds does not grow with the size of the
// request or the number of its tools.
func Check(req wire.Request) error {
	if req == nil {
		// Encoded, a nil request is null, which decodes to no object.
		return errors.New("not a JSON object")
	}
	for _, v := range req {
		if v != nil && !json.Valid(v) {
			// Encoding req fails on this member: fail with its error.
			_, err := json.Marshal(req)
			return err
		}
	}
	// What extractTools decides, read one entry at a time: first which server
	// tools are listed (a list that is not one, or is empty, has none), then
	// whether a caller entry is already named as one of theirs.
	listed := ListedTools(req["tools"])
	if len(listed) == 0 {
		return nil
	}
	taken := ""
	eachEntry(req["tools"], func(t json.RawMessage) {
		if taken == "" && serverTool(t) == "" {
			taken = nameTaken(t, listed)
		}
	})
	if taken != "" {
		return nameConflict(taken)
	}
	return nil
}

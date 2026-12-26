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
	// WebFetchType and OpenRouterWebFetchType are the fetch tool's. This build
	// does not run it (design v3 K1a): on a gateway with some tool on, a
	// request listing it is refused before the loop (ListedTools, K6); with
	// none on, it is served as on main (K6a).
	WebFetchType           = "0g:web_fetch"
	OpenRouterWebFetchType = "openrouter:web_fetch"

	webSearchDefaultUses = 1
	webSearchMaxUses     = 5

	// MaxToolRounds is how many rounds may call a tool before the model is told
	// to answer (router webFetchMaxRounds, contract v2 §5.3).
	MaxToolRounds = 5
)

// The names of the server tools as -seal-models turns them on (`tool:<name>`)
// and as ListedTools reports them.
const (
	NameWebSearch = "web_search"
	NameWebFetch  = "web_fetch"
)

// The function tool the model sees in place of the server tool, described as
// the router describes it (design v3 K13).
const (
	webSearchFunction    = "web_search"
	webSearchDescription = "Search the web for current information. Call it when the answer depends on recent events, live or changing data, or facts you are not sure of; do not call it for questions you can answer reliably on your own."
)

var webSearchParameters = json.RawMessage(`{"type":"object","properties":{"query":{"type":"string","description":"A concise web search query"}},"required":["query"]}`)

// spec is what the caller's server-tool entries ask for. A nil member is a
// tool the request did not list.
type spec struct {
	search *searchSpec
}

func (s spec) any() bool { return s.search != nil }

type searchSpec struct {
	maxUses int
}

// ListedTools reports which server tools req's `tools` lists, by name
// (NameWebSearch, NameWebFetch), in any spelling the router reads: the loop's
// trigger, and what a gateway with some tool on, but not that one, refuses
// (design v3 K6; with no tool on, nothing is refused, K6a). A `tools` that is
// not a list lists none.
//
// It runs for every sealed chat and messages request that has tools, before
// any slot, so it reads the entries one at a time (eachTool).
func ListedTools(tools json.RawMessage) map[string]bool {
	var out map[string]bool
	eachTool(tools, func(t json.RawMessage) {
		name := ""
		switch toolType(t) {
		case WebSearchType:
			name = NameWebSearch
		case WebFetchType, OpenRouterWebFetchType:
			name = NameWebFetch
		default:
			return
		}
		if out == nil {
			out = map[string]bool{}
		}
		out[name] = true
	})
	return out
}

// eachTool calls fn with each entry of tools, a JSON list, in order, and says
// how many there are; list is false, and fn is never called, when
// json.Unmarshal of tools into a []json.RawMessage fails (tools is not valid
// JSON, or not a list; null is an empty list). It is that decode, one entry
// at a time: the entry passed to fn is reused for the next one, so what it
// holds does not grow with the number of entries.
func eachTool(tools json.RawMessage, fn func(json.RawMessage)) (n int, list bool) {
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
		fn(entry)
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

// extractTools removes every web_search entry from the conversation's `tools`
// and reads its option (a later entry's readable max_uses replaces an earlier
// one's, as on the router). When they were the only tools, `tools` and
// `tool_choice` go too, so the model sees a plain request.
//
// A caller tool already named web_search, by its name or its function.name,
// is refused (contract v2 §5.3, design v3 K12, E8a): the loop could not tell
// its calls from the model's searches. The router drops the server tool
// instead; a sealed request is refused, in the router's words.
//
// Each entry is read, and kept, as the caller wrote it, one at a time
// (eachTool): of keys the router reads alike ("type", "Type") the last one
// written wins there too (design v3 K18).
func (c *conversation) extractTools() (spec, error) {
	var s spec
	raw := c.members["tools"]
	searchUses := webSearchDefaultUses
	eachTool(raw, func(t json.RawMessage) {
		if toolType(t) != WebSearchType {
			return
		}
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
	})
	if !s.any() {
		return s, nil
	}
	s.search.maxUses = min(max(searchUses, 1), webSearchMaxUses)
	taken := false
	kept := append(make(json.RawMessage, 0, len(raw)+1), '[')
	eachTool(raw, func(t json.RawMessage) {
		if toolType(t) == WebSearchType {
			return
		}
		taken = taken || searchNameTaken(t)
		if len(kept) > 1 {
			kept = append(kept, ',')
		}
		kept = append(kept, t...)
	})
	if taken {
		return s, nameConflict()
	}
	delete(c.members, "tools")
	if c.tools = newRawList(append(kept, ']')); c.tools.headEmpty() {
		delete(c.members, "tool_choice")
	}
	return s, nil
}

// nameConflict refuses a caller tool already named web_search (E8a).
func nameConflict() *Refusal {
	return &Refusal{Status: http.StatusBadRequest, Type: "invalid_request_error", Code: "tool_name_conflict",
		Message: fmt.Sprintf("a caller tool is already named %q", webSearchFunction)}
}

// searchNameTaken is the router's web_search check (webSearchProbeBody):
// either name of the entry, read into its struct.
func searchNameTaken(raw json.RawMessage) bool {
	var n struct {
		Name     string `json:"name"`
		Function struct {
			Name string `json:"name"`
		} `json:"function"`
	}
	return json.Unmarshal(raw, &n) == nil && (n.Name == webSearchFunction || n.Function.Name == webSearchFunction)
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
// `tools`, one entry at a time and twice over (eachTool): it runs before the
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
	// What extractTools decides, read one entry at a time: first whether a
	// web_search entry is there (a list that is not one, or is empty, has
	// none), then whether a caller entry is already named web_search.
	search := false
	eachTool(req["tools"], func(t json.RawMessage) {
		if toolType(t) == WebSearchType {
			search = true
		}
	})
	if !search {
		return nil
	}
	taken := false
	eachTool(req["tools"], func(t json.RawMessage) {
		if !taken && toolType(t) != WebSearchType && searchNameTaken(t) {
			taken = true
		}
	})
	if taken {
		return nameConflict()
	}
	return nil
}

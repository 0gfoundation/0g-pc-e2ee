package toolloop

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// refCheck is Check as it was before it stopped decoding the whole request
// (kept as the reference it must answer like): encode req, decode it all,
// and extract its tools.
func refCheck(req wire.Request) error {
	raw, err := json.Marshal(req)
	if err != nil {
		return err
	}
	conv, err := decodeObject(raw)
	if err != nil {
		return err
	}
	_, err = refExtractTools(conv, req["tools"])
	return err
}

// refExtractTools is extractTools as it was then, verbatim.
func refExtractTools(conv map[string]any, rawTools json.RawMessage) (spec, error) {
	var s spec
	tools, _ := conv["tools"].([]any)
	if len(tools) == 0 {
		return s, nil
	}
	var raws []json.RawMessage
	if json.Unmarshal(rawTools, &raws) != nil || len(raws) != len(tools) {
		return s, &Internal{Err: errors.New("the request's tools do not decode alike")}
	}
	keptRaw := make([]json.RawMessage, 0, len(tools))
	kept := make([]any, 0, len(tools))
	searchUses := webSearchDefaultUses
	for i, t := range tools {
		// Each entry is read from its JSON as the router reads it, into the
		// router's own shapes.
		raw := raws[i]
		if refToolType(raw) != WebSearchType {
			kept = append(kept, t)
			keptRaw = append(keptRaw, raw)
			continue
		}
		var u struct {
			MaxUses json.Number `json:"max_uses"`
		}
		if json.Unmarshal(raw, &u) == nil {
			// As the router converts it, int() and all (router
			// extractWebSearchTool).
			if n, err := u.MaxUses.Int64(); err == nil {
				searchUses = int(n)
			} else if f, err := u.MaxUses.Float64(); err == nil {
				searchUses = int(f)
			}
		}
		s.search = &searchSpec{}
	}
	if !s.any() {
		return s, nil
	}
	s.search.maxUses = min(max(searchUses, 1), webSearchMaxUses)
	for _, raw := range keptRaw {
		if refSearchNameTaken(raw) {
			return s, &Refusal{Status: http.StatusBadRequest, Type: "invalid_request_error", Code: "tool_name_conflict",
				Message: fmt.Sprintf("a caller tool is already named %q", webSearchFunction)}
		}
	}
	if len(kept) == 0 {
		delete(conv, "tools")
		delete(conv, "tool_choice")
	} else {
		conv["tools"] = kept
	}
	return s, nil
}

// refToolType, refSearchNameTaken and refListedTools are the readers of a
// tools entry as they were before they read the list one entry at a time
// (eachEntry): the list decoded whole, then each entry with encoding/json into
// the router's structs. They are the reference the readers must answer like.
func refToolType(raw json.RawMessage) string {
	var h struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(raw, &h) != nil {
		return ""
	}
	return h.Type
}

func refSearchNameTaken(raw json.RawMessage) bool {
	var n struct {
		Name     string `json:"name"`
		Function struct {
			Name string `json:"name"`
		} `json:"function"`
	}
	return json.Unmarshal(raw, &n) == nil && (n.Name == webSearchFunction || n.Function.Name == webSearchFunction)
}

func refListedTools(tools json.RawMessage) map[string]bool {
	var list []json.RawMessage
	if json.Unmarshal(tools, &list) != nil {
		return nil
	}
	var out map[string]bool
	for _, t := range list {
		name := ""
		switch refToolType(t) {
		case WebSearchType:
			name = NameWebSearch
		case WebFetchType, OpenRouterWebFetchType:
			name = NameWebFetch
		default:
			continue
		}
		if out == nil {
			out = map[string]bool{}
		}
		out[name] = true
	}
	return out
}

// sameCheckAnswer reports how two Check answers differ, "" when they do not:
// both nil, or errors of the same type and message (a *Refusal equal in every
// field, so the caller gets the same status, type, code and message).
func sameCheckAnswer(got, want error) string {
	if (got == nil) != (want == nil) {
		return fmt.Sprintf("got %v, want %v", got, want)
	}
	if got == nil {
		return ""
	}
	if fmt.Sprintf("%T", got) != fmt.Sprintf("%T", want) || got.Error() != want.Error() {
		return fmt.Sprintf("got %T %q, want %T %q", got, got, want, want)
	}
	var gr, wr *Refusal
	if errors.As(got, &gr) != errors.As(want, &wr) || (gr != nil && !reflect.DeepEqual(*gr, *wr)) {
		return fmt.Sprintf("got refusal %+v, want %+v", gr, wr)
	}
	return ""
}

// checkCases are requests, well formed or not, that Check must answer as the
// reference does.
func checkCases() map[string]wire.Request {
	obj := func(s string) wire.Request {
		var r wire.Request
		if err := json.Unmarshal([]byte(s), &r); err != nil {
			panic(err)
		}
		return r
	}
	withTools := func(tools string, more ...string) wire.Request {
		r := wire.Request{"model": json.RawMessage(`"m"`), "tools": json.RawMessage(tools)}
		for i := 0; i+1 < len(more); i += 2 {
			r[more[i]] = json.RawMessage(more[i+1])
		}
		return r
	}
	var huge, hugeConflict strings.Builder
	huge.WriteString(`[{"type":"0g:web_search","max_uses":3}`)
	for i := 0; i < 20000; i++ {
		fmt.Fprintf(&huge, `,{"type":"function","function":{"name":"f%d","parameters":{"type":"object"}}}`, i)
	}
	hugeConflict.WriteString(huge.String())
	huge.WriteString(`]`)
	hugeConflict.WriteString(`,{"type":"function","function":{"name":"web_search"}}]`)
	pad := "[" + strings.Repeat("0,", 1<<19) + "0]"
	deep := strings.Repeat("[", 10001) + strings.Repeat("]", 10001)

	cases := map[string]wire.Request{
		"nil request":                   nil,
		"empty request":                 {},
		"no tools":                      obj(`{"model":"m","messages":[]}`),
		"tools null":                    withTools(`null`),
		"tools nil member":              {"tools": nil},
		"tools empty":                   withTools(`[]`),
		"tools spaced empty":            withTools(" [ ] "),
		"tools object":                  withTools(`{"type":"0g:web_search"}`),
		"tools object of tools":         withTools(`{"a":{"type":"0g:web_search"},"b":{"name":"web_search"}}`),
		"tools string":                  withTools(`"0g:web_search"`),
		"tools number":                  withTools(`1`),
		"tools bool":                    withTools(`true`),
		"elements not objects":          withTools(`[1,"x",null,[],true]`),
		"non-objects and search":        withTools(`[1,"x",{"type":"0g:web_search"}]`),
		"non-object named web_search":   withTools(`["web_search",{"type":"0g:web_search"}]`),
		"search only":                   withTools(`[{"type":"0g:web_search"}]`),
		"search Type":                   withTools(`[{"Type":"0g:web_search"}]`),
		"search type not string":        withTools(`[{"type":1},{"type":"0g:web_search"}]`),
		"search Type not string":        withTools(`[{"type":"0g:web_search","Type":1},{"name":"web_search"}]`),
		"search max_uses odd":           withTools(`[{"type":"0g:web_search","max_uses":"y"},{"type":"0g:web_search","max_uses":1e9}]`),
		"fetch only":                    withTools(`[{"type":"0g:web_fetch"}]`),
		"function web_search no search": withTools(`[{"type":"function","function":{"name":"web_search"}}]`),
		"conflict by name":              withTools(`[{"type":"0g:web_search"},{"name":"web_search","input_schema":{}}]`),
		"conflict by function":          withTools(`[{"type":"0g:web_search"},{"type":"function","function":{"name":"web_search"}}]`),
		"search named web_search":       withTools(`[{"type":"0g:web_search","name":"web_search"}]`),
		"search function web_search":    withTools(`[{"type":"0g:web_search","function":{"name":"web_search"}},{"name":"x"}]`),
		"conflict before search":        withTools(`[{"type":"function","function":{"name":"web_search"}},{"type":"0g:web_search"}]`),
		"conflict last key wins no":     withTools(`[{"type":"0g:web_search"},{"name":"web_search","NAME":"x"}]`),
		"conflict last key wins yes":    withTools(`[{"type":"0g:web_search"},{"NAME":"x","name":"web_search"}]`),
		"conflict name not string":      withTools(`[{"type":"0g:web_search"},{"name":1,"function":{"name":"web_search"}}]`),
		"conflict function not object":  withTools(`[{"type":"0g:web_search"},{"name":"web_search","function":"x"}]`),
		"no conflict near name":         withTools(`[{"type":"0g:web_search"},{"type":"function","function":{"name":"web_search_2"}}]`),
		"html in tools":                 withTools(`[{"type":"0g:web_search"},{"name":"<web_search>&"}]`),
		"escaped name":                  withTools(`[{"type":"0g:web_search"},{"name":"web\u005fsearch"}]`),
		"invalid utf8 in tools":         withTools("[{\"type\":\"0g:web_search\"},{\"name\":\"web_search\xff\"}]"),
		"huge tools":                    withTools(huge.String()),
		"huge tools conflict":           withTools(hugeConflict.String()),
		"invalid json in tools":         withTools(`[{"type":"0g:web_search"},{`),
		"invalid json element":          withTools(`[{"type":"0g:web_search"},{"name":web_search}]`),
		"trailing garbage in tools":     withTools(`[{"type":"0g:web_search"}] x`),
		"empty tools member":            {"tools": json.RawMessage{}},
		"tools too deep":                withTools(`[{"type":"0g:web_search"},` + deep + `]`),
		"other member invalid":          withTools(`[{"type":"0g:web_search"},{"name":"web_search"}]`, "messages", `[{`),
		"other member empty":            withTools(`[{"type":"0g:web_search"}]`, "messages", ``),
		"other member too deep":         withTools(`[{"type":"0g:web_search"},{"name":"web_search"}]`, "x", deep),
		"two members invalid":           withTools(`[`, "a", `{`),
		"tool_choice malformed":         withTools(`[{"type":"0g:web_search"}]`, "tool_choice", `[1,{"x":null}]`),
		"tool_choice names search":      withTools(`[{"type":"0g:web_search"}]`, "tool_choice", `{"type":"function","function":{"name":"web_search"}}`),
		"tool_choice invalid json":      withTools(`[{"type":"0g:web_search"}]`, "tool_choice", `{"type":`),
		"tool_choice without tools":     obj(`{"tool_choice":"required"}`),
		"padded with search":            withTools(`[{"type":"0g:web_search"},{"type":"function","function":{"name":"f"}}]`, "pad", pad),
		"padded with conflict":          withTools(`[{"type":"0g:web_search"},{"name":"web_search"}]`, "pad", pad),
	}
	// How the router's structs read an entry, key by key.
	for name, tools := range map[string]string{
		"TYPE upper":                `[{"TYPE":"0g:web_search"},{"name":"web_search"}]`,
		"type escaped key":          `[{"\u0074ype":"0g:web_search"},{"name":"web_search"}]`,
		"type escaped value":        `[{"type":"0g:web\u005fsearch"},{"name":"web_search"}]`,
		"type null after search":    `[{"type":"0g:web_search","type":null},{"name":"web_search"}]`,
		"type object":               `[{"type":{"a":"0g:web_search"}},{"type":"0g:web_search"}]`,
		"type then other type":      `[{"type":"0g:web_search","Type":"function"},{"name":"web_search"}]`,
		"fetch openrouter":          `[{"type":"openrouter:web_fetch"},{"type":"0g:web_search"}]`,
		"max_uses string":           `[{"type":"0g:web_search","max_uses":"3"},{"name":"web_search"}]`,
		"max_uses string bad":       `[{"type":"0g:web_search","max_uses":"3x"},{"name":"web_search"}]`,
		"max_uses float":            `[{"type":"0g:web_search","max_uses":3.7},{"name":"web_search"}]`,
		"max_uses exp":              `[{"type":"0g:web_search","max_uses":1e2},{"name":"web_search"}]`,
		"max_uses negative":         `[{"type":"0g:web_search","max_uses":-4},{"name":"web_search"}]`,
		"max_uses bool":             `[{"type":"0g:web_search","max_uses":true},{"name":"web_search"}]`,
		"max_uses null":             `[{"type":"0g:web_search","max_uses":3,"max_uses":null},{"name":"web_search"}]`,
		"max_uses long s":           "[{\"type\":\"0g:web_search\",\"max_u\u017fes\":2},{\"name\":\"web_search\"}]",
		"max_uses huge":             `[{"type":"0g:web_search","max_uses":1e400},{"name":"web_search"}]`,
		"name then null":            `[{"type":"0g:web_search"},{"name":"web_search","name":null}]`,
		"name in function null":     `[{"type":"0g:web_search"},{"function":null,"name":"web_search"}]`,
		"function twice":            `[{"type":"0g:web_search"},{"function":{"name":"web_search"},"Function":{"x":1}}]`,
		"function then Function":    `[{"type":"0g:web_search"},{"function":{"name":"web_search"},"Function":{"name":"mine"}}]`,
		"function name NAME":        `[{"type":"0g:web_search"},{"function":{"NAME":"web_search"}}]`,
		"function name bad":         `[{"type":"0g:web_search"},{"function":{"name":"web_search","name":1}}]`,
		"function array":            `[{"type":"0g:web_search"},{"name":"web_search","function":[]}]`,
		"surrogate pair":            `[{"type":"0g:web_search"},{"name":"\ud83d\ude00web_search"}]`,
		"lone surrogate":            `[{"type":"0g:web_search"},{"name":"\ud83dweb_search"}]`,
		"invalid utf8 key":          "[{\"ty\xffpe\":\"0g:web_search\"},{\"type\":\"0g:web_search\"}]",
		"whitespace everywhere":     " [ { \"type\" : \"0g:web_search\" , \"max_uses\" : 2 } , { \"name\" : \"web_search\" } ] ",
		"nested arrays and strings": `[{"x":[1,"]",{"y":"}"}],"type":"0g:web_search"},{"z":"\\\"","name":"web_search"}]`,
		"search only many":          `[{"type":"0g:web_search"},{"type":"0g:web_search","max_uses":4}]`,
	} {
		cases[name] = withTools(tools)
	}
	// A member that is nil encodes as null: no error.
	nilMember := withTools(`[{"type":"0g:web_search"},{"name":"web_search"}]`)
	nilMember["x"] = nil
	cases["nil member and conflict"] = nilMember
	return cases
}

// E8a: Check answers every request of the table, malformed ones included, as
// the reference that decoded the whole request did. The requests it does not
// answer alike, members each valid but the whole nested deeper than
// encoding/json decodes (Check's doc), are ones HTTP cannot bring.
func TestCheckMatchesReference(t *testing.T) {
	refused := 0
	for name, req := range checkCases() {
		want := refCheck(req)
		if diff := sameCheckAnswer(Check(req), want); diff != "" {
			t.Errorf("%s: %s", name, diff)
		}
		var ref *Refusal
		if errors.As(want, &ref) {
			refused++
		}
	}
	if refused < 5 {
		t.Fatalf("only %d cases refused: the table no longer covers refusals", refused)
	}
}

// ListedTools answers every `tools`, malformed ones included, as the
// reference that decoded each entry with encoding/json did (K6, K18).
func TestListedToolsMatchesReference(t *testing.T) {
	listed := 0
	for name, req := range checkCases() {
		tools := req["tools"]
		got, want := ListedTools(tools), refListedTools(tools)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: ListedTools %v, want %v", name, got, want)
		}
		if len(want) > 0 {
			listed++
		}
	}
	if listed < 10 {
		t.Fatalf("only %d cases list a tool: the table no longer covers them", listed)
	}
}

// FuzzListedToolsMatchesReference: any `tools`, ListedTools answers as the
// reference does.
func FuzzListedToolsMatchesReference(f *testing.F) {
	for _, req := range checkCases() {
		if req == nil || len(req["tools"]) > 4096 {
			continue
		}
		f.Add([]byte(req["tools"]))
	}
	f.Fuzz(func(t *testing.T, tools []byte) {
		if got, want := ListedTools(tools), refListedTools(tools); !reflect.DeepEqual(got, want) {
			t.Fatalf("tools %q: ListedTools %v, want %v", tools, got, want)
		}
	})
}

// The readers of `tools` before the slot (ListedTools, Check, and so the
// admission path) hold one entry at a time: on a ~10 MiB `tools` of empty
// objects, ~3.5M entries, the heap they hold stays a few MiB, where reading
// the list whole held hundreds (the reference: ~300 MiB for ListedTools,
// ~750 MiB for Check). What they allocate and drop on the way is the
// collector's, not held.
func TestToolsReadersHoldOneEntry(t *testing.T) {
	tools := `[{"type":"0g:web_search"}` + strings.Repeat(`,{}`, (10<<20)/3) + `]`
	req := wire.Request{"model": json.RawMessage(`"m"`), "tools": json.RawMessage(tools)}
	const limit = 64 << 20
	for name, f := range map[string]func(){
		"ListedTools": func() {
			if got := ListedTools(req["tools"]); !got[NameWebSearch] {
				t.Errorf("ListedTools %v", got)
			}
		},
		"Check": func() {
			if err := Check(req); err != nil {
				t.Error(err)
			}
		},
	} {
		got := peakHeapAbove(f)
		t.Logf("%s on a 10 MiB tools of {}: peak heap %d MiB above the start", name, got>>20)
		if got > limit {
			t.Errorf("%s held %d MiB on a 10 MiB tools of {}, want at most %d", name, got>>20, limit>>20)
		}
	}
}

// peakHeapAbove runs f and reports the most heap in use while it ran, above
// what was in use before, sampled every millisecond.
func peakHeapAbove(f func()) uint64 {
	runtime.GC()
	var base runtime.MemStats
	runtime.ReadMemStats(&base)
	var peak uint64
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		var m runtime.MemStats
		for {
			runtime.ReadMemStats(&m)
			peak = max(peak, m.HeapInuse)
			select {
			case <-stop:
				return
			case <-time.After(time.Millisecond):
			}
		}
	}()
	f()
	close(stop)
	<-done
	if peak < base.HeapInuse {
		return 0
	}
	return peak - base.HeapInuse
}

// Check reads `tools` alone: a ~10 MiB request whose padding is ~5M small
// numbers costs it a small multiple of its tools, not the hundreds of MiB
// decoding the request whole cost before the loop slot.
func TestCheckAllocationBound(t *testing.T) {
	tools := `[{"type":"0g:web_search"},{"type":"function","function":{"name":"f"}}]`
	req := paddedRequest(tools, 10<<20)
	run := func() uint64 {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		if err := Check(req); err != nil {
			t.Fatal(err)
		}
		runtime.ReadMemStats(&after)
		return after.TotalAlloc - before.TotalAlloc
	}
	run()
	got := run()
	t.Logf("Check on a %d MiB request allocated %d bytes", 10, got)
	if limit := uint64(64 * 1024); got > limit {
		t.Fatalf("Check allocated %d bytes on a padded 10 MiB request, want at most %d", got, limit)
	}
}

// paddedRequest is a request listing tools, with a member of ~size bytes of
// small numbers.
func paddedRequest(tools string, size int) wire.Request {
	return wire.Request{
		"model":    json.RawMessage(`"m"`),
		"messages": json.RawMessage(`[{"role":"user","content":"hi"}]`),
		"tools":    json.RawMessage(tools),
		"pad":      json.RawMessage("[" + strings.Repeat("0,", size/2) + "0]"),
	}
}

// go test -run=^$ -bench=CheckPadded -benchmem ./toolloop: B/op of Check
// against the reference on a padded 10 MiB request.
func BenchmarkCheckPadded(b *testing.B) {
	req := paddedRequest(`[{"type":"0g:web_search"},{"type":"function","function":{"name":"f"}}]`, 10<<20)
	for name, check := range map[string]func(wire.Request) error{"reference": refCheck, "check": Check} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if err := check(req); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// FuzzCheckMatchesReference: any `tools`, and any other member, Check
// answers as the reference does.
func FuzzCheckMatchesReference(f *testing.F) {
	for _, req := range checkCases() {
		if req == nil || len(req["tools"]) > 4096 {
			continue
		}
		f.Add([]byte(req["tools"]), []byte(req["tool_choice"]))
	}
	f.Fuzz(func(t *testing.T, tools, other []byte) {
		req := wire.Request{"tools": tools, "other": other}
		if diff := sameCheckAnswer(Check(req), refCheck(req)); diff != "" {
			t.Fatalf("tools %q other %q: %s", tools, other, diff)
		}
	})
}

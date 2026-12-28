package toolloop

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// The conversation the loop sends, round after round, and what it reads back.
// Ported from the router's tool loop (web_fetch_tool.go, web_search_tool.go)
// for both formats; the differences are noted where they are.

// Decode reads a model round's answer as a ModelRound returns it: a JSON
// object, numbers kept as written, and a chat answer's reasoning_details as
// the provider wrote them (decodeKeepingDetails, design v3 L5).
func Decode(b []byte) (map[string]any, error) { return decodeKeepingDetails(b, "message") }

// decodeObject decodes a JSON object keeping numbers as written.
func decodeObject(b []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	if m == nil {
		return nil, errors.New("not a JSON object")
	}
	return m, nil
}

// decodeKeepingDetails decodes a chat answer (inner "message") or chunk
// (inner "delta") as decodeObject does, but for each choice's
// inner.reasoning_details, which is kept as the bytes it came in
// (json.RawMessage; a null is nil): a provider's reasoning can be many
// small values, which decoded take many times their size, and the loop
// holds it for every round after (design v3 L5). It is passed on, and sent
// back in the round's turn, as written. Every other member decodes as in
// decodeObject, a member of an unexpected shape included.
func decodeKeepingDetails(b []byte, inner string) (map[string]any, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(b, &top); err != nil {
		return nil, err
	}
	if top == nil {
		return nil, errors.New("not a JSON object")
	}
	// The router's trace is read apart (Call.SetTrace) and never passed on: it is
	// not decoded here, where many small values in it would take many times
	// their size.
	delete(top, FieldTrace)
	out, err := decodeMembers(top, "choices", func(raw json.RawMessage) (any, error) {
		var list []json.RawMessage
		if json.Unmarshal(raw, &list) != nil || list == nil {
			return decodeValue(raw)
		}
		choices := make([]any, len(list))
		for i, c := range list {
			var cm map[string]json.RawMessage
			if json.Unmarshal(c, &cm) != nil || cm == nil {
				v, err := decodeValue(c)
				if err != nil {
					return nil, err
				}
				choices[i] = v
				continue
			}
			v, err := decodeMembers(cm, inner, func(raw json.RawMessage) (any, error) {
				var m map[string]json.RawMessage
				if json.Unmarshal(raw, &m) != nil || m == nil {
					return decodeValue(raw)
				}
				return decodeMembers(m, "reasoning_details", func(raw json.RawMessage) (any, error) {
					if string(bytes.TrimSpace(raw)) == "null" {
						return nil, nil
					}
					return slices.Clone(raw), nil
				})
			})
			if err != nil {
				return nil, err
			}
			choices[i] = v
		}
		return choices, nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// decodeMembers decodes m's members as decodeObject does, but for the one
// named key, which special decodes.
func decodeMembers(m map[string]json.RawMessage, key string, special func(json.RawMessage) (any, error)) (map[string]any, error) {
	out := make(map[string]any, len(m))
	for k, raw := range m {
		var (
			v   any
			err error
		)
		if k == key {
			v, err = special(raw)
		} else {
			v, err = decodeValue(raw)
		}
		if err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, nil
}

// decodeValue decodes one JSON value keeping numbers as written.
func decodeValue(raw json.RawMessage) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

// conversation is the request as the loop sends it, round after round. What the
// caller wrote stays the bytes it came in: decoded, a conversation of many small
// values takes many times its size, and the loop holds it to the end of the
// request. Only what the loop adds is built, after the caller's own entries; and
// a message with a file is written again, with the file's text (replaceFiles).
type conversation struct {
	// members is the request's own members, but for messages and tools once the
	// loop changed them.
	members wire.Request
	// messages and tools are nil until the loop adds to them or takes from them:
	// until then the member in members is sent.
	messages, tools *rawList
}

// rawList is a JSON list: head as it was written ("" for none), then tail.
type rawList struct {
	head json.RawMessage
	tail []any
}

// newRawList is the list raw holds; anything but a list is an empty one.
func newRawList(raw json.RawMessage) *rawList {
	if !isArray(raw) {
		return &rawList{}
	}
	return &rawList{head: bytes.TrimSpace(raw)}
}

// headEmpty reports whether head has no entry.
func (l *rawList) headEmpty() bool {
	return len(l.head) == 0 || len(bytes.TrimSpace(l.head[1:len(l.head)-1])) == 0
}

func (l *rawList) encode() (json.RawMessage, error) {
	if len(l.tail) == 0 && len(l.head) > 0 {
		return l.head, nil
	}
	// Not json.Marshal: it writes each <, > and & of a page as six bytes, in the
	// copy the loop holds. (Sealing encodes the request again, and writes them so.)
	tail, err := encodePlain(l.tail)
	if err != nil {
		return nil, err
	}
	if l.headEmpty() {
		return tail, nil
	}
	out := make(json.RawMessage, 0, len(l.head)+len(tail))
	out = append(out, l.head[:len(l.head)-1]...)
	out = append(out, ',')
	return append(out, tail[1:]...), nil
}

// encodePlain encodes v without escaping <, > and &.
func encodePlain(v any) (json.RawMessage, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(b.Bytes(), "\n"), nil
}

// newConversation is req as a conversation; req itself is not changed.
func newConversation(req wire.Request) (*conversation, error) {
	if req == nil {
		return nil, errors.New("not a JSON object")
	}
	c := &conversation{members: make(wire.Request, len(req))}
	for k, v := range req {
		if v == nil {
			v = json.RawMessage("null")
		} else if !json.Valid(v) {
			return nil, fmt.Errorf("member %q is not JSON", k)
		}
		c.members[k] = v
	}
	return c, nil
}

// addMessages appends turns to the conversation.
func (c *conversation) addMessages(turns ...any) {
	if c.messages == nil {
		c.messages = newRawList(c.members["messages"])
		delete(c.members, "messages")
	}
	c.messages.tail = append(c.messages.tail, turns...)
}

func functionToolDef(f Format, name, description string, params json.RawMessage) map[string]any {
	if f == FormatAnthropic {
		return map[string]any{"name": name, "description": description, "input_schema": params}
	}
	return map[string]any{"type": "function", "function": map[string]any{
		"name": name, "description": description, "parameters": params,
	}}
}

// addFunctionTools declares the function tools of the server tools s lists.
// They are the whole of tools' tail, which is how the final round tells them
// from the caller's own (prepareFinal), never read for it again.
func (c *conversation) addFunctionTools(f Format, s spec) {
	if s.fetch != nil {
		c.tools.tail = append(c.tools.tail, functionToolDef(f, webFetchFunction, webFetchDescription, webFetchParameters))
	}
	if s.search != nil {
		c.tools.tail = append(c.tools.tail, functionToolDef(f, webSearchFunction, webSearchDescription, webSearchParameters))
	}
	if s.datetime != nil {
		c.tools.tail = append(c.tools.tail, functionToolDef(f, datetimeFunction, datetimeDescription, datetimeParameters))
	}
}

// isLoopTool reports whether name is one of the function tools this request's
// loop declared.
func (s spec) isLoopTool(name string) bool {
	return name == webSearchFunction && s.search != nil || name == webFetchFunction && s.fetch != nil ||
		name == datetimeFunction && s.datetime != nil
}

// round is the conversation as one model round's request: streamed or not as
// the round is to be read (design v3 F8, F10; 4.1), whatever the caller asked. A
// streamed round's usage is asked for by core (it always asks a stream for
// its usage chunk), so the caller's stream_options are left as they are.
func (c *conversation) round(stream bool) (wire.Request, error) {
	out := maps.Clone(c.members)
	for name, l := range map[string]*rawList{"messages": c.messages, "tools": c.tools} {
		if l == nil {
			continue
		}
		b, err := l.encode()
		if err != nil {
			return nil, err
		}
		out[name] = b
	}
	out["stream"] = json.RawMessage(strconv.FormatBool(stream))
	if !stream {
		delete(out, "stream_options")
	}
	return out, nil
}

// call is one call of a loop tool in a model round.
type call struct {
	id, name string
	arg      string // the query or the url; "" when missing or malformed. datetime takes none
}

// parseRound returns the calls of the loop's tools in a model answer, and the
// assistant turn to append when there are any: the answer with the caller's
// own tool calls left out (they are dropped for this round; the model makes
// them again later if it still needs them, contract v2 §5.3). F1: only a call
// with a name is a call (an upstream may send an empty tool_calls entry). A kept
// call whose arguments are not an object, as the empty ones a model may write for
// a function that takes none, has {} in the turn: an engine that parses the
// history's calls refuses the round otherwise.
func parseRound(f Format, s spec, resp map[string]any) ([]call, map[string]any) {
	var calls []call
	if f == FormatAnthropic {
		blocks, _ := resp["content"].([]any)
		kept := make([]any, 0, len(blocks))
		for _, b := range blocks {
			bm, _ := b.(map[string]any)
			if bm["type"] == "tool_use" {
				name, _ := bm["name"].(string)
				if !s.isLoopTool(name) {
					continue
				}
				id, _ := bm["id"].(string)
				in, ok := bm["input"].(map[string]any)
				calls = append(calls, call{id: id, name: name, arg: callArg(name, in)})
				if !ok {
					bm = maps.Clone(bm)
					bm["input"] = map[string]any{}
					b = bm
				}
			}
			kept = append(kept, b)
		}
		return calls, map[string]any{"role": "assistant", "content": kept}
	}
	choices, _ := resp["choices"].([]any)
	if len(choices) == 0 {
		return nil, nil
	}
	c0, _ := choices[0].(map[string]any)
	msg, _ := c0["message"].(map[string]any)
	tcs, _ := msg["tool_calls"].([]any)
	kept := make([]any, 0, len(tcs))
	for _, tc := range tcs {
		tm, _ := tc.(map[string]any)
		fn, _ := tm["function"].(map[string]any)
		name, _ := fn["name"].(string)
		if name == "" || !s.isLoopTool(name) {
			continue
		}
		id, _ := tm["id"].(string)
		var in map[string]any
		if a, ok := fn["arguments"].(string); ok {
			_ = json.Unmarshal([]byte(a), &in)
		}
		calls = append(calls, call{id: id, name: name, arg: callArg(name, in)})
		if in == nil {
			fn, tm = maps.Clone(fn), maps.Clone(tm)
			fn["arguments"], tm["function"] = "{}", fn
			tc = tm
		}
		kept = append(kept, tc)
	}
	// The fields a request message may carry, the reasoning ones included
	// (DeepSeek in thinking mode refuses a tool-call history without
	// reasoning_content), not response-only ones such as annotations.
	assistant := map[string]any{}
	for _, k := range []string{"content", "refusal", "reasoning_content", "reasoning", "reasoning_details"} {
		if v, ok := msg[k]; ok {
			assistant[k] = v
		}
	}
	assistant["role"], assistant["tool_calls"] = "assistant", kept
	return calls, assistant
}

// callArg is a web_search call's query or a web_fetch call's url, trimmed
// (design v3 K14a counts a query trimmed).
func callArg(name string, in map[string]any) string {
	key := "query"
	if name == webFetchFunction {
		key = "url"
	}
	s, _ := in[key].(string)
	return strings.TrimSpace(s)
}

// result is one call's answer for the model.
type result struct {
	text  string
	isErr bool
	// cites are a search's results, cited once the round's calls are all in,
	// in call order (design v3 F13, S7).
	cites []searchResult
	// page: text is a page, up to maxResultBytes of it.
	page bool
}

// again is r for a later call for the same page. The page itself is given to
// the model once: a round may ask for one link many times, at no charge, and
// each copy would stay in the conversation (design v3 S8).
func (r result) again() result {
	if r.page {
		return result{text: resultPageAbove}
	}
	return r
}

// appendRound adds the assistant turn and one result per call, in the
// request's format: tool messages (OpenAI), or one user turn of tool_result
// blocks (Anthropic). Results go in as tool messages, never into the system
// prompt (contract v2 §5.3, design v3 X18). The assistant turn is kept encoded,
// as the caller's own turns are.
func (c *conversation) appendRound(f Format, assistant map[string]any, calls []call, results []result) error {
	turn, err := json.Marshal(assistant)
	if err != nil {
		return err
	}
	c.addMessages(json.RawMessage(turn))
	if f == FormatAnthropic {
		blocks := make([]any, len(calls))
		for i, cl := range calls {
			b := map[string]any{"type": "tool_result", "tool_use_id": cl.id, "content": results[i].text}
			if results[i].isErr {
				b["is_error"] = true
			}
			blocks[i] = b
		}
		c.addMessages(map[string]any{"role": "user", "content": blocks})
		return nil
	}
	for i, cl := range calls {
		c.addMessages(map[string]any{"role": "tool", "tool_call_id": cl.id, "content": results[i].text})
	}
	return nil
}

// finalNote ends the conversation of the turn after the round limit: the
// router's webFetchFinalNote, word for word (design v3 F0, X19); tool_choice
// none alone does not stop every upstream.
const finalNote = "Web page fetching for this request is over: do not call any tool. Answer the request now from the pages and results above."

// prepareFinal turns the conversation into the turn after the round limit
// (design v3 F0): told in words to answer, and told not to call a tool. On
// Anthropic the function tools stay declared, since the history calls them and
// Anthropic refuses tool_use blocks without their tools, and the note joins the
// last user turn, the results appendRound added; on OpenAI they are removed and
// the caller's own stay, with tool_choice none, and with none left `tools`,
// `tool_choice` and `parallel_tool_calls` go (router web_fetch_tool.go
// prepareFinal).
//
// The function tools removed are the loop's own (the list's tail), not the
// caller's entries that read as one named web_search decoded: which of the
// caller's entries is the search tool was decided once, as the router reads them
// (extractTools), and a caller tool the router reads as named otherwise (a
// "Function" after its "function") stays its own.
func (c *conversation) prepareFinal(f Format) {
	if f == FormatAnthropic {
		c.members["tool_choice"] = json.RawMessage(`{"type":"none"}`)
		note := map[string]any{"type": "text", "text": finalNote}
		if c.messages != nil && len(c.messages.tail) > 0 {
			if last, _ := c.messages.tail[len(c.messages.tail)-1].(map[string]any); last["role"] == "user" {
				if blocks, ok := last["content"].([]any); ok {
					last["content"] = append(blocks, note)
					return
				}
			}
		}
		c.addMessages(map[string]any{"role": "user", "content": []any{note}})
		return
	}
	c.addMessages(map[string]any{"role": "user", "content": finalNote})
	if c.tools != nil {
		c.tools.tail = nil
	}
	if c.tools == nil || c.tools.headEmpty() {
		// tool_choice or parallel_tool_calls without tools is a 400 on OpenAI.
		c.tools = nil
		delete(c.members, "tools")
		delete(c.members, "tool_choice")
		delete(c.members, "parallel_tool_calls")
	} else {
		c.members["tool_choice"] = json.RawMessage(`"none"`)
	}
}

// dropLoopCalls removes calls to the loop's tools from an answer, and on chat
// a call with no function name (no call at all, F1), returning how many it
// removed (design v3 4.1.2 step 1). With no call left, a tool-call stop reason
// becomes the plain one, and a null chat content "" (router dropRouterCalls):
// the caller never declared these tools, so it must not get a call to one.
func dropLoopCalls(f Format, s spec, r map[string]any) int {
	removed := 0
	if f == FormatAnthropic {
		blocks, _ := r["content"].([]any)
		kept, toolUse := make([]any, 0, len(blocks)), false
		for _, b := range blocks {
			bm, _ := b.(map[string]any)
			if bm["type"] == "tool_use" {
				if name, _ := bm["name"].(string); s.isLoopTool(name) {
					removed++
					continue
				}
				toolUse = true
			}
			kept = append(kept, b)
		}
		if removed > 0 {
			r["content"] = kept
			if r["stop_reason"] == "tool_use" && !toolUse {
				r["stop_reason"] = "end_turn"
			}
		}
		return removed
	}
	choices, _ := r["choices"].([]any)
	for _, c := range choices {
		cm, _ := c.(map[string]any)
		msg, _ := cm["message"].(map[string]any)
		tcs, ok := msg["tool_calls"].([]any)
		if !ok {
			continue
		}
		kept := make([]any, 0, len(tcs))
		for _, tc := range tcs {
			tm, _ := tc.(map[string]any)
			fn, _ := tm["function"].(map[string]any)
			if name, _ := fn["name"].(string); name == "" || s.isLoopTool(name) {
				removed++
				continue
			}
			kept = append(kept, tc)
		}
		if len(kept) == len(tcs) {
			continue
		}
		if len(kept) > 0 {
			msg["tool_calls"] = kept
			continue
		}
		delete(msg, "tool_calls")
		if msg["content"] == nil {
			msg["content"] = ""
		}
		if cm["finish_reason"] == "tool_calls" {
			cm["finish_reason"] = "stop"
		}
	}
	return removed
}

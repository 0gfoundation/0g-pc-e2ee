package toolloop

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"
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

// loopTool is a function tool the loop declared itself: the type is how the
// final round tells it from the caller's own (prepareFinal), which are never
// read for it again. It encodes as the map it is.
type loopTool map[string]any

func functionToolDef(f Format, name, description string, params json.RawMessage) loopTool {
	if f == FormatAnthropic {
		return loopTool{"name": name, "description": description, "input_schema": params}
	}
	return loopTool{"type": "function", "function": map[string]any{
		"name": name, "description": description, "parameters": params,
	}}
}

// addFunctionTools declares the function tools of the server tools s lists.
func addFunctionTools(f Format, conv map[string]any, s spec) {
	if !s.any() {
		return
	}
	tools, _ := conv["tools"].([]any)
	if s.search != nil {
		tools = append(tools, functionToolDef(f, webSearchFunction, webSearchDescription, webSearchParameters))
	}
	conv["tools"] = tools
}

// isLoopTool reports whether name is one of the function tools this request's
// loop declared.
func (s spec) isLoopTool(name string) bool {
	return name == webSearchFunction && s.search != nil
}

// roundBody is the conversation as one model round: streamed or not as the
// round is to be read (design v3 F8, F10; 4.1), whatever the caller asked. A
// streamed round's usage is asked for by core (it always asks a stream for
// its usage chunk), so the caller's stream_options are left as they are.
func roundBody(conv map[string]any, stream bool) map[string]any {
	out := make(map[string]any, len(conv))
	for k, v := range conv {
		out[k] = v
	}
	out["stream"] = stream
	if !stream {
		delete(out, "stream_options")
	}
	return out
}

// call is one call of a loop tool in a model round.
type call struct {
	id, name string
	arg      string // the query; "" when missing or malformed
}

// parseRound returns the calls of the loop's tools in a model answer, and the
// assistant turn to append when there are any: the answer with the caller's
// own tool calls left out (they are dropped for this round; the model makes
// them again later if it still needs them, contract v2 §5.3). F1: only a call
// with a name is a call (an upstream may send an empty tool_calls entry).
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
				in, _ := bm["input"].(map[string]any)
				calls = append(calls, call{id: id, name: name, arg: callArg(in)})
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
		calls = append(calls, call{id: id, name: name, arg: callArg(in)})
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

// callArg is a web_search call's query, trimmed (design v3 K14a counts it
// trimmed).
func callArg(in map[string]any) string {
	s, _ := in["query"].(string)
	return strings.TrimSpace(s)
}

// result is one call's answer for the model.
type result struct {
	text  string
	isErr bool
	// cites are a search's results, cited once the round's calls are all in,
	// in call order (design v3 F13, S7).
	cites []searchResult
}

// appendRound adds the assistant turn and one result per call, in the
// request's format: tool messages (OpenAI), or one user turn of tool_result
// blocks (Anthropic). Results go in as tool messages, never into the system
// prompt (contract v2 §5.3, design v3 X18).
func appendRound(f Format, conv map[string]any, assistant map[string]any, calls []call, results []result) {
	msgs, _ := conv["messages"].([]any)
	msgs = append(msgs, assistant)
	if f == FormatAnthropic {
		blocks := make([]any, len(calls))
		for i, c := range calls {
			b := map[string]any{"type": "tool_result", "tool_use_id": c.id, "content": results[i].text}
			if results[i].isErr {
				b["is_error"] = true
			}
			blocks[i] = b
		}
		msgs = append(msgs, map[string]any{"role": "user", "content": blocks})
	} else {
		for i, c := range calls {
			msgs = append(msgs, map[string]any{"role": "tool", "tool_call_id": c.id, "content": results[i].text})
		}
	}
	conv["messages"] = msgs
}

// finalNote ends the conversation of the turn after the round limit: the
// router's webFetchFinalNote, word for word (design v3 F0, X19); tool_choice
// none alone does not stop every upstream.
const finalNote = "Web page fetching for this request is over: do not call any tool. Answer the request now from the pages and results above."

// prepareFinal turns the conversation into the turn after the round limit
// (design v3 F0): told in words to answer, and told not to call a tool. On
// Anthropic the function tools stay declared, since the history calls them and
// Anthropic refuses tool_use blocks without their tools, and the note joins the
// last user turn; on OpenAI they are removed and the caller's own stay, with
// tool_choice none, and with none left `tools`, `tool_choice` and
// `parallel_tool_calls` go (router web_fetch_tool.go prepareFinal).
//
// The function tools removed are the loop's own (loopTool), not the caller's
// entries that read as one named web_search decoded: which of the caller's
// entries is the search tool was decided once, as the router reads them
// (scanTools), and a caller tool the router reads as named otherwise (a
// "Function" after its "function") stays its own.
func prepareFinal(f Format, s spec, conv map[string]any) {
	msgs, _ := conv["messages"].([]any)
	if f == FormatAnthropic {
		conv["tool_choice"] = map[string]any{"type": "none"}
		note := map[string]any{"type": "text", "text": finalNote}
		if n := len(msgs); n > 0 {
			if last, _ := msgs[n-1].(map[string]any); last["role"] == "user" {
				if blocks, ok := last["content"].([]any); ok {
					last["content"] = append(blocks, note)
					return
				}
			}
		}
		conv["messages"] = append(msgs, map[string]any{"role": "user", "content": []any{note}})
		return
	}
	conv["messages"] = append(msgs, map[string]any{"role": "user", "content": finalNote})
	tools, _ := conv["tools"].([]any)
	kept := make([]any, 0, len(tools))
	for _, t := range tools {
		if _, own := t.(loopTool); own {
			continue
		}
		kept = append(kept, t)
	}
	if len(kept) == 0 {
		// tool_choice or parallel_tool_calls without tools is a 400 on OpenAI.
		delete(conv, "tools")
		delete(conv, "tool_choice")
		delete(conv, "parallel_tool_calls")
	} else {
		conv["tools"], conv["tool_choice"] = kept, "none"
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

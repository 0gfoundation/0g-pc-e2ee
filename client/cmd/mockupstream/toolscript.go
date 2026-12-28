package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// A scripted model, for testing the gateway's tool loop end to end: the
// conversation itself says which tools the model calls in which round, so the
// fixture stays stateless. A line
//
//	MOCKTOOL <round|*> <function> <arguments JSON>
//
// in a user or system message (or Anthropic's `system`) makes the model call
// <function> with those arguments in that round, where
// the round is the number of assistant turns with tool calls already in the
// conversation, plus one; `*` is every round, the turn told to answer included
// (an upstream that will not stop calling, router answerAtCap). Several lines
// may name one round. A round no line names is answered in text: "mock answer"
// and then every tool result in the conversation, one per line, so a test sees
// what reached the model.
//
// A request with no MOCKTOOL line is answered as before, so a load run is not
// affected.
const scriptMarker = "MOCKTOOL"

type scriptedCall struct {
	name string
	args json.RawMessage
}

// script reads the calls for this round from an opened chat or messages
// request. ok is false when the request has no MOCKTOOL line at all.
func script(opened map[string]json.RawMessage, anthropic bool) (calls []scriptedCall, results []string, ok bool) {
	var msgs []map[string]json.RawMessage
	if json.Unmarshal(opened["messages"], &msgs) != nil {
		return nil, nil, false
	}
	round := 1
	var lines []string
	for _, m := range msgs {
		var role string
		_ = json.Unmarshal(m["role"], &role)
		switch role {
		case "assistant":
			if hasToolCalls(m, anthropic) {
				round++
			}
		case "tool":
			var s string
			if json.Unmarshal(m["content"], &s) == nil {
				results = append(results, s)
			}
		case "user", "system":
			for _, t := range texts(m["content"], anthropic, &results) {
				lines = append(lines, scriptLines(t)...)
			}
		}
	}
	// Anthropic's system prompt is a field of its own.
	for _, t := range texts(opened["system"], anthropic, &results) {
		lines = append(lines, scriptLines(t)...)
	}
	if len(lines) == 0 {
		return nil, nil, false
	}
	for _, l := range lines {
		f := strings.SplitN(l, " ", 4)
		if len(f) < 3 {
			continue
		}
		if f[1] != "*" {
			if n, err := strconv.Atoi(f[1]); err != nil || n != round {
				continue
			}
		}
		args := json.RawMessage(`{}`)
		if len(f) == 4 && json.Valid([]byte(f[3])) {
			args = json.RawMessage(f[3])
		}
		calls = append(calls, scriptedCall{name: f[2], args: args})
	}
	return calls, results, true
}

func scriptLines(text string) []string {
	var out []string
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		if l := strings.TrimSpace(sc.Text()); strings.HasPrefix(l, scriptMarker+" ") {
			out = append(out, l)
		}
	}
	return out
}

func hasToolCalls(m map[string]json.RawMessage, anthropic bool) bool {
	if !anthropic {
		var tcs []json.RawMessage
		return json.Unmarshal(m["tool_calls"], &tcs) == nil && len(tcs) > 0
	}
	var blocks []struct {
		Type string `json:"type"`
	}
	_ = json.Unmarshal(m["content"], &blocks)
	for _, b := range blocks {
		if b.Type == "tool_use" {
			return true
		}
	}
	return false
}

// texts is a user message's text, and on Anthropic its tool results, added to
// results.
func texts(content json.RawMessage, anthropic bool, results *[]string) []string {
	var s string
	if json.Unmarshal(content, &s) == nil {
		return []string{s}
	}
	var parts []struct {
		Type    string          `json:"type"`
		Text    string          `json:"text"`
		Content json.RawMessage `json:"content"`
		IsError bool            `json:"is_error"`
	}
	_ = json.Unmarshal(content, &parts)
	var out []string
	for _, p := range parts {
		switch p.Type {
		case "text":
			out = append(out, p.Text)
		case "tool_result":
			if anthropic {
				var r string
				_ = json.Unmarshal(p.Content, &r)
				*results = append(*results, r)
			}
		}
	}
	return out
}

// scriptedAnswer is the body of a scripted round: tool calls, or the text
// answer naming every result seen.
func scriptedAnswer(calls []scriptedCall, results []string) string {
	if len(calls) > 0 {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("mock answer")
	for _, r := range results {
		sb.WriteString("\n[result] ")
		sb.WriteString(r)
	}
	return sb.String()
}

// scriptedChatChoices is a chat completion's choices for a scripted round.
func scriptedChatChoices(chatKey string, calls []scriptedCall, results []string, m scriptMods) json.RawMessage {
	msg := map[string]any{"role": "assistant"}
	finish := "stop"
	if len(calls) > 0 {
		tcs := make([]map[string]any, len(calls))
		for i, c := range calls {
			tcs[i] = map[string]any{"id": fmt.Sprintf("call_%s_%d", chatKey[:8], i), "type": "function",
				"function": map[string]any{"name": c.name, "arguments": string(c.args)}}
		}
		msg["content"], msg["tool_calls"] = nil, tcs
		finish = "tool_calls"
	} else {
		text := m.text(scriptedAnswer(calls, results))
		for _, d := range m.sentDetails {
			text += "\n[details] " + d
		}
		msg["content"] = text
	}
	if m.providerTools {
		msg["annotations"] = []any{providerCite}
	}
	if m.details {
		msg["reasoning_details"] = json.RawMessage(reasoningDetails)
	}
	b, _ := json.Marshal([]map[string]any{{"index": 0, "message": msg, "finish_reason": finish}})
	return b
}

// scriptedAnthropicContent is a message's content and stop reason for a
// scripted round.
func scriptedAnthropicContent(chatKey string, calls []scriptedCall, results []string) (json.RawMessage, string) {
	if len(calls) == 0 {
		b, _ := json.Marshal([]map[string]any{{"type": "text", "text": scriptedAnswer(calls, results)}})
		return b, "end_turn"
	}
	blocks := make([]map[string]any, len(calls))
	for i, c := range calls {
		blocks[i] = map[string]any{"type": "tool_use", "id": fmt.Sprintf("toolu_%s_%d", chatKey[:8], i), "name": c.name, "input": c.args}
	}
	b, _ := json.Marshal(blocks)
	return b, "tool_use"
}

// What the router says the fixture's calls cost, in micro-USD: a scripted
// model round, and each unit of a web search, a web fetch or a parsed PDF. Fixed, and
// each in a field of its own (output_cost, web_search_cost, web_fetch_cost, file_parse_cost), so a
// request's totals tell how many of each it made.
const (
	mockRoundInput  = 700
	mockRoundOutput = 300
	mockSearchFee   = 20000
	mockFetchFee    = 5000
	mockParseFee    = 1000
)

// The provider a scripted round's trace names: not the one that served it, so
// a test sees that the loop's own trace does not repeat it.
const (
	mockTraceProvider = "0x00000000000000000000000000000000000000aa"
	mockTraceIdentity = "mock-identity"
)

// mockTrace is the router's x_0g_trace on a scripted round: a request id, the
// provider and a charge, so a test can follow them into the loop's own.
func mockTrace(chatKey string) json.RawMessage {
	b, _ := json.Marshal(map[string]any{"request_id": "mock-" + chatKey,
		"provider": mockTraceProvider, "provider_identity": mockTraceIdentity,
		"billing": map[string]string{"currency": "usd", "input_cost": strconv.Itoa(mockRoundInput),
			"output_cost": strconv.Itoa(mockRoundOutput), "total_cost": strconv.Itoa(mockRoundInput + mockRoundOutput)}})
	return b
}

// scriptedChatChunks are a streamed scripted round's chunks' choices, in
// order (design v3 4.1): the role, then the text in two parts or each call's
// fragments (its id, type and name with the first half of its arguments, then
// the rest, as an upstream splits them), then the finish reason alone. The
// usage chunk, with no choices, follows them (serveScriptedStream).
//
// With m.noRole (a MOCKNOROLE in the conversation) the role is not sent, as
// some upstreams do: a round of tool calls then has no chunk with anything
// for the caller. A text past a MiB goes in chunks of a MiB.
func scriptedChatChunks(chatKey string, calls []scriptedCall, results []string, m scriptMods) []json.RawMessage {
	var out []json.RawMessage
	add := func(delta map[string]any, finish any) {
		b, _ := json.Marshal([]map[string]any{{"index": 0, "delta": delta, "finish_reason": finish}})
		out = append(out, b)
	}
	if !m.noRole {
		add(map[string]any{"role": "assistant"}, nil)
	}
	finish := "stop"
	if len(calls) == 0 {
		text := m.text(scriptedAnswer(calls, results))
		const piece = 1 << 20
		if len(text) > piece {
			for len(text) > 0 {
				n := min(piece, len(text))
				add(map[string]any{"content": text[:n]}, nil)
				text = text[n:]
			}
		} else {
			half := len(text) / 2
			first := map[string]any{"content": text[:half]}
			if m.providerTools {
				first["annotations"] = []any{providerCite}
			}
			add(first, nil)
			add(map[string]any{"content": text[half:]}, nil)
		}
	} else {
		finish = "tool_calls"
		for i, c := range calls {
			args := string(c.args)
			half := len(args) / 2
			add(map[string]any{"tool_calls": []map[string]any{{"index": i, "id": fmt.Sprintf("call_%s_%d", chatKey[:8], i),
				"type": "function", "function": map[string]any{"name": c.name, "arguments": args[:half]}}}}, nil)
			add(map[string]any{"tool_calls": []map[string]any{{"index": i, "function": map[string]any{"arguments": args[half:]}}}}, nil)
		}
	}
	add(map[string]any{}, finish)
	return out
}

// Markers in a request's messages that change how its scripted rounds are
// answered:
//
//   - MOCKNOROLE: a streamed round sends no role (scriptedChatChunks);
//   - MOCKNOUSAGE: a streamed round ends with no usage at all, and
//     MOCKNULLUSAGE with "usage": null, as some upstreams do;
//   - MOCKBIGTEXT <n>: a chat answer is n bytes of "x", in place of its
//     text, buffered or streamed (chat only: a messages answer keeps its own);
//   - MOCKPROVIDERTOOLS: a chat round carries the provider's own x_0g_tools
//     and annotations, which only the gateway may write in a loop's answer;
//   - MOCKFRAMEID <n>: a streamed chat round's frames have an id of n bytes
//     of "i", in place of their own;
//   - MOCKREASONINGDETAILS: a chat round's message carries reasoningDetails,
//     and its text answer ends with "[details] " and the reasoning_details of
//     the assistant turns it was sent, as it was sent them.
const (
	noRoleMarker        = "MOCKNOROLE"
	noUsageMarker       = "MOCKNOUSAGE"
	nullUsageMarker     = "MOCKNULLUSAGE"
	bigTextMarker       = "MOCKBIGTEXT"
	providerToolsMarker = "MOCKPROVIDERTOOLS"
	frameIDMarker       = "MOCKFRAMEID"
	reasoningMarker     = "MOCKREASONINGDETAILS"
)

// reasoningDetails is a MOCKREASONINGDETAILS round's reasoning_details: its
// keys out of sorted order and a number with a trailing zero, so that what
// comes back says whether it was passed on as written.
const reasoningDetails = `[{"type":"reasoning.text","text":"why","n":1.50}]`

// providerCite is the annotation a MOCKPROVIDERTOOLS round carries, and
// providerTools its x_0g_tools.
const (
	providerCite  = "mock-provider-annotation"
	providerTools = `[{"tool":"mock-provider-x0gtools"}]`
)

// scriptMods are the markers a request carries.
type scriptMods struct {
	noRole, noUsage, nullUsage, providerTools bool
	bigText, frameID                          int
	// details: MOCKREASONINGDETAILS; sentDetails, the reasoning_details of
	// the assistant turns sent, in order.
	details     bool
	sentDetails []string
}

func mods(opened map[string]json.RawMessage) scriptMods {
	msgs := opened["messages"]
	m := scriptMods{
		noRole:        bytes.Contains(msgs, []byte(noRoleMarker)),
		noUsage:       bytes.Contains(msgs, []byte(noUsageMarker)),
		nullUsage:     bytes.Contains(msgs, []byte(nullUsageMarker)),
		providerTools: bytes.Contains(msgs, []byte(providerToolsMarker)),
	}
	m.bigText = markerNumber(msgs, bigTextMarker)
	m.frameID = markerNumber(msgs, frameIDMarker)
	if m.details = bytes.Contains(msgs, []byte(reasoningMarker)); m.details {
		var list []map[string]json.RawMessage
		_ = json.Unmarshal(msgs, &list)
		for _, msg := range list {
			if d, ok := msg["reasoning_details"]; ok && string(msg["role"]) == `"assistant"` {
				m.sentDetails = append(m.sentDetails, string(d))
			}
		}
	}
	return m
}

// markerNumber is the number after "<marker> " in msgs, 0 when there is none.
func markerNumber(msgs []byte, marker string) int {
	i := bytes.Index(msgs, []byte(marker+" "))
	if i < 0 {
		return 0
	}
	rest := msgs[i+len(marker)+1:]
	j := 0
	for j < len(rest) && rest[j] >= '0' && rest[j] <= '9' {
		j++
	}
	n, _ := strconv.Atoi(string(rest[:j]))
	return n
}

// text is an answer's text, or bigText bytes in its place.
func (m scriptMods) text(s string) string {
	if m.bigText > 0 {
		return strings.Repeat("x", m.bigText)
	}
	return s
}

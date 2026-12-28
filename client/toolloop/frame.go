package toolloop

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
)

// How the loop's answer reaches the caller (design v3 §4): whole, or as the
// SSE stream the caller asked for.

// fieldAnnotations is where an answer carries its citations (design v3 F13):
// in a loop's answer only the gateway's own (F15a).
const fieldAnnotations = "annotations"

// stripProvided takes out of m what only the gateway may write in a loop's
// answer (design v3 F15a): a provider's own x_0g_tools and annotations would
// read as the gateway's account of the calls and as its citations.
func stripProvided(m map[string]any) {
	delete(m, fieldTools)
	delete(m, fieldAnnotations)
}

// fieldCitations is where an Anthropic content block carries its citations.
const fieldCitations = "citations"

// knownBlocks are the Anthropic content blocks the loop frames itself
// (MessagesStream): a block of another type is passed on as it came, as main
// passes it on, since it is not the gateway's and may be model output.
var knownBlocks = map[string]bool{"text": true, "thinking": true, "tool_use": true}

// stripBlockCitations takes a provider's own citations off the known content
// blocks of a messages answer (design v3 F15a): the loop's citations are the
// gateway's top-level annotations.
func stripBlockCitations(resp map[string]any) {
	blocks, _ := resp["content"].([]any)
	for _, b := range blocks {
		if bm, ok := b.(map[string]any); ok {
			if t, _ := bm["type"].(string); knownBlocks[t] {
				delete(bm, fieldCitations)
			}
		}
	}
}

// Answer is the loop's answer as one JSON body (design v3 F9, F10): the last
// round's, with the citations (chat: in choices[0].message.annotations;
// messages: a top-level annotations) and, in place of the router's trace of
// that round, the request's own (Summary).
func Answer(f Format, resp map[string]any, calls []Call, annotations []any) map[string]any {
	out := make(map[string]any, len(resp)+2)
	for k, v := range resp {
		out[k] = v
	}
	delete(out, FieldTrace)
	// F15a: what the provider wrote in their place is not passed on.
	stripProvided(out)
	if f == FormatAnthropic {
		stripBlockCitations(out)
	}
	choices, _ := out["choices"].([]any)
	for _, c := range choices {
		if cm, ok := c.(map[string]any); ok {
			if msg, ok := cm["message"].(map[string]any); ok {
				delete(msg, fieldAnnotations)
			}
		}
	}
	if len(annotations) > 0 {
		if f == FormatAnthropic {
			out[fieldAnnotations] = annotations
		} else if len(choices) > 0 {
			if c0, ok := choices[0].(map[string]any); ok {
				if msg, ok := c0["message"].(map[string]any); ok {
					msg[fieldAnnotations] = annotations
				}
			}
		}
	}
	if s := Summary(calls); s != nil {
		out[FieldTrace] = s
	}
	return out
}

// MessagesStream is the loop's /v1/messages answer re-framed as the SSE the
// caller asked for (design v3 F11, F12): message_start, each content block,
// message_delta (the stop reason, the usage, the citations and x_0g_trace, as
// the router writes them: an event of its own breaks strict clients), then
// message_stop.
//
// The error is a value of resp that does not encode (design v3 E18, as
// ChatStream.Close's): none Run returns has one, every value decoded from
// JSON; nothing is to be written then.
func MessagesStream(resp map[string]any, calls []Call, annotations []any) ([]byte, error) {
	var buf bytes.Buffer
	var err error
	event := func(name string, v any) {
		if err == nil {
			err = writeEvent(&buf, name, v)
		}
	}
	blocks, _ := resp["content"].([]any)
	usage, _ := resp["usage"].(map[string]any)
	startUsage := map[string]any{}
	for k, v := range usage {
		startUsage[k] = v
	}
	startUsage["output_tokens"] = 0
	msg := map[string]any{"id": resp["id"], "type": "message", "role": "assistant", "model": resp["model"],
		"content": []any{}, "stop_reason": nil, "stop_sequence": nil, "usage": startUsage}
	event("message_start", map[string]any{"type": "message_start", "message": msg})
	for i, bl := range blocks {
		b, _ := bl.(map[string]any)
		switch b["type"] {
		case "text":
			event("content_block_start", map[string]any{"type": "content_block_start", "index": i, "content_block": map[string]any{"type": "text", "text": ""}})
			event("content_block_delta", map[string]any{"type": "content_block_delta", "index": i, "delta": map[string]any{"type": "text_delta", "text": b["text"]}})
		case "thinking":
			event("content_block_start", map[string]any{"type": "content_block_start", "index": i, "content_block": map[string]any{"type": "thinking", "thinking": ""}})
			event("content_block_delta", map[string]any{"type": "content_block_delta", "index": i, "delta": map[string]any{"type": "thinking_delta", "thinking": b["thinking"]}})
			if sig, ok := b["signature"]; ok {
				event("content_block_delta", map[string]any{"type": "content_block_delta", "index": i, "delta": map[string]any{"type": "signature_delta", "signature": sig}})
			}
		case "tool_use":
			// A block with no input is a call with no arguments: {}, as the
			// block starts, not "null".
			in := []byte("{}")
			if v, ok := b["input"]; ok && v != nil {
				var merr error
				if in, merr = json.Marshal(v); merr != nil && err == nil {
					err = merr
				}
			}
			event("content_block_start", map[string]any{"type": "content_block_start", "index": i, "content_block": map[string]any{"type": "tool_use", "id": b["id"], "name": b["name"], "input": map[string]any{}}})
			event("content_block_delta", map[string]any{"type": "content_block_delta", "index": i, "delta": map[string]any{"type": "input_json_delta", "partial_json": string(in)}})
		default:
			event("content_block_start", map[string]any{"type": "content_block_start", "index": i, "content_block": b})
		}
		event("content_block_stop", map[string]any{"type": "content_block_stop", "index": i})
	}
	delta := map[string]any{"type": "message_delta",
		"delta": map[string]any{"stop_reason": resp["stop_reason"], "stop_sequence": resp["stop_sequence"]},
		"usage": map[string]any{"output_tokens": usage["output_tokens"]}}
	if len(annotations) > 0 {
		delta["annotations"] = annotations
	}
	if s := Summary(calls); s != nil {
		delta[FieldTrace] = s
	}
	event("message_delta", delta)
	event("message_stop", map[string]any{"type": "message_stop"})
	if err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeEvent(buf *bytes.Buffer, name string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	fmt.Fprintf(buf, "event: %s\ndata: %s\n\n", name, b)
	return nil
}

// ChatStream frames a streaming chat caller's answer as the rounds stream in
// (design v3 4.1): content and reasoning go out as they are opened, tool-call
// fragments and finish reasons are held until the round's end, and the
// stream keeps its first round's id, created and model throughout.
//
// Emit writes one chunk's data line; the caller commits the response before
// the first one (design v3 E1) and flushes after each. A ChatStream without
// Emit emits nothing: Frame and Close fail.
type ChatStream struct {
	Emit func(chunk []byte) error
	// IncludeUsage: the caller asked for stream_options.include_usage, so the
	// last round's usage chunk is sent (design v3 4.1.2 step 3, X15).
	IncludeUsage bool

	id, created, model any
	// haveID: the stream's id, created and model are set (from the first
	// frame of round 1); started: a chunk went out.
	haveID, started bool
	round           *chatRound
}

// MaxRoundBytes bounds what a streamed chat round adds up to (design v3 L5):
// its text, reasoning, reasoning_details and tool-call fragments, together, as
// opened (the frames' decrypted content, not their wire bytes). A
// non-streaming round is bounded by the same number on another measure: its
// 2xx body as read from the router, sealed (core.WithResponseLimit).
const MaxRoundBytes = 16 << 20

// MaxRoundToolCalls bounds a round's tool calls (design v3 L5): a buffered
// round's (CheckRound), and the distinct tool-call indexes of a streamed chat
// one, each of which is a call the loop assembles and holds, even one whose
// fragments carry nothing but the index.
const MaxRoundToolCalls = 64

// maxFrameField bounds the first frame's id and model (design v3 L5), which
// every chunk of the stream is given.
const maxFrameField = 256

// ErrRoundRefused is a round's 200 the loop cannot use (design v3
// L5, F4: SM7, or SM5 once a stream's usage chunk came; E11): past its bounds,
// or a frame it cannot take. Every error of Frame is one but three: its Emit's,
// returned as it is; a ChatStream without Emit; and a chunk that does not
// encode, which a frame decoded from JSON never makes.
var ErrRoundRefused = errors.New("the model round cannot be used")

// ErrProviderError is a round's 200 in which the provider reports an error:
// one ErrRoundRefused.
var ErrProviderError = fmt.Errorf("%w: the provider reported an error", ErrRoundRefused)

// ErrRoundTooLarge is a streamed round past MaxRoundBytes, or a round past
// MaxRoundToolCalls tool calls: one ErrRoundRefused.
var ErrRoundTooLarge = fmt.Errorf("%w: it is larger than the gateway takes", ErrRoundRefused)

// CheckRound refuses (ErrRoundTooLarge) a buffered round's answer of more than
// MaxRoundToolCalls tool calls, the caller's own tools' included, as a streamed
// round is refused for them.
func CheckRound(f Format, resp map[string]any) error {
	n := 0
	if f == FormatAnthropic {
		blocks, _ := resp["content"].([]any)
		for _, b := range blocks {
			if b, _ := b.(map[string]any); b["type"] == "tool_use" {
				n++
			}
		}
	} else {
		choices, _ := resp["choices"].([]any)
		for _, c := range choices {
			c, _ := c.(map[string]any)
			msg, _ := c["message"].(map[string]any)
			tcs, _ := msg["tool_calls"].([]any)
			n += len(tcs)
		}
	}
	if n > MaxRoundToolCalls {
		return ErrRoundTooLarge
	}
	return nil
}

// chatRound is what one round's frames add up to.
type chatRound struct {
	content, reasoningContent, reasoning, refusal strings.Builder
	hasContent, hasRC, hasReasoning, hasRefusal   bool
	// details are the round's reasoning_details entries, as the provider
	// encoded them, with commas between: kept and sent back as bytes, never
	// decoded, nor held one by one, as a small entry's own slice takes many times
	// its size.
	details   []byte
	tools     map[int]*toolCallParts
	finish    any
	usage     any
	usageSeen bool
	// size is what the round holds of the provider's, counted against
	// MaxRoundBytes: every text, reasoning and tool-call fragment's bytes, and
	// each frame's reasoning_details entries as encoded. Its tool calls are bounded
	// apart, by MaxRoundToolCalls.
	size int64
}

// toolCallParts assembles one index's tool-call fragments as the router does
// (probe_stream.go): the last non-empty id and type, the first non-empty name,
// the arguments in order.
type toolCallParts struct {
	id, typ, name string
	args          strings.Builder
}

// BeginRound starts a model round's frames. Frame and EndRound begin one
// themselves when none was.
func (s *ChatStream) BeginRound() { s.round = &chatRound{tools: map[int]*toolCallParts{}} }

func (s *ChatStream) current() *chatRound {
	if s.round == nil {
		s.BeginRound()
	}
	return s.round
}

// UsageSeen reports whether this round's usage chunk came (design v3 SM5
// against SM7).
func (s *ChatStream) UsageSeen() bool { return s.round != nil && s.round.usageSeen }

// Frame takes one opened frame of the round (a chat.completion.chunk) and
// emits what of it goes out now. Past MaxRoundBytes or MaxRoundToolCalls it is
// ErrRoundTooLarge; a frame it cannot take is ErrRoundRefused. An error of
// Emit is returned as it is.
func (s *ChatStream) Frame(raw []byte) error {
	if s.Emit == nil {
		return errors.New("the chat stream has no Emit")
	}
	frame, err := decodeKeepingDetails(raw, "delta")
	if err != nil {
		return fmt.Errorf("%w: decode frame: %v", ErrRoundRefused, err)
	}
	r := s.current()
	if !s.haveID {
		if err := checkFirstFrame(frame); err != nil {
			return err
		}
		s.id, s.created, s.model = frame["id"], frame["created"], frame["model"]
		s.haveID = true
	}
	delete(frame, FieldTrace)
	// F15a: a provider's own account of the calls and its citations.
	stripProvided(frame)
	if u, ok := frame["usage"]; ok {
		if u != nil {
			r.usage, r.usageSeen = u, true
		}
		delete(frame, "usage")
	}
	if IsProviderError(frame) {
		// A provider that fails midway says so in a chunk, often with no
		// choices, and may still send its usage and end the stream in order:
		// what came is not the whole answer.
		return ErrProviderError
	}
	// An empty one is not passed on: a reader may take any for an error.
	delete(frame, "error")
	choices, _ := frame["choices"].([]any)
	out := make([]any, 0, len(choices))
	for _, c := range choices {
		cm, _ := c.(map[string]any)
		if cm == nil {
			continue
		}
		cm["index"] = 0
		delta, _ := cm["delta"].(map[string]any)
		if delta == nil {
			delta = map[string]any{}
		}
		if err := s.absorb(r, delta); err != nil {
			return err
		}
		if r.size > MaxRoundBytes {
			return ErrRoundTooLarge
		}
		if fr := cm["finish_reason"]; fr != nil {
			r.finish = fr
		}
		cm["finish_reason"] = nil
		cm["delta"] = delta
		if len(delta) == 0 && cm["logprobs"] == nil {
			continue
		}
		out = append(out, cm)
	}
	if len(out) == 0 {
		return nil
	}
	frame["choices"] = out
	return s.emit(frame)
}

// IsProviderError reports whether m, a round's answer or a chunk of one, is
// or carries a provider's error: a messages answer of type "error", a chat
// choice that finished with "error", or an error, at the top or in a choice,
// that is not empty.
func IsProviderError(m map[string]any) bool {
	if m["type"] == "error" || !emptyError(m["error"]) {
		return true
	}
	choices, _ := m["choices"].([]any)
	for _, c := range choices {
		if cm, _ := c.(map[string]any); cm["finish_reason"] == "error" || !emptyError(cm["error"]) {
			return true
		}
	}
	return false
}

// emptyError reports whether an error field says there is none: some
// providers send null, {}, "", [], false or 0 on a good answer.
func emptyError(v any) bool {
	switch e := v.(type) {
	case nil:
		return true
	case map[string]any:
		return len(e) == 0
	case []any:
		return len(e) == 0
	case string:
		return e == ""
	case bool:
		return !e
	case json.Number:
		n, err := e.Float64()
		return err == nil && n == 0
	}
	return false
}

// checkFirstFrame checks the fields of the stream's first frame that every
// chunk after it is given (design v3 L5): an id and a model of at most
// maxFrameField bytes, a created that is an integer. One the frame does not
// have, or has as null, is let through: every chunk of the stream then
// carries it as null (emit writes all three on each chunk).
func checkFirstFrame(frame map[string]any) error {
	for _, k := range []string{"id", "model"} {
		v, ok := frame[k]
		if !ok || v == nil {
			continue
		}
		if s, isStr := v.(string); !isStr || len(s) > maxFrameField {
			return fmt.Errorf("%w: the first frame's %s is not a string of at most %d bytes", ErrRoundRefused, k, maxFrameField)
		}
	}
	if v, ok := frame["created"]; ok && v != nil {
		if n, isNum := v.(json.Number); !isNum || !isInteger(n) {
			return fmt.Errorf("%w: the first frame's created is not an integer", ErrRoundRefused)
		}
	}
	return nil
}

// isInteger reports whether n is written as an integer: digits, a sign at
// most, and within int64.
func isInteger(n json.Number) bool {
	_, err := n.Int64()
	return err == nil
}

// absorb adds a delta to the round and leaves in it what is forwarded. A
// tool call of an index past the round's MaxRoundToolCalls is
// ErrRoundTooLarge.
func (s *ChatStream) absorb(r *chatRound, delta map[string]any) error {
	// The role goes out on the stream's first chunk only.
	if _, ok := delta["role"]; ok && s.started {
		delete(delta, "role")
	}
	// F15a: citations are the gateway's to write.
	delete(delta, fieldAnnotations)
	text := func(key string, b *strings.Builder, has *bool) {
		if v, ok := delta[key].(string); ok {
			b.WriteString(v)
			r.size += int64(len(v))
			*has = true
		}
	}
	text("content", &r.content, &r.hasContent)
	text("reasoning_content", &r.reasoningContent, &r.hasRC)
	text("reasoning", &r.reasoning, &r.hasReasoning)
	text("refusal", &r.refusal, &r.hasRefusal)
	// reasoning_details stay as the provider wrote them (decodeKeepingDetails):
	// forwarded so, and their entries kept so for the round's turn.
	if raw, ok := delta["reasoning_details"].(json.RawMessage); ok {
		if entries := listEntries(raw); len(entries) > 0 {
			r.size += int64(len(entries))
			if len(r.details) > 0 {
				r.details = append(r.details, ',')
			}
			r.details = append(r.details, entries...)
		}
	}
	for k, v := range delta {
		// Nulls an upstream sends for fields it has nothing in carry nothing.
		if v == nil {
			delete(delta, k)
		}
	}
	if tcs, ok := delta["tool_calls"].([]any); ok {
		for _, tc := range tcs {
			tm, _ := tc.(map[string]any)
			// Assembled by index as the router assembles them (design v3
			// 4.1, the delta.tool_calls row: router pkg/inference
			// probe_stream.go), into an int: a missing index is 0, and so is
			// one that is not an integer (encoding/json leaves the field as
			// it was), so such a fragment joins call 0. The design names no
			// other reading.
			idx := 0
			if n, ok := tm["index"].(json.Number); ok {
				if i, err := n.Int64(); err == nil {
					idx = int(i)
				}
			}
			p := r.tools[idx]
			if p == nil {
				if len(r.tools) >= MaxRoundToolCalls {
					return fmt.Errorf("%w: more than %d tool calls", ErrRoundTooLarge, MaxRoundToolCalls)
				}
				p = &toolCallParts{}
				r.tools[idx] = p
			}
			if v, _ := tm["id"].(string); v != "" {
				p.id = v
				r.size += int64(len(v))
			}
			if v, _ := tm["type"].(string); v != "" {
				p.typ = v
				r.size += int64(len(v))
			}
			if fn, ok := tm["function"].(map[string]any); ok {
				if v, _ := fn["name"].(string); v != "" {
					if p.name == "" {
						p.name = v
					}
					r.size += int64(len(v))
				}
				if v, ok := fn["arguments"].(string); ok {
					p.args.WriteString(v)
					r.size += int64(len(v))
				}
			}
		}
	}
	delete(delta, "tool_calls")
	return nil
}

// listEntries is what stands between the brackets of raw, a valid JSON value,
// without the space around it: nothing for an empty list, or a value that is no
// list.
func listEntries(raw json.RawMessage) []byte {
	b := bytes.TrimSpace(raw)
	if len(b) < 2 || b[0] != '[' {
		return nil
	}
	return bytes.TrimSpace(b[1 : len(b)-1])
}

func (s *ChatStream) emit(chunk map[string]any) error {
	if s.Emit == nil {
		return errors.New("the chat stream has no Emit")
	}
	chunk["id"], chunk["created"], chunk["model"] = s.id, s.created, s.model
	b, err := json.Marshal(chunk)
	if err != nil {
		return err
	}
	s.started = true
	return s.Emit(b)
}

// EndRound is the round's frames added up, as a chat.completion: the
// assistant message (content, reasoning, refusal, tool calls in index order),
// its finish reason and usage.
func (s *ChatStream) EndRound() map[string]any {
	r := s.current()
	msg := map[string]any{"role": "assistant", "content": nil}
	if r.hasContent {
		msg["content"] = r.content.String()
	}
	if r.hasRC {
		msg["reasoning_content"] = r.reasoningContent.String()
	}
	if r.hasReasoning {
		msg["reasoning"] = r.reasoning.String()
	}
	if r.hasRefusal {
		msg["refusal"] = r.refusal.String()
	}
	if len(r.details) > 0 {
		msg["reasoning_details"] = json.RawMessage(slices.Concat([]byte("["), r.details, []byte("]")))
	}
	if len(r.tools) > 0 {
		idx := make([]int, 0, len(r.tools))
		for i := range r.tools {
			idx = append(idx, i)
		}
		sort.Ints(idx)
		tcs := make([]any, 0, len(idx))
		for _, i := range idx {
			p := r.tools[i]
			typ := p.typ
			if typ == "" {
				typ = "function"
			}
			tcs = append(tcs, map[string]any{"id": p.id, "type": typ,
				"function": map[string]any{"name": p.name, "arguments": p.args.String()}})
		}
		msg["tool_calls"] = tcs
	}
	out := map[string]any{"id": s.id, "object": "chat.completion", "created": s.created, "model": s.model,
		"choices": []any{map[string]any{"index": 0, "message": msg, "finish_reason": r.finish}}}
	if r.usage != nil {
		out["usage"] = r.usage
	}
	return out
}

// Close ends a stream that answered (design v3 4.1.2): the caller's own tool
// calls of the last round in one chunk (F3), the finish reason, the citations,
// then a chunk with no choices that carries the usage, when asked for, and
// x_0g_trace, as the router's last chunk does, then [DONE]. final is the last
// round's EndRound with the loop's calls removed (dropLoopCalls).
func (s *ChatStream) Close(final map[string]any, calls []Call, annotations []any) error {
	choices, _ := final["choices"].([]any)
	var c0, msg map[string]any
	if len(choices) > 0 {
		c0, _ = choices[0].(map[string]any)
		msg, _ = c0["message"].(map[string]any)
	}
	head := func(chs []any) map[string]any {
		return map[string]any{"object": "chat.completion.chunk", "choices": chs}
	}
	if tcs, _ := msg["tool_calls"].([]any); len(tcs) > 0 {
		indexed := make([]any, len(tcs))
		for i, tc := range tcs {
			t, _ := tc.(map[string]any)
			cp := map[string]any{"index": i}
			for k, v := range t {
				cp[k] = v
			}
			indexed[i] = cp
		}
		if err := s.emit(head([]any{map[string]any{"index": 0, "delta": map[string]any{"tool_calls": indexed}, "finish_reason": nil}})); err != nil {
			return err
		}
	}
	delta := map[string]any{}
	if msg["content"] == "" && s.round != nil && !s.round.hasContent {
		// dropLoopCalls left an empty answer where there was none.
		delta["content"] = ""
	}
	var finish any
	if c0 != nil {
		finish = c0["finish_reason"]
	}
	if err := s.emit(head([]any{map[string]any{"index": 0, "delta": delta, "finish_reason": finish}})); err != nil {
		return err
	}
	if len(annotations) > 0 {
		if err := s.emit(head([]any{map[string]any{"index": 0, "delta": map[string]any{"annotations": annotations}, "finish_reason": nil}})); err != nil {
			return err
		}
	}
	last := head([]any{})
	u, hasUsage := final["usage"]
	if hasUsage = hasUsage && s.IncludeUsage; hasUsage {
		last["usage"] = u
	}
	sum := Summary(calls)
	if sum != nil {
		last[FieldTrace] = sum
	}
	if hasUsage || sum != nil {
		if err := s.emit(last); err != nil {
			return err
		}
	}
	return s.Emit([]byte("[DONE]"))
}

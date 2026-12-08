package wire

// The routing preview's capability signals (SPEC §5.1), and the reduced
// request an enclave decides a row refusal on (SPEC §7.8). They live here,
// not in the gateway, so the gateway's preview and an enclave's reduced
// request are computed by one function: §7.8's privacy rests on the two
// being equal, and the vectors in testdata/row-refusal-reduced-request.json
// pin them for any other implementation.

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
)

// PreviewSignal is what the routing preview carries for a withheld field on
// this profile, and whether it carries anything (SPEC §5.1). A field with no
// signal, or a value that is not sent (null, an empty array, and for
// logit_bias an empty object), carries none.
func PreviewSignal(p Profile, field string, raw json.RawMessage) (json.RawMessage, bool) {
	return capabilitySignalFor(p, field, raw)
}

// PreviewSignalFields lists the fields that have a signal, sorted.
func PreviewSignalFields() []string {
	out := make([]string, 0, len(previewCapabilitySignals))
	for f := range previewCapabilitySignals {
		out = append(out, f)
	}
	slices.Sort(out)
	return out
}

// PreviewSignalProfiles lists the profiles field has a signal on.
func PreviewSignalProfiles(field string) []Profile {
	var out []Profile
	for p := range previewCapabilitySignals[field].placeholder {
		out = append(out, p)
	}
	slices.Sort(out)
	return out
}

// ReducedRequest is the request as the routing preview of §5.1 shows it, for
// the row-refusal decision of §7.8: req is the opened request with protocol
// keys removed, sealed its envelope's sealed_fields. A field outside sealed
// is kept as it is (the router saw it); a sealed field in p's default sealed
// set is replaced by its signal, or left out when it has none or is not
// sent; a field sealed beyond the default is left out.
func ReducedRequest(p Profile, req Request, sealed []string) Request {
	defaults := DefaultSealedFieldsFor(p)
	out := make(Request, len(req))
	for k, v := range req {
		if !slices.Contains(sealed, k) {
			out[k] = v
			continue
		}
		if !slices.Contains(defaults, k) {
			continue
		}
		if sig, ok := capabilitySignalFor(p, k, v); ok {
			out[k] = sig
		}
	}
	return out
}

// previewCapabilitySignal is what the preview carries in place of a WITHHELD
// field the router routes on — by its presence (`tools`) or by its form
// (`tool_choice`'s mode, `response_format`'s type; see derive).
//
// The preview body is "the request minus the withheld fields", and the router
// matches provider capabilities off that body. So a field that is both withheld
// and a capability signal does not merely arrive redacted — it arrives ABSENT,
// and the match silently stops applying. Nothing reports that: the ranking is
// still returned, just computed as though the request did not need the
// capability.
//
// `tools` is the live case and the reason this exists. The router hard-filters
// on function-calling support keyed on a non-empty top-level `tools`, and
// `tools` has been in the default sealed set since v1 — so every sealed request
// has previewed as "no tools" and could be ranked onto a provider that cannot
// function-call at all. The failure mode is the bad kind: the provider either
// errors after the routing decision or answers without calling the tool, and
// the request is billed either way.
//
// This is not a lie told to the router, and the distinction is structural: the
// preview is already a STATEMENT this gateway constructs rather than a copy of
// the request. It forces `service_type`, forces `api_format`, and deletes a
// caller-supplied one. A signal is the same kind of assertion — "a tools array
// was present" — with the caller's content removed.
//
// For `tools`, presence is the whole of what the router reads: its detection is
// `len > 0 && != "null" && != "[]"`, and the schemas are never inspected. So the
// shape without the content yields the correct routing answer while the tool
// names stay sealed, which is the entire point of withholding them.
//
// Why this lives here rather than in the router: the router cannot recover the
// information on its own. The preview is sent BEFORE sealing, so it carries no
// `_e2ee` and therefore no `sealed_fields` to read; and the sealed request that
// does carry one is PINNED to a provider, which bypasses capability filtering
// entirely. There is no point in that chain where the router could look this up.
//
// The cost, stated plainly: this table encodes what the ROUTER reads, so a
// capability it later keys on another withheld field needs a row here, and
// nothing in this repository will fail if one is not added. TestPreview…Signals
// is the guard that at least keeps the existing rows honest.
type previewCapabilitySignal struct {
	// detected mirrors the router's own "is this capability required" rule, so
	// the preview signals exactly when the unsealed request would have. It is
	// deliberately not "is present": `tools: []` means NO tools to the router,
	// and signalling on it would hard-filter for function calling on a request
	// that does not use it — under `require_parameters` a 400 on a request that
	// works today.
	detected func(json.RawMessage) bool
	// placeholder is what the preview carries instead of the value: the same
	// JSON shape, with nothing of the caller's left in it.
	//
	// Per PROFILE, because the shape is. `tools` is the case: OpenAI's entries
	// are `{"type":"function","function":{…}}` and Anthropic's are
	// `{"name","input_schema"}`, and BOTH surfaces withhold the field. One
	// value cannot be well-formed for both, and sending an OpenAI-shaped array
	// on a /v1/messages preview is exactly the thing that would break the day
	// the router starts validating the preview body per api_format.
	//
	// A profile with no entry gets NO signal — the pre-signal behaviour, so a
	// missing row cannot make anything worse than it already was. It is caught
	// by TestEveryWithheldSurfaceHasAPlaceholder instead, which is the right
	// place: a silent gap here reinstates the very bug this file fixes.
	placeholder map[Profile]json.RawMessage
	// derive, when set, builds the placeholder from the caller's value instead
	// of sending the fixed one: the router's parameter rules (Plan) judge the
	// value's TYPE —
	// tool_choice "required" vs "auto", response_format json_object vs strict
	// json_schema — so a fixed placeholder would route a forced tool call or a
	// strict schema as if it were neither. Its output is built only from the
	// enums the router reads, "_" in place of any caller-chosen string (a
	// function name, a schema name, an unknown type), JSON booleans / null, and
	// 1 for a value the rules would read either way — so nothing the caller
	// wrote leaves the gateway (D5), save one thing: a response_format whose
	// "type" is repeated or in another case keeps those members' key names as
	// written (see responseFormatSignal), a key's letter case and not content.
	// The placeholder map still says which profiles get a signal at all.
	derive func(profile Profile, raw json.RawMessage) json.RawMessage
}

// previewCapabilitySignals is keyed by the field name as it appears in the
// caller's JSON — a string literal rather than a protocol constant, because
// what this table tracks is the ROUTER's view of the request, which can drift
// from the protocol's names without either being wrong. A field absent from
// this map is simply withheld, as before.
var previewCapabilitySignals = map[string]previewCapabilitySignal{
	"tools": {
		detected: nonEmptyJSONArray,
		// Well-formed for each surface's own schema, rather than minimal
		// (`[{}]` satisfies today's presence check on both): the router does
		// not validate the preview body today, and a shape that survives
		// validation if it ever does costs nothing here — but only if it is the
		// RIGHT shape, which is why this is per profile.
		placeholder: map[Profile]json.RawMessage{
			ProfileChat:      json.RawMessage(`[{"type":"function","function":{"name":"_"}}]`),
			ProfileAnthropic: json.RawMessage(`[{"name":"_","input_schema":{"type":"object"}}]`),
		},
	},
	// `tool_choice` became payload in the same change that added this row, and
	// the two had to ship together: the moment it joins a profile's payload it
	// is withheld from the preview automatically (the withheld set IS the
	// default sealed set), so without a signal the router's soft preference —
	// and, under `require_parameters`, its HARD filter — would stop applying
	// with nothing reporting it. That failure is not about third-party senders:
	// `require_parameters: true` is a guarantee our own callers ask for, and it
	// would have been silently weakened.
	"tool_choice": {
		// The router's rule for this field, verbatim: set and not JSON null. No
		// no-op exception, unlike the penalties — `tool_choice` has no numeric
		// default to filter out, so its mere presence is genuine caller intent.
		detected: presentAndNotNull,
		// The value's FORM, never the selected tool: the enum forms carry nothing
		// and go as they are; a named function or tool goes with its name
		// replaced (toolChoiceSignal). The router's parameter rules tell "auto"
		// from "required" from a named function — rows differ on exactly that —
		// so presence alone would route a forced call onto a row that ignores it.
		placeholder: map[Profile]json.RawMessage{
			ProfileChat:      json.RawMessage(`"auto"`),
			ProfileAnthropic: json.RawMessage(`{"type":"auto"}`),
		},
		derive: toolChoiceSignal,
	},
	// `response_format` is sealed by default (SPEC §5.1) because a json_schema
	// carries the caller's schema. The router hard-filters on its TYPE (JSON
	// mode vs structured outputs) and its rules on whether a schema is strict,
	// so both go — and nothing else (responseFormatSignal). Sealing it without
	// this row would preview every such request as plain text and rank it onto
	// rows that cannot produce JSON.
	"response_format": {
		detected: presentAndNotNull,
		// With derive set, this map only says which profiles get a signal; the
		// value sent is always derived from the caller's.
		placeholder: map[Profile]json.RawMessage{
			ProfileChat: unknownForm,
		},
		derive: responseFormatSignal,
	},
	// `stop`, `stop_sequences` and `logit_bias` are sealed by default (SPEC
	// §5.1) for their content: the caller's stop strings, the tokens it boosts
	// or bans. The parameter rules judge each by PRESENCE alone — a row takes
	// the field or it does not — and route on it: a row that cannot honour a
	// stop is avoided (it changes the output's length and cost), and one that
	// ignores logit_bias is avoided under `require_parameters`. So each sends a
	// signal saying "present" in the caller's JSON type and nothing else
	// (presenceForm), detected exactly as the rules detect the field
	// (presentNonEmpty / presentNonEmptyMap).
	"stop": {
		detected: presentNonEmpty,
		placeholder: map[Profile]json.RawMessage{
			ProfileChat: json.RawMessage(`["_"]`),
		},
		derive: presenceForm,
	},
	"stop_sequences": {
		detected: presentNonEmpty,
		placeholder: map[Profile]json.RawMessage{
			ProfileAnthropic: json.RawMessage(`["_"]`),
		},
		derive: presenceForm,
	},
	"logit_bias": {
		detected: presentNonEmptyMap,
		placeholder: map[Profile]json.RawMessage{
			ProfileChat: json.RawMessage(`{"_":1}`),
		},
		derive: presenceForm,
	},
}

// decodeAny decodes raw keeping every number as written (json.Number): a plain
// Unmarshal into any fails on a number beyond float64 (1e400) that the
// request's own decode, the router and the parameter rules all accept, and a
// field judged absent here would send no signal for a value that is present.
func decodeAny(raw json.RawMessage) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

// presentNonEmpty is the parameter rules' presence test for stop and
// stop_sequences (0g-param-normalization Classify): null and an empty array,
// however spaced, are "not sent"; every other value — "", [""], {}, a number —
// is sent. It is nonEmptyJSONArray under the name of the rule it mirrors.
func presentNonEmpty(raw json.RawMessage) bool { return nonEmptyJSONArray(raw) }

// presentNonEmptyMap is the rules' test for logit_bias, a map of overrides:
// as presentNonEmpty, and an empty object is "not sent" too, since it
// overrides nothing.
func presentNonEmptyMap(raw json.RawMessage) bool {
	if !nonEmptyJSONArray(raw) {
		return false
	}
	obj, ok := objectMembers(raw)
	return !ok || len(obj) > 0
}

// presenceForm is the signal for a field the rules judge by presence alone:
// the caller's JSON type with none of its content. A string becomes "_", an
// array ["_"], an object {"_":1} ({} when the caller's was empty, which the
// stop rule still reads as sent), a boolean stays as it is, anything else 1.
// The type is kept because an upstream may take one spelling and refuse the
// other (a string stop where it wants an array), so a rule may come to key on
// it; the router learns the type and that the field was sent, never what it
// said.
func presenceForm(_ Profile, raw json.RawMessage) json.RawMessage {
	v, err := decodeAny(raw)
	if err != nil {
		return json.RawMessage(`1`)
	}
	switch x := v.(type) {
	case string:
		return json.RawMessage(`"_"`)
	case []any:
		return json.RawMessage(`["_"]`)
	case map[string]any:
		if len(x) == 0 {
			return json.RawMessage(`{}`)
		}
		return json.RawMessage(`{"_":1}`)
	case bool:
		return literalOr1(raw)
	}
	return json.RawMessage(`1`)
}

// unknownForm is what a signal carries for a value whose form the router's
// rules do not recognise: still an object with a type, so it reads as "this
// request asks for something", and a type no rule names, so the router treats
// it as it would the real unknown value (avoid / refuse) without the caller's
// own string leaving the gateway.
var unknownForm = json.RawMessage(`{"type":"_"}`)

// literalOr1 keeps a JSON boolean or null as it is and turns anything else into
// 1 — a value the router's rules read as "could mean either", exactly as they
// would read the caller's non-boolean, without carrying it.
func literalOr1(raw json.RawMessage) json.RawMessage {
	switch strings.TrimSpace(string(raw)) {
	case "true", "false", "null":
		return json.RawMessage(strings.TrimSpace(string(raw)))
	}
	return json.RawMessage(`1`)
}

// objectMembers decodes raw as a JSON object, last duplicate winning — as Go's
// decoder (the router) and the parameter rules (Plan) both read it.
func objectMembers(raw json.RawMessage) (map[string]json.RawMessage, bool) {
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil || obj == nil {
		return nil, false
	}
	return obj, true
}

// member is obj[key] by its exact name, and whether another member differs
// from key only in case and is not null: an upstream decoding
// case-insensitively may read that one instead, so the parameter rules (Plan's
// member) treat the field as "could mean either", and the signal must too.
func member(obj map[string]json.RawMessage, key string) (json.RawMessage, bool, bool) {
	raw, ok := obj[key]
	ambiguous := false
	for k, v := range obj {
		if k != key && strings.EqualFold(k, key) && strings.TrimSpace(string(v)) != "null" {
			ambiguous = true
		}
	}
	return raw, ok, ambiguous
}

// typeOf is obj's "type" as a Go string, and whether it is ambiguous (see
// member). "" when absent or not a string.
func typeOf(obj map[string]json.RawMessage) (string, bool) {
	raw, _, amb := member(obj, "type")
	var s string
	_ = json.Unmarshal(raw, &s)
	return s, amb
}

// boolMember is the signal's form of a boolean member: kept as a JSON boolean
// or null, 1 ("could mean either") for anything else or a case variant, and
// absent when the request has neither the member nor a variant of it.
func boolMember(obj map[string]json.RawMessage, key string) (json.RawMessage, bool) {
	raw, ok, amb := member(obj, key)
	switch {
	case amb:
		return json.RawMessage(`1`), true
	case ok:
		return literalOr1(raw), true
	}
	return nil, false
}

// toolChoiceSignal is tool_choice's form without the selected tool.
//
//	chat:      "none" / "auto" / "required" as they are; {"type":"function",…}
//	           with the name replaced; anything else unknown
//	anthropic: {"type":"auto"|"any"|"none"} as they are; {"type":"tool",…} with
//	           the name replaced; disable_parallel_tool_use kept as a boolean
func toolChoiceSignal(profile Profile, raw json.RawMessage) json.RawMessage {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		if profile == ProfileChat && (s == "none" || s == "auto" || s == "required") {
			b, _ := json.Marshal(s)
			return b
		}
		return json.RawMessage(`"_"`)
	}
	obj, ok := objectMembers(raw)
	if !ok {
		return unknownForm
	}
	typ, amb := typeOf(obj)
	switch profile {
	case ProfileChat:
		if typ == "function" && !amb {
			return json.RawMessage(`{"type":"function","function":{"name":"_"}}`)
		}
		return unknownForm
	case ProfileAnthropic:
		out := map[string]json.RawMessage{"type": json.RawMessage(`"_"`)}
		switch {
		case amb:
		case typ == "auto", typ == "any", typ == "none":
			out["type"], _ = json.Marshal(typ)
		case typ == "tool":
			out["type"] = json.RawMessage(`"tool"`)
			out["name"] = json.RawMessage(`"_"`)
		}
		// read whatever the type is, as the rules read it alongside an unknown one
		if dp, present := boolMember(obj, "disable_parallel_tool_use"); present {
			out["disable_parallel_tool_use"] = dp
		}
		b, _ := json.Marshal(out)
		return b
	}
	return unknownForm
}

// formatTypeClass is a "type" value of response_format as the signal carries
// it: the three types the router and the rules name as they are, null as it
// is, any other string "_", and anything else 1 — so each reader classes the
// signal's member exactly as it classes the caller's.
func formatTypeClass(v json.RawMessage) string {
	var s string
	switch {
	case strings.TrimSpace(string(v)) == "null":
		return "null"
	case json.Unmarshal(v, &s) != nil:
		return "1"
	case s == "text" || s == "json_object" || s == "json_schema":
		return `"` + s + `"`
	}
	return `"_"`
}

// typeMembers walks response_format's members in order and returns every one
// whose name is "type" in any case, with its name as written (a case variant
// of a known key, not content) and its value as formatTypeClass. ok is false
// when raw is not a readable object.
func typeMembers(raw json.RawMessage) (members []string, ok bool) {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, false
	}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, false
		}
		k, _ := tok.(string)
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, false
		}
		if strings.EqualFold(k, "type") {
			name, _ := json.Marshal(k)
			members = append(members, string(name)+":"+formatTypeClass(v))
		}
	}
	return members, true
}

// responseFormatSignal is response_format's type and strictness without the
// schema: {"type":"text"|"json_object"} as it is; a json_schema with its name
// replaced, its schema dropped and `strict` kept as a boolean (anything else
// marked "could mean either"); any other value unknown.
func responseFormatSignal(_ Profile, raw json.RawMessage) json.RawMessage {
	obj, ok := objectMembers(raw)
	if !ok {
		return unknownForm
	}
	types, _ := typeMembers(raw)
	typ, amb := typeOf(obj)
	seq := amb || len(types) > 1 || (len(types) == 1 && !strings.HasPrefix(types[0], `"type":`))
	out := map[string]json.RawMessage{}
	switch typ {
	case "text", "json_object":
	case "json_schema":
		if st, present := boolMember(obj, "strict"); present {
			out["strict"] = st
		}
		js, present, jsAmb := member(obj, "json_schema")
		switch {
		case jsAmb:
			out["json_schema"] = json.RawMessage(`1`) // a case variant: either way
		case !present:
		case strings.TrimSpace(string(js)) == "null":
			out["json_schema"] = json.RawMessage(`null`)
		default:
			inner, isObj := objectMembers(js)
			if !isObj {
				out["json_schema"] = json.RawMessage(`1`) // not an object: either way
				break
			}
			schema := map[string]json.RawMessage{"name": json.RawMessage(`"_"`)}
			if st, present := boolMember(inner, "strict"); present {
				schema["strict"] = st
			}
			out["json_schema"], _ = json.Marshal(schema)
		}
	default:
		if !seq {
			return unknownForm
		}
	}
	if !seq {
		out["type"] = json.RawMessage(`"` + typ + `"`)
		b, _ := json.Marshal(out)
		return b
	}
	// "type" more than once, or in another case: the readers disagree on such
	// a value (the rules: exact key, last wins, a non-null variant means
	// either; the router: any case, last non-null wins, a non-string fails its
	// decode), so the signal repeats the members in the caller's order, each
	// value reduced to its class, and every reader reads it as it reads the
	// caller's. Written by hand: a map would merge or reorder them.
	rest, _ := json.Marshal(out)
	sig := "{" + strings.Join(types, ",")
	if len(out) > 0 {
		sig += "," + string(rest[1:len(rest)-1])
	}
	return json.RawMessage(sig + "}")
}

// presentAndNotNull is the router's own presence rule for a scalar-or-object
// field: set, and not JSON null. Unlike nonEmptyJSONArray there is no "empty"
// spelling to see through — any value of `tool_choice` is a real instruction,
// including the enum forms.
func presentAndNotNull(raw json.RawMessage) bool {
	v, err := decodeAny(raw)
	if err != nil {
		return false
	}
	return v != nil
}

// nonEmptyJSONArray reports whether raw is a JSON array with at least one
// element, or a present non-null value that is not an array at all.
//
// It parses rather than comparing the raw bytes, and that is a correctness fix
// rather than a tidy-up: json.RawMessage keeps the CALLER'S bytes, so a client
// that pretty-prints its request body sends `tools: [ ]` or `[\n]`, which a
// string comparison against "[]" does not catch. The signal then fires for a
// request that uses no tools — the false positive the empty-array rule exists
// to prevent, and under `require_parameters` a 400 on a request that works
// today.
//
// A non-array (an object, a string) counts as present, matching the router's
// own permissiveness: its rule is `len > 0 && != "null" && != "[]"`, so it too
// reads a malformed `tools` as "this request needs tools". Over-signalling
// there costs only routing fidelity toward providers that support tools —
// which is where such a request wants to go anyway — while under-signalling is
// the bug being fixed. Unparseable JSON cannot reach here (the request was
// decoded into a map of RawMessage, which validates every value; decodeAny
// keeps numbers as written, so one beyond float64 is no failure either), so
// `false` is the unreachable-safe answer rather than a judgement.
//
// On the pretty-printed empty array this is deliberately STRICTER than the
// router, which reads `[ ]` as tools-present for the same textual reason this
// function exists. Copying that would mean signalling "needs function calling"
// for a request that uses none, so the divergence is the point rather than an
// oversight: `[ ]` means no tools, and the signal says what the request means.
func nonEmptyJSONArray(raw json.RawMessage) bool {
	v, err := decodeAny(raw)
	if err != nil {
		return false
	}
	if v == nil {
		return false
	}
	if arr, ok := v.([]any); ok {
		return len(arr) > 0
	}
	return true
}

// capabilitySignalFor returns the placeholder to send for a withheld field on
// this surface, and whether to send one at all.
func capabilitySignalFor(profile Profile, field string, raw json.RawMessage) (json.RawMessage, bool) {
	sig, ok := previewCapabilitySignals[field]
	if !ok || !sig.detected(raw) {
		return nil, false
	}
	placeholder, ok := sig.placeholder[profile]
	if ok && sig.derive != nil {
		return sig.derive(profile, raw), true
	}
	return placeholder, ok
}

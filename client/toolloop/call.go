// Package toolloop runs the server-side tools of a sealed chat or messages
// request inside the gateway (contract v2 §5, design v3): the 0g:web_search
// tool a caller lists. Each model round and each tool call is its own sealed,
// verified request through the router, made by the caller of this package
// (openaiproxy): this package decides what is sent and what the answers mean,
// and keeps the record of every call (design v3 §1).
package toolloop

import (
	"encoding/json"
	"regexp"
	"strings"
)

// Format is the API shape of a request the loop serves.
type Format string

const (
	// FormatChat is POST /v1/chat/completions.
	FormatChat Format = "chat"
	// FormatAnthropic is POST /v1/messages.
	FormatAnthropic Format = "anthropic"
)

// The kinds of call, as x_0g_tools names them (design v3 F16): a model round,
// or a tool by the tool profile's name (contract v2 §3.1).
const (
	KindModel     = "model"
	ToolWebSearch = "web-search"
)

// State is where one call ended: a row of design v3 §1.2 (a model round) or
// §1.3 (a tool call). Whether it was charged, whether it is listed in
// x_0g_tools and what the request does next all follow from it and from
// whether the call was sent and answered (Call), never from anywhere else
// (design v3 §0 item 1, S1).
type State string

// Model rounds (design v3 §1.2). SM2, an attempt core replaced by another, is
// never a call's end: core retries it inside one Complete.
const (
	SM1  State = "SM1"  // not sent
	SM3  State = "SM3"  // the last attempt answered an error, not charged
	SM3a State = "SM3a" // a 5xx of unknown outcome (buffered only): may be charged
	SM4  State = "SM4"  // a 2xx it could use
	SM5  State = "SM5"  // a stream charged (its usage chunk came), then unusable
	SM6  State = "SM6"  // sent, never answered
	SM7  State = "SM7"  // a 2xx that may be charged and could not be used
	SM8  State = "SM8"  // the request's time ran out
	SM9  State = "SM9"  // the caller went away
)

// Tool calls (design v3 §1.3). ST1, a call the gateway decides not to send,
// is never a Call: nothing went out.
const (
	ST2  State = "ST2"  // no provider of the tool: not sent
	ST3  State = "ST3"  // the router or the tool refused it: not charged
	ST4  State = "ST4"  // a 5xx that may come after the charge
	ST5  State = "ST5"  // a 2xx it could use
	ST6  State = "ST6"  // a 2xx it could not use
	ST7  State = "ST7"  // a 2xx whose output is not shaped as the tool's
	ST8  State = "ST8"  // sent, no answer in the call's time
	ST8a State = "ST8a" // the call's time ran out before it was sent
	ST9  State = "ST9"  // the request's time ran out, or the caller went away
	// STSibling is a call cancelled because another call of its round ended
	// the request (design v3 S14): kept as far as it got, not a failure of its own.
	STSibling State = "S14"
)

// Charge is what a call may have cost (design v3 S2).
type Charge int

const (
	// ChargeNone: the router did not charge for it.
	ChargeNone Charge = iota
	// ChargeMaybe: it may have been charged; the gateway cannot tell.
	ChargeMaybe
	// ChargeCharged: it was charged.
	ChargeCharged
)

// Call is the record of one router call (design v3 §1, S3): what x_0g_tools
// lists, and what the request's charge follows from.
type Call struct {
	Kind  string // KindModel, or a tool's name
	Round int    // the model round it belongs to (1–6)
	State State
	// Sent: the request was sealed and about to go out (core's notify, design
	// v3 1.1); Answered: it got a status code back.
	Sent, Answered bool
	// Units are a usable tool answer's usage.units (ST5 only).
	Units *int64
	// RequestID, TotalCost and Currency come from the router (Trace, and the
	// answer's X-Request-ID when the trace names none).
	RequestID, TotalCost, Currency string
	// AnswerID is the X-Request-ID header of the call's answer, which an
	// error the call ends the request with carries (design v3 E11, E14, E15);
	// not listed.
	AnswerID string
	// Trace says the answer carried an x_0g_trace; Billed that it had a
	// billing with a total_cost and currency of the known shape; NoBilling
	// that it had none at all, which the router writes only when there was
	// nothing to charge (design v3 L7: cost 0, not unknown).
	Trace, Billed, NoBilling bool
	// SentQuery and Redactions are a web-search answer's (design v3 F17).
	SentQuery  string
	Redactions json.RawMessage
	// Status is the answer's HTTP status: 0 when there was none, 200 for a
	// 2xx that could not be used. It tells a busy tool (429) from its other
	// refusals, for the model's result and the call's metric, and is the
	// access log's upstream_status.
	Status int
}

// Charge is what this call may have cost: fixed by its state, and for a call
// cut short (SM8, SM9, ST9, S14), by whether it was sent. A state not of
// §1.2 / §1.3 is taken as a call cut short: maybe charged once sent.
func (c Call) Charge() Charge {
	switch c.State {
	case SM4, SM5, ST5, ST6, ST7:
		return ChargeCharged
	case SM3a, SM6, SM7, ST4, ST8:
		return ChargeMaybe
	case SM1, SM3, ST2, ST3, ST8a:
		return ChargeNone
	}
	if c.Sent {
		return ChargeMaybe
	}
	return ChargeNone
}

// Listed reports whether x_0g_tools lists the call (design v3 S3, the one
// rule): it was sent and answered. core reports only a call's last attempt, so
// one it replaced (409, 429, an uncharged 5xx) is never here.
func (c Call) Listed() bool { return c.Sent && c.Answered }

// SetTrace fills c's request id, cost and trace flags from a router trace
// (ReadTrace), keeping the request id it has when the trace names none.
func (c *Call) SetTrace(raw json.RawMessage) {
	t := ReadTrace(raw)
	if t.RequestID != "" {
		c.RequestID = t.RequestID
	}
	c.TotalCost, c.Currency = t.TotalCost, t.Currency
	c.Trace, c.Billed = t.Present, t.Billed
	c.NoBilling = t.Present && BillingAbsent(raw)
}

// Trace is what a router trace (x_0g_trace) says of one call, as far as its
// shape can be checked: the gateway cannot verify it (design v3 L6).
type Trace struct {
	RequestID string
	// TotalCost and Currency are both set or both "" (design v3 F16): an amount
	// without its unit would be read wrong.
	TotalCost, Currency string
	// Present: there was a trace; Billed: it had a billing that passed.
	Present, Billed bool
}

// maxTraceID bounds a router request id copied into x_0g_tools.
const maxTraceID = 128

// maxTraceCost bounds a total_cost, in characters (design v3 L6): a longer
// one is of the wrong shape, neither listed nor counted.
const maxTraceCost = 40

// decimalPattern is a non-negative decimal number, as the router writes a cost.
var decimalPattern = regexp.MustCompile(`^[0-9]+(\.[0-9]+)?$`)

// Currencies a total_cost may be in (design v3 F16, X31): 0g (wei), usd
// (micro-USD).
var currencies = map[string]bool{"0g": true, "usd": true}

// ReadTrace reads a router trace. Only what has the right shape is kept: an id
// of printable ASCII up to maxTraceID bytes, a cost that is a decimal-number
// string of at most maxTraceCost characters (design v3 L6) with a currency of
// the known set (F16).
func ReadTrace(raw json.RawMessage) Trace {
	var t map[string]json.RawMessage
	if len(raw) == 0 || json.Unmarshal(raw, &t) != nil || t == nil {
		return Trace{}
	}
	out := Trace{Present: true}
	var id string
	if json.Unmarshal(t["request_id"], &id) == nil {
		out.RequestID = SafeRequestID(id)
	}
	var b struct {
		TotalCost any `json:"total_cost"`
		Currency  any `json:"currency"`
	}
	if json.Unmarshal(t["billing"], &b) == nil {
		cost, _ := b.TotalCost.(string)
		cur, _ := b.Currency.(string)
		if len(cost) <= maxTraceCost && decimalPattern.MatchString(cost) && currencies[cur] {
			out.TotalCost, out.Currency, out.Billed = cost, cur, true
		}
	}
	return out
}

// BillingAbsent reports whether raw is a trace with no billing at all: the
// router writes one only when there was something to charge, so such a call
// cost nothing (design v3 L7), which is not the same as a cost not known.
func BillingAbsent(raw json.RawMessage) bool {
	var t struct {
		Billing json.RawMessage `json:"billing"`
	}
	return len(raw) > 0 && json.Unmarshal(raw, &t) == nil && (len(t.Billing) == 0 || string(t.Billing) == "null")
}

// SafeRequestID is id when it has a router request id's shape (printable
// ASCII, the space included, as the access log takes it; at most maxTraceID
// bytes), else "".
func SafeRequestID(id string) string {
	if len(id) > maxTraceID || strings.IndexFunc(id, func(r rune) bool { return r < 0x20 || r > 0x7e }) >= 0 {
		return ""
	}
	return id
}

// entry is one line of x_0g_tools (design v3 F16, F17).
type entry struct {
	Tool       string          `json:"tool"`
	Round      int             `json:"round,omitempty"`
	Units      *int64          `json:"units,omitempty"`
	RequestID  string          `json:"request_id,omitempty"`
	TotalCost  string          `json:"total_cost,omitempty"`
	Currency   string          `json:"currency,omitempty"`
	SentQuery  *string         `json:"sent_query,omitempty"`
	Redactions json.RawMessage `json:"redactions,omitempty"`
}

// FieldTools is the summary of the router calls a loop made (contract v2
// §5.7): a top-level field of a JSON answer or error, a chunk or event of its
// own on a stream.
const FieldTools = "x_0g_tools"

// Listing is x_0g_tools for calls, in the order given (the order they were
// sent, design v3 S9): every listed call, and nothing else. A web-search line
// always has sent_query and redactions ("" and [] when the answer gave none).
func Listing(calls []Call) []any {
	out := []any{}
	for _, c := range calls {
		if !c.Listed() {
			continue
		}
		e := entry{Tool: c.Kind, Round: c.Round, Units: c.Units, RequestID: c.RequestID}
		if c.TotalCost != "" && c.Currency != "" {
			e.TotalCost, e.Currency = c.TotalCost, c.Currency
		}
		if c.Kind == ToolWebSearch {
			q := c.SentQuery
			e.SentQuery = &q
			e.Redactions = c.Redactions
			if len(e.Redactions) == 0 {
				e.Redactions = json.RawMessage(`[]`)
			}
		}
		out = append(out, e)
	}
	return out
}

// ChargeOf is the request's charge (design v3 S2, L7): charged when a call
// was, else maybe when one may have been.
func ChargeOf(calls []Call) Charge {
	ch := ChargeNone
	for _, c := range calls {
		ch = max(ch, c.Charge())
	}
	return ch
}

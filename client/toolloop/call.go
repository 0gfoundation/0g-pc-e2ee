// Package toolloop runs the server-side tools of a sealed chat or messages
// request inside the gateway (contract v2 §5, design v3): the 0g:web_search,
// 0g:web_fetch and 0g:datetime tools a caller lists, and the files it attaches.
// Each model round and each tool call (but datetime's, answered here) is its
// own sealed, verified request through the router, made by the caller of this
// package (openaiproxy): this package decides what is sent and what the answers
// mean, and keeps the record of every call (design v3 §1).
package toolloop

import (
	"encoding/json"
	"math/big"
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

// The kinds of call, as the metrics and the access log name them: a model round,
// or a tool by the tool profile's name (contract v2 §3.1).
const (
	KindModel     = "model"
	ToolWebSearch = "web-search"
	ToolWebFetch  = "web-fetch"
	ToolFileParse = "file-parse"
	// ToolFileOCR is no tool row: each of its calls is a request to a chat model,
	// which reads one scanned page of a PDF, and has a model round's states.
	ToolFileOCR = "file-ocr"
	// ToolDatetime is no tool row and no Call's kind: the gateway answers it
	// itself. It is a metric label.
	ToolDatetime = "datetime"
)

// State is where one call ended: a row of design v3 §1.2 (a model round) or
// §1.3 (a tool call) or §1.4 (a file-parse call). Whether it was charged, what
// the request's x_0g_trace says of it and what the request does next all follow from it and from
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

// File-parse calls (design v3 §1.4), made before round 1. SF1 and SF2, a PDF's
// text from the cache and a text file, are never a Call; one that ends with the
// request's time, or with the caller, is ST9, as another tool's.
const (
	SF3  State = "SF3"  // the gateway's own slots (for PDFs, or for scanned pages) are full: not sent
	SF4  State = "SF4"  // 429 tool_busy: not charged
	SF5  State = "SF5"  // file-parse refused the file: not charged
	SF6  State = "SF6"  // a 2xx it could use
	SF7  State = "SF7"  // a 2xx it could not use
	SF8  State = "SF8"  // sent, no answer in the call's time, or one its end cut off
	SF8a State = "SF8a" // the call's time ran out before it was sent
	SF9a State = "SF9a" // no provider of file-parse: not sent
	SF9b State = "SF9b" // the router or the tool refused it: not charged
	// SF9c is SF9b with a 5xx that may come after the charge (§1.4 has the two
	// in one row).
	SF9c State = "SF9c"
	SF10 State = "SF10" // sent, no answer, or one that broke off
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

// Call is the record of one router call (design v3 §1, S3): what the request's
// x_0g_trace (Summary) and its charge follow from.
type Call struct {
	Kind  string // KindModel, or a tool's name
	Round int    // the model round it belongs to (1–6); 0 for file-parse and file-ocr
	State State
	// Sent: the request was sealed and about to go out (core's notify, design
	// v3 1.1); Answered: it got a status code back.
	Sent, Answered bool
	// SentBefore: an attempt before this one, for the same scanned page, was
	// sent and refused as busy. It cost nothing, but part of the request is out.
	SentBefore bool
	// RequestID, TotalCost and Currency come from the router (Trace, and the
	// answer's X-Request-ID when the trace names none).
	RequestID, TotalCost, Currency string
	// InputCost and OutputCost are the parts of the TotalCost of a request to a
	// model.
	InputCost, OutputCost string
	// Provider and ProviderIdentity are the provider a model round was sealed
	// to, once a 200 came (SetProvider).
	Provider, ProviderIdentity string
	// AnswerID is the X-Request-ID header of the call's answer, which an
	// error the call ends the request with carries (design v3 E11, E14, E15);
	// not in the x_0g_trace.
	AnswerID string
	// Trace says the answer carried an x_0g_trace; Billed that it had a
	// billing with a total_cost and currency of the known shape; NoBilling
	// that it had none at all: Free says what that means for each kind.
	Trace, Billed, NoBilling bool
	// Status is the answer's HTTP status: 0 when there was none, 200 for a
	// 2xx that could not be used. It tells a busy tool (429) from its other
	// refusals, for the model's result and the call's metric, and is the
	// access log's upstream_status.
	Status int
	// PageUnread: a web fetch answered (ST5) that its page could not be read
	// (fetch_error).
	PageUnread bool
	// InputRefused: the tool refused what it was asked (400
	// invalid_tool_input), and would again; another 400 is not about that.
	InputRefused bool
	// Code is the error.code of an SF5: which refusal of the file it was.
	Code string
}

// Charge is what this call may have cost: fixed by its state, and for a call
// cut short (SM8, SM9, ST9, S14), by whether it was sent. A state not of
// §1.2 to §1.4 is taken as a call cut short: maybe charged once sent.
func (c Call) Charge() Charge {
	switch c.State {
	case SM4, SM5, ST5, ST6, ST7, SF6, SF7:
		return ChargeCharged
	case SM3a, SM6, SM7, ST4, ST8, SF8, SF9c, SF10:
		return ChargeMaybe
	case SM1, SM3, ST2, ST3, ST8a, SF3, SF4, SF5, SF8a, SF9a, SF9b:
		return ChargeNone
	}
	if c.Sent {
		return ChargeMaybe
	}
	return ChargeNone
}

// Free reports whether the call cost nothing: it was not charged, or is a tool
// call whose trace has no billing, which the router leaves out when there was
// nothing to charge (design v3 L7). On a request to a model the router leaves it out
// when it could not work the price out, so there the cost is not known.
func (c Call) Free() bool {
	return c.Charge() == ChargeNone || !c.toModel() && c.NoBilling
}

// toModel reports whether the call was a request to a model, which the router
// charges by its tokens.
func (c Call) toModel() bool { return c.Kind == KindModel || c.Kind == ToolFileOCR }

// Listed reports whether the router answered the call (design v3 S3, the one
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
	c.InputCost, c.OutputCost = t.InputCost, t.OutputCost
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
	// InputCost and OutputCost are as written when TotalCost is set and each
	// has its shape, else "".
	InputCost, OutputCost string
	// Present: there was a trace; Billed: it had a billing that passed.
	Present, Billed bool
}

// SetProvider records the provider the gateway sealed the call to and pinned it
// to: its address, and its identity, nil when the router named none to pin. The
// address is never the one trace, the router's, says: nothing authenticates
// that. An identity the router did not name before is taken from trace (it names
// its default, "0g", only there), if trace is about the same address.
func (c *Call) SetProvider(address string, identity *string, trace json.RawMessage) {
	c.Provider = address
	if identity != nil {
		c.ProviderIdentity = *identity
		return
	}
	var t struct {
		Provider         string `json:"provider"`
		ProviderIdentity string `json:"provider_identity"`
	}
	if json.Unmarshal(trace, &t) == nil && address != "" && strings.EqualFold(t.Provider, address) {
		c.ProviderIdentity = SafeRequestID(t.ProviderIdentity)
	}
}

// maxTraceID bounds a router request id, or a provider's identity, passed on.
const maxTraceID = 128

// maxTraceCost bounds a total_cost, in characters (design v3 L6): a longer
// one is of the wrong shape, and not counted.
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
	_ = json.Unmarshal(t["request_id"], &id)
	out.RequestID = SafeRequestID(id)
	var b struct {
		InputCost  any `json:"input_cost"`
		OutputCost any `json:"output_cost"`
		TotalCost  any `json:"total_cost"`
		Currency   any `json:"currency"`
	}
	if json.Unmarshal(t["billing"], &b) == nil {
		amount := func(v any) string {
			if s, _ := v.(string); len(s) <= maxTraceCost && decimalPattern.MatchString(s) {
				return s
			}
			return ""
		}
		cost := amount(b.TotalCost)
		cur, _ := b.Currency.(string)
		if cost != "" && currencies[cur] {
			out.TotalCost, out.Currency, out.Billed = cost, cur, true
			out.InputCost, out.OutputCost = amount(b.InputCost), amount(b.OutputCost)
		}
	}
	return out
}

// BillingAbsent reports whether raw is a trace with no billing at all, which is
// not the same as one it cannot read (Call.Free).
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

// FieldTrace is the router's account of a request in its answer: on a loop's
// answer or error, the gateway's sum over the loop's calls (Summary), in the
// router's format, without its total_cost_usd_micro and memory_cost.
const FieldTrace = "x_0g_trace"

// fieldTools is a member an answer of the loop never carries: a provider's own
// would read as the gateway's account of the calls (design v3 F15a).
const fieldTools = "x_0g_tools"

// summary is a loop request's x_0g_trace.
type summary struct {
	RequestID string `json:"request_id,omitempty"`
	// RequestIDs are the request ids of the calls the router answered, in
	// order. What it charged for one is listed under its id; one that cost
	// nothing is here too.
	RequestIDs       []string        `json:"request_ids,omitempty"`
	Provider         string          `json:"provider,omitempty"`
	ProviderIdentity string          `json:"provider_identity,omitempty"`
	Billing          *summaryBilling `json:"billing,omitempty"`
	// BillingUnknown: something was, or may have been, charged, but no total
	// can be given: a cost is not known, or the calls were charged in two
	// currencies. A trace with neither says nothing was charged.
	BillingUnknown bool `json:"billing_unknown,omitempty"`
}

// summaryBilling is what a request's calls cost together, in the smallest
// unit of Currency. As in the router's trace, the tools' fees are part of
// InputCost and TotalCost (a scanned page read is no tool's fee, but tokens in
// and out), and WebSearchCost, WebFetchCost and FileParseCost say
// how much of them each is.
type summaryBilling struct {
	InputCost     string `json:"input_cost"`
	OutputCost    string `json:"output_cost"`
	TotalCost     string `json:"total_cost"`
	WebSearchCost string `json:"web_search_cost,omitempty"`
	WebFetchCost  string `json:"web_fetch_cost,omitempty"`
	FileParseCost string `json:"file_parse_cost,omitempty"`
	Currency      string `json:"currency"`
}

// Summary is x_0g_trace for a request that made calls: the last answered model
// round's request id, those of all answered calls, the provider the model
// rounds were sealed to (one: later rounds are pinned to round 1's), and what
// the calls cost together, when that is known (billingOf). When none was
// answered it says only that the cost is not known, and is nil when none can
// have been charged. The ids, the provider's identity and the costs are the
// router's own report, which the gateway cannot verify.
func Summary(calls []Call) any {
	var s summary
	answered := false
	for _, c := range calls {
		if !c.Listed() {
			continue
		}
		answered = true
		if c.RequestID != "" {
			s.RequestIDs = append(s.RequestIDs, c.RequestID)
		}
		if c.Kind != KindModel {
			continue
		}
		s.RequestID = c.RequestID
		if s.Provider == "" {
			s.Provider, s.ProviderIdentity = c.Provider, c.ProviderIdentity
		}
	}
	if !answered && ChargeOf(calls) == ChargeNone {
		return nil
	}
	s.Billing, s.BillingUnknown = billingOf(calls)
	return s
}

// billingOf sums what calls cost, all or nothing: nil when none was charged,
// and nil and unknown when a call's cost is not known (one sent and never
// answered included) or two were charged in different currencies. A partial sum
// would read as the whole price.
func billingOf(calls []Call) (b *summaryBilling, unknown bool) {
	var in, out, total, search, fetch, parse big.Int
	currency := ""
	for _, c := range calls {
		if !c.Billed {
			if c.Free() {
				continue
			}
			return nil, true
		}
		if currency != "" && c.Currency != currency {
			return nil, true
		}
		currency = c.Currency
		if c.toModel() {
			if !addCost(&in, c.InputCost) || !addCost(&out, c.OutputCost) || !addCost(&total, c.TotalCost) {
				return nil, true
			}
			continue
		}
		if !addCost(&in, c.TotalCost) || !addCost(&total, c.TotalCost) {
			return nil, true
		}
		switch c.Kind {
		case ToolWebSearch:
			addCost(&search, c.TotalCost)
		case ToolWebFetch:
			addCost(&fetch, c.TotalCost)
		case ToolFileParse:
			addCost(&parse, c.TotalCost)
		}
	}
	if currency == "" {
		return nil, false
	}
	b = &summaryBilling{InputCost: in.String(), OutputCost: out.String(),
		TotalCost: total.String(), Currency: currency}
	if search.Sign() > 0 {
		b.WebSearchCost = search.String()
	}
	if fetch.Sign() > 0 {
		b.WebFetchCost = fetch.String()
	}
	if parse.Sign() > 0 {
		b.FileParseCost = parse.String()
	}
	return b, false
}

// addCost adds cost to sum, and reports whether it is a whole number, as the
// router writes every amount: wei does not fit an int64.
func addCost(sum *big.Int, cost string) bool {
	if cost == "" || strings.Trim(cost, "0123456789") != "" {
		return false
	}
	n, _ := new(big.Int).SetString(cost, 10)
	sum.Add(sum, n)
	return true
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

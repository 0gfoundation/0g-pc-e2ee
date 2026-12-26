package core

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// The context fallback (WithContextFallback, off by default): a request one
// candidate refused as longer than its context window is re-sealed to a
// candidate of the same model whose window is larger.
//
// The router keeps a conversation on one provider, and it cannot see how long a
// sealed request is, so a conversation that outgrew a provider with a smaller
// window was sent there, and refused, on every turn.
//
// Only that refusal moves on, never another 4xx. As an HTTP status it is the
// reason the router writes into the error (ReadRefusal): an upstream's error
// status is not sealed or signed, and neither the broker nor the router charges
// for it. In a stream that already answered 200 it is a sealed error frame the
// router cannot read, so the engine's own message is matched, and only while
// nothing has been delivered.
//
// The router is not trusted and could invent a refusal. All it gains is that
// the request is sealed to another candidate of its own preview, verified as
// any other: what a 503 already gets it.

// RefusalContextLength is the refusal reason of a request longer than the
// model's context window.
const RefusalContextLength = "context_length"

// maxRefusalTokens bounds a token count read from a refusal: a larger value is
// not a real request's size.
const maxRefusalTokens = 100_000_000

// contextSizeTimeout bounds the lookup of the candidates' context windows. The
// caller already holds an answer, the refusal, and gets it if this fails.
const contextSizeTimeout = 5 * time.Second

// maxHeldFrames bounds the frames a stream holds back while it may still turn
// out to be a refusal.
const maxHeldFrames = 16

// Refusal is what the router says of a provider's 400 or 422 in
// error.metadata: why the model cannot take the request and, for length, the
// tokens it needed and the window it met (0 when not stated).
type Refusal struct {
	Reason           string
	Requested, Limit int64
}

// ReadRefusal reads the router's refusal from an error body; the zero Refusal
// when there is none.
func ReadRefusal(body []byte) Refusal {
	// Maps all the way down, for the exact keys: a struct field would also match
	// an upstream's "Metadata" or "Error", which the router passes on untouched.
	// Values are left undecoded, as an upstream's own may be anything.
	var top, e, metadata map[string]json.RawMessage
	if json.Unmarshal(body, &top) != nil || json.Unmarshal(top["error"], &e) != nil ||
		json.Unmarshal(e["metadata"], &metadata) != nil {
		return Refusal{}
	}
	var r Refusal
	_ = json.Unmarshal(metadata["refusal_reason"], &r.Reason)
	if r.Reason == RefusalContextLength {
		r.Requested = refusalTokens(metadata["requested_tokens"])
		r.Limit = refusalTokens(metadata["context_limit"])
	}
	return r
}

// refusalTokens reads a token count — a decimal string by the router's
// contract, a JSON number tolerated: 0 unless it is a whole number in
// 1..maxRefusalTokens.
func refusalTokens(raw json.RawMessage) int64 {
	var v any
	_ = json.Unmarshal(raw, &v)
	var n int64
	switch t := v.(type) {
	case string:
		n, _ = strconv.ParseInt(strings.TrimSpace(t), 10, 64)
	case float64:
		if t != float64(int64(t)) {
			return 0
		}
		n = int64(t)
	}
	if n < 1 || n > maxRefusalTokens {
		return 0
	}
	return n
}

// engineTooLong are the sglang messages for a request that does not fit, as the
// router matches them on an HTTP error (0g-router pkg/inference/refusal.go),
// with the capture group of each count (0 = absent); completion is max_tokens.
// Anchored at the start: an error can quote the caller's own content.
var engineTooLong = []struct {
	re                           *regexp.Regexp
	requested, limit, completion int
}{
	{regexp.MustCompile(`^The input \((\d+) tokens\) is longer than the model's context length \((\d+) tokens\)`), 1, 2, 0},
	{regexp.MustCompile(`^Requested token count exceeds the model's maximum context length of (\d+) tokens\. You requested a total of (\d+) tokens(?:: \d+ tokens from the input messages and (\d+) tokens for the completion)?`), 2, 1, 3},
}

// frameRefusal reads an opened stream frame as a length refusal; the zero
// Refusal when it is anything else.
func frameRefusal(frame wire.Response) Refusal {
	var e struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(frame["error"], &e) != nil {
		return Refusal{}
	}
	for _, p := range engineTooLong {
		if m := p.re.FindStringSubmatch(e.Message); m != nil {
			r := Refusal{
				Reason:    RefusalContextLength,
				Requested: refusalTokens(json.RawMessage(m[p.requested])),
				Limit:     refusalTokens(json.RawMessage(m[p.limit])),
			}
			// max_tokens alone does not fit: not a length refusal, as the router
			// has it. A count past int64 parses as its maximum, one not stated as 0.
			if p.completion > 0 {
				if n, _ := strconv.ParseInt(m[p.completion], 10, 64); n >= r.Limit {
					return Refusal{}
				}
			}
			return r
		}
	}
	return Refusal{}
}

// opensTurn reports whether a frame says nothing of the answer yet: sglang puts
// an Anthropic message_start before the error of a request it refused.
func opensTurn(frame wire.Response) bool {
	var t string
	_ = json.Unmarshal(frame["type"], &t)
	return t == "message_start" || t == "ping"
}

// ContextSizer is an optional extension of Candidates: a list that can say how
// large its candidates' context windows are. The context fallback needs it.
type ContextSizer interface {
	// ContextLengths returns one window per candidate, in tokens: 0 for one that
	// is not known or that serves another model than candidate i.
	ContextLengths(ctx context.Context, i int) ([]int64, error)
}

// WithContextFallback turns the context fallback on: a request a candidate
// refuses as too long goes to the next one with a larger context window, if the
// preview offered one. Not on a tool row.
func WithContextFallback() Option {
	return func(c *Client) { c.contextFallback = true }
}

// widerFunc is asked when an attempt was refused as too long: true when a
// candidate that can hold the request follows, and the walk is then limited to
// those.
type widerFunc func(Refusal) bool

// wider is candidate i's widerFunc, nil when no other candidate could be tried.
func (c *Client) wider(ctx context.Context, walk *candidateWalk, cands Candidates, i int) widerFunc {
	sizer, ok := cands.(ContextSizer)
	if !c.contextFallback || c.ep.Tool != "" || !ok || i+1 >= cands.Len() {
		return nil
	}
	return func(r Refusal) bool {
		if r.Reason != RefusalContextLength || r.Limit == 0 {
			return false
		}
		// Runs inside the attempt, whose time the walk is charged for.
		sctx, cancel := context.WithTimeout(ctx, contextSizeTimeout)
		defer cancel()
		sizes, err := sizer.ContextLengths(sctx, i)
		if err != nil {
			if c.debug != nil {
				c.debug.Warn("context fallback: the candidates' context windows could not be read", "err", err)
			}
			return false
		}
		// The refusal's own limit, not the catalog's, is what this provider
		// holds; the catalog is only asked about the others.
		larger := make([]bool, cands.Len())
		found := false
		for j := i + 1; j < len(larger) && j < len(sizes); j++ {
			larger[j] = sizes[j] > r.Limit && sizes[j] >= r.Requested
			found = found || larger[j]
		}
		if found {
			walk.larger, walk.refusedBy = larger, i
		}
		return found
	}
}

// refusedStatus reports whether an HTTP error is a length refusal that a later
// candidate can hold.
func (w widerFunc) refusedStatus(status int, body []byte) bool {
	return w != nil && (status == http.StatusBadRequest || status == http.StatusUnprocessableEntity) && w(ReadRefusal(body))
}

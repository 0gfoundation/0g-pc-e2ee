package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"

	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/metrics"
	"github.com/0gfoundation/0g-pc-e2ee/client/openaiproxy"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// The auto retry (-auto-retry, off by default): an "0g/auto" request the
// chosen model refused because it is too long for it, or because it carries a
// parameter that model does not take, is sent once more to another model.
//
// The router recognises the refusal and says so in the error it relays
// (error.metadata.refusal_reason, with requested_tokens when the refusal is
// about length); this gateway only reads that field. On such a refusal, before
// anything of it has been written to the caller, the gateway asks the route
// preview again — same task and request, no new classification, no precheck —
// excluding the model that refused and, for length when the refusal gives a
// valid token count, any model whose context is under it. If that names a
// different model the request may be sent to, the request goes to it, through
// the same dispatch as the first: sealed when this gateway seals that model,
// in the clear otherwise.
//
// One retry at most, whatever the reasons. When there is nothing to retry with,
// or the retry fails too, the caller gets the first refusal as it was: its
// status, its headers, its body.
//
// The encryption markers are the exception, on success and on failure alike:
// if either attempt went out in the clear the response, and the access log with
// it, says plaintext (openaiproxy.HeaderE2EE). What they answer is whether the
// conversation was exposed, not which attempt is being answered with.
//
// Not retried: a request whose caller pinned a provider or turned fallbacks
// off (header or body; an account's or API key's own setting is not visible
// here, only to the router), one whose caller has gone, a response the
// caller has already received something of (a 1xx, a stream that fails after
// its 200), and a refusal the gateway does not hold or cannot read (over
// maxRefusalBody, compressed other than gzip). Everything but a 400 or 422
// from the first attempt passes straight through, unbuffered.
//
// The router is not trusted, and here it could invent a refusal to have a
// request sent to a second model. That gives it nothing it lacks: it chose the
// first model too. The encryption rule is checked again for the second model
// (retryMayUse) before anything is sent.

const (
	retryReasonContextLength        = "context_length"
	retryReasonUnsupportedParameter = "unsupported_parameter"

	// maxRefusalBody is how much of a refusal is held back to read its reason.
	// The router's error bodies are a few hundred bytes; one larger than this
	// is passed on as it comes, and not retried.
	maxRefusalBody = 64 << 10
	// maxRetryContextTokens bounds requested_tokens: a larger value is not a
	// real request's size, and is not passed on.
	maxRetryContextTokens = 100_000_000
)

// retryAllowed reports whether the caller left room for another model: no
// pinned provider, and fallbacks not turned off by header or body.
func retryAllowed(r *http.Request, req wire.Request) bool {
	if pinsProvider(r.Header, req) {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("X-0G-Provider-Allow-Fallbacks")), "false") {
		return false
	}
	var p struct {
		AllowFallbacks *bool `json:"allow_fallbacks"`
	}
	_ = json.Unmarshal(req["provider"], &p)
	return p.AllowFallbacks == nil || *p.AllowFallbacks
}

// retryMayUse is the ONE place that decides, as far as encryption goes,
// whether a retry may be sent as model.
//
// Under encrypted_transit=required — the caller's own header, or either
// preview's merged value — only a model this gateway seals, as for the first
// choice (resolve). A router value this build does not know reads as required
// here; resolve does not do that.
//
// Otherwise any model, sealed or not, in the router's order: a request that
// went out sealed may be retried in the clear (Kai, 2026-12-17). That is new —
// without the retry, a sealed request is never re-sent in the clear unless the
// caller's own X-0G-Encrypted-Transit says preferred. Taking it back means
// passing in whether the first model was sealed and returning a.seals(model)
// when it was.
func (a *autoRouter) retryMayUse(r *http.Request, model string, routerTransits ...string) bool {
	required := transitRequired(r, "")
	for _, t := range routerTransits {
		switch strings.ToLower(strings.TrimSpace(t)) {
		case "", core.TransitOff, core.TransitPreferred:
		default:
			// required, or a value this build predates, read as required like
			// everywhere the router's value enters (route.normalizeTransit).
			required = true
		}
	}
	if required {
		return a.seals(model)
	}
	return true
}

// sendFunc dispatches r as a request naming model with body, writing the
// answer to w. Before the request is served it hands decided the seal decision
// to count for it; the retry counts one of them once it knows whose answer the
// caller gets.
type sendFunc func(w http.ResponseWriter, r *http.Request, model string, body []byte, decided func(sealDecision))

// sealDecision is one attempt's seal decision: how to count it, and whether it
// is a passthrough. The zero value is an attempt not dispatched.
type sealDecision struct {
	count       func()
	passthrough bool
}

// serveWithRetry serves an auto request whose model resolve chose, with the
// retry described above.
//
// What is counted for the request — the seal decision and the completion of
// the attempt whose answer the caller gets — is counted on the way out, by a
// defer, so that a handler that ends in a panic (a reverse proxy aborting a
// stream the caller left) still counts it. The seal decision is counted as
// soon as that attempt's answer starts going to the caller, as it is counted
// before serving when there is no retry.
//
// The caller's body (choice.orig) is what a retry is made from, so it is held
// until the first attempt's answer starts going out or the second attempt's
// body is made from it: about one body more per request than without the retry,
// which frees it once the model is settled
// (autoretry_peak_test.go).
func (a *autoRouter) serveWithRetry(w *autoOutcome, r *http.Request, choice *autoChoice, send sendFunc) {
	// The inbound request holds the same bytes; every attempt is given its own.
	r.Body = http.NoBody
	// The attempt whose answer the caller gets, or is getting, so far: its
	// completion, and its seal decision (other is the other attempt's).
	var decision, other sealDecision
	var held *openaiproxy.HeldCompletion
	// Which attempts went out in the clear, for the markers and the decision.
	r1, clear1 := openaiproxy.TrackCleartext(r)
	r2, clear2 := openaiproxy.TrackCleartext(r)
	counted := false
	// One decision a request. If only the other attempt was a passthrough, that
	// one's: the metric is how an operator sees conversations go to models the
	// gateway does not seal, so it must not say sealed for one that did. (A
	// downgrade on the sealed path is not a passthrough: that has its own
	// counter, encrypted_transit_decisions_total.)
	countDecision := func() {
		if counted {
			return
		}
		d := decision
		if other.passthrough && !d.passthrough {
			d = other
		}
		if d.count != nil {
			counted = true
			d.count()
		}
	}
	defer func() {
		countDecision()
		held.Count()
	}()

	// The headers every attempt starts from: what the auto layer and the
	// handlers around it set. An attempt's own (the E2EE marker, the provider,
	// the router's request id, the response key) must not carry over.
	base := w.Header().Clone()
	// And the access-log record each attempt starts from, for the same reason:
	// what the first attempt notes (its error code, provider, attempts) must
	// not stand on the line of the second's answer.
	resetLog := openaiproxy.SaveRequestLog(r.Context())

	first := &refusalCatcher{ResponseWriter: w, catch: isRefusalStatus, keep: true, onCommit: func() {
		choice.orig = nil // no retry from here on
		countDecision()
	}}
	r1, held1 := openaiproxy.HoldCompletion(r1)
	r1, routerError := openaiproxy.TrackUpstreamError(r1)
	var decision1, decision2 sealDecision
	held = held1
	// The rewritten body is handed to the first attempt and not kept: held for
	// a retry, it would stay in memory for the whole of every auto request,
	// where without the retry it is freed once the attempt has read it.
	body1 := choice.body
	choice.body = nil
	sendFirst(first, func() { send(first, r1, choice.model, body1, func(d sealDecision) { decision, decision1 = d, d }) })
	if !first.held {
		return
	}
	// What the router itself answered. On the sealed path that is not the held
	// body, an envelope that can pass a provider's words off as the router's.
	var reason string
	var tokens int64
	if raw, sealed := routerError.Body(); !sealed {
		reason, tokens = refusalOf(first.header, first.body.Bytes())
	} else if len(raw) <= maxRefusalBody {
		reason, tokens = refusalOf(nil, []byte(raw))
	}
	if reason == "" {
		first.release()
		return
	}

	// What is known of the second attempt, for the log line: the model it was
	// sent to, and the status and router request id it failed with, once there
	// are any.
	var failure retryFailure
	sentTo := ""
	giveUp := func(result, why string) {
		// Whatever went wrong after the caller left says nothing about the retry.
		if r.Context().Err() != nil {
			result, why = "caller_gone", "caller gone"
		}
		decision, other, held = decision1, decision2, held1
		markCleartext(first.header, clear1, clear2)
		first.release()
		a.noteRetry(r, reason, result, why, choice.model, sentTo, failure)
	}
	if r.Context().Err() != nil {
		giveUp("caller_gone", "caller gone")
		return
	}
	next, nextTransit, why := a.retryModel(r, choice, reason, tokens)
	if why != "" {
		giveUp("no_alternative", why)
		return
	}
	if !a.retryMayUse(r, next, choice.transit, nextTransit) {
		a.logger.Warn("auto retry chose a model that is not sealed under encrypted_transit=required", "model", openaiproxy.LogSafeModel(next))
		giveUp("no_alternative", "not sealable under required")
		return
	}
	body, err := setModel(choice.orig, next)
	if err != nil {
		giveUp("no_alternative", "body not rewritable")
		return
	}
	choice.orig = nil // one retry at most

	// Second attempt. Its answer goes to the caller unless it fails, in which
	// case the caller gets the first refusal and the access log describes the
	// first attempt.
	restoreFirstLog := openaiproxy.SaveRequestLog(r.Context())
	resetLog()
	setHeader(w.Header(), base)
	w.Header().Set(openaiproxy.HeaderAutoModel, next)
	succeeded := false
	success := func() {
		if succeeded {
			return
		}
		succeeded = true
		markCleartext(w.Header(), clear2, clear1)
		countDecision()
		w.model = next
		a.noteRetry(r, reason, "success", "", choice.model, next, retryFailure{})
	}
	// Nothing of this attempt reaches the caller until it is known to have
	// worked: the first refusal is still held, and a 1xx from the second must
	// not commit to it (the caller would then get a failure in its place).
	second := &refusalCatcher{ResponseWriter: w, catch: isFailureStatus, swallowInfo: true, onCommit: success,
		infoKeys: append(slices.Collect(maps.Keys(base)), openaiproxy.HeaderAutoModel, openaiproxy.HeaderE2EE,
			openaiproxy.HeaderEncryptedTransitStatus, openaiproxy.HeaderEncryptedTransitReason)}
	r2, held2 := openaiproxy.HoldCompletion(r2)
	decision, other, held = sealDecision{}, decision1, held2
	sentTo = next
	fail := func() {
		_, routerID := openaiproxy.RequestLogIDs(r.Context())
		failure = retryFailure{second.status, routerID}
		restoreFirstLog()
		giveUp("failed", "second attempt failed")
	}
	if a.sendSecond(r, second, fail, func() {
		send(second, r2, next, body, func(d sealDecision) { decision, decision2 = d, d })
	}) || second.held {
		fail()
		return
	}
	// Committed already, or answered nothing at all (an empty 200).
	success()
}

// markCleartext makes h, the headers of the attempt being answered with, say
// plaintext if either attempt went out in the clear, with the reason the
// answered one was downgraded or, failing that, the other: like the marker it
// is about the request, and may not be about the model in X-0G-Auto-Model.
func markCleartext(h http.Header, answered, other *openaiproxy.CleartextSent) {
	if !answered.Sent() && !other.Sent() {
		return
	}
	setPlaintext(h)
	for _, c := range []*openaiproxy.CleartextSent{answered, other} {
		if c.Reason() != "" {
			h.Set(openaiproxy.HeaderEncryptedTransitReason, c.Reason())
			return
		}
	}
}

// sendFirst runs the first attempt's send. A panic from it while its 400 or
// 422 is held — a reverse proxy aborting when the router's connection breaks
// mid-body — first lets out what was held, and flushes it only if the handler
// had flushed, so the caller gets what it would without the retry: the
// written-out part when the handler had flushed it, otherwise nothing (the
// response buffer is dropped with the connection). Either way the status is
// recorded as the handler wrote it.
func sendFirst(first *refusalCatcher, send func()) {
	defer func() {
		if p := recover(); p != nil {
			if first.held {
				flushed := first.flushedHeld
				first.release()
				if f, ok := first.ResponseWriter.(http.Flusher); ok && flushed {
					f.Flush()
				}
			}
			panic(p)
		}
	}()
	send()
}

// sendSecond runs the second attempt's send. A panic from it — a reverse proxy
// aborting when the router's connection breaks mid-body — is recovered while
// nothing of that attempt has reached the caller and the caller is still there:
// the first refusal is still held and is what the caller gets (aborted=true).
// Once the second answer has started going out, or the caller has gone, the
// panic goes on as it would without the retry; in the second case fail gives
// back the first refusal first, for the status that is recorded. Any other
// panic than the abort is a bug and is logged as one, with its stack.
func (a *autoRouter) sendSecond(r *http.Request, second *refusalCatcher, fail, send func()) (aborted bool) {
	defer func() {
		if p := recover(); p != nil {
			if second.committed {
				panic(p)
			}
			if r.Context().Err() != nil {
				fail()
				panic(p)
			}
			if err, ok := p.(error); ok && errors.Is(err, http.ErrAbortHandler) {
				a.logger.Info("auto retry: second attempt aborted before answering")
			} else {
				a.logger.Error("auto retry: second attempt panicked before answering",
					"panic", fmt.Sprint(p), "stack", string(debug.Stack()))
			}
			aborted = true
		}
	}()
	send()
	return false
}

// retryModel asks the route preview for the model to retry with. why says, when
// there is none, which way: the preview failed or refused, named no model, or
// named the one that refused (a router that ignores the retry fields).
//
// The request is parsed again from the body here rather than kept from resolve:
// a parsed copy kept for every auto request would cost a body's worth of memory
// for each one in flight, for the few that are retried.
func (a *autoRouter) retryModel(r *http.Request, choice *autoChoice, reason string, tokens int64) (model, transit, why string) {
	var req wire.Request
	if err := json.Unmarshal(choice.orig, &req); err != nil {
		return "", "", "body not JSON"
	}
	auto := maps.Clone(choice.auto)
	auto["exclude_models"] = []string{choice.model}
	auto["retry_reason"] = reason
	if tokens > 0 {
		auto["min_context_tokens"] = tokens
	}
	sel, status, rbody, _, err := a.preview(r, openaiproxy.Credential(r), choice.ep, choice.requested, auto, req)
	switch {
	case err != nil:
		return "", "", "preview failed"
	case status != http.StatusOK:
		// Told apart in the log: "no eligible model" is the ordinary end, any
		// other a preview that is not working.
		why = fmt.Sprintf("preview refused: %d", status)
		if code := openaiproxy.LogSafeCode(routerErrorCode(rbody)); code != "" {
			why += " " + code
		}
		return "", "", why
	}
	next := strings.TrimSpace(sel.Auto.Model)
	switch {
	case next == "":
		return "", "", "no model"
	case strings.EqualFold(next, strings.TrimSpace(choice.model)):
		return "", "", "same model"
	}
	return next, sel.EncryptedTransit, ""
}

// noteRetry counts and logs one retry; reason and result are from closed sets,
// why (for the log only) says why a retry did not happen, to the model the
// request was sent to again ("" when it was not, or the name is not fit to log:
// result tells them apart), and failed how that attempt
// failed. request_id is the request's access-log line's: after a failed retry
// that line is the first attempt's, and this one is all there is of the second.
func (a *autoRouter) noteRetry(r *http.Request, reason, result, why, from, to string, failed retryFailure) {
	metrics.AutoRetry(reason, result)
	openaiproxy.NoteAutoRetry(r.Context(), reason+":"+result)
	id, _ := openaiproxy.RequestLogIDs(r.Context())
	a.logger.Info("auto retry", "request_id", id, "reason", reason, "result", result, "why", why,
		"from_model", openaiproxy.LogSafeModel(from), "to_model", openaiproxy.LogSafeModel(to), "to_status", failed.status, "to_router_request_id", failed.routerRequestID)
}

// retryFailure is how a second attempt failed: its status (0 when it had none)
// and the router's request id ("" when not known).
type retryFailure struct {
	status          int
	routerRequestID string
}

func isRefusalStatus(code int) bool {
	return code == http.StatusBadRequest || code == http.StatusUnprocessableEntity
}

func isFailureStatus(code int) bool { return code >= 400 }

// refusalOf reads a held refusal's reason, and for a length refusal the token
// count the request needed. "" when the body is not one the retry acts on.
func refusalOf(h http.Header, body []byte) (reason string, tokens int64) {
	if strings.EqualFold(strings.TrimSpace(h.Get("Content-Encoding")), "gzip") {
		zr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return "", 0
		}
		body, err = io.ReadAll(io.LimitReader(zr, maxRefusalBody+1))
		if err != nil || len(body) > maxRefusalBody {
			return "", 0
		}
	}
	// Maps all the way down, for the exact keys: a struct field would also match
	// an upstream's "Metadata" or "Error", which the router passes on untouched.
	// Values are left undecoded, as an upstream's own may be anything.
	var top, e, metadata map[string]json.RawMessage
	if json.Unmarshal(body, &top) != nil || json.Unmarshal(top["error"], &e) != nil ||
		json.Unmarshal(e["metadata"], &metadata) != nil {
		return "", 0
	}
	_ = json.Unmarshal(metadata["refusal_reason"], &reason)
	switch reason {
	case retryReasonContextLength:
		var requested any
		_ = json.Unmarshal(metadata["requested_tokens"], &requested)
		return reason, positiveTokens(requested)
	case retryReasonUnsupportedParameter:
		return reason, 0
	}
	return "", 0
}

// positiveTokens reads requested_tokens — a decimal string by the router's
// contract, a JSON number tolerated — as a hint: 0 unless it is a whole number
// in 1..maxRetryContextTokens.
func positiveTokens(v any) int64 {
	var n int64
	switch t := v.(type) {
	case string:
		p, err := strconv.ParseInt(strings.TrimSpace(t), 10, 64)
		if err != nil {
			return 0
		}
		n = p
	case float64:
		if t != float64(int64(t)) {
			return 0
		}
		n = int64(t)
	default:
		return 0
	}
	if n < 1 || n > maxRetryContextTokens {
		return 0
	}
	return n
}

// setHeader makes h a copy of to.
func setHeader(h, to http.Header) {
	clear(h)
	maps.Copy(h, to.Clone())
}

// refusalCatcher holds back an attempt's response when its status is one
// catch selects, until the retry decides whether the caller sees it. Every
// other response — and every 1xx, after which nothing is held — passes straight
// through. A held body is kept (keep, up to maxRefusalBody; past it the
// response is released and passes through) or discarded.
type refusalCatcher struct {
	http.ResponseWriter
	catch func(code int) bool
	keep  bool
	// swallowInfo drops 1xx instead of passing them on, and keeps catching.
	// A reverse proxy clears the response headers after each 1xx it writes;
	// the gateway's own (infoKeys: the auto layer's and the transit markers),
	// as they were at the first one dropped, are put back under the final
	// status if missing. The 1xx's own headers are not.
	swallowInfo bool
	infoKeys    []string
	info        http.Header
	// onCommit runs once, when a final status first goes to the caller.
	onCommit  func()
	committed bool

	decided bool // the final status was seen
	held    bool
	// flushedHeld: the handler flushed while the response was held.
	flushedHeld bool
	status      int
	header      http.Header // the headers as they were at the held status
	body        bytes.Buffer
}

func (c *refusalCatcher) WriteHeader(code int) {
	switch {
	case c.decided:
		if !c.held {
			c.ResponseWriter.WriteHeader(code)
		}
		return
	case code < 200 && c.swallowInfo:
		if c.info == nil {
			c.info = http.Header{}
			for _, k := range c.infoKeys {
				if v := c.Header().Values(k); len(v) > 0 {
					c.info[http.CanonicalHeaderKey(k)] = slices.Clone(v)
				}
			}
		}
		return
	case code < 200:
		// Something has reached the caller; nothing is held from here on.
		c.catch = nil
		c.ResponseWriter.WriteHeader(code)
		return
	}
	c.decided = true
	for k, v := range c.info {
		if _, ok := c.Header()[k]; !ok {
			c.Header()[k] = v
		}
	}
	if c.catch != nil && c.catch(code) && (!c.keep || readableEncoding(c.Header())) {
		c.held, c.status, c.header = true, code, c.Header().Clone()
		return
	}
	c.commit()
	c.ResponseWriter.WriteHeader(code)
}

// commit runs onCommit, once.
func (c *refusalCatcher) commit() {
	if c.committed {
		return
	}
	c.committed = true
	if c.onCommit != nil {
		c.onCommit()
	}
}

func (c *refusalCatcher) Write(b []byte) (int, error) {
	if !c.decided {
		c.WriteHeader(http.StatusOK)
	}
	if !c.held {
		return c.ResponseWriter.Write(b)
	}
	if !c.keep {
		return len(b), nil
	}
	if c.body.Len()+len(b) > maxRefusalBody {
		c.release()
		return c.ResponseWriter.Write(b)
	}
	return c.body.Write(b)
}

func (c *refusalCatcher) Flush() {
	if !c.decided {
		c.WriteHeader(http.StatusOK)
	}
	if c.held {
		c.flushedHeld = true
		return
	}
	if f, ok := c.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (c *refusalCatcher) Unwrap() http.ResponseWriter { return c.ResponseWriter }

// release writes the held response as it was held: its headers, its status,
// the body kept so far. Afterwards the catcher passes everything through.
// Values of HTTP trailers are not kept; the router's errors have none.
func (c *refusalCatcher) release() {
	if !c.held {
		return
	}
	c.held = false
	setHeader(c.Header(), c.header)
	c.commit()
	c.ResponseWriter.WriteHeader(c.status)
	if c.body.Len() > 0 {
		_, _ = c.ResponseWriter.Write(c.body.Bytes())
	}
	c.body = bytes.Buffer{}
}

// readableEncoding reports whether a held body could be read: not encoded, or
// gzip.
func readableEncoding(h http.Header) bool {
	switch strings.ToLower(strings.TrimSpace(h.Get("Content-Encoding"))) {
	case "", "identity", "gzip":
		return true
	}
	return false
}

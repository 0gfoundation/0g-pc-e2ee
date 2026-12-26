package openaiproxy

import (
	"context"
	"errors"
	"net/http"

	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/metrics"
)

// What the gateway's "0g/auto" retry (cmd/gateway/autoretry.go) needs from this
// package: an auto request it sends a second time is still ONE request, so the
// counters and the access-log line this package keeps for it must describe the
// attempt whose answer the caller got, not whichever ran last.

// heldCompletionKey keys a HeldCompletion in a request context.
type heldCompletionKey struct{}

// HeldCompletion is a sealed call's completion outcome, kept instead of counted
// (see HoldCompletion).
type HeldCompletion struct {
	set                   bool
	result, source, stage string
}

// HoldCompletion returns r carrying a hold: the completion its sealed call
// records is kept in the returned HeldCompletion rather than counted, for the
// caller to Count when that attempt's answer is the one delivered, or to drop.
// A request that never reached a sealed call (the cleartext path) holds nothing,
// and Count is then a no-op.
func HoldCompletion(r *http.Request) (*http.Request, *HeldCompletion) {
	h := &HeldCompletion{}
	return r.WithContext(context.WithValue(r.Context(), heldCompletionKey{}, h)), h
}

// Count counts the held outcome, once.
func (h *HeldCompletion) Count() {
	if h == nil || !h.set {
		return
	}
	h.set = false
	metrics.Completion(h.result, h.source, h.stage)
}

// cleartextKey keys a CleartextSent in a request context.
type cleartextKey struct{}

// CleartextSent says whether any attempt of a request was handed to a cleartext
// path (see TrackCleartext).
type CleartextSent struct {
	sent   bool
	reason string
}

// Sent reports whether one was. It is set as the request is handed over, so an
// attempt that then failed to reach the router counts too: how much of it left
// the gateway is not known.
func (c *CleartextSent) Sent() bool { return c.sent }

// Reason is the HeaderEncryptedTransitReason it was sent in the clear with, ""
// when that was not a downgrade.
func (c *CleartextSent) Reason() string { return c.reason }

// TrackCleartext returns r carrying a record of whether it, or a request
// derived from it, goes through a path MarkE2EE marks as cleartext. Every way
// out in the clear does: the passthrough, encrypted_transit=off, and the
// preferred downgrade.
func TrackCleartext(r *http.Request) (*http.Request, *CleartextSent) {
	c := &CleartextSent{}
	return r.WithContext(context.WithValue(r.Context(), cleartextKey{}, c)), c
}

// upstreamErrorKey keys an UpstreamError in a request context.
type upstreamErrorKey struct{}

// UpstreamError is what a sealed call that failed was answered with (see
// TrackUpstreamError).
type UpstreamError struct {
	set  bool
	body string
}

// Body is the body the router answered with, as it came; "" when the failure
// was something else: the gateway's own, or a provider's key endpoint's. ok is
// false when no sealed call failed, as on the cleartext path.
func (e *UpstreamError) Body() (body string, ok bool) { return e.body, e.set }

// TrackUpstreamError returns r carrying a record of the error its sealed call
// answers with. The envelope the caller gets does not show whose words it
// carries: it is rebuilt from the body (errorEnvelope), under key names matched
// without regard to case, and may be a provider's that the router never saw.
func TrackUpstreamError(r *http.Request) (*http.Request, *UpstreamError) {
	e := &UpstreamError{}
	return r.WithContext(context.WithValue(r.Context(), upstreamErrorKey{}, e)), e
}

// noteUpstreamError records err for TrackUpstreamError.
func noteUpstreamError(ctx context.Context, err error) {
	rec, _ := ctx.Value(upstreamErrorKey{}).(*UpstreamError)
	if rec == nil {
		return
	}
	rec.set = true
	var e *core.Error
	if errors.As(err, &e) && e.Answer {
		rec.body = e.Body
	}
}

// noteNotRetriable records a failure that is not for another model to retry
// (Body answers "", true): a tool-loop request, whose calls already sent may
// not be run again, nor in the clear (design v3 E22).
func noteNotRetriable(ctx context.Context) {
	if rec, _ := ctx.Value(upstreamErrorKey{}).(*UpstreamError); rec != nil {
		rec.set, rec.body = true, ""
	}
}

// SaveRequestLog returns a function that puts this request's access-log record
// back as it is now, undoing what the handlers note after it — for an attempt
// whose answer is thrown away. A no-op outside LogRequests.
func SaveRequestLog(ctx context.Context) (restore func()) {
	l := logFrom(ctx)
	if l == nil {
		return func() {}
	}
	saved := *l
	return func() { *l = saved }
}

// RequestLogIDs returns the ids the access log has for this request: its own
// request_id, and the router's X-Request-ID on the latest answer noted. Either
// is "" when not known or not fit to log.
func RequestLogIDs(ctx context.Context) (requestID, routerRequestID string) {
	l := logFrom(ctx)
	if l == nil {
		return "", ""
	}
	return logSafe(l.id, maxLoggedIDLen), logSafe(l.routerRequestID, maxLoggedIDLen)
}

// NoteAutoRetry records, as the access log's auto_retry field, what the auto
// retry did: "<reason>:<result>", from the gateway's own closed sets.
func NoteAutoRetry(ctx context.Context, v string) {
	if l := logFrom(ctx); l != nil {
		l.autoRetry = v
	}
}

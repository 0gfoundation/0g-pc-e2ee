package openaiproxy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/metrics"
	"github.com/0gfoundation/0g-pc-e2ee/client/toolloop"
)

// requestIDHeader is the correlation id the proxy honors on the way in and
// echoes on the way out, so one request can be stitched across a fronting proxy,
// the proxy's own access log, and (later) a provider's logs. A caller or ingress
// may supply one; absent or malformed, the proxy mints its own.
const requestIDHeader = "X-Request-Id"

// providerPinHeader is the routing directive a caller sets to pin a specific
// provider (routingHeaders forwards it to the router). The access log records
// only whether it was present, as a cheap signal distinguishing pinned from
// router-chosen traffic. Which provider a sealed request was actually sealed to
// is logged separately (provider), from the client's own resolution rather than
// the caller's header.
const providerPinHeader = "X-0G-Provider-Address"

// healthzPath is skipped by the access log: an orchestrator's liveness probes
// hit it continuously and would otherwise drown the log in noise that carries no
// per-request information. Only the gateway mounts it; the sidecar never serves
// this path, so the skip is a harmless no-op there.
const healthzPath = "/healthz"

// maxForwardedRequestIDLen bounds a caller-supplied request id. A longer (or
// non-printable) value is not trusted and is replaced with a freshly minted id
// rather than truncated — a truncated id is not the caller's id.
const maxForwardedRequestIDLen = 128

// LogRequests wraps h so every request (health probes excepted) emits exactly
// one structured, redaction-safe log line when it completes: metadata only —
// request id, method, path, status, latency, response byte count, whether the
// caller pinned a provider, and whether the response was streamed, plus what the
// handlers below noted (requestLog.appendAttrs: model, transit, provider and
// attempts, the router's status and request id, the error code and source) —
// and never request or response content, credentials, or key material. Both
// proxy forms share it so their logs don't drift.
//
// The discipline is load-bearing for the cloud-TEE gateway: it is a confidential
// enclave (docs/design/cloud-gateway.md), so its operator-visible logs must not
// become a side channel for the plaintext the E2EE seal protects. The local
// sidecar has no such constraint, but there is no reason for it to log
// differently, so it runs the same middleware. This is the request-level
// counterpart to the core's open-failure debug logger, which is likewise
// metadata-only.
//
// The wrapper preserves http.Flusher so the streaming (SSE) path keeps flushing
// frame by frame; a ResponseWriter that silently dropped Flush would buffer the
// whole stream into one delivery.
func LogRequests(logger *slog.Logger, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == healthzPath {
			h.ServeHTTP(w, r)
			return
		}

		// Metric and log the same requests, from the same wrapper, so the two never
		// drift; health probes are excluded above (they carry no per-request signal
		// and would swamp both). The route label is a bounded template, never the raw
		// path (see metrics.RouteLabel) — the same redaction discipline as the log.
		route := metrics.RouteLabel(r.URL.Path)
		metrics.IncInFlight()
		defer metrics.DecInFlight()

		id := requestID(r)
		w.Header().Set(requestIDHeader, id)

		// Carry a marker the overload limiter can set from further down the chain
		// (see markShed). A pointer in the context is the same mechanism the core
		// uses for ResponseMeta, and it is the only one available here: the limiter
		// runs INSIDE this wrapper, so it cannot hand anything back up, and a
		// response header would have to be sent to the caller to be readable.
		r, rl := withRequestLog(r)
		rl.id = id

		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK, log: rl}
		start := time.Now()
		h.ServeHTTP(rec, r)
		dur := time.Since(start)

		if rl.clientGone && !rec.wroteHeader {
			// Nothing was written for a caller that went away (the tool
			// loop, design v3 E17): 499, as a front proxy logs it, not the
			// recorder's default 200.
			rec.status = statusClientGone
		}
		metrics.HTTPRequest(route, r.Method, rec.status, dur)

		// Level tracks status so a fronting log system (Phala today, GCP Cloud
		// Logging later) maps 5xx to error and 4xx to warning severity for free.
		//
		// A shed request is the exception: it is a 503, but it is the limiter
		// working, not the gateway failing — logging it at Error would put the one
		// response that means "we protected ourselves correctly" in the same bucket
		// as the ones that mean "we are broken", and an operator would learn to
		// ignore the bucket. It is logged at Warn, alongside the 4xx refusals it
		// resembles (the credential gate's), and carries shed=true so the two are
		// still separable.
		level := slog.LevelInfo
		switch {
		case rl.shed:
			level = slog.LevelWarn
		case rec.status >= 500:
			level = slog.LevelError
		case rec.status >= 400:
			level = slog.LevelWarn
		}
		attrs := []slog.Attr{
			slog.String("request_id", id),
			slog.String("method", r.Method),
			// A polled async job id is a credential (SPEC §7.5.3): its key segment
			// never reaches the log.
			slog.String("path", RedactJobPath(r.URL.Path)),
			slog.Int("status", rec.status),
			slog.Int64("duration_ms", dur.Milliseconds()),
			slog.Int("bytes_out", rec.bytes),
			slog.Bool("provider_pinned", r.Header.Get(providerPinHeader) != ""),
			slog.Bool("stream", rec.streamed()),
		}
		if rl.shed {
			attrs = append(attrs, slog.Bool("shed", true))
		}
		attrs = rl.appendAttrs(attrs, r, rec.Header())
		logger.LogAttrs(r.Context(), level, "request", attrs...)
		// A panic the tool loop recovered (design v3 E18) is logged on a
		// line of its own, with its stack: the access line stays one short
		// line. As with recoverWithoutAddress's line, the value is printed as
		// written: nothing under this handler panics with request data.
		for _, p := range rl.panics {
			logger.LogAttrs(r.Context(), slog.LevelError, "tool loop panic",
				slog.String("request_id", id), slog.String("panic", p.value), slog.String("stack", string(p.stack)))
		}
	})
}

// requestID returns the caller-supplied X-Request-Id when it is present and
// well-formed, otherwise a freshly minted 64-bit hex id. The minted id is opaque
// and carries no request content, so it is safe to log and to echo back.
func requestID(r *http.Request) string {
	if v := r.Header.Get(requestIDHeader); validForwardedID(v) {
		return v
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand failing is unexpected; a fixed sentinel keeps the log line
		// well-formed rather than propagating the error into the request path.
		return "unknown"
	}
	return hex.EncodeToString(b[:])
}

// validForwardedID accepts a caller id only if it is non-empty, within the
// length bound, and printable ASCII — enough to keep log lines clean without
// trusting the value's meaning (the slog handler already escapes it safely).
func validForwardedID(v string) bool {
	if v == "" || len(v) > maxForwardedRequestIDLen {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x20 || v[i] > 0x7e {
			return false
		}
	}
	return true
}

// statusRecorder wraps an http.ResponseWriter to capture the status code and the
// number of body bytes written, for the access log. It forwards Flush so the SSE
// streaming path is unaffected.
type statusRecorder struct {
	http.ResponseWriter
	status      int
	bytes       int
	wroteHeader bool
	// log is this request's requestLog, reachable from the writer so a helper
	// that has only w (writeErrorObject) can still note the error it wrote.
	log *requestLog
}

func (s *statusRecorder) WriteHeader(code int) {
	if s.wroteHeader {
		return
	}
	// A 1xx comes before the response, any number of times: the status is still
	// to come. 101 is the exception, a final answer.
	if code < 200 && code != http.StatusSwitchingProtocols {
		s.ResponseWriter.WriteHeader(code)
		return
	}
	s.status = code
	s.wroteHeader = true
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	if !s.wroteHeader {
		s.WriteHeader(http.StatusOK)
	}
	n, err := s.ResponseWriter.Write(b)
	s.bytes += n
	return n, err
}

// Flush forwards to the underlying writer's Flush so serveStream can push each
// SSE frame immediately; without it, wrapping the writer would silently turn a
// streamed response into a buffered one.
func (s *statusRecorder) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		s.wroteHeader = true
		f.Flush()
	}
}

// FlushError is Flush, with the wrapped writer's error: what
// http.ResponseController.Flush calls, so a flush that failed (the caller
// gone, a write deadline passed) is seen through this wrapper (the tool loop's
// writes, design v3 P2a). It does what Flush does, and a writer that cannot
// flush is not flushed and is no error, as Flush.
func (s *statusRecorder) FlushError() error {
	return flushError(s.ResponseWriter, func() { s.wroteHeader = true })
}

// flushError flushes w as a wrapper's Flush does (when w is an http.Flusher,
// noted first), returning w's own FlushError's error when it has one.
func flushError(w http.ResponseWriter, noted func()) error {
	f, ok := w.(http.Flusher)
	if !ok {
		return nil
	}
	if noted != nil {
		noted()
	}
	if fe, ok := w.(interface{ FlushError() error }); ok {
		return fe.FlushError()
	}
	f.Flush()
	return nil
}

// FlushError is flushError, for a wrapper outside this package: see
// statusRecorder.FlushError.
func FlushError(w http.ResponseWriter) error { return flushError(w, nil) }

// Unwrap exposes the wrapped writer to http.ResponseController, which is how
// BoundBodyRead reaches the connection to set its read deadline. Without it the
// controller stops here and the bound silently does not apply.
func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// streamed reports whether the response was served as Server-Sent Events, so the
// access log can distinguish streaming from buffered completions. It reads the
// response Content-Type the handler set (serveStream sets text/event-stream).
func (s *statusRecorder) streamed() bool {
	return s.Header().Get("Content-Type") == "text/event-stream"
}

// requestLogKey keys the per-request log record in the request context.
type requestLogKey struct{}

// requestLog is what the handlers below LogRequests learn about a request and
// hand back up for its access-log line: the shed marker, the requested model,
// the sealed call's response meta, the router's status and request id, and the
// error code and source of an error body. It exists because those handlers run
// INSIDE LogRequests and so have no other way to hand anything back up — a
// response header would have to be sent to the caller to be readable.
//
// One request is handled by one goroutine, and the handlers write it before
// they return while the log reads it after — so the two never race and it needs
// no lock.
//
// Everything stored here is metadata that already crossed the router in the
// clear or was written to the caller: the model is a routing input the router
// reads, the provider is a public on-chain address, the code and source are what
// the error body said. No request or response content is ever stored. Values the
// caller or the router chose are kept only when they are short printable ASCII
// (logSafe), so a hostile value cannot bloat or break the log line.
type requestLog struct {
	// id is the line's request_id, for a handler that logs a line of its own.
	id string
	// clientGone: the handler wrote nothing because the caller went away
	// (noteClientGone).
	clientGone bool
	shed       bool
	model      string
	// meta is the sealed call's sink; read at log time for its attempt count and
	// the last provider sealed to, which the core fills in as it walks.
	meta            *core.ResponseMeta
	upstreamStatus  int
	routerRequestID string
	code            string
	source          string
	// autoRetry is what the gateway's auto retry did (NoteAutoRetry).
	autoRetry string
	// loopFailure is how a tool-loop request ended, its design v3 E code
	// (noteLoopFailure): "" when it completed.
	loopFailure string
	// roundTooLarge: it ended on a model round past the loop's bounds
	// (noteRoundTooLarge).
	roundTooLarge bool
	// panics are the panics the tool loop recovered (notePanic).
	panics []loggedPanic
	// toolFailures are the tool calls of a tool-loop request that did not
	// give a usable answer, or a page (page_unread), whatever the request ended
	// in (noteToolFailures): a call whose failure went to the model as its result is in no other
	// field, and may have been charged (ST4, ST8).
	toolFailures []map[string]any
	// toolRequestIDs are the router request ids of every call of a tool-loop
	// request that was answered, completed or failed, once something may have
	// been charged (design v3 L4): ids only, for reconciling with the router.
	toolRequestIDs []string
	// toolCallsWithoutID is how many calls of such a request may have been
	// charged and are not among toolRequestIDs: they got no answer, or one
	// that named no id.
	toolCallsWithoutID int
}

// withRequestLog returns r carrying a fresh record, plus the record itself.
func withRequestLog(r *http.Request) (*http.Request, *requestLog) {
	l := &requestLog{}
	return r.WithContext(context.WithValue(r.Context(), requestLogKey{}, l)), l
}

// logFrom returns the record carried by ctx, or nil when the request did not
// come through LogRequests (the sidecar's tests, a direct handler call). Every
// note* helper is a no-op on nil, so callers need not check.
func logFrom(ctx context.Context) *requestLog {
	l, _ := ctx.Value(requestLogKey{}).(*requestLog)
	return l
}

// WithoutRequestLog returns ctx with this request's log record hidden, for a
// sub-request served in process through these handlers on the request's behalf
// (the gateway's auto-routing classification): what that call records about its
// own router reply must not land on the outer request's line. Every note* helper
// is a no-op under it.
func WithoutRequestLog(ctx context.Context) context.Context {
	return context.WithValue(ctx, requestLogKey{}, (*requestLog)(nil))
}

// logFromWriter finds the record through the writer chain, for a helper that has
// no request: it unwraps until it reaches LogRequests' statusRecorder. Every
// writer wrapper in this module implements Unwrap (it is also what
// http.ResponseController needs), so the walk reaches it when it is there.
func logFromWriter(w http.ResponseWriter) *requestLog {
	for w != nil {
		if rec, ok := w.(*statusRecorder); ok {
			return rec.log
		}
		u, ok := w.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			return nil
		}
		w = u.Unwrap()
	}
	return nil
}

// markShed records that this request was refused for capacity rather than
// failing. A no-op when the request did not come through LogRequests (the
// sidecar mounts the proxy without it), so the limiter can call it
// unconditionally.
func markShed(ctx context.Context) {
	if l := logFrom(ctx); l != nil {
		l.shed = true
	}
}

// noteModel records the request's `model` field, as the caller sent it.
func noteModel(ctx context.Context, raw json.RawMessage) {
	l := logFrom(ctx)
	if l == nil || len(raw) == 0 {
		return
	}
	var m string
	if json.Unmarshal(raw, &m) == nil {
		l.model = m
	}
}

// noteMeta attaches the sealed call's response meta, read at log time.
func noteMeta(ctx context.Context, meta *core.ResponseMeta) {
	if l := logFrom(ctx); l != nil {
		l.meta = meta
	}
}

// noteSealedOutcome records what the router answered a sealed call: the status
// and X-Request-ID of the error reply when there was one, else okStatus and the
// X-Request-ID of the delivered response (recorded by the core on success and at
// stream commit, so a stream that fails mid-way still has it). Nothing is
// recorded when no reply came back (a transport failure, or no candidate).
//
// A core.Error's Status alone does not mean the router answered: the core
// synthesizes a 503 for a walk with no candidate, the route resolver one for a
// preview that offered none, and a quote or pubkey fetch carries the PROVIDER's
// status. Only a data-plane reply carries its header block, so that is what
// marks the router's own answer.
func noteSealedOutcome(ctx context.Context, meta *core.ResponseMeta, okStatus int, err error) {
	l := logFrom(ctx)
	if l == nil {
		return
	}
	var e *core.Error
	if errors.As(err, &e) && e.Header != nil {
		l.upstreamStatus = e.Status
		l.routerRequestID = e.Header.Get(routerRequestIDHeader)
		return
	}
	if meta != nil && meta.Header != nil {
		l.upstreamStatus = okStatus
		l.routerRequestID = meta.Header.Get(routerRequestIDHeader)
	}
}

// NoteUpstreamResponse records the router's status and X-Request-ID for a
// request the gateway relayed in the clear (its reverse proxy's
// ModifyResponse). ctx is the request's — an outbound request cloned from the
// inbound one carries the same record. A no-op outside LogRequests.
func NoteUpstreamResponse(ctx context.Context, status int, header http.Header) {
	if l := logFrom(ctx); l != nil {
		l.upstreamStatus = status
		l.routerRequestID = header.Get(routerRequestIDHeader)
	}
}

// noteErrorBody records the code and source of an error body this proxy wrote:
// error.code (a string only; OpenAI-shaped bodies sometimes carry null) and
// _0g.source. The body may be the router's own error object passed through
// verbatim, so its code is the router's.
func noteErrorBody(w http.ResponseWriter, body map[string]any) {
	l := logFromWriter(w)
	if l == nil {
		return
	}
	if e, ok := body["error"].(map[string]any); ok {
		if c, ok := e["code"].(string); ok {
			l.code = c
		}
	}
	if a, ok := body["_0g"].(map[string]any); ok {
		if s, ok := a["source"].(string); ok {
			l.source = s
		}
	}
}

// routerRequestIDHeader is the router's own correlation id on its responses,
// logged so a gateway line can be matched to the router's.
const routerRequestIDHeader = "X-Request-ID"

// Bounds on logged values the caller or the router chose (see logSafe).
const (
	maxLoggedModelLen = 128
	maxLoggedCodeLen  = 64
	maxLoggedIDLen    = 128
)

// logSafe returns v when it is non-empty, at most max bytes and printable ASCII,
// else "". A value failing the check is dropped rather than truncated: a
// truncated id or code would read as a real one.
func logSafe(v string, max int) string {
	if len(v) > max || !printableASCII(v) {
		return ""
	}
	return v
}

// LogSafeModel and LogSafeCode are logSafe, with the access log's bounds, for a
// model or an error code the router chose that a handler logs on its own line.
func LogSafeModel(v string) string { return logSafe(v, maxLoggedModelLen) }

// LogSafeCode: see LogSafeModel.
func LogSafeCode(v string) string { return logSafe(v, maxLoggedCodeLen) }

func printableASCII(v string) bool {
	for i := 0; i < len(v); i++ {
		if v[i] < 0x20 || v[i] > 0x7e {
			return false
		}
	}
	return true
}

// appendAttrs adds the fields the handlers noted, each only when known, so a
// line carries no empty placeholders:
//
//   - model: the request's model field (sealed surfaces; the passthrough does
//     not parse bodies);
//   - transit: the X-0G-Encrypted-Transit-Status this response was stamped with
//     (encrypted | plaintext), transit_reason when it was a downgrade, and
//     transit_requested: the caller's own X-0G-Encrypted-Transit when valid;
//   - provider, attempts: the last provider the sealed call was sealed to and how
//     many attempts it made, kept on failure too;
//   - upstream_status, router_request_id: the router's status and X-Request-ID;
//   - code, error_source: error.code and _0g.source of an error body;
//   - auto_retry: what the gateway's "0g/auto" retry did, "<reason>:<result>";
//   - tool_loop_failure: the row of the tool loop's failure table (E9a, …) a
//     request it served ended on, and round_too_large=true when that was a model
//     round with more tool calls or content than the loop takes; tool_request_ids:
//     the router's request ids of its calls, once one may have been charged,
//     whether the request completed or failed; tool_call_failures: its tool calls
//     that failed, and its web fetches whose page could not be read, whether the
//     failure went to the model or ended the request, but not calls the
//     gateway refused itself (a link, a limit) or cancelled for another's failure.
//
// No field is the request's or the response's content: see requestLog.
func (l *requestLog) appendAttrs(attrs []slog.Attr, r *http.Request, h http.Header) []slog.Attr {
	str := func(key, v string) {
		if v != "" {
			attrs = append(attrs, slog.String(key, v))
		}
	}
	str("model", logSafe(l.model, maxLoggedModelLen))
	str("transit", logSafe(h.Get(HeaderEncryptedTransitStatus), maxLoggedCodeLen))
	str("transit_reason", logSafe(h.Get(HeaderEncryptedTransitReason), maxLoggedCodeLen))
	str("transit_requested", callerTransit(r))
	if l.meta != nil && l.meta.Attempts > 0 {
		str("provider", logSafe(l.meta.LastProvider, maxLoggedIDLen))
		attrs = append(attrs, slog.Int("attempts", l.meta.Attempts))
	}
	if l.upstreamStatus != 0 {
		attrs = append(attrs, slog.Int("upstream_status", l.upstreamStatus))
	}
	str("router_request_id", logSafe(l.routerRequestID, maxLoggedIDLen))
	str("code", logSafe(l.code, maxLoggedCodeLen))
	str("error_source", logSafe(l.source, maxLoggedCodeLen))
	str("auto_retry", logSafe(l.autoRetry, maxLoggedCodeLen))
	str("tool_loop_failure", logSafe(l.loopFailure, maxLoggedCodeLen))
	if l.roundTooLarge {
		attrs = append(attrs, slog.Bool("round_too_large", true))
	}
	if len(l.toolRequestIDs) > 0 {
		attrs = append(attrs, slog.Any("tool_request_ids", l.toolRequestIDs))
	}
	if l.toolCallsWithoutID > 0 {
		attrs = append(attrs, slog.Int("tool_calls_without_id", l.toolCallsWithoutID))
	}
	if len(l.toolFailures) > 0 {
		attrs = append(attrs, slog.Any("tool_call_failures", l.toolFailures))
	}
	return attrs
}

// statusClientGone is the status logged for a request whose caller went away
// before anything was written (nginx's 499).
const statusClientGone = 499

// noteClientGone records that the handler writes nothing because the caller
// went away: the line says 499.
func noteClientGone(ctx context.Context) {
	if l := logFrom(ctx); l != nil {
		l.clientGone = true
	}
}

// noteToolFailures records every tool call of a tool-loop request that did
// not give a usable answer (design v3 L4 for a call that failed, the request
// completed or not), or was a web fetch answered that the page could not be read
// (page_unread): its tool, round, state, the status it was answered with
// (0: none) and its router request id, the answer's X-Request-ID when the
// router's trace named none. A call a sibling's failure cancelled (S14) is not
// one of its own. Ids only, as L4 logs them.
func noteToolFailures(ctx context.Context, calls []toolloop.Call) {
	l := logFrom(ctx)
	if l == nil {
		return
	}
	for _, c := range calls {
		if c.Kind == toolloop.KindModel || c.State == toolloop.ST5 && !c.PageUnread || c.State == toolloop.SF6 || c.State == toolloop.SM4 || c.State == toolloop.STSibling {
			continue
		}
		f := map[string]any{"tool": logSafe(c.Kind, maxLoggedCodeLen), "round": c.Round, "state": string(c.State), "status": c.Status}
		if id := logSafe(cmpOr(c.RequestID, c.AnswerID), maxLoggedIDLen); id != "" {
			f["request_id"] = id
		}
		if c.PageUnread { // its state, ST5, is a usable answer's
			f["page_unread"] = true
		}
		l.toolFailures = append(l.toolFailures, f)
	}
}

// loggedPanic is a recovered panic's value, printed, and its stack.
type loggedPanic struct {
	value string
	stack []byte
}

// notePanic records a panic the tool loop recovered, for a log line of its
// own after the access line (E18: the request is answered, or not, as its
// own; the panic is not dropped unlogged).
func notePanic(ctx context.Context, value string, stack []byte) {
	if l := logFrom(ctx); l != nil {
		l.panics = append(l.panics, loggedPanic{value: value, stack: stack})
	}
}

// noteRoundTooLarge records that a tool-loop request ended on a model round past
// the loop's bounds (loopFailure.tooLarge).
func noteRoundTooLarge(ctx context.Context) {
	if l := logFrom(ctx); l != nil {
		l.roundTooLarge = true
	}
}

// noteLoopFailure records how a tool-loop request ended (design v3 L4), its E
// code; "" for one that completed.
func noteLoopFailure(ctx context.Context, code string) {
	if l := logFrom(ctx); l != nil {
		l.loopFailure = code
	}
}

// noteUnsentStatus records the status err came with, where no call's own was
// recorded: a preview the router refused, whose status the answer may not have
// (E8g, E9a after a PDF was sent). Only an answer of the router's: core's own
// 503, for no candidate, is none (noteSealedOutcome).
func noteUnsentStatus(ctx context.Context, err error) {
	var e *core.Error
	if l := logFrom(ctx); l != nil && l.upstreamStatus == 0 && errors.As(err, &e) && e.Answer {
		l.upstreamStatus = e.Status
	}
}

// noteLoopOutcome records what decided a tool-loop request (design v3 L4):
// the status and router request id of decisive, its last model round when it
// completed or the call it failed with; and, when one of calls may have been
// charged, the request id of every call the router answered (it lists
// what it charged under that id), and how many more may have been charged.
// Called again for a request (its answer could not be written), it replaces
// what it recorded.
func noteLoopOutcome(ctx context.Context, decisive *toolloop.Call, calls []toolloop.Call) {
	l := logFrom(ctx)
	if l == nil {
		return
	}
	if decisive != nil {
		l.upstreamStatus, l.routerRequestID = decisive.Status, decisive.RequestID
	}
	if toolloop.ChargeOf(calls) == toolloop.ChargeNone {
		return
	}
	l.toolRequestIDs, l.toolCallsWithoutID = nil, 0
	for _, c := range calls {
		if c.Listed() && c.RequestID != "" {
			l.toolRequestIDs = append(l.toolRequestIDs, c.RequestID)
		} else if c.Charge() != toolloop.ChargeNone {
			l.toolCallsWithoutID++
		}
	}
}

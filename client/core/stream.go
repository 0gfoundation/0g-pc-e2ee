package core

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/protocol/crypto"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/proof"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// maxSSELine caps a single SSE data line read from the provider (one sealed
// frame), guarding against an unbounded line.
const maxSSELine = 4 << 20 // 4 MiB

// CompleteStream performs a streaming chat completion. It seals req, sends it,
// then reads the provider's SSE stream of sealed frames, opens each in order,
// and calls onFrame with the plaintext frame. onFrame returning an error stops
// the stream and is returned as-is (e.g. a client disconnect).
//
// No total deadline is imposed (a stream may run long; the router ends it at its
// own whole-stream cap), but two stalls are bounded to match the router: the wait
// for response headers (the Client's ResponseHeaderTimeout, responseHeaderTimeout)
// and the gap between frames (an idle watchdog at streamIdleTimeout). A user
// disconnect cancels via ctx.
//
// The same response-authenticity caveat as Complete applies (see its doc): the
// frames are confidential but their origin is not yet authenticated.
//
// It reads WithCandidateFilter as Complete does. Under WithoutRetryAfterAnswer
// a 200 is the answer: whatever goes wrong after it (Error.Unusable) ends the
// call instead of going to the next candidate, and the provider is recorded in
// ResponseMeta as the 200 arrives; a non-2xx still falls back as without it.
// A caller holding a ResponseMeta gets the AnswerHeader and Trace that Complete
// gives.
func (c *Client) CompleteStream(ctx context.Context, req wire.Request, onFrame func(wire.Response) error) error {
	resetAnswer(ctx)
	// A tool's answer is one JSON body, never a stream; refuse before
	// anything is resolved or sent, as SubmitAsync refuses a row that is not async.
	if c.ep.Tool != "" {
		return stageErr(StageInternal, fmt.Errorf("the %s tool's row does not stream", c.ep.Tool))
	}
	// answer is the response header of the attempt in flight (nil until it is
	// answered): the attempt a terminal error belongs to.
	var answer http.Header
	walked, err := c.completeStream(ctx, req, onFrame, &answer)
	switch {
	case err == nil:
	case walked:
		// The answer the walk's error choice (walkErr) kept.
		recordAnswerHeader(ctx, answerHeaderOf(err))
	default:
		// A terminal attempt's own failure, onFrame's error included: that
		// attempt's answer, recorded too if a frame was committed (recordMeta).
		recordAnswerHeader(ctx, answer)
	}
	return err
}

// completeStream is CompleteStream; walked says err is the walk's end (walkEnd,
// or a filter's), not one attempt's.
func (c *Client) completeStream(ctx context.Context, req wire.Request, onFrame func(wire.Response) error, answer *http.Header) (walked bool, err error) {
	// Cancellable so the idle watchdog (and a parent-context cancel) can abort a
	// blocked read on the provider stream.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Pick the candidates to seal to, best first (a static resolver returns one
	// fixed provider; the route resolver consults the router/broker — a network
	// call bounded by ctx).
	cands, err := c.resolver.Resolve(ctx, c.ep, req)
	if err != nil {
		return true, resolveErr(err)
	}

	// One ephemeral keypair for the whole call, reused across fallback attempts:
	// nothing has been opened until the first frame is delivered, so re-sealing to
	// the next candidate with the same response key is safe.
	ephPriv, ephPub, err := crypto.GenerateRecipientKey()
	if err != nil {
		return true, stageErr(StageInternal, fmt.Errorf("generate ephemeral key: %w", err))
	}

	// Fall back down the candidate chain, but only until the first frame reaches
	// onFrame: once a token has been delivered to the caller the stream is
	// committed to that provider and cannot be restarted on another (streaming
	// fallback is pre-first-token only — docs/design/router-e2e.md "Limitations").
	// One shared budget for the whole walk, as in Complete — a stream that has not
	// started yet has a caller waiting on it just the same (see resolveBudget), and
	// the same failure tiering (walkErr).
	var fail walkErr
	walk := candidateWalk{budget: c.resolveBudgetTO}
	attempted := false // see downgradeUnsent
	unwanted := 0      // candidates WithCandidateFilter's filter refused
	keep, _ := ctx.Value(candidateFilterKey{}).(func(Provider) bool)
	for i := 0; i < cands.Len(); i++ {
		if walk.tooSmall(i) {
			continue
		}
		// As in Complete: refused on the preview, before it is prepared.
		if refusedUnprepared(keep, cands, i) {
			unwanted++
			walk.sealedOnly = true
			continue
		}
		provider, err := walk.provider(ctx, cands, i)
		if err != nil {
			// A caller that went away ends the walk, as in Complete: not a fallback, and
			// not the router's ranking.
			if canceledBy(ctx) {
				fail.record(tierMaterialize, resolveErr(err))
				break
			}
			if walk.exhausted() {
				c.metricWalkBudgetExhausted()
				fail.record(tierBudget, budgetErr(walk.limit(), err))
				break
			}
			fail.record(tierMaterialize, resolveErr(err))
			c.metricFallback(FallbackMaterialize, i, cands.Len())
			continue
		}
		// One the caller's filter refuses is skipped, nothing sealed to it, as in
		// Complete.
		if keep != nil && !keep(provider) {
			unwanted++
			walk.sealedOnly = true
			continue
		}
		// Charged like Complete's: a stream that stalled before its first frame spent
		// the caller's time and produced nothing (see resolveBudget). A stale-key
		// rejection arrives as the status, before any frame, so re-sealing is safe.
		attempted = true
		retry, err := c.attemptRekeying(ctx, &walk, &fail, cands, i, provider, func(p Provider) (bool, error) {
			// Each attempt starts unanswered: an earlier one's answer is not
			// this one's, should it fail before an answer (a seal, a transport
			// error).
			*answer = nil
			sealed, err := c.seal(p, req, ephPriv, ephPub)
			if err != nil {
				// Request-level failure — identical for every candidate; fail fast.
				return false, stageErr(StageRequest, fmt.Errorf("seal request: %w", err))
			}
			notifySending(ctx, p)
			return c.streamOnce(ctx, p, sealed, ephPriv, onFrame, answer, c.wider(ctx, &walk, cands, i))
		})
		if err == nil {
			return false, nil
		}
		if retry {
			// Nothing was delivered yet and the failure is provider-transient — try
			// the next candidate, unless the caller has gone or that time was all the
			// walk had.
			if canceledBy(ctx) {
				break
			}
			if walk.exhausted() {
				c.metricWalkBudgetBlockedFallback(i, cands.Len())
				break
			}
			c.metricFallback(walk.fallbackReason(i), i, cands.Len())
			continue
		}
		// Terminal: a frame already reached the caller, the caller aborted, or the
		// failure would recur on another provider — surface it, do not retry.
		return false, err
	}

	return true, filteredEnd(unwanted, 0, attempted, cands.Len(), walkEnd(ctx, cands, &walk, attempted, fail))
}

// addStreamFrame is (*proof.StreamBinder).AddFrame, a variable only so a test
// can make it refuse a frame: one that opened always binds.
var addStreamFrame = (*proof.StreamBinder).AddFrame

// streamOnce posts one sealed envelope to a single provider and pumps its SSE
// stream of sealed frames into onFrame. retry reports whether the caller may
// fall back to the next candidate: true only while nothing has yet been
// delivered to onFrame (streaming fallback is pre-first-token only) AND the
// failure is worth retrying — a transient status (429 / 5xx), an unusable 2xx
// body, or this provider's idle stall. It is false once a frame is delivered, on
// a 4xx / transport failure, and on a parent-context abort (client disconnect /
// deadline). onFrame's own error is returned as-is with retry=false.
//
// Under WithoutRetryAfterAnswer nothing after a 200 is retried, committed or
// not: the router may have charged for it. Every failure after a 200 but the
// caller's (onFrame's error, a parent cancel) and a binder that cannot be
// built (our own, before any frame is read) is marked Error.Unusable, with or
// without that option; a frame the binder refuses (AddFrame) is the
// provider's, and is. answer is set to this
// attempt's response header once it has one.
//
// With wider set, a length refusal also falls back when a larger candidate
// follows, be it the status or, not under WithoutRetryAfterAnswer, the 200's
// first word; the frames that open a turn are held until the next one tells.
func (c *Client) streamOnce(parent context.Context, provider Provider, sealed wire.Request, ephPriv crypto.PrivateKey, onFrame func(wire.Response) error, answer *http.Header, wider widerFunc) (retry bool, err error) {
	*answer = nil
	// A per-attempt cancel drives the idle watchdog, so a stall aborts only this
	// attempt's read — not the parent context, which would poison a fallback to
	// the next candidate. The parent still cancels this attempt (child of parent).
	ctx, cancel := context.WithCancel(parent)
	defer cancel()

	// Meter this attempt: one outcome, set at each failure site and reported by the
	// defer, so no return escapes the counter. The duration is how long the stream
	// stayed OPEN — a different question from how long the caller waited for its
	// first token, which is recorded separately when that frame is delivered.
	start := time.Now()
	outcome := UpstreamOK
	defer func() { c.metricUpstreamAttempt(UpstreamStream, outcome, time.Since(start)) }()

	resp, err := c.doRequest(ctx, provider, sealed)
	if err != nil {
		// Transport failure reaching the router (which fronts every candidate) — it
		// would recur, so do not fall back. Classified by the shared judgement, so a
		// provider that accepts the connection and never answers lands in the same
		// bucket here as on the buffered path: this context carries no deadline of its
		// own, so only the transport's own timeout can say so.
		outcome = upstreamFailureOutcome(parent, ctx, err, UpstreamTransport)
		return false, &Error{Stage: StageUpstream, Err: fmt.Errorf("post to provider: %w", err)}
	}
	defer resp.Body.Close()
	*answer = resp.Header.Clone()
	if resp.StatusCode != http.StatusOK {
		// The body is untrusted upstream content: carry it as Error.Body for local
		// debugging (the sidecar can surface it) but keep it out of the message, so
		// a multi-tenant gateway never echoes it back (see Error.Body). Fall back
		// only on a transient provider status (429 / 5xx).
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxSSELine))
		outcome = upstreamStatusOutcome(resp.StatusCode)
		return retryableStatus(resp.StatusCode) || wider.refusedStatus(resp.StatusCode, body), &Error{Stage: StageUpstream, Status: resp.StatusCode, Err: fmt.Errorf("provider returned %d", resp.StatusCode), Body: string(body), Answer: true, Header: resp.Header.Clone(),
			answerHeader: resp.Header.Clone()}
	}
	// From here there is a 200. Under WithoutRetryAfterAnswer it is the answer
	// (the router may have charged for it): nothing after it falls back, and the
	// provider is known now, before any frame.
	noRetry := noRetryAfterAnswer(parent)
	if noRetry {
		recordProvider(ctx, provider)
	}
	// unusable is a failure of this 200: Unusable, with its header kept for
	// ResponseMeta.AnswerHeader only (Error.Header stays as it was, unset).
	unusable := func(err error) error {
		return &Error{Stage: StageUpstream, Err: err, Unusable: true, answerHeader: resp.Header.Clone()}
	}
	// A 200 that is not an event stream (a provider that ignored stream:true) would
	// be read as zero frames and silently yield an empty stream; fail loud. Nothing
	// was delivered, so fall back to the next candidate (not under noRetry).
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxSSELine))
		outcome = UpstreamNotStream
		return !noRetry, &Error{Stage: StageUpstream, Err: fmt.Errorf("provider did not stream (content-type %q)", ct), Body: string(body), Header: resp.Header.Clone(),
			Unusable: true, answerHeader: resp.Header.Clone()}
	}

	// Abort if the provider stalls between frames.
	idle := time.AfterFunc(streamIdleTimeout, cancel)
	defer idle.Stop()

	sse := newSSEReader(resp.Body)
	var opener *wire.ResponseOpener
	// committed flips once a frame reaches onFrame; from then a failure is terminal
	// (the stream cannot be restarted on another provider).
	committed := false
	// restart is whether a broken stream may go to the next candidate: not once a
	// frame is delivered, nor once one is held, which without wider would have been
	// delivered. Only a length refusal moves on from there.
	restart := !noRetry
	sawFinal := false
	var held []wire.Response // opened, not yet delivered (wider)
	// If response verification is on, fold each sealed frame into a binder so the
	// stream can be verified after the final frame without buffering it (hop 11).
	var binder *proof.StreamBinder
	if c.verifyEnabled() {
		var berr error
		if binder, berr = proof.NewStreamBinder(sealed); berr != nil {
			// Our own fault, not the provider's — an envelope we built that will not
			// bind. Given its own bucket so it can never be read as a provider failure.
			outcome = UpstreamInternal
			return false, stageErr(StageInternal, fmt.Errorf("start response binding: %w", berr))
		}
	}
	// frameIdx is the 0-based ordinal of the sealed frame being processed (blank
	// SSE events and [DONE] do not count). It rides in the per-frame error text so
	// a decode/open failure names its frame: index 0 points at a setup/key/AAD
	// mismatch, index >0 at a dropped or reordered later frame (the AEAD sequence
	// increments per frame, so one lost frame fails every frame after it).
	frameIdx := 0
	for {
		idle.Reset(streamIdleTimeout) // time only the provider read...
		data, err := sse.next()
		idle.Stop() // ...not the onFrame write (a slow client is not a provider stall)
		// Benign, microsecond race: if the timer fires between a successful read
		// and Stop, ctx is cancelled and the *next* read returns "stream aborted".
		// Only possible if a frame arrives right at the idle boundary; acceptable.
		if err == io.EOF {
			// A stream that ends without its final frame was truncated (provider
			// crash / dropped connection) — not a complete answer.
			if !sawFinal {
				outcome = UpstreamBody
				return restart, unusable(fmt.Errorf("stream ended before the final frame (truncated)"))
			}
			if binder != nil {
				if vo, verr := c.verifyStream(ctx, provider, resp.Header, binder); verr != nil {
					outcome = verifyOutcome(parent, ctx, vo)
					return false, unfinishedIf(outcome == UpstreamCanceled, unusable(verr))
				}
			}
			return false, nil
		}
		if err != nil {
			if ctx.Err() != nil {
				// A parent-context cancel (client disconnect / deadline) is terminal;
				// a child-only cancel is this provider's idle stall — fall back if
				// nothing was delivered yet. The same split decides the metric bucket:
				// the caller going away is not the provider going quiet.
				if parent.Err() != nil {
					outcome = UpstreamCanceled
					return false, &Error{Stage: StageUpstream, Err: fmt.Errorf("stream aborted: %w", ctx.Err()), Unfinished: true}
				}
				outcome = UpstreamTimeout
				return restart, unusable(fmt.Errorf("stream aborted: %w", ctx.Err()))
			}
			// ctx is not done, so this is the read itself failing; a transport-level
			// deadline still reads as our bound, not as a truncated body.
			outcome = upstreamFailureOutcome(parent, ctx, err, UpstreamBody)
			return restart, unusable(fmt.Errorf("read stream: %w", err))
		}
		if bytes.Equal(bytes.TrimSpace(data), []byte("[DONE]")) {
			if !sawFinal {
				outcome = UpstreamBody
				return restart, unusable(fmt.Errorf("stream reached [DONE] before the final frame (truncated)"))
			}
			if binder != nil {
				if vo, verr := c.verifyStream(ctx, provider, resp.Header, binder); verr != nil {
					outcome = verifyOutcome(parent, ctx, vo)
					return false, unfinishedIf(outcome == UpstreamCanceled, unusable(verr))
				}
			}
			return false, nil
		}

		var frame wire.Response
		if err := json.Unmarshal(data, &frame); err != nil {
			outcome = UpstreamUndecodable
			return restart, unusable(fmt.Errorf("decode stream frame %d: %w", frameIdx, err))
		}
		fe, err := frame.E2EE()
		if err != nil {
			outcome = UpstreamUndecodable
			return restart, unusable(fmt.Errorf("read metadata of stream frame %d: %w", frameIdx, err))
		}
		if opener == nil {
			// The first frame carries enc; it sets up the shared HPKE context.
			if c.bindsResponse(provider) {
				opener, err = wire.NewBoundResponseOpenerFor(c.ep.Profile, ephPriv, frame)
			} else {
				opener, err = wire.NewResponseOpenerFor(c.ep.Profile, ephPriv, frame)
			}
			if err != nil {
				c.logOpenFailure(frameIdx, frame, err)
				outcome = UpstreamUndecodable
				return restart, unusable(fmt.Errorf("stream setup on frame %d: %w", frameIdx, err))
			}
		}
		out, err := opener.OpenFrame(frame)
		if err != nil {
			c.logOpenFailure(frameIdx, frame, err)
			outcome = UpstreamUndecodable
			if frameIdx == 0 {
				// A bound stream's first frame is where a substituted one is refused
				// (SPEC §7.6); every later frame is tied to it by the AEAD sequence.
				err = openErr(c.bindsResponse(provider), err)
			}
			return restart, unusable(fmt.Errorf("open stream frame %d: %w", frameIdx, err))
		}
		// Bind the sealed frame (not the opened plaintext) for §8 verification, in
		// delivery order. frame is unchanged by OpenFrame (which builds a new map).
		if binder != nil {
			if err := addStreamFrame(binder, frame); err != nil {
				outcome = UpstreamUndecodable
				return restart, unusable(fmt.Errorf("bind stream frame %d: %w", frameIdx, err))
			}
		}
		if wider != nil && !noRetry && !committed {
			if r := frameRefusal(out); wider(r) {
				outcome = UpstreamHTTP4xx
				return true, &Error{Stage: StageUpstream, Status: http.StatusBadRequest, Unusable: true, answerHeader: resp.Header.Clone(),
					Err: fmt.Errorf("the request (%d tokens) is longer than the provider's context length (%d tokens)", r.Requested, r.Limit)}
			}
			if !fe.Final && opensTurn(out) && len(held) < maxHeldFrames {
				held = append(held, out)
				restart = false
				frameIdx++
				continue
			}
		}
		// From here the caller receives bytes: the stream is committed to this
		// provider and can no longer be retried on another.
		if !committed {
			committed, restart = true, false
			// The wait for the first token — what a streaming caller experiences as
			// latency, and unrelated to how long the stream then runs, which is set by
			// how much the model has to say.
			c.metricStreamFirstFrame(time.Since(start))
			// Once committed, no fallback can change which provider answered, so this
			// is the metadata for the response the caller receives; surface it for a
			// caller that asked (WithResponseMeta). Recorded before the first onFrame
			// so a front end can set the headers before it writes response headers.
			recordMeta(ctx, provider, resp.Header)
		}
		for _, f := range append(held, out) {
			recordTrace(ctx, f)
			if err = onFrame(f); err != nil {
				break
			}
		}
		held = nil
		if err != nil {
			// The caller's frame handler rejected a frame. The provider did nothing
			// wrong either way, but which caller-side failure it was matters and core
			// cannot see inside an opaque callback — so ask the parent, as everywhere
			// else here. A done parent is a disconnect; a live one means the handler
			// failed on its own (the gateway's re-serialization, or a write that failed
			// just before the disconnect became visible), which is a bug of ours.
			outcome = UpstreamInternal
			if canceledBy(parent) {
				outcome = UpstreamCanceled
			}
			return false, err
		}
		if fe.Final {
			sawFinal = true
		}
		frameIdx++
	}
}

// sseReader reads Server-Sent Events, returning each event's `data` payload. It
// handles the subset OpenAI uses: one `data:` value per event, events separated
// by a blank line, comments and other fields ignored.
type sseReader struct{ sc *bufio.Scanner }

func newSSEReader(r io.Reader) *sseReader {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), maxSSELine)
	return &sseReader{sc: sc}
}

// next returns the next event's data bytes, or io.EOF when the stream ends.
func (s *sseReader) next() ([]byte, error) {
	var data []byte
	have := false
	for s.sc.Scan() {
		line := s.sc.Bytes()
		if len(line) == 0 { // blank line terminates an event
			if have {
				return data, nil
			}
			continue
		}
		if after, ok := bytes.CutPrefix(line, []byte("data:")); ok {
			payload := bytes.TrimPrefix(after, []byte(" "))
			if have {
				data = append(data, '\n')
			}
			data = append(data, payload...)
			have = true
		}
		// Other SSE fields (event:, id:, :comment) are ignored.
	}
	if err := s.sc.Err(); err != nil {
		return nil, err
	}
	if have { // final event with no trailing blank line
		return data, nil
	}
	return nil, io.EOF
}

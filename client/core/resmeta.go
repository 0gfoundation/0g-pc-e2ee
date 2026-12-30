package core

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"

	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// responseMetaKey is the unexported context key under which a *ResponseMeta sink
// travels back out of a completion.
type responseMetaKey struct{}

// ResponseMeta is a sink for out-of-band metadata about a single completion —
// data that is neither part of the opened response body nor an error. The caller
// allocates one, attaches it with WithResponseMeta, and reads it after
// Complete/CompleteStream returns.
//
// It carries the ZG-Res-Key handle, so a front end (the sidecar or gateway) can
// re-expose it to its own user, who can then fetch the §8 signature from the
// broker and audit it independently; the provider this request was sealed to and
// pinned to; and the raw upstream header block. None of it is key material, so
// surfacing it is safe even on the multi-tenant gateway.
type ResponseMeta struct {
	// ResKey is the provider's ZG-Res-Key response header (the broker's chatKey).
	// Empty when the provider sent none (e.g. a provider that does not cache a §8
	// signature), which the caller treats as "no handle", not an error.
	ResKey string

	// Provider is the router-facing address this request was SEALED TO and PINNED TO
	// — Provider.Address, the value the client itself resolved and sent as the
	// X-0G-Provider-Address routing pin, NOT anything the upstream reported back.
	//
	// Say it that way, not "the provider that served this response", because only
	// the first is established here. The response is HPKE-sealed to client_eph_pub
	// (SPEC §7), which the request carries in its `_e2ee` block (SPEC §5):
	// AAD-protected, so an intermediary cannot SWAP it, but plainly READABLE — and
	// reading it is all one needs to seal a response the client will open, since HPKE
	// base mode does not authenticate the sender. What binds the delivered bytes to
	// this provider is the §8 signature (trust-chain hop 11,
	// WithResponseVerification), which is OFF by default.
	//
	// So: with verification on, sealed-to and served-by coincide, and a caller may
	// say either. With it off, only the pin is established, and a caller that
	// presents this as "who served you" is stating more than it knows.
	//
	// That distinction is the point of surfacing it. The router also states a served
	// provider in its own X-Provider response header, but that is an unauthenticated
	// assertion: a router could forward the request to the pinned provider exactly as
	// asked and still name a different address on the way back, and nothing in the
	// signature or seal would notice, because the routing was never changed. Only
	// the value the client pinned is worth showing a user, so the client is the one
	// that reports it (see openaiproxy, which emits it instead of forwarding the
	// router's).
	//
	// Empty when the resolver pinned no address — direct-broker mode, where the
	// client talks to one configured provider and there is no router to pin through.
	// A caller treats empty as "no address to report" and omits it rather than
	// substituting anything else.
	Provider string
	// RouterProviderIdentity is the router's provider_identity of the candidate
	// this request was pinned to (Provider.RouterProviderIdentity), the other
	// half of the routing pin; nil when the router named none. Not
	// route.ProviderIdentity, what this gateway verified about an enclave.
	RouterProviderIdentity *string

	// ContentProofID is the ID of the content proof this call asked for
	// (WithContentProof), "" when it asked for none. For Complete the enclave has
	// signed by the time it is set. For CompleteStream it is set at commit, before
	// the first frame, and the enclave signs only after the last: a stream that then
	// ends in an error has no proof under it.
	//
	// With ContentProofError set there is no proof under it either. The provider's
	// signature under it then says why.
	//
	// It holds the salt, so it is as private as the content. Give it to the caller
	// only; never log it.
	ContentProofID string

	// ContentProofError is why the answer has no content proof although this call asked
	// for one, one of proof.ContentProof…'s reasons, else "". For CompleteStream it is
	// known only once the call has returned, except that a stream no proof could be
	// looked up for has it at commit.
	ContentProofError string

	// Header is a clone of the upstream response's header block — the router's
	// response, since the sealed request goes through the router for auth/billing.
	// The core captures it verbatim and takes no view on which entries are safe to
	// surface; a front end decides that (the gateway re-emits a curated,
	// non-sensitive subset — rate-limit counters, Retry-After, the broker's
	// fault-attribution and the request-correlation id — back to its own user).
	// Nil when no response was received (a failed attempt); recorded only on the
	// path that produced the delivered response, so it never reflects a discarded
	// fallback attempt.
	Header http.Header

	// Attempts counts the attempts this call started against a provider: one per
	// candidate the fallback chain reached, plus a stale-key re-seal. Unlike the
	// fields above it is kept on failure too, so a front end can log how far down
	// the chain a failed request got. Zero when no candidate was attempted (the
	// route preview offered none, or none could be materialized).
	Attempts int

	// AnswerHeader is the response header of the attempt whose result the call
	// returned: on success the delivered response's (as Header); on failure the
	// header of the answer the error is — the attempt the walk's error choice
	// (walkErr) picked, not simply the last one — or nil when that failure had
	// no answer (nothing sent, a transport failure). A non-2xx answer and a 200
	// that could not be used (Error.Unusable) both have one. Unlike
	// Error.Header, which a front end passes on to its caller, this is read only
	// by a caller holding the ResponseMeta (the gateway's tool loop, which names
	// the router's request id of a call it reports).
	AnswerHeader http.Header

	// Trace is the router's x_0g_trace on the delivered response: the opened
	// response's for Complete, the last delivered frame's that carries one for
	// CompleteStream. Nil when there was none. The router writes it beside the
	// sealed fields, so nothing authenticates it; it is recorded, not removed:
	// the response or frame keeps it as before.
	Trace json.RawMessage

	// LastProvider is the address the most recent attempt was sealed to, kept on
	// failure too. On success it equals Provider. Like Provider it is the client's
	// own resolution, never an upstream claim; unlike Provider it is for operator
	// logs, not for a caller-facing header (see openaiproxy.setProvider for why a
	// failed request names no provider to its caller).
	LastProvider string
}

// WithResponseMeta returns a context carrying a sink the core fills with
// per-response metadata (currently the ZG-Res-Key handle). A nil sink is a
// no-op, so a caller that does not want the metadata changes nothing.
func WithResponseMeta(ctx context.Context, m *ResponseMeta) context.Context {
	if m == nil {
		return ctx
	}
	return context.WithValue(ctx, responseMetaKey{}, m)
}

// recordMeta stores per-response metadata into the sink carried by ctx, if one is
// attached: the ZG-Res-Key handle, the address this attempt was sealed to and
// pinned to, and a clone of the full header block for a front end to surface a
// curated subset. It is called only on the path that produces the response the caller
// receives — the successful non-stream attempt, or a committed stream — so the
// recorded data always matches the delivered response and is never left stale by a
// discarded fallback attempt. A missing ZG-Res-Key records the empty string.
// Independent of verification: the handle is surfaced even when §8 verification is
// off, precisely so a caller can fetch and check the signature out of band.
//
// provider is the resolved provider this attempt was sealed and pinned to, so the
// recorded address is the client's own, never the upstream's claim about itself.
// proofID is contentProofID's.
func recordMeta(ctx context.Context, provider Provider, header http.Header, proofID string) {
	if m, ok := ctx.Value(responseMetaKey{}).(*ResponseMeta); ok {
		m.ResKey = header.Get(headerResKey)
		m.Provider = provider.Address
		m.RouterProviderIdentity = provider.RouterProviderIdentity
		m.Header = header.Clone()
		m.AnswerHeader = header.Clone()
		m.ContentProofID = proofID
	}
}

// recordContentProofError stores why the answer has no content proof.
func recordContentProofError(ctx context.Context, reason string) {
	if m, ok := ctx.Value(responseMetaKey{}).(*ResponseMeta); ok {
		m.ContentProofError = reason
	}
}

// recordProvider stores only the provider this attempt was sealed and pinned
// to, Provider and RouterProviderIdentity: under WithoutRetryAfterAnswer, as
// a 200 arrives (Complete and CompleteStream alike). Such a call is not sent to
// another candidate after a 200, so the value cannot go stale; Header and
// ResKey wait for the response or the stream's commit (recordMeta).
func recordProvider(ctx context.Context, provider Provider) {
	if m, ok := ctx.Value(responseMetaKey{}).(*ResponseMeta); ok {
		m.Provider = provider.Address
		m.RouterProviderIdentity = provider.RouterProviderIdentity
	}
}

// resetAnswer clears every field of the ResponseMeta ctx carries as a
// Complete, CompleteStream or SubmitAsync call starts, so one reused across
// calls (a tool loop's, one per round) shows only the latest call's: its
// Attempts and LastProvider count from zero, and its Provider,
// RouterProviderIdentity, Header, ResKey, ContentProofID, ContentProofError,
// AnswerHeader and Trace are unset until it records its own. A ResponseMeta used for
// one call, as every front end's is, reads as it did without the reset.
func resetAnswer(ctx context.Context) {
	if m, ok := ctx.Value(responseMetaKey{}).(*ResponseMeta); ok {
		*m = ResponseMeta{}
	}
}

// recordAnswerHeader stores h as the call's AnswerHeader.
func recordAnswerHeader(ctx context.Context, h http.Header) {
	if m, ok := ctx.Value(responseMetaKey{}).(*ResponseMeta); ok {
		m.AnswerHeader = h
	}
}

// recordTrace stores resp's x_0g_trace, when it has one.
func recordTrace(ctx context.Context, resp wire.Response) {
	t, ok := resp[traceField]
	if !ok {
		return
	}
	if m, ok := ctx.Value(responseMetaKey{}).(*ResponseMeta); ok {
		m.Trace = slices.Clone(t)
	}
}

// traceField is the router's trace of a response, a cleartext field beside
// the sealed ones (ResponseMeta.Trace).
const traceField = "x_0g_trace"

// recordAttempt notes one attempt against provider in the sink carried by ctx,
// if one is attached. Called at the start of every attempt, so a request that
// fails still records how many attempts it made and the last address it tried.
func recordAttempt(ctx context.Context, provider Provider) {
	if m, ok := ctx.Value(responseMetaKey{}).(*ResponseMeta); ok {
		m.Attempts++
		m.LastProvider = provider.Address
	}
}

// notifySending calls WithAttemptNotify's f, if ctx carries one: the request
// to provider is sealed and about to be sent.
func notifySending(ctx context.Context, provider Provider) {
	if ctx.Err() != nil {
		return // the caller is gone: this request will not be sent
	}
	if f, ok := ctx.Value(attemptNotifyKey{}).(func(Provider)); ok {
		f(provider)
	}
}

type attemptNotifyKey struct{}

// WithAttemptNotify returns ctx carrying f, which every Complete,
// CompleteStream or SubmitAsync under it calls as an attempt's request is sealed, with the provider chosen:
// it is about to be sent. An inner WithAttemptNotify replaces an outer: a
// caller that sets one under another must call the outer itself if it needs
// it. Nothing is called for a request that is never sent (no provider, nothing
// to seal to, a seal that fails, the caller gone before the seal was done).
// f must be quick and safe for concurrent use.
func WithAttemptNotify(ctx context.Context, f func(Provider)) context.Context {
	return context.WithValue(ctx, attemptNotifyKey{}, f)
}

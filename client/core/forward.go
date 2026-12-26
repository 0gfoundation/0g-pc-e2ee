package core

import (
	"context"
	"net/http"
	"time"
)

// forwardHeadersKey is the unexported context key under which additional
// request headers to forward to the provider travel.
type forwardHeadersKey struct{}

// WithForwardedHeaders returns a context carrying request headers to copy
// verbatim onto the provider request — the cleartext routing directives the
// router consumes (the X-0G-* namespace: provider pin, sort strategy, trust
// mode, fallbacks, require-parameters). They are routing metadata, not
// confidential: the router must read them to route, so they ride cleartext
// alongside model/sampling, never the sealed fields.
//
// A nil/empty header is a no-op. The credential (WithCredential) is applied
// after these, so a forwarded header can never clobber the Authorization the
// caller presented.
func WithForwardedHeaders(ctx context.Context, h http.Header) context.Context {
	if len(h) == 0 {
		return ctx
	}
	// Clone so a later mutation of the caller's map cannot alter what we send.
	return context.WithValue(ctx, forwardHeadersKey{}, h.Clone())
}

// WithoutForwardedHeaders returns ctx carrying no forwarded headers, whatever
// an outer WithForwardedHeaders set (WithForwardedHeaders cannot say that,
// since an empty header is a no-op there). The tool loop uses it for a tool
// call when nothing of the caller's forwarded headers is left to carry once its
// provider directives, which are about its model, are taken out; otherwise the
// call carries the rest (HTTP-Referer, X-Title and the like) by
// WithForwardedHeaders.
func WithoutForwardedHeaders(ctx context.Context) context.Context {
	return context.WithValue(ctx, forwardHeadersKey{}, http.Header{})
}

// BufferedTimeout is how long one non-streaming request may take, its answer
// coming only at the end: a caller waiting on several (the tool loop) bounds
// them all by it.
func BufferedTimeout() time.Duration { return bufferedTimeout }

type noRetryAfterAnswerKey struct{}

// WithoutRetryAfterAnswer marks ctx so a call under it is not sent again to
// another candidate once the router may have charged for it: for a caller that
// must not have one request charged twice (the tool loop's model rounds,
// contract v2 §5.8). Then:
//
//   - a 200 that cannot be used (Error.Unusable) ends the call, as on a tool
//     row, in Complete and in CompleteStream (committed to a frame or not);
//   - in Complete, a 5xx whose body is not JSON with an "error" object ends it
//     too (modelRowMayFallBack); a 429, and a 5xx in the router's error shape,
//     still fall back;
//   - Complete and CompleteStream both record the provider
//     (ResponseMeta.Provider and ResponseMeta.RouterProviderIdentity) as its
//     200 arrives, before the body is read or a frame is delivered.
//
// A stream's non-2xx falls back as without it. Unset, nothing changes.
func WithoutRetryAfterAnswer(ctx context.Context) context.Context {
	return context.WithValue(ctx, noRetryAfterAnswerKey{}, true)
}

func noRetryAfterAnswer(ctx context.Context) bool {
	v, _ := ctx.Value(noRetryAfterAnswerKey{}).(bool)
	return v
}

type responseLimitKey struct{}

// WithResponseLimit bounds the 200 a non-streaming model-row call under ctx
// reads to n bytes: one past it is a 200 that cannot be used
// (Error.Unusable), read no further and not tried on another provider, with
// or without WithoutRetryAfterAnswer (the router may have charged for it). For
// a caller that holds the whole answer and cannot take any size (the tool
// loop's rounds, with WithoutRetryAfterAnswer, design v3 L5).
//
// It does nothing, and a 200 is read whole as when it is unset, when n <= 0;
// on a stream (CompleteStream: its caller bounds what it holds of the frames,
// as the tool loop's ChatStream does); and on a tool row, which keeps its own
// bound (endpoint.Endpoint.MaxResponseBytes) either way.
func WithResponseLimit(ctx context.Context, n int64) context.Context {
	return context.WithValue(ctx, responseLimitKey{}, n)
}

func responseLimit(ctx context.Context) int64 {
	n, _ := ctx.Value(responseLimitKey{}).(int64)
	return n
}

// ForwardedHeadersFrom returns the headers carried by ctx, or nil if none (an
// empty header under WithoutForwardedHeaders). It is exported so a Resolver
// (route mode) can forward the same X-0G-* routing directives on its
// control-plane call to the router. The context key stays unexported, so only
// WithForwardedHeaders and WithoutForwardedHeaders can set it.
func ForwardedHeadersFrom(ctx context.Context) http.Header {
	h, _ := ctx.Value(forwardHeadersKey{}).(http.Header)
	return h
}

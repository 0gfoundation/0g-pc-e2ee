package openaiproxy

import (
	"net/http"
	"strings"
)

// Response headers the gateway's "0g/auto" layer (cmd/gateway/autoroute.go)
// sets: the task the conversation was classified as, the tier the router applied
// (eco, balanced or performance; absent when it named no tier this gateway
// knows), the model whose answer this is — after a retry the request was sent to
// another one too, which only the gateway's "auto retry" log line names — and,
// once the conversation's opening has
// been classified — whether that classification was sealed
// (HeaderAutoClassifierE2EE: sealed or none).
// Exposed to browsers with the rest (corsExposeHeaders).
const (
	HeaderAutoTask           = "X-0G-Auto-Task"
	HeaderAutoTier           = "X-0G-Auto-Tier"
	HeaderAutoModel          = "X-0G-Auto-Model"
	HeaderAutoClassifierE2EE = "X-0G-Auto-Classifier-E2EE"
)

// StripAutoHeaders removes every X-0G-Auto-* header from an upstream response.
// They are this gateway's to say: the cleartext proxy copies the router's
// headers onto the response, where one of these would stand next to the
// gateway's own, or in place of one it left out (a tier it does not know).
// It sees the final response's headers only, not a 1xx's or the trailers.
func StripAutoHeaders(h http.Header) {
	for name := range h {
		// Delete the literal key, as StripCORSHeaders does and for its reason.
		if strings.HasPrefix(http.CanonicalHeaderKey(name), "X-0g-Auto-") {
			delete(h, name)
		}
	}
}

// Credential is the caller's credential as an Authorization value, the one
// the sealed path forwards (see credential).
func Credential(r *http.Request) string { return credential(r) }

// RoutingHeaders is the subset of h the sealed path forwards to the router
// (see routingHeaders).
func RoutingHeaders(h http.Header) http.Header { return routingHeaders(h) }

// CopyPassthroughHeaders adds to w the router response headers the sealed path
// surfaces (see passthroughResponseHeaders), for a caller that relays a router
// answer itself.
func CopyPassthroughHeaders(w http.ResponseWriter, src http.Header) { setPassthrough(w, src) }

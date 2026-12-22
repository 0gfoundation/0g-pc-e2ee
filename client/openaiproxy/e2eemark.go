package openaiproxy

import (
	"net/http"
)

// HeaderE2EE declares whether an exchange was end-to-end encrypted to a provider
// enclave.
//
// It is stamped on every response from the two paths that carry, or could carry,
// inference content: the sealed path and the cleartext passthrough. Operational
// and evidence routes (/healthz, /readyz, /evidences/, the identity endpoints) are
// NOT marked, and a CORS preflight is answered before the mux and so is not
// either. Those responses have no content to make a claim about, and marking them
// would dilute a header whose whole use is "what happened to my prompt".
//
// Within that set it is stamped on BOTH branches on purpose. A marker that
// appeared only on cleartext responses would tell a client nothing it can act on —
// absence would be ambiguous between "sealed" and "an older gateway that does not
// say" — so a client could never assert sealing, only hope for it. Present on both,
// with one of the two values below, it becomes a check: a caller that requires
// privacy can refuse anything that is not E2EEValueSealed, and refuse it on the
// response it actually got rather than on configuration it cannot see.
//
// That matters most for what it is not doing yet. The seal policy this gateway
// is growing has an `auto` mode — seal when a provider can, pass through in
// cleartext when none can — and
// the objection to `auto` is that silent downgrade turns a privacy guarantee into
// a coin flip. This header is what makes the downgrade audible.
//
// One request can be sent twice: the gateway's "0g/auto" retry may go to a model
// on the other path. The marker is then about the whole request, not the attempt
// that answered: sealed only if every attempt was, since a prompt that went out
// in the clear once is not made private by an attempt before or after it.
//
// It is a statement about the CHANNEL, not a verdict on the provider: sealed means
// this request was HPKE-sealed to an attested enclave and the response opened from
// it, which is a different and weaker claim than the §8 response signature having
// verified (see setProvider for the same distinction on X-Provider). Nothing here
// is evidence; it is the gateway reporting which of its two paths served you.
//
// Deprecated: superseded by HeaderEncryptedTransitStatus, which says the same
// thing under the name the router's encrypted_transit rule uses. Both are sent
// for a transition period; read the new one.
const HeaderE2EE = "X-0G-E2EE"

// HeaderEncryptedTransitStatus is HeaderE2EE under its public name
// (0g-router #1215): "encrypted" where HeaderE2EE says "sealed", "plaintext"
// where it says "none". Stamped by MarkE2EE alongside the old header, on the
// same responses and with the same meaning.
const HeaderEncryptedTransitStatus = "X-0G-Encrypted-Transit-Status"

// HeaderEncryptedTransitReason says why a request this gateway would have
// sealed went to the router in the clear: the request field the encrypted
// channel cannot carry, as `field=value` (`response_format=url`), or
// `no_encrypted_provider` when no provider of the model could be sealed to.
// Present only on such a downgrade (encrypted_transit=preferred); absent on a sealed
// response, on cleartext the caller asked for (encrypted_transit=off), on
// the metadata passthrough, which was never going to be sealed, and on an
// "0g/auto" request that is plaintext because it, or its retry, went to a model
// this gateway does not seal: that is the choice of model, not a downgrade.
// Like the status, it is about the whole request: after a retry it may belong
// to the attempt that was not answered with, so to another model than
// HeaderAutoModel names.
const HeaderEncryptedTransitReason = "X-0G-Encrypted-Transit-Reason"

// Values of HeaderEncryptedTransitStatus.
const (
	TransitStatusEncrypted = "encrypted"
	TransitStatusPlaintext = "plaintext"
)

const (
	// E2EEValueSealed: the request was sealed to a provider enclave, every time
	// it was sent, and the response was opened from it — the sealed inference
	// path.
	E2EEValueSealed = "sealed"
	// E2EEValueNone: the request went through the cleartext passthrough to the
	// router — or, for a retried "0g/auto" request, one of its two attempts did,
	// even if the response comes from the sealed one (and so carries X-Provider).
	// Correct and expected for the metadata and discovery surface (the model
	// catalog, provider lists), and the honest answer for a content-bearing
	// surface the passthrough carries (a sealed surface's sub-resources, or a
	// model the gateway does not seal): the router saw whatever transited it.
	E2EEValueNone = "none"
)

// MarkE2EE stamps HeaderE2EE with value on every response h produces. (The
// "0g/auto" retry, outside it, may turn a sealed marker into none.)
//
// Set before h runs, so it is on the wire for a streamed response too — the
// header block of an SSE response is flushed with the first frame, long before the
// handler returns, and a header set afterwards would be silently dropped.
//
// A handler that sets the header itself overwrites this, which is the right
// precedence: the specific path knows better than the wrapper. The reverse proxy is
// the case that needs care rather than precedence — it copies upstream headers with
// Add, so a router that ever emitted this name would APPEND to ours and put two
// values on one response. newRouterProxy strips it upstream-side for that reason,
// the same way it strips the upstream's CORS headers.
//
// It stamps HeaderEncryptedTransitStatus with the matching value too, so the two
// names can never disagree on a response.
func MarkE2EE(value string, h http.Handler) http.Handler {
	status := TransitStatusPlaintext
	if value == E2EEValueSealed {
		status = TransitStatusEncrypted
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(HeaderE2EE, value)
		w.Header().Set(HeaderEncryptedTransitStatus, status)
		if c, ok := r.Context().Value(cleartextKey{}).(*CleartextSent); ok && value != E2EEValueSealed {
			c.sent = true
			c.reason = w.Header().Get(HeaderEncryptedTransitReason)
		}
		h.ServeHTTP(w, r)
	})
}

// StripTransitHeaders removes the encrypted-transit markers from an upstream
// header block, for a reverse proxy that copies upstream headers with Add on
// top of the ones MarkE2EE already set: an upstream that ever sent them would
// otherwise put two contradictory values on one response.
func StripTransitHeaders(h http.Header) {
	h.Del(HeaderE2EE)
	h.Del(HeaderEncryptedTransitStatus)
	h.Del(HeaderEncryptedTransitReason)
}

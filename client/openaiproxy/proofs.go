package openaiproxy

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// Content proofs (SPEC §8.3), the front-door half. A caller that sends
// X-0G-Proof: content gets back X-0G-Proof-Id, an ID with which anyone holding the
// request and the response can later check that they passed through a TEE provider.
//
// The header is this proxy's own: it is never forwarded. Asking for a proof and not
// getting one is always an error, so an answer without X-0G-Proof-Id means only that
// no proof was asked for, or that the proxy predates the header.

const (
	// HeaderProof is the caller's request for a proof: a comma-separated list of
	// kinds, of which ProofContent is the only one there is. Every kind listed is
	// provided, or the request fails.
	HeaderProof = "X-0G-Proof"
	// HeaderProofID is the ID of the content proof (proof.ContentProofID), on the
	// answer to a request that asked for one. It holds the salt, so it is as private
	// as the conversation, and is not logged. On a stream it comes before the enclave
	// has signed: a stream that ends in an error has no proof.
	HeaderProofID = "X-0G-Proof-Id"
	// ProofContent is the HeaderProof value for a content proof.
	ProofContent = "content"
)

// The error codes of a request that asked for a proof and gets none.
const (
	// ErrCodeUnsupportedProof: HeaderProof names a kind this proxy does not know.
	ErrCodeUnsupportedProof = "unsupported_proof"
	// ErrCodeProofNotEnabled: this proxy does not offer proofs.
	ErrCodeProofNotEnabled = "proof_not_enabled"
	// ErrCodeProofUnavailable: this request cannot have one, or no provider can make
	// one right now. Nothing was sent to a provider.
	ErrCodeProofUnavailable = "proof_unavailable"
	// ErrCodeProofMissing: the provider answered and returned no proof.
	ErrCodeProofMissing = "proof_missing"
)

// fieldProof is the sealed field that carries the salt to the enclave. It is this
// proxy's to set, never the caller's.
const fieldProof = "_proof"

// proofRequested reports whether h asks for a content proof. err is non-nil when it
// names a kind of proof this proxy does not know, or none at all.
func proofRequested(h http.Header) (bool, error) {
	values, ok := h[http.CanonicalHeaderKey(HeaderProof)]
	if !ok {
		return false, nil
	}
	content := false
	for _, kind := range strings.Split(strings.Join(values, ","), ",") {
		switch kind = strings.TrimSpace(kind); {
		case kind == "": // an empty list element (RFC 9110 §5.6.1)
		case strings.EqualFold(kind, ProofContent):
			content = true
		default:
			return false, errUnknownProof
		}
	}
	if !content {
		return false, errUnknownProof
	}
	return true, nil
}

var errUnknownProof = fmt.Errorf("%s accepts only %q", HeaderProof, ProofContent)

// ProofGuard answers the requests asking for a proof that next must not serve, so
// that none is answered as if it had not asked: with proofs off, on any endpoint
// other than POST chat completions and messages, and with a header that asks for
// plaintext as well. Mount it over every route, next's cleartext ones included.
//
// A request it lets through has X-0G-Encrypted-Transit: required. A proof is made
// from a sealed request only, and that is the value everything below already reads
// as "never send this in the clear".
func ProofGuard(enabled bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		want, err := proofRequested(r.Header)
		switch {
		case err != nil:
			refuseProof(w, r, http.StatusBadRequest, ErrCodeUnsupportedProof, err.Error()+".")
			return
		case !want:
			next.ServeHTTP(w, r)
			return
		case !enabled:
			refuseProof(w, r, http.StatusNotImplemented, ErrCodeProofNotEnabled,
				"Content proofs are not enabled here. Remove the header "+HeaderProof+" to send this request without one.")
			return
		case !provable(r):
			refuseProof(w, r, http.StatusBadRequest, ErrCodeProofUnavailable, fmt.Sprintf(
				"%s: %s works only on POST %s and POST %s.", HeaderProof, ProofContent, endpoint.Chat.Path, endpoint.Anthropic.Path))
			return
		}
		transit := callerTransit(r)
		if transit == core.TransitOff {
			refuseProof(w, r, http.StatusBadRequest, ErrCodeProofUnavailable, fmt.Sprintf(
				"%s: %s needs an encrypted request, and %s: %s asks for an unencrypted one.",
				HeaderProof, ProofContent, HeaderEncryptedTransit, core.TransitOff))
			return
		}
		// A value that is none of the three is left for the router to refuse.
		if transit != "" || r.Header.Get(HeaderEncryptedTransit) == "" {
			r.Header.Set(HeaderEncryptedTransit, core.TransitRequired)
		}
		next.ServeHTTP(w, r)
	})
}

// provable reports whether r is a request a content proof can be made for: the POST
// of a surface whose profile has them. The trailing-slash form is the same surface
// (the gateway serves it so).
func provable(r *http.Request) bool {
	if r.Method != http.MethodPost {
		return false
	}
	for _, ep := range endpoint.All {
		if path := strings.TrimSuffix(r.URL.Path, "/"); path == ep.Path && wire.ContentProofApplies(ep.Profile) {
			return true
		}
	}
	return false
}

// RefuseProofInClear wraps a handler that sends requests on unencrypted, refusing
// one that asks for a proof before any of it leaves.
func RefuseProofInClear(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, asked := r.Header[http.CanonicalHeaderKey(HeaderProof)]; asked {
			refuseProof(w, r, http.StatusBadRequest, ErrCodeProofUnavailable,
				"This model is not served end-to-end encrypted here, so its answers cannot have a content proof. Nothing was sent. "+
					"Use an encrypted model, or remove the header "+HeaderProof+".")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// refuseProof answers r with a proof error, without reading what is left of its body.
func refuseProof(w http.ResponseWriter, r *http.Request, status int, code, msg string) {
	closeUnread(w, r)
	writeErrorObject(w, status, proofError(code, msg))
}

func proofError(code, msg string) map[string]any {
	return map[string]any{
		"error": map[string]any{"message": msg, "type": "gateway_error", "code": code},
		"_0g":   map[string]any{"source": "gateway"},
	}
}

// proofEnvelope is the error body for a failure of the core that is about the proof
// asked for, or nil.
func proofEnvelope(err error) map[string]any {
	switch {
	case errors.Is(err, core.ErrNoContentProofProvider):
		return proofError(ErrCodeProofUnavailable,
			"No provider of this model can make a content proof right now, and nothing was sent. Retry later, or remove the header "+HeaderProof+".")
	case errors.Is(err, core.ErrContentProofMissing):
		body := proofError(ErrCodeProofMissing,
			"The provider answered without the content proof this request asked for. The request ran and may have been charged.")
		body["_0g"] = map[string]any{"source": "upstream"}
		return body
	}
	return nil
}

// setProofID emits the ID of the content proof this answer has, if one was asked
// for. Like setResKey it must run before WriteHeader or the first body byte.
func setProofID(w http.ResponseWriter, meta *core.ResponseMeta) {
	if meta != nil && meta.ContentProofID != "" {
		w.Header().Set(HeaderProofID, meta.ContentProofID)
	}
}

// changedBySealing names a field the surface's own rewriting (endpoint PreSeal)
// changed, or "". The enclave signs what it receives and the caller hashes what it
// sent, so a proof of a request this proxy rewrote would never verify.
func changedBySealing(sent, sealed wire.Request) string {
	for name, v := range sealed {
		if was, ok := sent[name]; !ok || !bytes.Equal(was, v) {
			return name
		}
	}
	for name := range sent {
		if _, ok := sealed[name]; !ok {
			return name
		}
	}
	return ""
}

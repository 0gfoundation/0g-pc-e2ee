package core

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// Encrypted transit (0g-router issue #1215, step G1). The values of
// `encrypted_transit`, from least to most strict:
//
//   - off: plaintext is fine;
//   - preferred: encrypt when the model can be, otherwise plaintext;
//   - required: encrypt or refuse.
//
// Two parties speak about it, and they are not trusted alike:
//
//   - The CALLER, through its own X-0G-Encrypted-Transit request header, which
//     the front end reads directly — no header reads as preferred, the default.
//     Only this can permit plaintext for a request this client would otherwise
//     seal: the front end marks such a request with WithPlaintextPermitted.
//   - The ROUTER, which merges the account's, the API key's and the header's
//     values and reports the result in route-preview. The router is untrusted
//     (it must never be able to make a sealed model's prompt go out in the
//     clear), so its value can only make the requirement STRICTER: under its
//     required nothing is downgraded, and its off or preferred permit nothing.
//
// Plaintext therefore needs the caller's permission (preferred, or no header)
// AND a router that does not say required. A permission set only in the Console (account or key rules) is not
// honoured here; it would have to reach the gateway by a path the router cannot
// forge.
//
// What this does NOT give a caller that sent preferred is confidentiality from
// the router. Whether a candidate can be prepared for sealing is decided by
// facts the router controls — the candidate list itself, and the endpoints in it
// — so a router that wants the prompt can list nothing, or nothing reachable, and
// receive it in the clear. "Stricter only" holds for the router's encrypted_transit
// VALUE; under preferred the router still decides the OUTCOME. What this client
// does refuse is to downgrade on its own verification's refusal
// (ErrProviderRefused): that is a sign of an attack, not of a model without
// encryption, and answering it with plaintext would point the wrong way.
const (
	TransitOff       = "off"
	TransitPreferred = "preferred"
	TransitRequired  = "required"
)

// ErrNoEncryptedProvider is returned by Complete, CompleteStream and
// SubmitAsync when no candidate could be prepared for sealing — every one
// failed before anything was sent (no key to seal to, a quote that could not
// be fetched) and none was refused by verification — and plaintext is
// permitted: the caller's own header permits it (WithPlaintextPermitted) and
// the router does not say required. The request has reached no provider; the
// front end forwards it in the clear and says why.
//
// Never for a walk that sent a request a provider may have run (sending it again
// in the clear would run it twice) — only one whose every sealed attempt was
// DECLINED, answered 429 or 503 (ErrEncryptedProvidersBusy, which is also this
// error) — one cut short by the walk budget (the caller has already waited all
// of it), one in which this client's own verification refused a candidate
// (ErrProviderRefused), or a caller that went away.
var ErrNoEncryptedProvider = errors.New("no provider could be sealed to: forward the request in the clear")

// ErrEncryptedProvidersBusy is ErrNoEncryptedProvider for a walk that did send:
// every sealed attempt was declined with a 429 or 503, so no provider ran the
// request, and it may go out in the clear on the same terms (the caller permits
// plaintext, the router does not say required). The encrypted providers are full
// or out of service; a front end marks such a downgrade apart from one where
// nothing could be sealed to at all. errors.Is matches both errors.
var ErrEncryptedProvidersBusy error = encryptedProvidersBusy{}

type encryptedProvidersBusy struct{}

func (encryptedProvidersBusy) Error() string {
	return "every encrypted provider declined the request (429 / 503): forward it in the clear"
}
func (encryptedProvidersBusy) Is(target error) bool { return target == ErrNoEncryptedProvider }

// declined reports whether a sealed attempt's failure is one in which the
// provider declined the request rather than ran it — a 429 (over a limit) or 503
// (out of service), answered before any of the response — and in which sending
// it in the clear could be served and should be.
//
// Not when the router refused the caller (AccountRefusal: its rate limit, the
// key's credit limit, …): those come before any provider, and the request sent
// in the clear would be refused the same way, after its prompt had crossed the
// router for nothing. Nor for fair_share_exceeded: the self-hosted pool's cap on
// a wallet holding too many of its places, which another provider would serve —
// on a paid third-party upstream, in the clear, for exactly the heaviest wallets
// the cap is there to hold back (codeFairShareExceeded). Each keeps the walk's
// own error: the caller gets the router's 429 with its Retry-After.
//
// A provider whose own 429 happened to carry one of these codes would not
// overflow either; that errs toward the error, never toward plaintext.
func declined(err error) bool {
	var e *Error
	if !errors.As(err, &e) || (e.Status != http.StatusTooManyRequests && e.Status != http.StatusServiceUnavailable) {
		return false
	}
	body := []byte(e.Body)
	return !AccountRefusal(e.Status, body) && UpstreamErrorCode(body) != codeFairShareExceeded
}

// ErrProviderRefused marks a candidate this client's own verification looked at
// and refused: an attestation quote that did not verify, a quote-bound signer
// the on-chain registry contradicts or does not acknowledge, or a provider the
// provider checks refused. Candidates resolvers wrap such errors so that
// errors.Is finds it (the message is theirs, unchanged).
//
// A walk that met one is never downgraded to plaintext (downgradeUnsent). Not
// because it stops a router that wants the prompt — that router can list nothing
// instead — but because a refused verification is the signal of an attack, and
// the answer to it must be an error someone sees, not the prompt in the clear.
// Failures that say nothing about the provider (a quote that could not be
// fetched, a chain read that failed, a malformed candidate) are not marked:
// they may be how a model without an encrypted provider shows up.
var ErrProviderRefused = errors.New("provider refused by verification")

// ErrNoSealableProvider is the failure of a walk that had no candidate to try —
// the route resolver dropped every one as a supply line (no enclave), or the
// router listed none — when plaintext is not permitted (the caller did not send
// X-0G-Encrypted-Transit: preferred, or the router says required). It is the
// counterpart of ErrNoEncryptedProvider for a request that may not go out in the
// clear, and is returned as an *Error with Status 503: the model's encrypted
// supply is unavailable, which may change.
//
// Only for an EMPTY list. A walk that tried a candidate and failed to prepare it
// keeps that failure — a quote endpoint's 429, a candidate the router sent
// without a canonical_id — with its status and body, so the caller still sees
// what went wrong. (Before supply lines were dropped up front, that last failure
// could name the router's internal address; no candidate the walk tries carries
// one now.)
var ErrNoSealableProvider = errors.New("no provider of this model can be end-to-end encrypted right now, and nothing was sent")

// noSealableError is ErrNoSealableProvider.
type noSealableError struct{}

func (noSealableError) Error() string        { return ErrNoSealableProvider.Error() }
func (noSealableError) Is(target error) bool { return target == ErrNoSealableProvider }

// walkEnd is what a walk that ended without a success returns: the request back
// to go out in the clear when that is permitted (downgradeUnsent); 503
// ErrNoSealableProvider when there was no candidate to try and plaintext is not
// permitted; otherwise the walk's most useful failure.
func walkEnd(ctx context.Context, cands Candidates, walk *candidateWalk, attempted bool, fail walkErr) error {
	if downgradeUnsent(ctx, cands, walk, attempted) {
		if attempted {
			return ErrEncryptedProvidersBusy
		}
		return ErrNoEncryptedProvider
	}
	if cands.Len() == 0 && !canceledBy(ctx) {
		return &Error{Stage: StageUpstream, Status: http.StatusServiceUnavailable, Err: noSealableError{}}
	}
	// fail is set whenever Len() > 0 (a candidate was tried); guard the impossible
	// empty-chain case anyway.
	if fail.err == nil {
		return stageErr(StageUpstream, fmt.Errorf("no provider candidates to try"))
	}
	return fail.err
}

type plaintextPermittedKey struct{}

// WithPlaintextPermitted marks ctx as belonging to a request whose CALLER, in
// its own X-0G-Encrypted-Transit header, permits plaintext, and which the front
// end can forward in the clear. Only a front end that read that header itself
// may set it: nothing the router says can.
func WithPlaintextPermitted(ctx context.Context) context.Context {
	return context.WithValue(ctx, plaintextPermittedKey{}, true)
}

// PlaintextPermittedFrom reports whether WithPlaintextPermitted marked ctx.
func PlaintextPermittedFrom(ctx context.Context) bool {
	v, _ := ctx.Value(plaintextPermittedKey{}).(bool)
	return v
}

// TransitCandidates is implemented by Candidates that know the router's
// encrypted_transit for the request (the route resolver's, from route-preview,
// already folded onto the Transit* values or "").
type TransitCandidates interface {
	EncryptedTransit() string
}

// downgradeUnsent reports whether a walk that ended without a success may be
// handed back to go out in the clear: no provider ran the request (nothing was
// sent, or every sealed attempt was declined with a 429 or 503), the walk was not
// cut short by its budget, no candidate was refused by verification
// (ErrProviderRefused), the caller is still there, the caller permitted
// plaintext (WithPlaintextPermitted), and the router does not veto it by saying
// required. The router's value can only veto; it never grants.
func downgradeUnsent(ctx context.Context, cands Candidates, walk *candidateWalk, attempted bool) bool {
	if (attempted && walk.notDeclined) || walk.exhausted() || walk.refused || canceledBy(ctx) || !PlaintextPermittedFrom(ctx) {
		return false
	}
	if t, ok := cands.(TransitCandidates); ok && t.EncryptedTransit() == TransitRequired {
		return false
	}
	return true
}

// TransitPolicyResolver is implemented by a resolver that can tell the router's
// encrypted_transit for a request without materializing candidates — for a
// front end that must decide, before sealing, what to do with a request that
// cannot be sealed (an async image submit asking for a URL).
type TransitPolicyResolver interface {
	EncryptedTransit(ctx context.Context, ep endpoint.Endpoint, req wire.Request) (string, error)
}

// EncryptedTransit returns the router's encrypted_transit for req: one of the
// Transit* values, or "" when the resolver cannot tell (a static resolver, or a
// router that does not send one). It is the router's word, so callers may use
// it to refuse (required) but never as permission for plaintext.
func (c *Client) EncryptedTransit(ctx context.Context, req wire.Request) (string, error) {
	r, ok := c.resolver.(TransitPolicyResolver)
	if !ok {
		return "", nil
	}
	return r.EncryptedTransit(ctx, c.ep, req)
}

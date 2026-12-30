package core

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/0gfoundation/0g-pc-e2ee/protocol/proof"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// Content proofs (SPEC §8.3). The §8.1 signature covers ciphertext, so only this
// client can check it. When the caller asks for a proof, the request also carries
// a sealed salt, and the enclave signs the plaintext of the turn with it. The
// caller gets an ID that lets anyone holding the request and the response check
// that signature later.
//
// The rule here is that a call asking for a proof never succeeds without one. It
// goes only to a provider that offers proofs, never out in the clear, and fails
// when the enclave returned no content signature. On a stream the last of these is
// known only after the frames were delivered, so it ends the stream with an error.

type contentSaltKey struct{}

// WithContentProof returns ctx carrying salt (wire.NewContentSalt), which makes a
// Complete or CompleteStream under it ask for a content proof and record its ID in
// ResponseMeta.ContentProofID. Use a fresh salt, and so a fresh ctx, for each call.
//
// The salt is as private as the content: with it, a short text can be guessed from
// the signed hashes. It must not be logged or sent to the router.
func WithContentProof(ctx context.Context, salt string) context.Context {
	return context.WithValue(ctx, contentSaltKey{}, salt)
}

// contentSalt is the salt WithContentProof put in ctx, or "" for a call that asks
// for no proof.
func contentSalt(ctx context.Context) string {
	salt, _ := ctx.Value(contentSaltKey{}).(string)
	return salt
}

// ErrNoContentProofProvider is the failure of a call that asked for a content proof
// when the route preview offered providers of the model but none that signs content.
// Nothing was sent. It is returned as an *Error with Status 503, as
// ErrNoSealableProvider is.
var ErrNoContentProofProvider = errors.New("no provider of this model can sign the content of a request right now, and nothing was sent")

// ErrContentProofMissing is the failure of an answer that came without the content
// proof the request asked for. The provider ran the request.
var ErrContentProofMissing = errors.New("the provider returned no content proof for this answer")

// checkContentProof refuses, before anything is resolved, a call that asks for a
// content proof this client cannot deliver.
func (c *Client) checkContentProof(ctx context.Context) error {
	if contentSalt(ctx) == "" {
		return nil
	}
	if !wire.ContentProofApplies(c.ep.Profile) {
		return stageErr(StageRequest, fmt.Errorf("%s does not support content proofs", c.ep.Path))
	}
	if !c.verifyEnabled() {
		// Without the signature fetch nothing would notice a missing proof.
		return stageErr(StageInternal, errors.New("a content proof needs response verification"))
	}
	return nil
}

// candidateFilter is what a walk under ctx asks of each candidate: the caller's
// filter (WithCandidateFilter) and, for a call that asks for a content proof,
// whether the provider offers one. nil when every candidate may be tried.
func candidateFilter(ctx context.Context) func(Provider) bool {
	keep, _ := ctx.Value(candidateFilterKey{}).(func(Provider) bool)
	if contentSalt(ctx) == "" {
		return keep
	}
	return func(p Provider) bool { return p.ContentProof && (keep == nil || keep(p)) }
}

// contentProofID is the ID of the proof the enclave makes for the answer with this
// header, or "" when the call asked for none. An error, which matches
// ErrContentProofMissing, means the answer cannot lead to a proof, whatever the
// enclave signed: it carries no usable chat key, or the provider has no on-chain
// address to look its signer up by.
func contentProofID(ctx context.Context, provider Provider, header http.Header) (string, error) {
	salt := contentSalt(ctx)
	if salt == "" {
		return "", nil
	}
	id, err := proof.ContentProofID{ChatKey: header.Get(headerResKey), Provider: provider.Address, Salt: salt}.Encode()
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrContentProofMissing, err)
	}
	return id, nil
}

// requireContentProof fails when the call asked for a content proof and sig has
// none. It checks presence only: whether the proof matches the request and the
// response is what the caller's own verification says.
func (c *Client) requireContentProof(ctx context.Context, sig proof.ChatSignature) (string, error) {
	if contentSalt(ctx) == "" {
		return "", nil
	}
	if p := sig.ContentProof; p == nil || p.Text == "" || p.Signature == "" {
		c.metricVerifyFail("content_proof")
		return UpstreamUnverifiable, ErrContentProofMissing
	}
	return "", nil
}

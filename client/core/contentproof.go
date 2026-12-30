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
// A call asking for a proof goes only to a provider that offers proofs, and never out
// in the clear. Once a provider has answered, the answer is delivered with or without
// the proof: the §8.1 signature has vouched for it, and it may have been charged. The
// caller finds out from ResponseMeta.ContentProofError.

type contentSaltKey struct{}

// WithContentProof returns ctx carrying salt (wire.NewContentSalt), which makes a
// Complete or CompleteStream under it ask for a content proof and record its ID in
// ResponseMeta.ContentProofID, or why there is none in ContentProofError. Use a fresh
// salt, and so a fresh ctx, for each call.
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
// header, or "" when the call asked for none. It is "" as well for an answer that no
// proof can be looked up for: it carries no usable chat key, or the provider has no
// on-chain address to find its signer by.
func contentProofID(ctx context.Context, provider Provider, header http.Header) string {
	salt := contentSalt(ctx)
	if salt == "" {
		return ""
	}
	id, err := proof.ContentProofID{ChatKey: header.Get(headerResKey), Provider: provider.Address, Salt: salt}.Encode()
	if err != nil {
		return ""
	}
	return id
}

// noteContentProof records why the answer that sig is for has no content proof, when
// the call asked for one. It looks at presence only: whether the proof matches the
// request and the response is what the caller's own verification says.
func (c *Client) noteContentProof(ctx context.Context, provider Provider, header http.Header, sig proof.ChatSignature) {
	if contentSalt(ctx) == "" {
		return
	}
	reason := sig.NoContentProofReason()
	if reason == "" && contentProofID(ctx, provider, header) == "" {
		reason = proof.ContentProofMissing // made, and nobody can look it up
	}
	if reason == "" {
		return
	}
	c.metricVerifyFail("content_proof")
	recordContentProofError(ctx, reason)
}

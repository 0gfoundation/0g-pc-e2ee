package core

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/proof"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// headerResKey is the response header carrying the broker's chatKey (a UUID).
// The client uses it to fetch the §8 signature for the just-received response
// (SPEC §8; broker sets it as ZG-Res-Key). Verification is a second, deferred
// step: the signature is produced at end-of-response, so it is fetched after the
// body (or, for streaming, after the final frame).
const headerResKey = "ZG-Res-Key"

// ErrInvalidRoutingProof identifies a received proof that failed integrity
// checks. Network failures and missing proofs remain unverifiable.
var ErrInvalidRoutingProof = errors.New("invalid routing proof")

// ErrSignatureUnavailable marks a 200 whose §8 signature could not be had: it
// carried no ZG-Res-Key, or the fetch failed. Nothing is proven either way. A
// signature that came and is wrong is ErrResponseNotAuthentic, an
// ErrInvalidRoutingProof from the fetch included.
var ErrSignatureUnavailable = errors.New("the response's signature could not be fetched")

// ErrResponseNotAuthentic marks a 200 that did not open, or whose §8 signature
// came and did not verify. A stream's frame that did not open is not marked.
var ErrResponseNotAuthentic = errors.New("the response did not open or did not verify")

// marked is err, which errors.Is also finds mark in. Its text is err's alone: a
// front end may pass that on, so a mark must not change it.
type marked struct{ err, mark error }

func (m *marked) Error() string   { return m.err.Error() }
func (m *marked) Unwrap() []error { return []error{m.err, m.mark} }

func markErr(err, mark error) error { return &marked{err: err, mark: mark} }

func (c *Client) verificationFailure(err error) (string, error) {
	if errors.Is(err, ErrInvalidRoutingProof) {
		c.metricVerifyFail("signature")
		return UpstreamUnverified, markErr(err, ErrResponseNotAuthentic)
	}
	c.metricVerifyFail("fetch")
	return UpstreamUnverifiable, err
}

// SignatureFetcher retrieves the §8 ChatSignature the broker cached for a
// response, keyed by the chatKey from the ZG-Res-Key header. The transport
// (through the router on /v1/proxy/signature/{chatKey}, or direct to the broker)
// lives entirely behind this interface — an open question tracked in
// 0g-pc-e2ee#48 — so the client core stays indifferent to it. It is content-
// bound and on-chain-anchored, so an untrusted fetch path cannot forge it.
type SignatureFetcher interface {
	FetchSignature(ctx context.Context, provider Provider, chatKey string) (proof.ChatSignature, error)
}

// WithResponseVerification enables §8 response-signature verification (trust-chain
// hop 11). Both a fetcher and a recover function are required; omitting either
// (the default) leaves verification off, so existing callers are unchanged.
//
// recover is the secp256k1/keccak EIP-191 recovery (client/sig.Recover). Keeping
// it injected keeps protocol/proof dependency-light.
func WithResponseVerification(fetch SignatureFetcher, recover proof.RecoverFunc) Option {
	return func(c *Client) {
		c.sigFetcher = fetch
		c.recover = recover
	}
}

// VerifiesResponses reports whether this client verifies every sealed
// response's §8 signature (WithResponseVerification). The gateway's tool loop
// runs only on clients that do: without it nothing authenticates a response's
// `tool`, nor that an enclave produced the response at all.
func (c *Client) VerifiesResponses() bool { return c != nil && c.verifyEnabled() }

// Endpoint is the row this client seals for (WithEndpoint): a tool row names
// its tool in Tool. A nil client has none (the zero Endpoint).
func (c *Client) Endpoint() endpoint.Endpoint {
	if c == nil {
		return endpoint.Endpoint{}
	}
	return c.ep
}

// verifyEnabled reports whether response verification is configured.
func (c *Client) verifyEnabled() bool {
	return c.sigFetcher != nil && c.recover != nil
}

// Both verify functions return the attempt outcome to attribute a failure to,
// alongside the error — this is the ONE place that can tell the three cases apart,
// and they call for very different responses:
//
//   - UpstreamUnverified is the alarming one: a proof was retrieved and did not
//     verify against the grounded signer. That is an integrity claim about a
//     provider, and it is what the runbook pages on.
//   - UpstreamUnverifiable is operational: the proof could not be retrieved at all
//     (the broker is down, or the handle is missing). Nothing is proven either way.
//     Folding it into the line above would let one broker's bad minute page
//     somebody as a provider integrity failure.
//   - UpstreamInternal is ours: the binder we built will not produce its text.
//
// Both are fail-closed regardless — nothing is returned to the caller — so this
// distinction is purely about attribution, never about leniency.

// verifyNonStream verifies a buffered (non-stream) E2EE response, fail-closed. It
// anchors on provider.SignerAddr — the on-chain TEE signer the resolver already
// grounded (hop 5) — never the signature's self-reported address.
func (c *Client) verifyNonStream(ctx context.Context, provider Provider, header http.Header, reqEnv wire.Request, respFrame wire.Response) (string, error) {
	sig, err := c.fetchSig(ctx, provider, header)
	if err != nil {
		return c.verificationFailure(err)
	}
	if err := sig.VerifyE2EE(reqEnv, respFrame, provider.SignerAddr, c.recover); err != nil {
		c.metricVerifyFail("signature")
		return UpstreamUnverified, markErr(fmt.Errorf("response signature: %w", err), ErrResponseNotAuthentic)
	}
	return c.requireContentProof(ctx, sig)
}

// verifyStream verifies a streamed E2EE response after the final frame, using the
// binder the receive loop folded each sealed frame into (no full-response buffer).
func (c *Client) verifyStream(ctx context.Context, provider Provider, header http.Header, binder *proof.StreamBinder) (string, error) {
	want, err := binder.Text()
	if err != nil {
		return UpstreamInternal, err
	}
	sig, err := c.fetchSig(ctx, provider, header)
	if err != nil {
		return c.verificationFailure(err)
	}
	if err := sig.VerifyBoundText(want, proof.SchemeE2EECiphertextStream, provider.SignerAddr, c.recover); err != nil {
		c.metricVerifyFail("signature")
		return UpstreamUnverified, markErr(fmt.Errorf("response signature: %w", err), ErrResponseNotAuthentic)
	}
	return c.requireContentProof(ctx, sig)
}

// metricVerifyFail reports one response-verification failure to the metrics hook
// (no-op when unset), matching logOpenFailure's independence from the debug
// logger. reason is a fixed low-cardinality label ("fetch", "signature" or
// "content_proof", a content proof asked for and not returned).
func (c *Client) metricVerifyFail(reason string) {
	if c.metrics != nil {
		c.metrics.ResponseVerificationFailure(reason)
	}
}

// fetchSig reads the chatKey handle and fetches the signature. A missing header
// with verification enabled is fail-closed: a response we were asked to verify
// carries no way to fetch its proof.
func (c *Client) fetchSig(ctx context.Context, provider Provider, header http.Header) (proof.ChatSignature, error) {
	chatKey := header.Get(headerResKey)
	if chatKey == "" {
		return proof.ChatSignature{}, markErr(fmt.Errorf("response verification enabled but no %s header", headerResKey), ErrSignatureUnavailable)
	}
	sig, err := c.sigFetcher.FetchSignature(ctx, provider, chatKey)
	if errors.Is(err, ErrInvalidRoutingProof) {
		return proof.ChatSignature{}, err
	}
	if err != nil {
		return proof.ChatSignature{}, markErr(fmt.Errorf("fetch signature: %w", err), ErrSignatureUnavailable)
	}
	return sig, nil
}

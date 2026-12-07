package provenance

// timestamp.go verifies a Sigstore bundle as a timestamp: proof that an artifact
// existed by some instant (protocol/GATEWAY-EVIDENCE.md §5.4, §7).
//
// What is used is the bundle's OBSERVER timestamps — the Rekor entry's integrated time,
// an RFC 3161 token from a timestamp authority — which sigstore-go checks against the
// same trust root as the provenance bundles. Who signed is reported, not judged: a
// timestamp only says the bytes existed by then, so anyone may have obtained it, and an
// adversary who obtains one today gets today's time.

import (
	"errors"
	"fmt"
	"time"

	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/verify"
)

// Timestamp is a verified bound on when an artifact existed.
type Timestamp struct {
	// Time is the latest of the bundle's verified observer timestamps: each one is a
	// claim that the artifact existed by then, and taking the latest means no single
	// timestamp source can move it earlier.
	Time time.Time
	// Sources names each verified timestamp, e.g. "Tlog https://rekor.sigstore.dev".
	Sources []string
	// Signer is the signing certificate's subject (a workflow URI, an email), for the
	// report only.
	Signer string
}

// ErrTimestampUnverifiable marks a bundle that did not verify against the embedded
// snapshot of the trust root, because the current one could not be fetched: it may only
// be newer than the snapshot. It is not a finding against the bundle.
var ErrTimestampUnverifiable = errors.New("timestamp cannot be verified")

// VerifyTimestamp verifies raw, a Sigstore bundle, over the artifact whose SHA-256 is
// digest, and returns when it shows the artifact existed.
func (v *Verifier) VerifyTimestamp(digest [32]byte, raw []byte) (Timestamp, error) {
	var b bundle.Bundle
	if err := b.UnmarshalJSON(raw); err != nil {
		return Timestamp{}, fmt.Errorf("the bundle does not parse: %w", err)
	}
	policy := verify.NewPolicy(verify.WithArtifactDigest("sha256", digest[:]), verify.WithoutIdentitiesUnsafe())
	trust := v.trust()
	res, err := trust.sigstore.Verify(&b, policy)
	if err != nil {
		if trust.stale != "" {
			return Timestamp{}, fmt.Errorf("%w: %v; %s", ErrTimestampUnverifiable, err, trust.stale)
		}
		return Timestamp{}, fmt.Errorf("the bundle does not verify: %w", err)
	}
	var ts Timestamp
	for _, t := range res.VerifiedTimestamps {
		if t.Timestamp.After(ts.Time) {
			ts.Time = t.Timestamp
		}
		ts.Sources = append(ts.Sources, t.Type+" "+t.URI)
	}
	if ts.Time.IsZero() {
		return Timestamp{}, errors.New("the bundle verifies but carries no observer timestamp")
	}
	ts.Time = ts.Time.UTC()
	if res.Signature != nil && res.Signature.Certificate != nil {
		ts.Signer = res.Signature.Certificate.SubjectAlternativeName
	}
	return ts, nil
}

// NewWithTrustedRoot is a Verifier that checks against trustedRoot (a Sigstore
// trusted_root.json) and nothing else: no TUF fetch, no registry. It is for offline
// checks with a pinned root, such as test vectors. It has no registry, so it is for
// VerifyTimestamp only.
func NewWithTrustedRoot(trustedRoot []byte) (*Verifier, error) {
	return newVerifier(policyJSON, trustedRoot)
}

// EmbeddedTrustedRoot is the Sigstore trust root snapshot this build carries (fetched on
// snapshotDate), for callers that pin one, such as the test-vector generator.
func EmbeddedTrustedRoot() []byte { return append([]byte(nil), trustedRootJSON...) }

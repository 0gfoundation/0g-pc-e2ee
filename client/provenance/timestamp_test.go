package provenance

import (
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"
)

func sha256Of(t *testing.T, digest string) [32]byte {
	t.Helper()
	b, err := hex.DecodeString(strings.TrimPrefix(digest, "sha256:"))
	if err != nil || len(b) != 32 {
		t.Fatalf("bad digest %s", digest)
	}
	return [32]byte(b)
}

// A real public-good bundle is a timestamp over its artifact: the time is the latest
// of its observer timestamps, and every source is named.
func TestVerifyTimestamp(t *testing.T) {
	v := embedded(t)
	ts, err := v.VerifyTimestamp(sha256Of(t, digestV054), fixture(t, "v0.5.4.cosign-sign.json"))
	if err != nil {
		t.Fatal(err)
	}
	// The bundle's Rekor entry was integrated at 1791975182 (2026-10-14T…Z).
	if rekor := time.Unix(1791975182, 0).UTC(); ts.Time.Before(rekor) {
		t.Errorf("time %s is earlier than the Rekor entry's %s: not the latest observer timestamp", ts.Time, rekor)
	}
	if len(ts.Sources) == 0 || !strings.Contains(strings.Join(ts.Sources, " "), "Tlog") {
		t.Errorf("sources %v do not name the transparency log", ts.Sources)
	}
	if !strings.HasPrefix(ts.Signer, "https://github.com/0gfoundation/0g-serving-broker/") {
		t.Errorf("signer %q is not the broker's workflow", ts.Signer)
	}
}

// The bundle is over one artifact only, and a timestamp for another proves nothing.
func TestVerifyTimestampRejectsOtherArtifact(t *testing.T) {
	v := embedded(t)
	_, err := v.VerifyTimestamp(sha256Of(t, digestV052), fixture(t, "v0.5.4.cosign-sign.json"))
	if err == nil {
		t.Fatal("a bundle verified as a timestamp over an artifact it does not sign")
	}
	if errors.Is(err, ErrTimestampUnverifiable) {
		t.Fatalf("a mismatch against the current root reads as unverifiable: %v", err)
	}
	if _, err := v.VerifyTimestamp(sha256Of(t, digestV054), []byte("{}")); err == nil {
		t.Fatal("an empty bundle verified")
	}
}

func TestNewWithTrustedRoot(t *testing.T) {
	v, err := NewWithTrustedRoot(trustedRootJSON)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.VerifyTimestamp(sha256Of(t, digestV054), fixture(t, "v0.5.4.cosign-sign.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := NewWithTrustedRoot([]byte("{}")); err == nil {
		t.Fatal("an empty trust root loaded")
	}
}

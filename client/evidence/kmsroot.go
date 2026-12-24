package evidence

// kmsroot.go names the KMSes this repository knows and checks a CVM's key provider
// against the one its reader expects.
//
// WHY A BUILT-IN NAME. A KMS root key is 91 bytes of DER: nobody compares that by eye,
// and one copied from the run being checked checks nothing. The root key outlives KMS
// upgrades (bootfacts.go), so it can be written down here once and named. A name says
// WHICH KMS a key is, not that the KMS is approved: nothing uses this list unless the
// caller asks for one of its entries.

import (
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// knownKMSRoots maps a KMS's name to its root CA public key, as a guest logs it (hex of
// the DER SubjectPublicKeyInfo).
//
// phala is Phala Cloud's KMS of that slug: the ca_pubkey at
// https://cloud-api.phala.com/api/v1/kms. Phala Cloud runs others (base, eth, fast-eth)
// with root keys of their own; a CVM on one of those is not on this one.
var knownKMSRoots = map[string]string{
	"phala": "3059301306072a8648ce3d020106082a8648ce3d03010703420004e8e325a477b0bf22800dc927a46c68638938d283fe73d1f9028eeac7028193f3470122193875f598b7addc503e534712ab437b4120776bbac32ddf8897f844ee",
}

// KnownKMSRoots lists the names ParseKMSRoot accepts, sorted.
func KnownKMSRoots() []string {
	names := make([]string, 0, len(knownKMSRoots))
	for name := range knownKMSRoots {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// KMSRootName is the name of the KMS whose root key is id (hex, as logged), or "" for
// one this repository does not know.
func KMSRootName(id string) string {
	for name, key := range knownKMSRoots {
		if strings.EqualFold(id, key) {
			return name
		}
	}
	return ""
}

// KMSRoot is a KMS root key a caller expects a CVM's keys to come from.
type KMSRoot struct {
	// Name is the KMS's name, or "" for a key this repository does not know.
	Name string
	// Key is the root CA public key: lowercase hex of its DER SubjectPublicKeyInfo.
	Key string
}

// ParseKMSRoot reads an expected KMS root: one of KnownKMSRoots, or the root public key
// itself in hex. The key must parse as one, so that a truncated paste is the caller's
// mistake rather than a finding about the CVM.
func ParseKMSRoot(s string) (KMSRoot, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return KMSRoot{}, errors.New("no KMS root given")
	}
	if key, ok := knownKMSRoots[s]; ok {
		return KMSRoot{Name: s, Key: key}, nil
	}
	key := strings.TrimPrefix(s, "0x")
	der, err := hex.DecodeString(key)
	if err != nil {
		return KMSRoot{}, fmt.Errorf("KMS root %q is neither a KMS known here (%s) nor hex", s,
			strings.Join(KnownKMSRoots(), ", "))
	}
	if _, err := x509.ParsePKIXPublicKey(der); err != nil {
		return KMSRoot{}, fmt.Errorf("KMS root %q is not a DER public key: %v", s, err)
	}
	return KMSRoot{Name: KMSRootName(key), Key: key}, nil
}

// String is the KMS's name, or the key where it has none.
func (r KMSRoot) String() string {
	if r.Name != "" {
		return r.Name
	}
	return r.Key
}

// Check says why f does not show a CVM whose keys come from the KMS r names, or nil when
// it does. It fails closed: a log that names no key provider, or not which KMS, has not
// shown it.
func (r KMSRoot) Check(f BootFacts) error {
	switch kp := f.KeyProvider; {
	case f.KeyProviderErr != nil:
		return fmt.Errorf("the key provider is unreadable: %v", f.KeyProviderErr)
	case kp.Kind == "":
		return errors.New("the event log names no key provider")
	case kp.Kind != "kms":
		return fmt.Errorf("the key provider is %s, not a KMS", kp.Kind)
	case kp.ID == "":
		return errors.New("the event log does not say which KMS")
	case !strings.EqualFold(kp.ID, r.Key):
		if name := KMSRootName(kp.ID); name != "" {
			return fmt.Errorf("the keys come from the %s KMS", name)
		}
		return errors.New("the keys come from a KMS with another root key")
	}
	return nil
}

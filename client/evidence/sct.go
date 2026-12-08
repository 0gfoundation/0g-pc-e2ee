package evidence

import (
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

// oidSCTList is the embedded SCT list extension (RFC 6962 §3.3).
var oidSCTList = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}

// ErrNoSCT is returned by IssuanceTime for a leaf that embeds no SCT.
var ErrNoSCT = errors.New("the certificate embeds no Signed Certificate Timestamp")

// IssuanceTime is the certificate's issuance time as §8 defines it: the earliest
// timestamp among the SCTs embedded in the leaf. notBefore does not say when a
// certificate was issued (CAs backdate it); the SCTs do, to the millisecond.
//
// The SCTs' signatures are not verified (§8): the CA signed the list as part of the
// certificate.
func IssuanceTime(leaf *x509.Certificate) (time.Time, error) {
	for _, ext := range leaf.Extensions {
		if !ext.Id.Equal(oidSCTList) {
			continue
		}
		var list []byte
		if rest, err := asn1.Unmarshal(ext.Value, &list); err != nil || len(rest) != 0 {
			return time.Time{}, fmt.Errorf("SCT list extension: not an OCTET STRING")
		}
		return earliestSCT(list)
	}
	return time.Time{}, ErrNoSCT
}

// earliestSCT reads a SignedCertificateTimestampList (RFC 6962 §3.3): a 2-byte
// length, then SCTs each prefixed by a 2-byte length. In a v1 SCT the 8-byte
// millisecond timestamp follows the version byte and the 32-byte log id.
func earliestSCT(list []byte) (time.Time, error) {
	if len(list) < 2 || int(binary.BigEndian.Uint16(list)) != len(list)-2 {
		return time.Time{}, errors.New("SCT list: bad length")
	}
	b := list[2:]
	var earliest uint64
	n := 0
	for len(b) > 0 {
		if len(b) < 2 {
			return time.Time{}, errors.New("SCT list: truncated")
		}
		l := int(binary.BigEndian.Uint16(b))
		if len(b) < 2+l {
			return time.Time{}, errors.New("SCT list: truncated")
		}
		sct := b[2 : 2+l]
		b = b[2+l:]
		if len(sct) < 1+32+8 {
			return time.Time{}, errors.New("SCT list: SCT too short")
		}
		if sct[0] != 0 {
			continue // not v1: no timestamp we know how to read
		}
		ts := binary.BigEndian.Uint64(sct[33:41])
		if n == 0 || ts < earliest {
			earliest = ts
		}
		n++
	}
	if n == 0 {
		return time.Time{}, ErrNoSCT
	}
	return time.UnixMilli(int64(earliest)).UTC(), nil
}

package evidence

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Real Let's Encrypt leaves from the test vectors. The expected times are what
// `openssl x509 -ext ct_precert_scts` prints for the earlier of each leaf's two SCTs;
// each is about an hour after notBefore, which LE backdates.
func TestIssuanceTimeRealLeaves(t *testing.T) {
	for blob, want := range map[string]string{
		"c3f4b620f669793353b63bb2ef5623ceefee4d30e09f55ca9363647e4a42e7be": "2026-12-03T09:52:55.958Z",
		"2ba497ef3087577d167e2ee37d9757248b0aa73d020de900ba49374270959250": "2026-12-01T02:49:57.198Z",
		"6ff5b9685c0133e1d0eaa42ca005e3a614d133b570784e9cd58f33db591e9bf7": "2026-12-03T03:36:31.193Z",
	} {
		pemBytes, err := os.ReadFile(filepath.Join("../../protocol/testdata/gateway-evidence/blobs", blob))
		if err != nil {
			t.Fatal(err)
		}
		chain, err := parseCertChain(pemBytes)
		if err != nil {
			t.Fatal(err)
		}
		got, err := IssuanceTime(chain[0])
		if err != nil {
			t.Fatalf("%s: %v", blob[:8], err)
		}
		if g := got.Format("2006-01-02T15:04:05.000Z"); g != want {
			t.Errorf("%s: issuance %s, want %s", blob[:8], g, want)
		}
		if !got.After(chain[0].NotBefore) {
			t.Errorf("%s: issuance %s not after notBefore %s", blob[:8], got, chain[0].NotBefore)
		}
	}
}

func TestIssuanceTimeNoSCT(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := IssuanceTime(leaf); !errors.Is(err, ErrNoSCT) {
		t.Fatalf("err = %v, want ErrNoSCT", err)
	}
}

func TestEarliestSCTMalformed(t *testing.T) {
	sct := func(version byte, ms uint64) []byte {
		b := make([]byte, 1+32+8+2)
		b[0] = version
		for i := 0; i < 8; i++ {
			b[33+i] = byte(ms >> (56 - 8*i))
		}
		return append([]byte{0, byte(len(b))}, b...)
	}
	list := func(scts ...[]byte) []byte {
		var body []byte
		for _, s := range scts {
			body = append(body, s...)
		}
		return append([]byte{byte(len(body) >> 8), byte(len(body))}, body...)
	}

	got, err := earliestSCT(list(sct(0, 2000), sct(1, 1000), sct(0, 1500)))
	if err != nil || got.UnixMilli() != 1500 {
		t.Errorf("earliest v1 = %v, %v; want 1500ms (the v2 SCT is skipped)", got.UnixMilli(), err)
	}
	if _, err := earliestSCT(list(sct(1, 1000))); !errors.Is(err, ErrNoSCT) {
		t.Errorf("only an unknown version: err = %v, want ErrNoSCT", err)
	}
	good := list(sct(0, 1000))
	for name, b := range map[string][]byte{
		"empty":         nil,
		"length":        append(good, 0),
		"truncated sct": append([]byte{0, 3}, 0, 9, 0),
		"short sct":     list([]byte{0, 2, 0, 0}),
	} {
		if _, err := earliestSCT(b); err == nil || errors.Is(err, ErrNoSCT) {
			t.Errorf("%s: err = %v, want a parse error", name, err)
		}
	}
}

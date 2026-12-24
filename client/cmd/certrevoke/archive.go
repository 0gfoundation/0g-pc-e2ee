package main

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
)

// archive is a checkout of 0g-pc-records' evidence branch.
type archive struct {
	fsys   fs.FS
	domain string

	// What load found, by digest.
	certs      map[string]*x509.Certificate
	unreadable map[string]error
	// final is, for each certificate a CA issued (certID), the digest of the file that
	// stands for it. Certificate Transparency may show the precertificate as well, or
	// instead: other bytes, so another digest, but revoking either revokes both.
	final map[string]string
	// chains are the CA certificates the evidence bundles carry beside each leaf.
	chains [][]*x509.Certificate
}

func (a *archive) evidenceDir() string { return path.Join("evidence", "dstack", a.domain) }
func (a *archive) historyDir() string  { return path.Join("ct-history", a.domain) }

func digest(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// certID names what a CA revokes: a serial number of one issuer. A certificate and its
// precertificate share it.
func certID(c *x509.Certificate) string {
	return digest(c.RawIssuer) + "/" + hex.EncodeToString(c.SerialNumber.Bytes())
}

var oidPoison = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 3}

func isPrecert(c *x509.Certificate) bool {
	for _, e := range c.Extensions {
		if e.Id.Equal(oidPoison) {
			return true
		}
	}
	return false
}

// load reads every certificate on file for the domain: those with evidence and those
// Certificate Transparency showed. One that cannot be read is remembered as such, and
// does not stand in the way of the others.
func (a *archive) load() error {
	a.certs, a.unreadable, a.final, a.chains = map[string]*x509.Certificate{}, map[string]error{}, map[string]string{}, nil
	for _, d := range []string{a.evidenceDir(), a.historyDir()} {
		ents, err := fs.ReadDir(a.fsys, d)
		if err != nil {
			return fmt.Errorf("%w: is -archive a checkout of 0g-pc-records' evidence branch?", err)
		}
		for _, e := range ents {
			sum := e.Name()
			if !e.IsDir() || !sha256Hex.MatchString(sum) || a.certs[sum] != nil {
				continue
			}
			c, err := a.read(sum)
			if err != nil {
				a.unreadable[sum] = err
				continue
			}
			delete(a.unreadable, sum)
			a.certs[sum] = c
			if id := certID(c); a.final[id] == "" || !isPrecert(c) {
				a.final[id] = sum
			}
		}
	}
	return nil
}

// read finds the certificate with this digest in whichever file holds it. The digest is
// of the bytes, so where they came from does not matter.
func (a *archive) read(sum string) (*x509.Certificate, error) {
	files := []string{path.Join(a.historyDir(), sum, "cert.der")}
	quotes, err := fs.ReadDir(a.fsys, path.Join(a.evidenceDir(), sum))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	for _, q := range quotes {
		files = append(files, path.Join(a.evidenceDir(), sum, q.Name(), "bundle", "cert-"+a.domain+".pem"))
	}
	var leaf *x509.Certificate
	why := errors.New("no file holds it")
	for _, f := range files {
		b, err := fs.ReadFile(a.fsys, f)
		if err != nil {
			continue
		}
		ders := [][]byte{b}
		if p, rest := pem.Decode(b); p != nil {
			ders = nil
			for ; p != nil; p, rest = pem.Decode(rest) {
				ders = append(ders, p.Bytes)
			}
		}
		if digest(ders[0]) != sum {
			continue
		}
		c, err := x509.ParseCertificate(ders[0])
		if err != nil {
			why = err
			continue
		}
		leaf = c
		var chain []*x509.Certificate
		for _, der := range ders[1:] {
			if ca, err := x509.ParseCertificate(der); err == nil {
				chain = append(chain, ca)
			}
		}
		if len(chain) > 0 {
			a.chains = append(a.chains, chain)
		}
	}
	if leaf == nil {
		return nil, why
	}
	return leaf, nil
}

// find is the certificate to act on for a digest someone named: the certificate itself
// when the digest is its precertificate's.
func (a *archive) find(sum string) (string, *x509.Certificate, error) {
	c := a.certs[sum]
	if c == nil {
		if err := a.unreadable[sum]; err != nil {
			return "", nil, fmt.Errorf("certificate %s cannot be read from the archive: %w", sum, err)
		}
		return "", nil, fmt.Errorf("certificate %s is not in the archive", sum)
	}
	f := a.final[certID(c)]
	return f, a.certs[f], nil
}

// all lists every certificate once, by the digest find gives.
func (a *archive) all() []string {
	out := make([]string, 0, len(a.final))
	for _, sum := range a.final {
		out = append(out, sum)
	}
	sort.Strings(out)
	return out
}

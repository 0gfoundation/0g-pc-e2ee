package dcap

// archived.go verifies a quote long after it was made, against collateral captured
// when it was archived (protocol/GATEWAY-EVIDENCE.md §5.2, §6.2 V3, §7).
//
// Intel PCS serves only the current collateral, so a verifier checking a certificate
// months later cannot ask Intel what the TCB Info said then. The archiver saved Intel's
// responses verbatim; this replays them to go-tdx-guest by URL, and verifies at an
// instant derived from Intel-signed dates rather than from anyone's clock.

import (
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/go-tdx-guest/verify"
)

// ErrCannotVerify marks a check that could not run: the capture lacks an item the
// verifier needs, an item it holds cannot be read, or the quote is a version this
// verifier does not define. It is not a finding against the quote (§6.2: incomplete).
var ErrCannotVerify = errors.New("cannot verify")

// Capture is a collateral capture as archived (§5.2).
type Capture struct {
	CapturedAt time.Time         `json:"captured_at"`
	Responses  []CaptureResponse `json:"responses"`
}

// CaptureResponse is one Intel PCS response, keyed by the URL go-tdx-guest requests.
type CaptureResponse struct {
	URL     string            `json:"url"`
	Source  string            `json:"source"`
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers"`
	Body    []byte            `json:"body_base64"`
}

// ParseCapture decodes a capture file.
func ParseCapture(b []byte) (*Capture, error) {
	var c Capture
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("%w: collateral capture: %v", ErrCannotVerify, err)
	}
	return &c, nil
}

// IssuedAt is the latest Intel-signed issue date in the capture: TCB Info's and QE
// Identity's issueDate, and each CRL's thisUpdate. Every item was issued no later than
// this, so evaluating at or after it never rejects an item for being too new.
func (c *Capture) IssuedAt() (time.Time, error) {
	var latest time.Time
	var tcb, qe bool
	for _, r := range c.Responses {
		var issued time.Time
		switch {
		case strings.Contains(r.URL, "/tdx/certification/v4/tcb?"):
			var b struct {
				TcbInfo struct {
					IssueDate time.Time `json:"issueDate"`
				} `json:"tcbInfo"`
			}
			if err := json.Unmarshal(r.Body, &b); err != nil || b.TcbInfo.IssueDate.IsZero() {
				return time.Time{}, fmt.Errorf("%w: TCB Info has no readable issueDate", ErrCannotVerify)
			}
			issued, tcb = b.TcbInfo.IssueDate, true
		case strings.Contains(r.URL, "/tdx/certification/v4/qe/identity"):
			var b struct {
				EnclaveIdentity struct {
					IssueDate time.Time `json:"issueDate"`
				} `json:"enclaveIdentity"`
			}
			if err := json.Unmarshal(r.Body, &b); err != nil || b.EnclaveIdentity.IssueDate.IsZero() {
				return time.Time{}, fmt.Errorf("%w: QE Identity has no readable issueDate", ErrCannotVerify)
			}
			issued, qe = b.EnclaveIdentity.IssueDate, true
		default: // the PCK CRL and the root CA CRL
			crl, err := x509.ParseRevocationList(r.Body)
			if err != nil {
				return time.Time{}, fmt.Errorf("%w: %s is not a CRL: %v", ErrCannotVerify, r.URL, err)
			}
			issued = crl.ThisUpdate
		}
		if issued.After(latest) {
			latest = issued
		}
	}
	if !tcb || !qe {
		return time.Time{}, fmt.Errorf("%w: the capture lacks TCB Info or QE Identity", ErrCannotVerify)
	}
	return latest.UTC(), nil
}

// EvalTime is the instant §7 evaluates the capture at for a certificate valid from
// notBefore: t = max(notBefore, IssuedAt).
func (c *Capture) EvalTime(notBefore time.Time) (time.Time, error) {
	issued, err := c.IssuedAt()
	if err != nil {
		return time.Time{}, err
	}
	if notBefore.After(issued) {
		return notBefore.UTC(), nil
	}
	return issued, nil
}

// captureGetter serves a capture's responses by URL and remembers any URL it did not
// have, so a missing item reads as a check that could not run rather than as a
// verification failure.
type captureGetter struct {
	byURL  map[string]CaptureResponse
	mu     sync.Mutex
	missed []string
}

func (g *captureGetter) Get(u string) (map[string][]string, []byte, error) {
	r, ok := g.byURL[u]
	if !ok || r.Status != 200 {
		g.mu.Lock()
		g.missed = append(g.missed, u)
		g.mu.Unlock()
		return nil, nil, fmt.Errorf("the capture has no response for %s", u)
	}
	h := make(map[string][]string, len(r.Headers))
	for k, v := range r.Headers {
		h[k] = []string{v}
	}
	return h, append([]byte(nil), r.Body...), nil
}

// quoteVersion is the only quote format the spec defines (§3.3).
const quoteVersion = 4

func checkVersion(raw []byte) error {
	if len(raw) < 2 {
		return fmt.Errorf("%w: quote is too short", ErrCannotVerify)
	}
	if v := binary.LittleEndian.Uint16(raw); v != quoteVersion {
		return fmt.Errorf("%w: quote version %d; only version %d is defined", ErrCannotVerify, v, quoteVersion)
	}
	return nil
}

// VerifyArchived DCAP-verifies a raw quote using only the capture's collateral,
// revocation included, at the capture's evaluation time (§7). It returns that time.
// An error wrapping ErrCannotVerify means the check could not run; any other error is
// a verification failure.
func VerifyArchived(raw []byte, c *Capture, notBefore time.Time) (time.Time, error) {
	if err := checkVersion(raw); err != nil {
		return time.Time{}, err
	}
	t, err := c.EvalTime(notBefore)
	if err != nil {
		return time.Time{}, err
	}
	g := &captureGetter{byURL: map[string]CaptureResponse{}}
	for _, r := range c.Responses {
		g.byURL[r.URL] = r
	}
	opts := verify.DefaultOptions()
	opts.GetCollateral = true
	opts.CheckRevocations = true
	opts.Getter = g
	opts.Now = &verify.TimeSet{PckCertChain: t, TcbInfo: t, QeIdentity: t, PckCrl: t, RootCaCrl: t}
	err = verify.RawTdxQuote(raw, opts)
	if len(g.missed) > 0 {
		return t, fmt.Errorf("%w: the capture lacks %s", ErrCannotVerify, strings.Join(g.missed, ", "))
	}
	if err != nil {
		return t, fmt.Errorf("dcap: %w", err)
	}
	return t, nil
}

// Current is the quote checked against collateral as Intel serves it now (§6.2 V3,
// §7): whether its PCK certificate has been revoked since, and the TCB status it has
// today.
type Current struct {
	// Ran is false when current collateral could not be obtained; Err says why.
	Ran bool
	// Revoked is set when Intel has revoked the quote's PCK certificate or its CA.
	Revoked bool
	// Err is the verification error under current collateral, nil when it passes.
	// Anything other than a revocation is reported, not held against the record: a
	// platform that has since fallen behind on TCB was not necessarily behind then.
	Err error
}

// VerifyCurrent checks raw against collateral fetched now from Intel PCS, or from a
// PCCS mirror when pccsBase is set.
func VerifyCurrent(raw []byte, pccsBase string) Current {
	if err := checkVersion(raw); err != nil {
		return Current{Err: err}
	}
	opts := verify.DefaultOptions()
	opts.GetCollateral = true
	opts.CheckRevocations = true
	if g := (Config{PCCSBaseURL: pccsBase}).effectiveGetter(); g != nil {
		opts.Getter = g
	}
	err := verify.RawTdxQuote(raw, opts)
	switch {
	case err == nil:
		return Current{Ran: true}
	case strings.Contains(err.Error(), " was revoked at "):
		return Current{Ran: true, Revoked: true, Err: err}
	case isFetchError(err):
		return Current{Err: err}
	}
	return Current{Ran: true, Err: err}
}

// isFetchError reports whether verification stopped because collateral could not be
// fetched, which says nothing about the quote.
func isFetchError(err error) bool {
	var crl verify.CRLUnavailableErr
	if errors.As(err, &crl) {
		return true
	}
	s := err.Error()
	return strings.Contains(s, "unable to receive") || strings.Contains(s, "could not receive")
}

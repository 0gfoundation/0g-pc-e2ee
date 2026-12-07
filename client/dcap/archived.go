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

// itemDates reads one capture item's Intel-signed validity window: TCB Info's and QE
// Identity's issueDate and nextUpdate, a CRL's thisUpdate and nextUpdate.
func itemDates(r CaptureResponse) (kind string, issued, next time.Time, err error) {
	switch {
	case strings.Contains(r.URL, "/tdx/certification/v4/tcb?"):
		var b struct {
			TcbInfo struct {
				IssueDate  time.Time `json:"issueDate"`
				NextUpdate time.Time `json:"nextUpdate"`
			} `json:"tcbInfo"`
		}
		if err := json.Unmarshal(r.Body, &b); err != nil || b.TcbInfo.IssueDate.IsZero() || b.TcbInfo.NextUpdate.IsZero() {
			return "", time.Time{}, time.Time{}, fmt.Errorf("%w: TCB Info has no readable issueDate and nextUpdate", ErrCannotVerify)
		}
		return "TCB Info", b.TcbInfo.IssueDate, b.TcbInfo.NextUpdate, nil
	case strings.Contains(r.URL, "/tdx/certification/v4/qe/identity"):
		var b struct {
			EnclaveIdentity struct {
				IssueDate  time.Time `json:"issueDate"`
				NextUpdate time.Time `json:"nextUpdate"`
			} `json:"enclaveIdentity"`
		}
		if err := json.Unmarshal(r.Body, &b); err != nil || b.EnclaveIdentity.IssueDate.IsZero() || b.EnclaveIdentity.NextUpdate.IsZero() {
			return "", time.Time{}, time.Time{}, fmt.Errorf("%w: QE Identity has no readable issueDate and nextUpdate", ErrCannotVerify)
		}
		return "QE Identity", b.EnclaveIdentity.IssueDate, b.EnclaveIdentity.NextUpdate, nil
	default: // the PCK CRL and the root CA CRL
		crl, err := x509.ParseRevocationList(r.Body)
		if err != nil {
			return "", time.Time{}, time.Time{}, fmt.Errorf("%w: %s is not a CRL: %v", ErrCannotVerify, r.URL, err)
		}
		if crl.NextUpdate.IsZero() {
			return "", time.Time{}, time.Time{}, fmt.Errorf("%w: the CRL at %s has no nextUpdate", ErrCannotVerify, r.URL)
		}
		return "the CRL at " + r.URL, crl.ThisUpdate, crl.NextUpdate, nil
	}
}

// IssuedAt is the latest Intel-signed issue date in the capture: TCB Info's and QE
// Identity's issueDate, and each CRL's thisUpdate. Every item was issued no later than
// this, so evaluating at or after it never rejects an item for being too new.
func (c *Capture) IssuedAt() (time.Time, error) {
	issued, _, _, err := c.window()
	return issued, err
}

// ExpiresAt is the earliest nextUpdate in the capture, and names the item it belongs
// to. The capture says nothing about any instant from then on.
func (c *Capture) ExpiresAt() (time.Time, string, error) {
	_, next, item, err := c.window()
	return next, item, err
}

// window is the span the capture vouches for: from the latest issue date to the
// earliest nextUpdate.
func (c *Capture) window() (issued, next time.Time, nextItem string, err error) {
	var tcb, qe bool
	for _, r := range c.Responses {
		kind, i, n, err := itemDates(r)
		if err != nil {
			return time.Time{}, time.Time{}, "", err
		}
		tcb = tcb || kind == "TCB Info"
		qe = qe || kind == "QE Identity"
		if i.After(issued) {
			issued = i
		}
		if next.IsZero() || n.Before(next) {
			next, nextItem = n, kind
		}
	}
	if !tcb || !qe {
		return time.Time{}, time.Time{}, "", fmt.Errorf("%w: the capture lacks TCB Info or QE Identity", ErrCannotVerify)
	}
	return issued.UTC(), next.UTC(), nextItem, nil
}

// EvalTime is the instant §7 evaluates the capture at: t = max(floor, IssuedAt), where
// floor is the latest of the leaf's notBefore and the quote's timestamp.
func (c *Capture) EvalTime(floor time.Time) (time.Time, error) {
	issued, err := c.IssuedAt()
	if err != nil {
		return time.Time{}, err
	}
	if floor.After(issued) {
		return floor.UTC(), nil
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
// revocation included, at the capture's evaluation time max(floor, IssuedAt) (§7). It
// returns that time. A capture whose earliest nextUpdate is not after that time cannot
// verify. An error wrapping ErrCannotVerify means the check could not run;
// any other error is a verification failure.
func VerifyArchived(raw []byte, c *Capture, floor time.Time) (time.Time, error) {
	if err := checkVersion(raw); err != nil {
		return time.Time{}, err
	}
	t, err := c.EvalTime(floor)
	if err != nil {
		return time.Time{}, err
	}
	// A capture past its nextUpdate at t is no evidence either way about t: Intel may
	// have published different collateral by then. That is a capture that cannot vouch
	// for the quote, not a finding against it (§7) — typically a timestamp obtained
	// long after the capture.
	if next, item, err := c.ExpiresAt(); err != nil {
		return time.Time{}, err
	} else if !t.Before(next) {
		return t, fmt.Errorf("%w: the capture expired at %s (%s nextUpdate), not after the evaluation time %s",
			ErrCannotVerify, next.Format(time.RFC3339), item, t.Format(time.RFC3339))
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

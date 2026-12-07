package dcap

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

// A collateral capture filed with a real record (staging, 2026-12-07); the gateway
// evidence vectors hold it by content hash.
const captureBlob = "../../protocol/testdata/gateway-evidence/blobs/310b864b6d933e895a737f35d4f75fc14858116a7a7f253e225541bd231432cc"

func loadCapture(t *testing.T) *Capture {
	t.Helper()
	b, err := os.ReadFile(captureBlob)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ParseCapture(b)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// IssuedAt is the latest of the four Intel-signed dates, recomputed here item by item.
func TestCaptureIssuedAtIsTheLatestSignedDate(t *testing.T) {
	c := loadCapture(t)
	var want time.Time
	seen := 0
	for _, r := range c.Responses {
		var d time.Time
		switch {
		case strings.Contains(r.URL, "/tcb?"):
			var b struct {
				TcbInfo struct{ IssueDate time.Time } `json:"tcbInfo"`
			}
			if err := json.Unmarshal(r.Body, &b); err != nil {
				t.Fatal(err)
			}
			d = b.TcbInfo.IssueDate
		case strings.Contains(r.URL, "/qe/identity"):
			var b struct {
				EnclaveIdentity struct{ IssueDate time.Time } `json:"enclaveIdentity"`
			}
			if err := json.Unmarshal(r.Body, &b); err != nil {
				t.Fatal(err)
			}
			d = b.EnclaveIdentity.IssueDate
		default:
			crl, err := x509.ParseRevocationList(r.Body)
			if err != nil {
				t.Fatal(err)
			}
			d = crl.ThisUpdate
		}
		seen++
		if d.After(want) {
			want = d
		}
	}
	if seen != 4 {
		t.Fatalf("capture has %d responses, want TCB Info, QE Identity and two CRLs", seen)
	}
	got, err := c.IssuedAt()
	if err != nil {
		t.Fatal(err)
	}
	if !got.Equal(want) {
		t.Fatalf("IssuedAt %s, want %s", got, want)
	}

	// t = max(notBefore, issued).
	if et, _ := c.EvalTime(want.Add(-time.Hour)); !et.Equal(want) {
		t.Errorf("EvalTime before issue: %s, want %s", et, want)
	}
	later := want.Add(time.Hour)
	if et, _ := c.EvalTime(later); !et.Equal(later) {
		t.Errorf("EvalTime after issue: %s, want %s", et, later)
	}
}

func TestCaptureWithoutTCBInfoCannotVerify(t *testing.T) {
	c := loadCapture(t)
	var kept []CaptureResponse
	for _, r := range c.Responses {
		if !strings.Contains(r.URL, "/tcb?") {
			kept = append(kept, r)
		}
	}
	c.Responses = kept
	if _, err := c.IssuedAt(); !errors.Is(err, ErrCannotVerify) {
		t.Fatalf("IssuedAt without TCB Info: %v, want ErrCannotVerify", err)
	}
}

func TestVerifyArchivedRejectsUnknownQuoteVersion(t *testing.T) {
	raw := make([]byte, 64)
	raw[0] = 5
	if _, err := VerifyArchived(raw, loadCapture(t), time.Time{}); !errors.Is(err, ErrCannotVerify) {
		t.Fatalf("version 5 quote: %v, want ErrCannotVerify", err)
	}
}

// A capture evaluated at or after its earliest nextUpdate says nothing about that
// instant: the check cannot run, which is not a finding against the quote.
func TestVerifyArchivedExpiredCaptureCannotVerify(t *testing.T) {
	c := loadCapture(t)
	next, item, err := c.ExpiresAt()
	if err != nil {
		t.Fatal(err)
	}
	issued, _ := c.IssuedAt()
	if !next.After(issued) {
		t.Fatalf("capture expires %s, not after it was issued %s", next, issued)
	}
	raw := make([]byte, 64)
	raw[0] = quoteVersion
	for _, floor := range []time.Time{next, next.Add(time.Hour)} {
		_, err := VerifyArchived(raw, c, floor)
		if !errors.Is(err, ErrCannotVerify) || !strings.Contains(err.Error(), item) {
			t.Errorf("floor %s: %v, want ErrCannotVerify naming %s", floor, err, item)
		}
	}
	// Just before it, the check runs (and fails, the quote being junk).
	if _, err := VerifyArchived(raw, c, next.Add(-time.Second)); err == nil || errors.Is(err, ErrCannotVerify) {
		t.Errorf("floor before nextUpdate: %v, want a verification failure", err)
	}
}

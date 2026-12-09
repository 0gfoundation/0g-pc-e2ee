package certcheck

import (
	"encoding/hex"
	"fmt"
	"sort"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/evidence"
	"github.com/0gfoundation/0g-pc-e2ee/client/registry"
)

// StepTitles name the steps of protocol/GATEWAY-EVIDENCE.md §6.2, V1 to V7.
var StepTitles = [len(evidence.StepNames)]string{"names", "bundle", "quote", "binding", "event log", "code identity", "os image"}

// Report is a certificate's result in a form that serializes plainly to JSON: what the
// browser build returns, and what pcverify prints. Times are RFC 3339 in UTC, digests
// lowercase hex; an empty field was not established.
type Report struct {
	Domain     string         `json:"domain"`
	CertSHA256 string         `json:"cert_sha256"`
	Status     string         `json:"status"`  // attested, attestation_incomplete, attestation_failed, no_record
	Records    []RecordReport `json:"records"` // passing records first: the status rests on them
}

// RecordReport is one record (one quote filed for the certificate).
type RecordReport struct {
	QuoteSHA256     string          `json:"quote_sha256"`
	Outcome         string          `json:"outcome"` // pass, fail, incomplete
	Steps           []StepReport    `json:"steps"`
	NotBefore       string          `json:"not_before,omitempty"`
	Issued          string          `json:"issued,omitempty"` // the earliest embedded SCT (§8)
	Timestamp       string          `json:"timestamp,omitempty"`
	TimestampFile   string          `json:"timestamp_file,omitempty"`
	TimestampSigner string          `json:"timestamp_signer,omitempty"`
	DCAPTime        string          `json:"dcap_time,omitempty"`
	Capture         string          `json:"capture,omitempty"`
	Current         string          `json:"current,omitempty"` // the check against today's collateral, when it ran
	MRConfigVersion int             `json:"mr_config_version,omitempty"`
	ComposeHash     string          `json:"compose_hash,omitempty"`
	Release         string          `json:"release,omitempty"`
	OSImage         string          `json:"os_image,omitempty"`
	RTMR0           string          `json:"rtmr0,omitempty"`
	ComposeApproval *ApprovalReport `json:"compose_approval,omitempty"`
	OSImageApproval *ApprovalReport `json:"os_image_approval,omitempty"`
}

// StepReport is one step of a record.
type StepReport struct {
	Step    string `json:"step"` // V1 … V7
	Title   string `json:"title"`
	Outcome string `json:"outcome"` // pass, fail, incomplete, skipped
	Detail  string `json:"detail"`
}

// ApprovalReport is the registry's verdict on one of a record's values (§8). A step the
// stand-in decided has none.
type ApprovalReport struct {
	Source     string `json:"source"`
	Outcome    string `json:"outcome"` // approved, rejected, unknown
	Detail     string `json:"detail"`
	Env        string `json:"env"`
	ChainID    uint64 `json:"chain_id"`
	Contract   string `json:"contract,omitempty"`
	Block      uint64 `json:"block,omitempty"` // the finalized block the record was read at
	RecordID   string `json:"record_id"`
	Backfilled bool   `json:"backfilled,omitempty"`
}

// NewReport converts a result.
func NewReport(res evidence.CertResult) Report {
	rep := Report{Domain: res.Domain, CertSHA256: res.CertSHA256, Status: string(res.Status), Records: []RecordReport{}}
	recs := append([]evidence.RecordResult(nil), res.Records...)
	sort.SliceStable(recs, func(i, j int) bool { return recs[i].Outcome == evidence.Pass && recs[j].Outcome != evidence.Pass })
	for _, r := range recs {
		rr := RecordReport{
			QuoteSHA256: r.QuoteSHA256, Outcome: string(r.Outcome),
			NotBefore: rfc3339(r.NotBefore), Issued: rfc3339(r.Issued),
			Timestamp: rfc3339(r.Timestamp), TimestampFile: r.TimestampFile, TimestampSigner: r.TimestampSigner,
			DCAPTime: rfc3339(r.DCAPTime), Capture: r.Capture,
			MRConfigVersion: r.MRConfigVersion, ComposeHash: r.ComposeHash, Release: r.Release,
			OSImage: r.OSImage, RTMR0: r.RTMR0,
			ComposeApproval: approval(r.ComposeApproval), OSImageApproval: approval(r.OSImageApproval),
		}
		for i, s := range r.Steps {
			rr.Steps = append(rr.Steps, StepReport{evidence.StepNames[i], StepTitles[i], string(s.Outcome), s.Detail})
		}
		switch c := r.Current; {
		case c == nil:
		case !c.Ran:
			rr.Current = fmt.Sprintf("not checked: %v", c.Err)
		case c.Err == nil:
			rr.Current = "verifies against today's collateral (not revoked, TCB UpToDate)"
		default:
			rr.Current = c.Err.Error()
		}
		rep.Records = append(rep.Records, rr)
	}
	return rep
}

// ApprovalSource says which §8 source decided a step: v is nil for the stand-in.
func ApprovalSource(v *registry.Verdict) string {
	if v == nil {
		return "stand-in"
	}
	if v.Deployment == nil {
		return fmt.Sprintf("%s registry, chain %d", v.Env, v.ChainID)
	}
	src := fmt.Sprintf("%s registry %s, chain %d, read at block %d", v.Env, v.Deployment.Address, v.ChainID, v.Finalized.Number)
	if v.Backfilled {
		src += ", by backfilled records (issued before its first deployment)"
	}
	return src
}

func approval(v *registry.Verdict) *ApprovalReport {
	if v == nil {
		return nil
	}
	a := &ApprovalReport{
		Source: ApprovalSource(v), Outcome: string(v.Outcome), Detail: v.Detail,
		Env: v.Env, ChainID: v.ChainID, RecordID: hex.EncodeToString(v.RecordID[:]), Backfilled: v.Backfilled,
	}
	if v.Deployment != nil {
		a.Contract, a.Block = v.Deployment.Address, v.Finalized.Number
	}
	return a
}

func rfc3339(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

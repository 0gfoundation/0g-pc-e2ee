package certcheck

import (
	"encoding/hex"
	"fmt"
	"sort"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/evidence"
	"github.com/0gfoundation/0g-pc-e2ee/client/registry"
)

// StepTitles name the steps of protocol/GATEWAY-EVIDENCE.md §6.2, V1 to V6.
var StepTitles = [len(evidence.StepNames)]string{"evidence", "quote", "binding", "os image", "event log", "code identity"}

// Report is a certificate's result in a form that serializes plainly to JSON: what
// `pcverify cert -json` prints for each certificate. Times are RFC 3339 in UTC, digests
// lowercase hex; an empty field was not established.
type Report struct {
	Domain     string         `json:"domain"`
	CertSHA256 string         `json:"cert_sha256"`
	Status     string         `json:"status"`  // attested, attestation_incomplete, attestation_failed, no_record, revoked
	Records    []RecordReport `json:"records"` // passing records first: the status rests on them
	// Revocation is the check against the CA's CRL (§6.4). Absent when no record holds
	// the certificate; its state is not_checked under -no-revocation.
	Revocation *RevocationReport `json:"revocation,omitempty"`
}

// RevocationReport is a certificate's §6.4 result.
type RevocationReport struct {
	State      string `json:"state"` // not_revoked, revoked, unknown, expired, not_checked
	URL        string `json:"url,omitempty"`
	RevokedAt  string `json:"revoked_at,omitempty"`
	Reason     string `json:"reason,omitempty"` // RFC 5280 CRLReason name
	ThisUpdate string `json:"this_update,omitempty"`
	NextUpdate string `json:"next_update,omitempty"`
	Detail     string `json:"detail"`
}

// NewRevocationReport converts a §6.4 result; nil for nil.
func NewRevocationReport(rc *evidence.RevocationCheck) *RevocationReport {
	if rc == nil {
		return nil
	}
	return &RevocationReport{
		State: string(rc.State), URL: rc.URL, RevokedAt: rfc3339(rc.RevokedAt), Reason: rc.Reason,
		ThisUpdate: rfc3339(rc.ThisUpdate), NextUpdate: rfc3339(rc.NextUpdate), Detail: rc.Detail,
	}
}

// Document is the whole output of `pcverify cert -json`: the reports and what produced
// them. A reader that republishes it (the trust website) keeps it whole, so that each
// conclusion carries the version that reached it and the time it was reached.
type Document struct {
	Pcverify    Build  `json:"pcverify"`
	Domain      string `json:"domain"`
	Environment string `json:"environment,omitempty"` // the registry's environment, when known
	GeneratedAt string `json:"generated_at"`
	Online      bool   `json:"online"`     // whether quotes were also checked against today's collateral
	Revocation  bool   `json:"revocation"` // whether certificates were checked against their CA's CRL
	// Status is the run's, in agreement with the exit code: the worst certificate's
	// (attestation_failed or no_record, then revoked, then attestation_incomplete), and
	// attestation_failed when a certificate is revoked and its records are incomplete.
	// It names one certificate's trouble, so read each report before treating revoked
	// as nothing left to look at.
	Status       string   `json:"status"`
	Certificates []Report `json:"certificates"`
}

// Build names the pcverify that produced a Document: its module version, the commit it
// was built from when the build recorded one, and the Go toolchain.
type Build struct {
	Version  string `json:"version"`
	Revision string `json:"revision,omitempty"`
	Modified bool   `json:"modified,omitempty"` // built from a tree with uncommitted changes
	Go       string `json:"go"`
}

// RecordReport is one record (one quote filed for the certificate).
type RecordReport struct {
	QuoteSHA256     string          `json:"quote_sha256"`
	Outcome         string          `json:"outcome"` // pass, fail, incomplete
	Steps           []StepReport    `json:"steps"`
	NotBefore       string          `json:"not_before,omitempty"`
	NotAfter        string          `json:"not_after,omitempty"`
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
	AppID           string          `json:"app_id,omitempty"`          // the CVM, from the event log once it replays (V5)
	InstanceID      string          `json:"instance_id,omitempty"`     // likewise
	KeyProvider     string          `json:"key_provider,omitempty"`    // likewise: kms, local, tpm or none
	KeyProviderID   string          `json:"key_provider_id,omitempty"` // for a KMS, its root CA public key (hex DER)
	KMSNode         string          `json:"kms_node,omitempty"`        // dstack 0.5 only: the measurement of the KMS node that served the keys
	ComposeApproval *ApprovalReport `json:"compose_approval,omitempty"`
	OSImageApproval *ApprovalReport `json:"os_image_approval,omitempty"`
}

// StepReport is one step of a record.
type StepReport struct {
	Step    string `json:"step"` // V1 … V6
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
	rep := Report{Domain: res.Domain, CertSHA256: res.CertSHA256, Status: string(res.Status), Records: []RecordReport{},
		Revocation: NewRevocationReport(res.Revocation)}
	recs := append([]evidence.RecordResult(nil), res.Records...)
	sort.SliceStable(recs, func(i, j int) bool { return recs[i].Outcome == evidence.Pass && recs[j].Outcome != evidence.Pass })
	for _, r := range recs {
		rr := RecordReport{
			QuoteSHA256: r.QuoteSHA256, Outcome: string(r.Outcome),
			NotBefore: rfc3339(r.NotBefore), NotAfter: rfc3339(r.NotAfter), Issued: rfc3339(r.Issued),
			Timestamp: rfc3339(r.Timestamp), TimestampFile: r.TimestampFile, TimestampSigner: r.TimestampSigner,
			DCAPTime: rfc3339(r.DCAPTime), Capture: r.Capture,
			MRConfigVersion: r.MRConfigVersion, ComposeHash: r.ComposeHash, Release: r.Release,
			OSImage: r.OSImage, RTMR0: r.RTMR0, AppID: r.AppID, InstanceID: r.InstanceID,
			KeyProvider: r.KeyProvider.Kind, KeyProviderID: r.KeyProvider.ID, KMSNode: r.KMSNode,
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

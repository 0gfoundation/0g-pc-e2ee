package evidence_test

import (
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/evidence"
	"github.com/0gfoundation/0g-pc-e2ee/client/registry"
)

// The registry decides V6 and V7 for a certificate it covers, and the stand-in for one
// it does not (§8). Run on a real record, with the registry's verdicts stubbed: the
// registry's own reading of the chain is tested in client/registry.
func TestArchiveRegistryDecides(t *testing.T) {
	v := loadVector(t, "positive-mainnet-side-b.json")
	const (
		composeHash   = "3f1c0132576848e2a482ff609b88029adf4b48bc121924cdf10a9d166429c09d"
		osImageDigest = "631198b0d59ab03e5cc85a1f607468eec11ec627edb1ff050327638bcb4a3e6a"
	)
	issued := time.Date(2026, 12, 3, 3, 36, 31, 193e6, time.UTC) // the leaf's earlier SCT
	dep := &registry.Deployment{Address: "0x5FbDB2315678afecb367f032d93F642f64180aa3", FromBlock: 11}

	type ask struct {
		kind   uint8
		digest string
	}
	for _, c := range []struct {
		name         string
		outcome      registry.Outcome
		standIn      bool // the stand-in has no approvals: it would leave V6, V7 incomplete
		v6, v7       evidence.Outcome
		v6Has, v7Has string
		cert         evidence.Status
	}{
		{"approved", registry.Approved, true, evidence.Pass, evidence.Pass, "mainnet registry 0x5FbDB", "mainnet registry 0x5FbDB", evidence.Attested},
		{"rejected", registry.Rejected, false, evidence.Fail, evidence.Fail, "not approved: why", "not approved: why", evidence.AttestationFailed},
		{"unknown", registry.Unknown, false, evidence.Incomplete, evidence.Incomplete, "could not be read: why", "could not be read: why", evidence.AttestationIncomplete},
		{"not covered: the stand-in decides", registry.NotCovered, false, evidence.Pass, evidence.Pass, "is release", "dstack-0.6.5", evidence.Attested},
	} {
		t.Run(c.name, func(t *testing.T) {
			fsys, cfg := vectorInput(t, v)
			if c.standIn {
				cfg.Releases, cfg.OSImages = nil, nil
			}
			var asked []ask
			cfg.Registry = func(kind uint8, digest [32]byte, at time.Time) registry.Verdict {
				if !at.Equal(issued) {
					t.Errorf("asked about issuance %s, want %s", at, issued)
				}
				asked = append(asked, ask{kind, hex.EncodeToString(digest[:])})
				vd := registry.Verdict{Outcome: c.outcome, Detail: "why", Env: registry.EnvMainnet, ChainID: registry.ChainMainnet}
				if c.outcome != registry.NotCovered {
					vd.Deployment = dep
				}
				return vd
			}
			res, err := evidence.VerifyArchivedCert(fsys, v.Domain, v.CertSHA256, cfg)
			if err != nil {
				t.Fatal(err)
			}
			if res.Status != c.cert {
				t.Errorf("status %s, want %s", res.Status, c.cert)
			}
			r := res.Records[0]
			for i, want := range []struct {
				o   evidence.Outcome
				has string
			}{{c.v6, c.v6Has}, {c.v7, c.v7Has}} {
				s := r.Steps[5+i]
				if s.Outcome != want.o || !strings.Contains(s.Detail, want.has) {
					t.Errorf("%s: %s %q, want %s containing %q", evidence.StepNames[5+i], s.Outcome, s.Detail, want.o, want.has)
				}
			}
			if len(asked) != 2 || asked[0] != (ask{registry.KindGateway, composeHash}) || asked[1].kind != registry.KindOSImage {
				t.Fatalf("asked %+v", asked)
			}
			// SHA-256(MRTD ‖ RTMR1 ‖ RTMR2) of the record's registers, computed with
			// Python's hashlib from the second os_images entry of the vector.
			if asked[1].digest != osImageDigest {
				t.Errorf("os image digest %s, want %s", asked[1].digest, osImageDigest)
			}
			decidedByRegistry := c.outcome != registry.NotCovered
			if (r.ComposeApproval != nil) != decidedByRegistry || (r.OSImageApproval != nil) != decidedByRegistry {
				t.Errorf("approval sources %v %v, want registry=%v", r.ComposeApproval, r.OSImageApproval, decidedByRegistry)
			}
		})
	}
}

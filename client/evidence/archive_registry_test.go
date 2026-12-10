package evidence_test

import (
	"context"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/evidence"
	"github.com/0gfoundation/0g-pc-e2ee/client/registry"
)

// The registry decides V4 and V6 for a certificate it covers, and the stand-in for one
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
		standIn      bool             // the stand-in has no approvals: it would leave V4, V6 incomplete
		noDeployment bool             // the registry gave up before choosing a deployment
		v4, v6       evidence.Outcome // OS image, code identity
		v4Has, v6Has string
		cert         evidence.Status
	}{
		{"approved", registry.Approved, true, false, evidence.Pass, evidence.Pass, "mainnet registry 0x5FbDB", "mainnet registry 0x5FbDB", evidence.Attested},
		{"rejected", registry.Rejected, false, false, evidence.Fail, evidence.Fail, "not approved: why", "not approved: why", evidence.AttestationFailed},
		{"unknown", registry.Unknown, false, false, evidence.Incomplete, evidence.Incomplete, "could not be read: why", "could not be read: why", evidence.AttestationIncomplete},
		// Check returns Unknown before it chooses a deployment when the RPC node cannot be
		// reached or is on the wrong chain, the finalized block cannot be read, or the
		// leaf has no SCT.
		{"unknown before a deployment is chosen", registry.Unknown, false, true, evidence.Incomplete, evidence.Incomplete, "could not be read: why", "could not be read: why", evidence.AttestationIncomplete},
		{"not covered: the stand-in decides", registry.NotCovered, false, false, evidence.Pass, evidence.Pass, "dstack-0.6.5", "is release", evidence.Attested},
	} {
		t.Run(c.name, func(t *testing.T) {
			fsys, cfg := vectorInput(t, v)
			if c.standIn {
				cfg.Releases, cfg.OSImages = nil, nil
			}
			// The release list is read only when the stand-in decides a compose hash.
			releases, loads := cfg.Releases, 0
			cfg.Releases = nil
			cfg.LoadReleases = func() ([]evidence.ExpectedCompose, error) {
				loads++
				return releases, nil
			}
			var asked []ask
			cfg.Registry = func(kind uint8, digest [32]byte, at time.Time) registry.Verdict {
				if !at.Equal(issued) {
					t.Errorf("asked about issuance %s, want %s", at, issued)
				}
				asked = append(asked, ask{kind, hex.EncodeToString(digest[:])})
				vd := registry.Verdict{Outcome: c.outcome, Detail: "why", Env: registry.EnvMainnet, ChainID: registry.ChainMainnet}
				if c.outcome != registry.NotCovered && !c.noDeployment {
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
			}{{c.v4, c.v4Has}, {c.v6, c.v6Has}} {
				k := []int{evidence.StepOSImage, evidence.StepCodeIdentity}[i]
				s := r.Steps[k]
				if s.Outcome != want.o || !strings.Contains(s.Detail, want.has) {
					t.Errorf("%s: %s %q, want %s containing %q", evidence.StepNames[k], s.Outcome, s.Detail, want.o, want.has)
				}
			}
			// The OS image first: V4 comes before V6.
			if len(asked) != 2 || asked[0].kind != registry.KindOSImage || asked[1] != (ask{registry.KindGateway, composeHash}) {
				t.Fatalf("asked %+v", asked)
			}
			// SHA-256(MRTD ‖ RTMR1 ‖ RTMR2) of the record's registers, computed with
			// Python's hashlib from the second os_images entry of the vector.
			if asked[0].digest != osImageDigest {
				t.Errorf("os image digest %s, want %s", asked[0].digest, osImageDigest)
			}
			decidedByRegistry := c.outcome != registry.NotCovered
			if (loads > 0) == decidedByRegistry {
				t.Errorf("release list read %d time(s); want it read only when the stand-in decides", loads)
			}
			if (r.ComposeApproval != nil) != decidedByRegistry || (r.OSImageApproval != nil) != decidedByRegistry {
				t.Errorf("approval sources %v %v, want registry=%v", r.ComposeApproval, r.OSImageApproval, decidedByRegistry)
			}
		})
	}
}

// An RPC node that cannot be reached leaves V4 and V6 incomplete (§8), through the real
// registry client: it gives up before choosing a deployment, so its verdict names none.
func TestArchiveRegistryUnreachable(t *testing.T) {
	v := loadVector(t, "positive-mainnet-side-b.json")
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close() // nothing listens there now: connections are refused

	reg := &registry.Registry{
		Env:         registry.EnvMainnet,
		ChainID:     registry.ChainMainnet,
		Deployments: []registry.Deployment{{Address: "0x5FbDB2315678afecb367f032d93F642f64180aa3", FromBlock: 11}},
		RPC:         &registry.RPC{URL: url},
	}
	fsys, cfg := vectorInput(t, v)
	cfg.Registry = func(kind uint8, digest [32]byte, issued time.Time) registry.Verdict {
		return reg.Check(context.Background(), kind, digest, nil, issued)
	}
	res, err := evidence.VerifyArchivedCert(fsys, v.Domain, v.CertSHA256, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != evidence.AttestationIncomplete {
		t.Errorf("status %s, want %s", res.Status, evidence.AttestationIncomplete)
	}
	r := res.Records[0]
	for _, i := range []int{evidence.StepOSImage, evidence.StepCodeIdentity} {
		if s := r.Steps[i]; s.Outcome != evidence.Incomplete || !strings.Contains(s.Detail, "could not be read") {
			t.Errorf("%s: %s %q, want incomplete: could not be read", evidence.StepNames[i], s.Outcome, s.Detail)
		}
	}
	if r.ComposeApproval == nil || r.ComposeApproval.Deployment != nil {
		t.Errorf("compose approval %+v, want a verdict with no deployment", r.ComposeApproval)
	}
}

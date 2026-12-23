package evidence_test

// The gateway-evidence test vectors (protocol/GATEWAY-EVIDENCE.md §9), run against
// VerifyArchivedCert with the real DCAP verifier and the collateral each record carries.
// They are offline: nothing here reaches the network, and the result does not depend on
// today's date, because §7 evaluates each capture at an instant taken from Intel-signed
// dates.

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/dcap"
	"github.com/0gfoundation/0g-pc-e2ee/client/evidence"
	"github.com/0gfoundation/0g-pc-e2ee/client/provenance"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/attest"
)

const vectorDir = "../../protocol/testdata/gateway-evidence"

type gatewayVector struct {
	Name       string            `json:"name"`
	Domain     string            `json:"domain"`
	CertSHA256 string            `json:"cert_sha256"`
	Records    []vectorRecord    `json:"records"`
	AppCompose map[string]string `json:"app_compose"`
	Approval   struct {
		Releases []struct {
			Tag     string `json:"tag"`
			Compose string `json:"docker_compose_release_yml"`
		} `json:"releases"`
		OSImages []struct {
			Name  string `json:"name"`
			MRTD  string `json:"mrtd"`
			RTMR1 string `json:"rtmr1"`
			RTMR2 string `json:"rtmr2"`
		} `json:"os_images"`
	} `json:"approval"`
	// SigstoreTrustedRoot is the trust root the records' timestamps verify against,
	// pinned so the vector does not depend on what Sigstore serves today.
	SigstoreTrustedRoot string `json:"sigstore_trusted_root"`
	Online              bool   `json:"online"`
	Expect              struct {
		Status  string `json:"status"`
		Records []struct {
			Outcome         string            `json:"outcome"`
			Steps           map[string]string `json:"steps"`
			ComposeHash     string            `json:"compose_hash"`
			MRConfigVersion int               `json:"mr_config_version"`
			Release         string            `json:"release"`
			OSImage         string            `json:"os_image"`
			DCAPTime        string            `json:"dcap_time"`
			Timestamp       string            `json:"timestamp"`
		} `json:"records"`
	} `json:"expect"`
}

type vectorRecord struct {
	Files map[string]string `json:"files"`
	Dir   struct {
		CertSHA256  string `json:"cert_sha256"`
		QuoteSHA256 string `json:"quote_sha256"`
	} `json:"dir"`
}

// content resolves a file value: "sha256:<hex>" names blobs/<hex>, which must hash to
// it; anything else is base64.
func content(t *testing.T, v string) []byte {
	t.Helper()
	if h, ok := strings.CutPrefix(v, "sha256:"); ok {
		b, err := os.ReadFile(filepath.Join(vectorDir, "blobs", h))
		if err != nil {
			t.Fatal(err)
		}
		if s := sha256.Sum256(b); hex.EncodeToString(s[:]) != h {
			t.Fatalf("blob %s does not hash to its name", h)
		}
		return b
	}
	b, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		t.Fatalf("file value is neither sha256:<hex> nor base64: %v", err)
	}
	return b
}

func archiveVerifier() func(raw, capture []byte, floor time.Time) (time.Time, bool, error) {
	return func(raw, capture []byte, floor time.Time) (time.Time, bool, error) {
		c, err := dcap.ParseCapture(capture)
		if err != nil {
			return time.Time{}, true, err
		}
		tm, err := dcap.VerifyArchived(raw, c, floor)
		return tm, errors.Is(err, dcap.ErrCannotVerify), err
	}
}

// checkRevocationStatus runs v again with each §6.4 result: revoked decides the status,
// and one that leaves the question open takes `attested` away and nothing else.
func checkRevocationStatus(t *testing.T, fsys fs.FS, v gatewayVector, cfg evidence.ArchiveConfig) {
	t.Helper()
	for _, state := range []evidence.RevocationState{evidence.RevocationClear, evidence.RevocationExpired,
		evidence.RevocationUnknown, evidence.RevocationSkipped, evidence.RevocationRevoked} {
		cfg.Revocation = func(*x509.Certificate, [][]*x509.Certificate) evidence.RevocationCheck {
			return evidence.RevocationCheck{State: state}
		}
		res, err := evidence.VerifyArchivedCert(fsys, v.Domain, v.CertSHA256, cfg)
		if err != nil {
			t.Fatal(err)
		}
		want := evidence.Status(v.Expect.Status)
		switch {
		case res.Revocation == nil: // no record holds the certificate: nothing was checked
		case state == evidence.RevocationRevoked:
			want = evidence.Revoked
		case state.Undecided() && want == evidence.Attested:
			want = evidence.AttestationIncomplete
		}
		if res.Status != want {
			t.Errorf("revocation %s: status %s, want %s", state, res.Status, want)
		}
	}
}

func TestGatewayEvidenceVectors(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(vectorDir, "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no vectors under %s: %v", vectorDir, err)
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var v gatewayVector
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		t.Run(v.Name, func(t *testing.T) {
			if v.Online {
				t.Skip("online vector")
			}
			fsys, cfg := vectorInput(t, v)

			res, err := evidence.VerifyArchivedCert(fsys, v.Domain, v.CertSHA256, cfg)
			if err != nil {
				t.Fatal(err)
			}
			if string(res.Status) != v.Expect.Status {
				t.Errorf("status %s, want %s", res.Status, v.Expect.Status)
			}
			checkRevocationStatus(t, fsys, v, cfg)
			if len(res.Records) != len(v.Expect.Records) {
				t.Fatalf("%d records, want %d", len(res.Records), len(v.Expect.Records))
			}
			// Records are matched by directory: the vector lists them in its own order.
			for i, want := range v.Expect.Records {
				dir := v.Records[i].Dir
				var got *evidence.RecordResult
				for j := range res.Records {
					if res.Records[j].CertSHA256 == dir.CertSHA256 && res.Records[j].QuoteSHA256 == dir.QuoteSHA256 {
						got = &res.Records[j]
					}
				}
				if got == nil {
					t.Fatalf("record %d (%s/%s) not verified", i, dir.CertSHA256, dir.QuoteSHA256)
				}
				if string(got.Outcome) != want.Outcome {
					t.Errorf("record %d: outcome %s, want %s", i, got.Outcome, want.Outcome)
				}
				for k, name := range evidence.StepNames {
					if s := got.Steps[k]; string(s.Outcome) != want.Steps[name] {
						t.Errorf("record %d: %s %s (%s), want %s", i, name, s.Outcome, s.Detail, want.Steps[name])
					}
				}
				check := func(field, got, want string) {
					if want != "" && got != want {
						t.Errorf("record %d: %s %q, want %q", i, field, got, want)
					}
				}
				check("compose_hash", got.ComposeHash, want.ComposeHash)
				check("release", got.Release, want.Release)
				check("os_image", got.OSImage, want.OSImage)
				if want.DCAPTime != "" {
					check("dcap_time", got.DCAPTime.Format(time.RFC3339), want.DCAPTime)
				}
				if want.Timestamp != "" {
					check("timestamp", got.Timestamp.Format(time.RFC3339), want.Timestamp)
				}
				if want.MRConfigVersion != 0 && got.MRConfigVersion != want.MRConfigVersion {
					t.Errorf("record %d: mr_config_version %d, want %d", i, got.MRConfigVersion, want.MRConfigVersion)
				}
			}
		})
	}
}

// vectorInput builds the archive and the configuration a vector describes.
func vectorInput(t *testing.T, v gatewayVector) (fstest.MapFS, evidence.ArchiveConfig) {
	t.Helper()
	fsys := fstest.MapFS{}
	for _, r := range v.Records {
		for p, val := range r.Files {
			fsys[path.Join(r.Dir.CertSHA256, r.Dir.QuoteSHA256, p)] = &fstest.MapFile{Data: content(t, val)}
		}
	}
	for h, val := range v.AppCompose {
		fsys[path.Join("app-compose", h+".json")] = &fstest.MapFile{Data: content(t, val)}
	}
	cfg := evidence.ArchiveConfig{VerifyQuote: archiveVerifier()}
	if v.SigstoreTrustedRoot == "" {
		t.Fatal("the vector pins no Sigstore trust root")
	}
	pv, err := provenance.NewWithTrustedRoot(content(t, v.SigstoreTrustedRoot))
	if err != nil {
		t.Fatal(err)
	}
	cfg.VerifyTimestamp = func(digest [32]byte, bundle []byte) (time.Time, string, error) {
		ts, err := pv.VerifyTimestamp(digest, bundle)
		return ts.Time, ts.Signer, err
	}
	for _, r := range v.Approval.Releases {
		cfg.Releases = append(cfg.Releases, evidence.ExpectedCompose{Label: r.Tag, Content: content(t, r.Compose)})
	}
	for _, im := range v.Approval.OSImages {
		var bc attest.BootChain
		for _, reg := range []struct {
			hex string
			dst []byte
		}{{im.MRTD, bc.MRTD[:]}, {im.RTMR1, bc.RTMR1[:]}, {im.RTMR2, bc.RTMR2[:]}} {
			b, err := hex.DecodeString(reg.hex)
			if err != nil || len(b) != len(reg.dst) {
				t.Fatalf("os image %s: bad register", im.Name)
			}
			copy(reg.dst, b)
		}
		cfg.OSImages = append(cfg.OSImages, evidence.OSImage{Name: im.Name, BootChain: bc})
	}
	return fsys, cfg
}

func loadVector(t *testing.T, name string) gatewayVector {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(vectorDir, name))
	if err != nil {
		t.Fatal(err)
	}
	var v gatewayVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// A record names its CVM once the event log replays, and only then: the ids are
// read from the log, and a log that does not replay to RTMR3 is not this CVM's.
func TestArchiveNamesTheCVM(t *testing.T) {
	for _, tc := range []struct {
		vector, appID, instanceID, notAfter string
	}{
		{"positive-staging-side-b.json", "62bf10ab42d908e263d7b291927932ac02813908", "c5dbd4a35b636065944983b73b93de6b175409ea", "2027-03-03T08:54:24Z"},
		{"positive-staging-side-c.json", "fd91232bc71f507da914e8fce70b9c7e3d291cd0", "6eda4d855e1d9e299d714ce0f02a70509b5fa7b4", "2027-03-01T01:51:26Z"},
		{"v5-event-log-edited.json", "", "", "2027-03-01T01:51:26Z"},
	} {
		t.Run(tc.vector, func(t *testing.T) {
			v := loadVector(t, tc.vector)
			fsys, cfg := vectorInput(t, v)
			res, err := evidence.VerifyArchivedCert(fsys, v.Domain, v.CertSHA256, cfg)
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Records) == 0 {
				t.Fatal("no records")
			}
			r := res.Records[0]
			if r.AppID != tc.appID || r.InstanceID != tc.instanceID {
				t.Errorf("app %q instance %q, want %q %q", r.AppID, r.InstanceID, tc.appID, tc.instanceID)
			}
			if got := r.NotAfter.Format(time.RFC3339); got != tc.notAfter {
				t.Errorf("not after %s, want %s", got, tc.notAfter)
			}
		})
	}
}

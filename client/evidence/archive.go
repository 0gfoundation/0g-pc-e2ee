package evidence

// archive.go verifies a certificate from archived evidence records, as
// protocol/GATEWAY-EVIDENCE.md §6 defines: no live endpoint, no live CVM, only the
// records an archiver filed (§5) and an approval source (§8).
//
// The live check (Checker) asks "is the CVM serving this domain attested now?". This
// one asks "was this certificate, whenever it was issued, obtained by an attested
// gateway?" — the question a certificate found in Certificate Transparency raises
// months after its CVM is gone. Every record is untrusted input: anyone can write one,
// so each is checked from its bytes and a failing record is reported, never allowed to
// hide a passing one.

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/registry"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/attest"
)

// Outcome is the result of one step, or of a record (§6.2).
type Outcome string

const (
	Pass       Outcome = "pass"
	Fail       Outcome = "fail"
	Incomplete Outcome = "incomplete"
	// Skipped is a step that did not apply; it counts as a pass.
	Skipped Outcome = "skipped"
)

// Status is the result for a certificate (§6.3).
type Status string

const (
	Attested              Status = "attested"
	AttestationIncomplete Status = "attestation_incomplete"
	AttestationFailed     Status = "attestation_failed"
	NoRecord              Status = "no_record"
	// Revoked: a record passes, and the CA has revoked the certificate since (§6.4). One
	// whose records do not pass keeps their status: see VerifyArchivedCert.
	Revoked Status = "revoked"
)

// Step names, in order (§6.2).
var StepNames = [...]string{"V1", "V2", "V3", "V4", "V5", "V6"}

// The steps, as indexes into StepNames and RecordResult.Steps.
const (
	StepEvidence     = iota // V1: the record holds the certificate under test, unaltered
	StepQuote               // V2: Intel signed the quote
	StepBinding             // V3: the quote binds the bundle
	StepOSImage             // V4: the OS image is approved
	StepEventLog            // V5: the event log replays to RTMR3
	StepCodeIdentity        // V6: the compose hash is approved
)

// StepResult is one step of one record.
type StepResult struct {
	Outcome Outcome
	// Detail says what was found, or why the step did not pass.
	Detail string
}

// CurrentQuoteCheck is the quote checked against collateral as Intel serves it now.
type CurrentQuoteCheck struct {
	// Ran is false when current collateral could not be obtained.
	Ran bool
	// Revoked fails V2: Intel has revoked the quote's PCK certificate or its CA.
	Revoked bool
	// Err is the verification error under current collateral, or why it did not run.
	Err error
}

// ArchiveConfig is what VerifyArchivedCert needs beyond the records.
type ArchiveConfig struct {
	// VerifyQuote DCAP-verifies raw using one collateral capture (the capture file's
	// bytes) at the evaluation time §7 defines, max(floor, the capture's issue date),
	// where floor is the latest of the leaf's notBefore and the quote's timestamp, and
	// returns that time. incomplete reports a check that could not run (a capture
	// lacking an item, an unsupported quote version); otherwise a non-nil err fails V2.
	VerifyQuote func(raw, capture []byte, floor time.Time) (t time.Time, incomplete bool, err error)
	// VerifyTimestamp verifies one timestamp file (§5.4) as a Sigstore bundle over the
	// artifact whose SHA-256 is digest, and returns the instant it shows the artifact
	// existed by, and who obtained it (for the report). An error makes the file not
	// count; it never fails the record, since anyone can add one. Nil: no timestamp is
	// checked, which leaves V2 at best incomplete.
	VerifyTimestamp func(digest [32]byte, bundle []byte) (t time.Time, signer string, err error)
	// CurrentQuote, when set, checks raw against current collateral (§6.2 V2, §7). Nil
	// is an offline run: the check is reported as not run.
	CurrentQuote func(raw []byte) CurrentQuoteCheck
	// Releases are the approved compose files (§8 stand-in): a compose hash is approved
	// when its manifest's docker_compose_file equals one of them. ReleasesErr is set
	// when the list could not be obtained, which leaves V6 incomplete.
	Releases    []ExpectedCompose
	ReleasesErr error
	// LoadReleases, when set and Releases and ReleasesErr are not, obtains them the
	// first time the stand-in decides a compose hash, so a run the registry decides
	// entirely never reads the list. It is called once per record that needs it, so it
	// should remember its answer.
	LoadReleases func() ([]ExpectedCompose, error)
	// OSImages are the approved OS images (§8 stand-in). Empty leaves V4 incomplete
	// when the stand-in decides.
	OSImages []OSImage
	// Revocation, when set, checks the certificate against its CA's CRL (§6.4): leaf,
	// and the rest of each record's certificate file. Nil: the status is the records'
	// alone and CertResult.Revocation is nil (the §9 vectors). A run asked to skip the
	// check sets SkipRevocation instead, so that the result says so.
	Revocation func(leaf *x509.Certificate, chains [][]*x509.Certificate) RevocationCheck
	// Registry, when set, checks a record against the registry (§8) for a certificate
	// issued at issued (zero: the leaf embeds no SCT). It decides V4 and V6 for every
	// certificate it covers; the stand-in decides the rest. Nil: the stand-in decides
	// everything, as before the registry existed (tests, and builds that pin no chain).
	Registry func(kind uint8, digest [32]byte, issued time.Time) registry.Verdict
}

// RecordResult is one record's verification.
type RecordResult struct {
	CertSHA256, QuoteSHA256 string
	Steps                   [len(StepNames)]StepResult
	Outcome                 Outcome

	// What the record established, for the report. Each is set when the step that
	// reads it got that far, whether or not the record passed.
	NotBefore       time.Time
	NotAfter        time.Time
	DCAPTime        time.Time // §7 evaluation time of the capture that passed
	Capture         string    // the capture file that passed V2
	Timestamp       time.Time // the earliest verified timestamp over quote.json (§5.4)
	TimestampFile   string    // the file it came from
	TimestampSigner string    // who obtained it
	Current         *CurrentQuoteCheck
	MRConfigVersion int
	ComposeHash     string
	Release         string
	OSImage         string
	RTMR0           string
	// AppID and InstanceID name the CVM, read from the event log once it replays to
	// RTMR3 (V5 passed); empty otherwise.
	AppID, InstanceID string
	// KeyProvider is where the CVM's keys come from and KMSNode the KMS node that served
	// them (BootFacts), from the same log; reported, not judged.
	KeyProvider KeyProvider
	KMSNode     string
	// Issued is the leaf's issuance time (§8): its earliest embedded SCT.
	Issued time.Time
	// ComposeApproval and OSImageApproval say which source decided V6 and V4 (§8):
	// the registry's verdict, or nil for the stand-in.
	ComposeApproval *registry.Verdict
	OSImageApproval *registry.Verdict

	// chain is the record's certificate file, leaf first, once V1 has found that it
	// holds the certificate under test: what §6.4 builds the path to the CA from.
	chain []*x509.Certificate
}

// CertResult is the verification of one certificate (§6.3).
type CertResult struct {
	Domain, CertSHA256 string
	Status             Status
	Records            []RecordResult
	// Revocation is the §6.4 check, when it ran: it needs a record holding the
	// certificate, and ArchiveConfig.Revocation.
	Revocation *RevocationCheck
}

// VerifyArchivedCert verifies the certificate with SHA-256 certSHA256 for domain from
// the records in fsys, which is rooted at the domain's directory
// (evidence/dstack/<domain>/ in an archive, §5.1). An error means the input could not
// be used at all; everything about the records is in the result.
func VerifyArchivedCert(fsys fs.FS, domain, certSHA256 string, cfg ArchiveConfig) (CertResult, error) {
	res := CertResult{Domain: domain, CertSHA256: certSHA256}
	if !isLowerHex(certSHA256, 64) {
		return res, fmt.Errorf("certificate digest %q is not 64 lowercase hex digits", certSHA256)
	}
	if cfg.VerifyQuote == nil {
		return res, errors.New("no quote verifier configured")
	}
	quotes, err := fs.ReadDir(fsys, certSHA256)
	if errors.Is(err, fs.ErrNotExist) {
		res.Status = NoRecord
		return res, nil
	}
	if err != nil {
		return res, err
	}
	for _, q := range quotes {
		if !q.IsDir() || strings.HasPrefix(q.Name(), ".") {
			continue
		}
		res.Records = append(res.Records, verifyRecord(fsys, domain, certSHA256, q.Name(), cfg))
	}
	res.Status = certStatus(res.Records)
	if cfg.Revocation != nil {
		if leaf, chains := revocationInput(res.Records); leaf != nil {
			rc := cfg.Revocation(leaf, chains)
			res.Revocation = &rc
			// The check only ever takes `attested` away. Revoked reads as "ours, and
			// dealt with", which only a record can show: whoever hijacks the domain can
			// get a certificate and revoke it, and most browsers go on accepting it, so
			// revoking must not turn a failed certificate into a quieter status. The
			// revocation itself is in res.Revocation whatever the status.
			if res.Status == Attested {
				switch {
				case rc.State == RevocationRevoked:
					res.Status = Revoked
				case rc.State.Undecided():
					// The status is what readers of a result act on, so it must not say
					// attested for a certificate that may be revoked.
					res.Status = AttestationIncomplete
				}
			}
		}
	}
	return res, nil
}

// revocationInput is the certificate under test and the chain each record carries
// beside it, from the records whose V1 found the certificate. Anyone can file a record,
// so the chains are kept apart: §6.4 needs one of them to lead to a trusted CA, and
// what another holds must not get in its way.
func revocationInput(recs []RecordResult) (*x509.Certificate, [][]*x509.Certificate) {
	var leaf *x509.Certificate
	var chains [][]*x509.Certificate
	for _, r := range recs {
		if len(r.chain) == 0 {
			continue
		}
		if leaf == nil {
			leaf = r.chain[0]
		}
		chains = append(chains, r.chain[1:])
	}
	return leaf, chains
}

// certStatus aggregates record outcomes (§6.3).
func certStatus(recs []RecordResult) Status {
	if len(recs) == 0 {
		return NoRecord
	}
	incomplete := false
	for _, r := range recs {
		switch r.Outcome {
		case Pass:
			return Attested
		case Incomplete:
			incomplete = true
		}
	}
	if incomplete {
		return AttestationIncomplete
	}
	return AttestationFailed
}

// recordOutcome: fail if any step failed, pass if every step passed or was skipped,
// otherwise incomplete (§6.2).
func recordOutcome(steps []StepResult) Outcome {
	out := Pass
	for _, s := range steps {
		switch s.Outcome {
		case Fail:
			return Fail
		case Incomplete:
			out = Incomplete
		}
	}
	return out
}

func pass(format string, a ...any) StepResult {
	return StepResult{Pass, fmt.Sprintf(format, a...)}
}
func failf(format string, a ...any) StepResult {
	return StepResult{Fail, fmt.Sprintf(format, a...)}
}
func incompletef(format string, a ...any) StepResult {
	return StepResult{Incomplete, fmt.Sprintf(format, a...)}
}

func verifyRecord(fsys fs.FS, domain, certDir, quoteDir string, cfg ArchiveConfig) (r RecordResult) {
	r = RecordResult{CertSHA256: certDir, QuoteSHA256: quoteDir}
	dir := path.Join(certDir, quoteDir)
	bundle := path.Join(dir, "bundle")
	read := func(name string) ([]byte, error) { return fs.ReadFile(fsys, path.Join(bundle, name)) }
	set := func(i int, s StepResult) { r.Steps[i] = s }
	// notRun marks the steps from i on as unable to run, for one reason.
	notRun := func(from int, why string) {
		for i := from; i < len(r.Steps); i++ {
			if r.Steps[i].Outcome == "" {
				r.Steps[i] = incompletef("not checked: %s", why)
			}
		}
	}
	defer func() { r.Outcome = recordOutcome(r.Steps[:]) }()

	// V1 — evidence on file: the names, the manifest, the domain.
	var leaf *x509.Certificate
	certPEM, certErr := read(certName(domain))
	quoteJSON, quoteErr := read(quoteName)
	manifest, manifestErr := read(manifestName)
	set(StepEvidence, func() StepResult {
		switch {
		case certErr != nil:
			return failf("%s: %v", certName(domain), certErr)
		case quoteErr != nil:
			return failf("%s: %v", quoteName, quoteErr)
		}
		chain, err := parseCertChain(certPEM)
		if err != nil {
			return failf("%s: %v", certName(domain), err)
		}
		leaf = chain[0]
		r.NotBefore, r.NotAfter = leaf.NotBefore.UTC(), leaf.NotAfter.UTC()
		r.Issued, _ = IssuanceTime(leaf)
		certSum, quoteSum := sha256.Sum256(leaf.Raw), sha256.Sum256(quoteJSON)
		if c := hex.EncodeToString(certSum[:]); c != certDir {
			return failf("filed under certificate %s but holds %s", certDir, c)
		}
		r.chain = chain
		if q := hex.EncodeToString(quoteSum[:]); q != quoteDir {
			return failf("filed under quote %s but holds %s", quoteDir, q)
		}
		if manifestErr != nil {
			return failf("%s: %v", manifestName, manifestErr)
		}
		return checkBundleFiles(manifest, read, domain, leaf)
	}())

	// V2 — quote authenticity.
	if quoteErr != nil {
		notRun(StepQuote, "no quote.json")
		return r
	}
	raw, err := attest.DecodeQuoteResponse(quoteJSON)
	if err != nil {
		set(StepQuote, failf("%v", err))
		notRun(StepBinding, "the quote does not decode")
		return r
	}
	if len(raw) < 2 || raw[0] != 4 || raw[1] != 0 {
		set(StepQuote, incompletef("quote version is not 4, the only one this version of the spec defines"))
		notRun(StepBinding, "the quote is not version 4")
		return r
	}
	if leaf == nil {
		set(StepQuote, incompletef("no certificate to take the evaluation time from"))
	} else {
		set(StepQuote, checkQuote(fsys, dir, raw, quoteJSON, leaf.NotBefore, cfg, &r))
	}

	// Everything below reads the quote body. If V2 did not pass these are computed for
	// the report but cannot make the record pass (§6.2).
	body, err := attest.ParseTDXQuoteBody(raw)
	if err != nil {
		notRun(StepBinding, err.Error())
		return r
	}
	r.RTMR0 = hex.EncodeToString(body.Measurement.RTMR0[:])

	// V3 — binding.
	switch {
	case manifest == nil:
		set(StepBinding, incompletef("no %s to bind", manifestName))
	default:
		if err := attest.VerifyEvidenceReportData(body.ReportData, manifest); err != nil {
			set(StepBinding, failf("%v", err))
		} else {
			set(StepBinding, pass("report_data == SHA-256(%s) ‖ 0×32", manifestName))
		}
	}

	// V4 — OS image. Before the event log and code identity, which both rest on it.
	set(StepOSImage, checkOSImageArchived(body.Measurement, cfg, &r))

	// V5 — event log, needed only by a version-3 mr_config_id.
	r.MRConfigVersion = int(body.MRConfigID[0])
	if r.MRConfigVersion != 3 {
		set(StepEventLog, StepResult{Skipped, fmt.Sprintf("mr_config_id version %d does not need the event log", r.MRConfigVersion)})
	} else if log, err := replayRTMR3(quoteJSON, body.Measurement.RTMR3); errors.Is(err, ErrNoEventLog) {
		set(StepEventLog, incompletef("quote.json carries no event log"))
	} else if err != nil {
		set(StepEventLog, failf("%v", err))
	} else {
		set(StepEventLog, pass("the event log replays to RTMR3"))
		// The boot events, as the V3 document is rebuilt from them (mrconfig.go):
		// nothing after system-ready names the CVM.
		f := bootFactsFrom(log)
		r.AppID, r.InstanceID = f.AppID, f.InstanceID
		r.KeyProvider, r.KMSNode = f.KeyProvider, f.KMSNode
	}

	// V6 — code identity.
	if o := r.Steps[StepEventLog].Outcome; o == Fail || o == Incomplete {
		set(StepCodeIdentity, incompletef("not checked: the event log did not replay"))
	} else {
		set(StepCodeIdentity, checkCodeIdentityArchived(fsys, quoteJSON, body, cfg, &r))
	}
	return r
}

// checkBundleFiles is the rest of V1: the manifest parses, names what it must, and
// every file it lists is in the bundle with that digest; the leaf names the domain.
func checkBundleFiles(manifest []byte, read func(string) ([]byte, error), domain string, leaf *x509.Certificate) StepResult {
	entries, err := parseManifest(manifest)
	if err != nil {
		return failf("%v", err)
	}
	if err := requireEntries(entries, domain); err != nil {
		return failf("%v", err)
	}
	for _, e := range entries {
		if e.Name == quoteName {
			return failf("%s lists %s, which is generated from it", manifestName, quoteName)
		}
		b, err := read(e.Name)
		if err != nil {
			return failf("%s: %v", e.Name, err)
		}
		if got := sha256.Sum256(b); got != e.Digest {
			return failf("%s has digest %x, %s says %x", e.Name, got, manifestName, e.Digest)
		}
	}
	if leaf == nil {
		return failf("no readable leaf certificate")
	}
	for _, n := range leaf.DNSNames {
		if strings.EqualFold(n, domain) {
			return pass("%d file(s) match %s; the leaf names %s", len(entries), manifestName, domain)
		}
	}
	return failf("the leaf does not name %s (names: %s)", domain, strings.Join(leaf.DNSNames, ", "))
}

// checkQuote is V2: some collateral capture in the record verifies the quote at its
// §7 time, and, when online, Intel has not revoked its PCK certificate since.
func checkQuote(fsys fs.FS, dir string, raw, quoteJSON []byte, notBefore time.Time, cfg ArchiveConfig, r *RecordResult) StepResult {
	if cfg.CurrentQuote != nil {
		cur := cfg.CurrentQuote(raw)
		r.Current = &cur
		if cur.Revoked {
			return failf("revoked: %v", cur.Err)
		}
	}
	// When the quote existed by (§7). Without it the capture is evaluated as of the
	// leaf, which can fail the quote but cannot pass it.
	ts, tsNote := quoteTimestamp(fsys, dir, quoteJSON, cfg, r)
	floor := notBefore
	if ts.After(floor) {
		floor = ts
	}

	names := listJSON(fsys, path.Join(dir, "collateral"))
	if len(names) == 0 {
		return incompletef("the record has no collateral capture")
	}
	var fails, incompletes []string
	for _, n := range names {
		b, err := fs.ReadFile(fsys, path.Join(dir, "collateral", n))
		if err != nil {
			incompletes = append(incompletes, fmt.Sprintf("%s: %v", n, err))
			continue
		}
		t, incomplete, err := cfg.VerifyQuote(raw, b, floor)
		switch {
		case err == nil:
			r.DCAPTime, r.Capture = t.UTC(), n
			if ts.IsZero() {
				return incompletef("DCAP verifies with collateral/%s at %s, but %s, so the capture may be older than the quote (§7)",
					n, t.UTC().Format(time.RFC3339), tsNote)
			}
			return pass("DCAP verified with collateral/%s at %s; quote timestamped by %s (%s)",
				n, t.UTC().Format(time.RFC3339), ts.Format(time.RFC3339), r.TimestampFile)
		case incomplete:
			incompletes = append(incompletes, fmt.Sprintf("%s: %v", n, err))
		default:
			fails = append(fails, fmt.Sprintf("%s: %v", n, err))
		}
	}
	if len(fails) > 0 {
		return failf("%s", strings.Join(append(fails, incompletes...), "; "))
	}
	return incompletef("%s", strings.Join(incompletes, "; "))
}

// quoteTimestamp is the earliest verified timestamp over quote.json among the record's
// timestamp files (§5.4), or zero with a note saying why there is none. A file that
// does not verify is passed over: anyone can add one.
func quoteTimestamp(fsys fs.FS, dir string, quoteJSON []byte, cfg ArchiveConfig, r *RecordResult) (time.Time, string) {
	if cfg.VerifyTimestamp == nil {
		return time.Time{}, "timestamps were not checked"
	}
	names := listJSON(fsys, path.Join(dir, timestampDir))
	if len(names) == 0 {
		return time.Time{}, "the record has no timestamp"
	}
	digest := sha256.Sum256(quoteJSON)
	var why []string
	for _, n := range names {
		if !strings.HasSuffix(n, timestampSuffix) {
			continue
		}
		b, err := fs.ReadFile(fsys, path.Join(dir, timestampDir, n))
		if err != nil {
			why = append(why, fmt.Sprintf("%s: %v", n, err))
			continue
		}
		t, signer, err := cfg.VerifyTimestamp(digest, b)
		if err != nil {
			why = append(why, fmt.Sprintf("%s: %v", n, firstLine(err)))
			continue
		}
		if r.Timestamp.IsZero() || t.Before(r.Timestamp) {
			r.Timestamp, r.TimestampFile, r.TimestampSigner = t.UTC(), n, signer
		}
	}
	if r.Timestamp.IsZero() {
		if len(why) == 0 {
			return time.Time{}, "the record has no timestamp"
		}
		return time.Time{}, "no timestamp verifies (" + strings.Join(why, "; ") + ")"
	}
	return r.Timestamp, ""
}

// Timestamp files: timestamps/<name>.sigstore.json in a record (§5.4).
const (
	timestampDir    = "timestamps"
	timestampSuffix = ".sigstore.json"
)

// listJSON lists the .json files directly in dir, sorted; none when dir is absent.
func listJSON(fsys fs.FS, dir string) []string {
	ents, _ := fs.ReadDir(fsys, dir)
	var names []string
	for _, e := range ents {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") && !strings.HasPrefix(e.Name(), ".") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	return names
}

// checkCodeIdentityArchived is V6: recover the compose hash, then require it approved
// (§8): by the registry when it covers the certificate, otherwise by the stand-in (its
// manifest's docker_compose_file is a published release's).
func checkCodeIdentityArchived(fsys fs.FS, quoteJSON []byte, body attest.QuoteBody, cfg ArchiveConfig, r *RecordResult) StepResult {
	h, err := ComposeHashOf(body.MRConfigID, quoteJSON, body.Measurement.RTMR3)
	if err != nil {
		return incompletef("%v", err)
	}
	r.ComposeHash = hex.EncodeToString(h[:])
	if v, decided := registryDecides(cfg, registry.KindGateway, h, r); decided {
		r.ComposeApproval = &v
		return registryStep("compose hash "+r.ComposeHash, v)
	}
	if cfg.Releases == nil && cfg.ReleasesErr == nil && cfg.LoadReleases != nil {
		cfg.Releases, cfg.ReleasesErr = cfg.LoadReleases()
	}
	if cfg.ReleasesErr != nil {
		return incompletef("compose hash %s: the release list could not be read: %v", r.ComposeHash, cfg.ReleasesErr)
	}
	if len(cfg.Releases) == 0 {
		return incompletef("compose hash %s: no releases to compare against", r.ComposeHash)
	}
	raw, err := fs.ReadFile(fsys, path.Join("app-compose", r.ComposeHash+".json"))
	if err != nil {
		return incompletef("compose hash %s: no app-compose on file for it", r.ComposeHash)
	}
	ac, err := VerifyAppCompose(raw, h)
	switch {
	case errors.Is(err, ErrNoDockerCompose):
		return failf("compose hash %s: its app-compose runs no docker-compose, so it matches no release", r.ComposeHash)
	case err != nil:
		// The file is named by a hash it does not have: the archive is damaged, which
		// says nothing about the CVM.
		return incompletef("app-compose/%s.json: %v", r.ComposeHash, err)
	}
	label, err := MatchCompose([]byte(ac.DockerComposeFile), cfg.Releases)
	if err != nil {
		return failf("compose hash %s is not a published release: %v", r.ComposeHash, firstLine(err))
	}
	r.Release = label
	return pass("compose hash %s is release %s", r.ComposeHash, label)
}

// checkOSImageArchived is V4: the guest OS approved (§8), by the registry when it covers
// the certificate, otherwise by the stand-in allowlist.
func checkOSImageArchived(m attest.Measurement, cfg ArchiveConfig, r *RecordResult) StepResult {
	if v, decided := registryDecides(cfg, registry.KindOSImage, OSImageDigest(attest.BootChainOf(m)), r); decided {
		r.OSImageApproval = &v
		return registryStep(fmt.Sprintf("OS image (mrtd %x, rtmr1 %x, rtmr2 %x)", m.MRTD, m.RTMR1, m.RTMR2), v)
	}
	switch img := CheckOSImage(cfg.OSImages, m); {
	case !img.Configured:
		return incompletef("no approved OS images to compare against")
	case img.Err != nil:
		return failf("%v (mrtd %x, rtmr1 %x, rtmr2 %x)", img.Err, img.Observed.MRTD, img.Observed.RTMR1, img.Observed.RTMR2)
	default:
		r.OSImage = img.Matched
		return pass("%s (stand-in allowlist)", img.Matched)
	}
}

// OSImageDigest is the registry digest of an OS image (§8): SHA-256(MRTD ‖ RTMR1 ‖
// RTMR2), 144 bytes in.
func OSImageDigest(bc attest.BootChain) [32]byte {
	b := make([]byte, 0, 144)
	b = append(b, bc.MRTD[:]...)
	b = append(b, bc.RTMR1[:]...)
	b = append(b, bc.RTMR2[:]...)
	return sha256.Sum256(b)
}

// registryDecides asks the registry about one record. decided is false when there is
// no registry or it does not cover the certificate: the stand-in decides.
func registryDecides(cfg ArchiveConfig, kind uint8, digest [32]byte, r *RecordResult) (registry.Verdict, bool) {
	if cfg.Registry == nil {
		return registry.Verdict{}, false
	}
	v := cfg.Registry(kind, digest, r.Issued)
	return v, v.Outcome != registry.NotCovered
}

func registryStep(what string, v registry.Verdict) StepResult {
	// Check gives up before choosing a deployment when the RPC node cannot be reached or
	// is on the wrong chain, the finalized block cannot be read, or the leaf has no SCT:
	// Deployment is nil then, and the step is incomplete, never a crash (§8).
	src := fmt.Sprintf("%s registry on chain %d", v.Env, v.ChainID)
	if v.Deployment != nil {
		src = fmt.Sprintf("%s registry %s on chain %d", v.Env, v.Deployment.Address, v.ChainID)
	}
	switch v.Outcome {
	case registry.Approved:
		return pass("%s approved: %s (%s)", what, v.Detail, src)
	case registry.Rejected:
		return failf("%s not approved: %s (%s)", what, v.Detail, src)
	default:
		return incompletef("%s: the registry could not be read: %s (%s)", what, v.Detail, src)
	}
}

func firstLine(err error) string {
	s, _, _ := strings.Cut(err.Error(), "\n")
	return s
}

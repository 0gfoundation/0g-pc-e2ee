package main

// cert.go is `pcverify cert`: verify a certificate from archived gateway evidence
// (protocol/GATEWAY-EVIDENCE.md §6), long after the CVM that obtained it is gone.
//
//	pcverify cert -domain router-api.0g.ai -archive <dir> (<cert_sha256> | <cert.pem> | -all)
//	              [-online] [-pccs-url https://...] [-os-image-allowlist file] [-no-revocation] [-json]
//
// -archive is a checkout of the records (0g-pc-records' evidence branch): the run reads
// evidence/dstack/<domain>/ under it and nothing else from it. The certificate is named
// by its SHA-256 (the value Certificate Transparency shows), or by a PEM/DER file whose
// leaf is hashed; -all verifies every certificate the archive has for the domain.
//
// Every record is checked from its bytes: that it holds the certificate, unaltered
// (V1), the quote's DCAP signature against the collateral captured when the record was
// filed (V2), the quote's binding of the bundle (V3), the OS image (V4), the event log
// (V5) and the compose hash (V6). V4 and V6 are judged by the approval registry, or for
// a certificate it does not cover, the published releases and the embedded allowlist
// (§8). V2
// evaluates the collateral at the instant §7 derives from Intel-signed dates and from
// the record's Sigstore timestamp, which bounds when the quote was made; a record with
// no timestamp is at best incomplete. A certificate is attested when one of its records
// passes; a failing record beside it is reported, since anyone can file one.
//
// Then the certificate itself is checked against its CA's current CRL (§6.4), named by
// the certificate and verified with the CA certificate that signed it, which must chain
// to a public root (Mozilla's, as this build carries them) or one this system trusts. A
// revoked certificate that its records attest is `revoked`; one they do not keeps their
// status, and fails the run all the same. One whose revocation status cannot be decided (the CRL unreachable or stale) is
// at best `attestation_incomplete`. An expired certificate is not checked: CAs drop
// expired certificates from their CRLs. -no-revocation skips the check, which leaves
// every certificate that has not expired incomplete for the same reason.
//
// The registry is that of the domain's environment (router-api.0g.ai: mainnet,
// router-api-staging.0g.ai: staging; any other domain needs -environment), read at the
// chain's latest finalized block through -rpc-url (by default the chain's public
// endpoint); an unreachable endpoint leaves V4 and V6 incomplete.
//
// Offline as far as Intel goes, by default: the network is used for the registry, for
// the CAs' CRLs, for
// Sigstore's trust root over TUF (the snapshot embedded in this build when TUF cannot be
// reached), and for the release list from GitHub, read only when the stand-in decides a
// compose hash. The configuration is client/certcheck's. -online also checks each quote against collateral
// as Intel serves it now, which fails a record whose PCK certificate has since been
// revoked and reports the TCB status the platform has today.
//
// -json prints one document (client/certcheck.Document: the pcverify that ran, the time,
// each certificate's report with its steps and approvals, the CVM's app and instance
// ids and its key provider) and nothing else on stdout; progress and caller mistakes go to stderr. The trust
// website republishes it.
//
// Exit codes, with or without -json: 0 every certificate attested (and not revoked, when
// checked); 1 a certificate failed, has no record or is revoked; 2 caller mistake; 3
// nothing failed, but a certificate is attestation_incomplete, which includes one whose
// revocation status is unknown or was not checked.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/certcheck"
	"github.com/0gfoundation/0g-pc-e2ee/client/evidence"
)

var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

// certStderr is where -json sends everything but the document; a test replaces it.
var certStderr io.Writer = os.Stderr

// buildInfo names this binary for a -json document.
func buildInfo() certcheck.Build {
	b := certcheck.Build{Version: "(unknown)", Go: runtime.Version()}
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return b
	}
	b.Version, b.Go = bi.Main.Version, bi.GoVersion
	for _, kv := range bi.Settings {
		switch kv.Key {
		case "vcs.revision":
			b.Revision = kv.Value
		case "vcs.modified":
			b.Modified = kv.Value == "true"
		}
	}
	return b
}

// worstStatus is a run's status, which always agrees with its exit code: failed or
// unrecorded (the first such) over revoked over incomplete over attested. Revoked comes
// after the failures because it means "ours, and dealt with" (§6.3): in its place at the
// top it would hide a certificate that failed beside it.
//
// A certificate that is revoked while its records leave it incomplete fails the run
// (certCode), and neither word says so: incomplete reads as a warning and revoked as
// dealt with. The run's status is then attestation_failed; the certificate's own report
// keeps its status and the revocation.
func worstStatus(reps []certcheck.Report) string {
	worst, at := string(evidence.Attested), 0
	for _, r := range reps {
		s, rank := r.Status, 3
		switch evidence.Status(s) {
		case evidence.Attested:
			rank = 0
		case evidence.AttestationIncomplete:
			rank = 1
			if r.Revocation != nil && r.Revocation.State == string(evidence.RevocationRevoked) {
				s, rank = string(evidence.AttestationFailed), 3
			}
		case evidence.Revoked:
			rank = 2
		}
		if rank > at {
			worst, at = s, rank
		}
	}
	return worst
}

func runCert(ctx context.Context, out io.Writer, args []string) int {
	fs := flag.NewFlagSet("pcverify cert", flag.ContinueOnError)
	fs.SetOutput(out)
	domain := fs.String("domain", "", "gateway domain the certificate is for (required)")
	archive := fs.String("archive", "", "records checkout holding evidence/dstack/<domain>/ (required)")
	all := fs.Bool("all", false, "verify every certificate the archive has for the domain")
	online := fs.Bool("online", false, "also check each quote against current collateral (revocation, today's TCB status)")
	noRevocation := fs.Bool("no-revocation", false, "do not check certificates against their CA's CRL (§6.4); those not expired are then incomplete (exit 3)")
	pccsURL := fs.String("pccs-url", "", "with -online, fetch current collateral from this PCCS mirror instead of Intel PCS")
	releaseRepo := fs.String("repo", defaultReleaseRepo, "owner/name to read releases from")
	releaseAsset := fs.String("release-asset", defaultReleaseAsset, "release asset holding the deployment manifest")
	osImages := fs.String("os-image-allowlist", "", "read approved OS images from this file instead of the embedded client/evidence/osimages.json")
	environment := fs.String("environment", "", "registry environment the gateway belongs to: mainnet or staging (default: from -domain for the known domains; required otherwise)")
	rpcURL := fs.String("rpc-url", "", "JSON-RPC endpoint for the registry's chain (default: the chain's public endpoint)")
	timeout := fs.Duration("timeout", 2*time.Minute, "overall timeout")
	jsonOut := fs.Bool("json", false, "print one JSON document (client/certcheck.Document) instead of the report; everything else goes to stderr")
	fs.Usage = func() {
		fmt.Fprintln(out, "usage: pcverify cert -domain <domain> -archive <dir> (<cert_sha256> | <cert.pem> | -all) [flags]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	// With -json, stdout carries the document and nothing else.
	diag := out
	if *jsonOut {
		diag = certStderr
		fs.SetOutput(diag)
	}
	d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(*domain), "."))
	if d == "" || strings.ContainsAny(d, "/\\") || *archive == "" {
		fmt.Fprintln(diag, "pcverify cert: -domain and -archive are required")
		fs.Usage()
		return 2
	}
	if *all == (fs.NArg() == 1) || fs.NArg() > 1 {
		fmt.Fprintln(diag, "pcverify cert: name one certificate (its SHA-256 or a certificate file), or pass -all")
		return 2
	}
	root := filepath.Join(*archive, "evidence", "dstack", d)
	if st, err := os.Stat(root); err != nil || !st.IsDir() {
		fmt.Fprintf(diag, "pcverify cert: %s is not a directory: is -archive a checkout of the evidence branch?\n", root)
		return 2
	}
	fsys := os.DirFS(root)

	var certs []string
	if *all {
		ents, err := os.ReadDir(root)
		if err != nil {
			fmt.Fprintf(diag, "pcverify cert: %v\n", err)
			return 2
		}
		for _, e := range ents {
			if e.IsDir() && sha256Hex.MatchString(e.Name()) {
				certs = append(certs, e.Name())
			}
		}
		if len(certs) == 0 {
			fmt.Fprintf(diag, "pcverify cert: no certificates on file under %s\n", root)
			return 1
		}
	} else {
		c, err := certArg(fs.Arg(0))
		if err != nil {
			fmt.Fprintf(diag, "pcverify cert: %v\n", err)
			return 2
		}
		certs = []string{c}
	}

	// One deadline for the whole run: the release list and every registry read share it.
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	var imgs []evidence.OSImage
	if p := strings.TrimSpace(*osImages); p != "" {
		b, err := os.ReadFile(p)
		if err == nil {
			imgs, err = evidence.ParseOSImages(b)
		}
		if err == nil && len(imgs) == 0 {
			err = fmt.Errorf("%s contains no images", p)
		}
		if err != nil {
			fmt.Fprintf(diag, "pcverify cert: OS-image allowlist: %v\n", err)
			return 2
		}
	}
	cfg, err := certcheck.Config(ctx, certcheck.Options{
		Domain: d, Environment: *environment, RPCURL: *rpcURL,
		Online: *online, PCCSURL: *pccsURL,
		ReleaseRepo: *releaseRepo, ReleaseAsset: *releaseAsset, ReleaseAPI: githubAPI,
		OSImages: imgs, NoRevocation: *noRevocation, Timeout: *timeout, Log: diag,
	})
	if err != nil {
		fmt.Fprintf(diag, "pcverify cert: %v\n", err)
		return 2
	}

	worst := 0
	doc := certcheck.Document{
		Pcverify: buildInfo(), Domain: d, Environment: *environment,
		Online: *online, Revocation: !*noRevocation, Certificates: []certcheck.Report{},
	}
	if doc.Environment == "" {
		doc.Environment, _ = certcheck.DomainEnvironment(d)
	}
	for i, c := range certs {
		res, err := evidence.VerifyArchivedCert(fsys, d, c, cfg)
		if err != nil {
			fmt.Fprintf(diag, "pcverify cert: %v\n", err)
			return 2
		}
		worst = worse(worst, certCode(res))
		if *jsonOut {
			doc.Certificates = append(doc.Certificates, certcheck.NewReport(res))
			continue
		}
		if i > 0 {
			fmt.Fprintln(out)
		}
		reportCert(out, res, *online)
	}
	if *jsonOut {
		doc.GeneratedAt = time.Now().UTC().Format(time.RFC3339)
		doc.Status = worstStatus(doc.Certificates)
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(doc); err != nil {
			fmt.Fprintf(diag, "pcverify cert: %v\n", err)
			return 2
		}
		return worst
	}
	switch worst {
	case 0:
		fmt.Fprintln(out, "\nPASS")
	case 3:
		fmt.Fprintln(out, "\nINCOMPLETE — nothing failed, but not every certificate could be attested and checked for revocation")
	default:
		fmt.Fprintln(out, "\nFAIL")
	}
	return worst
}

// certArg reads the certificate argument: a SHA-256 in hex, or a PEM or DER file whose
// first certificate is hashed.
func certArg(arg string) (string, error) {
	if s := strings.ToLower(arg); sha256Hex.MatchString(s) {
		return s, nil
	}
	b, err := os.ReadFile(arg)
	if err != nil {
		return "", fmt.Errorf("%q is neither a SHA-256 nor a readable certificate file: %v", arg, err)
	}
	der := b
	if block, _ := pem.Decode(b); block != nil {
		if block.Type != "CERTIFICATE" {
			return "", fmt.Errorf("%s: first PEM block is %q, not a certificate", arg, block.Type)
		}
		der = block.Bytes
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:]), nil
}

func orUnknown(s string) string {
	if s == "" {
		return "an unnamed signer"
	}
	return s
}

// certCode is one certificate's exit code: its status's, or 1 when the CA has revoked
// it, which the status says only of a certificate its records attest (§6.3).
func certCode(res evidence.CertResult) int {
	if rc := res.Revocation; rc != nil && rc.State == evidence.RevocationRevoked {
		return 1
	}
	return statusCode(res.Status)
}

// statusCode is the exit code for one certificate's status.
func statusCode(s evidence.Status) int {
	switch s {
	case evidence.Attested:
		return 0
	case evidence.AttestationIncomplete:
		return 3
	}
	return 1
}

// worse orders exit codes by severity: 1 (failed) over 3 (incomplete) over 0.
func worse(a, b int) int {
	rank := map[int]int{0: 0, 3: 1, 1: 2}
	if rank[b] > rank[a] {
		return b
	}
	return a
}

func revocationMark(s evidence.RevocationState) string {
	switch s {
	case evidence.RevocationClear:
		return "✓"
	case evidence.RevocationRevoked:
		return "✗"
	case evidence.RevocationExpired:
		return "·"
	}
	return "-"
}

func outcomeMark(o evidence.Outcome) string {
	switch o {
	case evidence.Pass:
		return "✓"
	case evidence.Fail:
		return "✗"
	case evidence.Skipped:
		return "·"
	}
	return "-"
}

func reportCert(out io.Writer, res evidence.CertResult, online bool) {
	fmt.Fprintf(out, "certificate        %s\n", res.CertSHA256)
	fmt.Fprintf(out, "domain             %s\n", res.Domain)
	recs := append([]evidence.RecordResult(nil), res.Records...)
	// Passing records first: they are what the status rests on.
	sort.SliceStable(recs, func(i, j int) bool { return recs[i].Outcome == evidence.Pass && recs[j].Outcome != evidence.Pass })
	for _, r := range recs {
		fmt.Fprintf(out, "\nrecord             %s/%s\n", r.CertSHA256, r.QuoteSHA256)
		if !r.NotBefore.IsZero() {
			fmt.Fprintf(out, "  not before       %s\n", r.NotBefore.Format(time.RFC3339))
		}
		if !r.Issued.IsZero() {
			fmt.Fprintf(out, "  issued           %s (earliest embedded SCT)\n", r.Issued.Format("2006-01-02T15:04:05.000Z07:00"))
		}
		for i, s := range r.Steps {
			fmt.Fprintf(out, "%s %s %-14s %s\n", outcomeMark(s.Outcome), evidence.StepNames[i], certcheck.StepTitles[i], alignAt(codeValueIndent, s.Detail))
			if (i == evidence.StepOSImage || i == evidence.StepCodeIdentity) && s.Outcome != "" && !strings.HasPrefix(s.Detail, "not checked") {
				v := r.ComposeApproval
				if i == evidence.StepOSImage {
					v = r.OSImageApproval
				}
				fmt.Fprintf(out, "  decided by       %s\n", certcheck.ApprovalSource(v))
			}
			if i == evidence.StepQuote {
				if !r.Timestamp.IsZero() {
					fmt.Fprintf(out, "  timestamp        quote.json existed by %s (timestamps/%s, obtained by %s)\n",
						r.Timestamp.Format(time.RFC3339), r.TimestampFile, orUnknown(r.TimestampSigner))
				}
				switch {
				case !online:
					fmt.Fprintf(out, "  current          not checked (offline; pass -online)\n")
				case r.Current == nil:
				case !r.Current.Ran:
					fmt.Fprintf(out, "  current          not checked: %v\n", r.Current.Err)
				case r.Current.Err == nil:
					fmt.Fprintf(out, "  current          verifies against today's collateral (not revoked, TCB UpToDate)\n")
				default:
					fmt.Fprintf(out, "  current          %v\n", r.Current.Err)
				}
			}
		}
		if r.RTMR0 != "" {
			fmt.Fprintf(out, "  rtmr0 (vm shape, not pinned) %s\n", r.RTMR0)
		}
		if r.KeyProvider.Kind != "" {
			reportKeyProvider(out, evidence.BootFacts{KeyProvider: r.KeyProvider, KMSNode: r.KMSNode}, nil)
		}
		fmt.Fprintf(out, "  record           %s\n", r.Outcome)
	}
	if len(res.Records) == 0 {
		fmt.Fprintf(out, "\n  no record is on file for this certificate\n")
	}
	fmt.Fprintln(out)
	switch rc := res.Revocation; {
	case rc != nil:
		fmt.Fprintf(out, "%s revocation       %s\n", revocationMark(rc.State), alignAt(codeValueIndent, rc.Detail))
		if rc.URL != "" {
			fmt.Fprintf(out, "  crl              %s\n", rc.URL)
		}
	case len(res.Records) > 0:
		fmt.Fprintf(out, "- revocation       not checked: no record holds the certificate\n")
	}
	fmt.Fprintf(out, "status             %s\n", res.Status)
}

package main

// cert.go is `pcverify cert`: verify a certificate from archived gateway evidence
// (protocol/GATEWAY-EVIDENCE.md §6), long after the CVM that obtained it is gone.
//
//	pcverify cert -domain router-api.0g.ai -archive <dir> (<cert_sha256> | <cert.pem> | -all)
//	              [-online] [-pccs-url https://...] [-os-image-allowlist file]
//
// -archive is a checkout of the records (0g-pc-records' evidence branch): the run reads
// evidence/dstack/<domain>/ under it and nothing else from it. The certificate is named
// by its SHA-256 (the value Certificate Transparency shows), or by a PEM/DER file whose
// leaf is hashed; -all verifies every certificate the archive has for the domain.
//
// Every record is checked from its bytes: names (V1), bundle integrity (V2), the quote's
// DCAP signature against the collateral captured when the record was filed (V3), the
// quote's binding of the bundle (V4), the event log (V5), the compose hash (V6) and the
// OS image (V7) against the approval registry, or for a certificate it does not cover,
// the published releases and the embedded allowlist (§8). V3
// evaluates the collateral at the instant §7 derives from Intel-signed dates and from
// the record's Sigstore timestamp, which bounds when the quote was made; a record with
// no timestamp is at best incomplete. A certificate is attested when one of its records
// passes; a failing record beside it is reported, since anyone can file one.
//
// The registry is that of the domain's environment (router-api.0g.ai: mainnet,
// router-api-staging.0g.ai: staging; any other domain needs -environment), read at the
// chain's latest finalized block through -rpc-url (by default the chain's public
// endpoint); an unreachable endpoint leaves V6 and V7 incomplete.
//
// Offline as far as Intel goes, by default: the network is used for the release list
// from GitHub, the registry, and for Sigstore's trust root over TUF (the snapshot embedded in this
// build when TUF cannot be reached). -online also checks each quote against collateral
// as Intel serves it now, which fails a record whose PCK certificate has since been
// revoked and reports the TCB status the platform has today.
//
// Exit codes: 0 every certificate attested; 1 a certificate failed or has no record;
// 2 caller mistake; 3 nothing failed, but a certificate is attestation_incomplete.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/dcap"
	"github.com/0gfoundation/0g-pc-e2ee/client/evidence"
	"github.com/0gfoundation/0g-pc-e2ee/client/provenance"
	"github.com/0gfoundation/0g-pc-e2ee/client/registry"
)

var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

func runCert(ctx context.Context, out io.Writer, args []string) int {
	fs := flag.NewFlagSet("pcverify cert", flag.ContinueOnError)
	fs.SetOutput(out)
	domain := fs.String("domain", "", "gateway domain the certificate is for (required)")
	archive := fs.String("archive", "", "records checkout holding evidence/dstack/<domain>/ (required)")
	all := fs.Bool("all", false, "verify every certificate the archive has for the domain")
	online := fs.Bool("online", false, "also check each quote against current collateral (revocation, today's TCB status)")
	pccsURL := fs.String("pccs-url", "", "with -online, fetch current collateral from this PCCS mirror instead of Intel PCS")
	releaseRepo := fs.String("repo", defaultReleaseRepo, "owner/name to read releases from")
	releaseAsset := fs.String("release-asset", defaultReleaseAsset, "release asset holding the deployment manifest")
	osImages := fs.String("os-image-allowlist", "", "read approved OS images from this file instead of the embedded client/evidence/osimages.json")
	environment := fs.String("environment", "", "registry environment the gateway belongs to: mainnet or staging (default: from -domain for the known domains; required otherwise)")
	rpcURL := fs.String("rpc-url", "", "JSON-RPC endpoint for the registry's chain (default: the chain's public endpoint)")
	timeout := fs.Duration("timeout", 2*time.Minute, "overall timeout")
	fs.Usage = func() {
		fmt.Fprintln(out, "usage: pcverify cert -domain <domain> -archive <dir> (<cert_sha256> | <cert.pem> | -all) [flags]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(*domain), "."))
	if d == "" || strings.ContainsAny(d, "/\\") || *archive == "" {
		fmt.Fprintln(out, "pcverify cert: -domain and -archive are required")
		fs.Usage()
		return 2
	}
	if *all == (fs.NArg() == 1) || fs.NArg() > 1 {
		fmt.Fprintln(out, "pcverify cert: name one certificate (its SHA-256 or a certificate file), or pass -all")
		return 2
	}
	root := filepath.Join(*archive, "evidence", "dstack", d)
	if st, err := os.Stat(root); err != nil || !st.IsDir() {
		fmt.Fprintf(out, "pcverify cert: %s is not a directory: is -archive a checkout of the evidence branch?\n", root)
		return 2
	}
	fsys := os.DirFS(root)

	var certs []string
	if *all {
		ents, err := os.ReadDir(root)
		if err != nil {
			fmt.Fprintf(out, "pcverify cert: %v\n", err)
			return 2
		}
		for _, e := range ents {
			if e.IsDir() && sha256Hex.MatchString(e.Name()) {
				certs = append(certs, e.Name())
			}
		}
		if len(certs) == 0 {
			fmt.Fprintf(out, "pcverify cert: no certificates on file under %s\n", root)
			return 1
		}
	} else {
		c, err := certArg(fs.Arg(0))
		if err != nil {
			fmt.Fprintf(out, "pcverify cert: %v\n", err)
			return 2
		}
		certs = []string{c}
	}

	// One deadline for the whole run: the release list and every registry read share it.
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	cfg, err := certConfig(ctx, out, *online, *pccsURL, *releaseRepo, *releaseAsset, *osImages, *timeout)
	if err == nil {
		err = registryConfig(ctx, out, &cfg, d, *environment, *rpcURL)
	}
	if err != nil {
		fmt.Fprintf(out, "pcverify cert: %v\n", err)
		return 2
	}

	worst := 0
	for i, c := range certs {
		if i > 0 {
			fmt.Fprintln(out)
		}
		res, err := evidence.VerifyArchivedCert(fsys, d, c, cfg)
		if err != nil {
			fmt.Fprintf(out, "pcverify cert: %v\n", err)
			return 2
		}
		reportCert(out, res, *online)
		worst = worse(worst, statusCode(res.Status))
	}
	switch worst {
	case 0:
		fmt.Fprintln(out, "\nPASS")
	case 3:
		fmt.Fprintln(out, "\nINCOMPLETE — nothing failed, but not every certificate could be attested")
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

// certConfig assembles the verifier: DCAP against the record's captures, optionally
// against current collateral, and the approval source (§8 stand-in).
func certConfig(ctx context.Context, out io.Writer, online bool, pccsURL string,
	repo, asset, osImagesPath string, timeout time.Duration) (evidence.ArchiveConfig, error) {
	cfg := evidence.ArchiveConfig{
		VerifyQuote: func(raw, capture []byte, floor time.Time) (time.Time, bool, error) {
			c, err := dcap.ParseCapture(capture)
			if err != nil {
				return time.Time{}, true, err
			}
			t, err := dcap.VerifyArchived(raw, c, floor)
			return t, errors.Is(err, dcap.ErrCannotVerify), err
		},
	}
	// Timestamps verify against Sigstore's current trust root, fetched over TUF, or the
	// snapshot embedded in this build when TUF cannot be reached.
	pv, err := provenance.New(newGitHubClient(timeout), timeout)
	if err != nil {
		return cfg, err
	}
	cfg.VerifyTimestamp = func(digest [32]byte, bundle []byte) (time.Time, string, error) {
		ts, err := pv.VerifyTimestamp(digest, bundle)
		return ts.Time, ts.Signer, err
	}
	if online {
		cfg.CurrentQuote = func(raw []byte) evidence.CurrentQuoteCheck {
			c := dcap.VerifyCurrent(raw, pccsURL)
			return evidence.CurrentQuoteCheck{Ran: c.Ran, Revoked: c.Revoked, Err: c.Err}
		}
	}

	imgs, err := evidence.BuiltinOSImages()
	if p := strings.TrimSpace(osImagesPath); p != "" {
		var b []byte
		if b, err = os.ReadFile(p); err == nil {
			imgs, err = evidence.ParseOSImages(b)
		}
		if err == nil && len(imgs) == 0 {
			err = fmt.Errorf("%s contains no images", p)
		}
	}
	if err != nil {
		return cfg, fmt.Errorf("OS-image allowlist: %w", err)
	}
	cfg.OSImages = imgs

	// Every published release, not the newest N: the certificate may be old, and a
	// genuine old deployment must not read as a mismatch (§8). A list that cannot be
	// read in full leaves V6 incomplete rather than failing it.
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	files, err := fetchAllReleaseComposeFiles(ctx, newGitHubClient(timeout), repo, asset, out)
	if err != nil {
		cfg.ReleasesErr = err
		fmt.Fprintf(out, "releases           could not be read: %v\n", err)
	} else {
		cfg.Releases = files
		fmt.Fprintf(out, "releases           all %d published release(s) of %s (%s)\n", len(files), repo, asset)
	}
	return cfg, nil
}

// domainEnvironments are the gateways whose registry environment is known (§8). The
// production domain is pinned: its certificates are never judged by another
// environment's registry, whose publisher may hold a weaker key.
var domainEnvironments = map[string]string{
	"router-api.0g.ai":         registry.EnvMainnet,
	"router-api-staging.0g.ai": registry.EnvStaging,
}

var defaultRPC = map[uint64]string{
	registry.ChainMainnet: "https://evmrpc.0g.ai",
	registry.ChainTestnet: "https://evmrpc-testnet.0g.ai",
}

// registryConfig points V6 and V7 at the domain's environment's registry (§8). An
// environment with no pinned deployment covers no certificate, so the stand-in decides
// everything and no RPC is made.
func registryConfig(ctx context.Context, out io.Writer, cfg *evidence.ArchiveConfig, domain, env, rpcURL string) error {
	known, isKnown := domainEnvironments[domain]
	switch {
	case env == "" && !isKnown:
		return fmt.Errorf("no registry environment is known for %s: pass -environment (mainnet or staging)", domain)
	case env == "":
		env = known
	case isKnown && env != known:
		return fmt.Errorf("%s belongs to the %s registry, not %s", domain, known, env)
	case !isKnown && env == registry.EnvMainnet:
		return fmt.Errorf("only %s is judged by the mainnet registry", "router-api.0g.ai")
	}
	reg, err := registry.New(env, rpcURL)
	if err != nil {
		return err
	}
	if rpcURL == "" {
		reg.RPC.URL = defaultRPC[reg.ChainID]
	}
	if reg.RPC.URL == "" {
		return fmt.Errorf("no default RPC endpoint for chain %d: pass -rpc-url", reg.ChainID)
	}
	cfg.Registry = func(kind uint8, digest [32]byte, issued time.Time) registry.Verdict {
		// Bounded by the run's deadline, not a fresh one per read. Gateway and OS image
		// records have an empty scope (§8).
		return reg.Check(ctx, kind, digest, nil, issued)
	}
	if len(reg.Deployments) == 0 {
		fmt.Fprintf(out, "registry           %s: none deployed yet: the stand-in decides V6 and V7\n", env)
	} else {
		fmt.Fprintf(out, "registry           %s, chain %d, %d deployment(s), read through %s\n", env, reg.ChainID, len(reg.Deployments), reg.RPC.URL)
	}
	return nil
}

// approvalSource says which §8 source decided a step.
func approvalSource(v *registry.Verdict) string {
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

func orUnknown(s string) string {
	if s == "" {
		return "an unnamed signer"
	}
	return s
}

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

var stepLabels = [...]string{"names", "bundle", "quote", "binding", "event log", "code identity", "os image"}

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
			fmt.Fprintf(out, "%s %s %-14s %s\n", outcomeMark(s.Outcome), evidence.StepNames[i], stepLabels[i], alignAt(codeValueIndent, s.Detail))
			if (i == 5 || i == 6) && s.Outcome != "" && !strings.HasPrefix(s.Detail, "not checked") {
				v := r.ComposeApproval
				if i == 6 {
					v = r.OSImageApproval
				}
				fmt.Fprintf(out, "  decided by       %s\n", approvalSource(v))
			}
			if i == 2 {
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
		fmt.Fprintf(out, "  record           %s\n", r.Outcome)
	}
	if len(res.Records) == 0 {
		fmt.Fprintf(out, "\n  no record is on file for this certificate\n")
	}
	fmt.Fprintf(out, "\nstatus             %s\n", res.Status)
}

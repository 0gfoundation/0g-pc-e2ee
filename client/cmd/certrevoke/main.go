// Command certrevoke revokes, at Let's Encrypt, the certificates of gateway releases
// that are retired.
//
//	certrevoke -env-file deploy/phala/env/staging.env -archive <dir> \
//	           [-cert <sha256>[,…]] [-compose <hash>[,…]] [-apply]
//
// A certificate outlives the CVM that obtained it, by up to 90 days, and its key was
// made in that CVM and is gone with it. Revoking says publicly that the certificate is
// not in use (protocol/GATEWAY-EVIDENCE.md §6.4), and it takes no key of the CVM's: a CA
// also accepts a revocation from any ACME account that proves it controls the domain.
// So the command orders a certificate for the domain, completes the order's dns-01
// challenge, never finalizes the order, and revokes with the authorization that leaves.
// The CA then records the reason as cessationOfOperation, the only one it allows an
// account that did not obtain the certificate.
//
// Without -apply nothing is written and nothing is sent to the CA: the run reports what
// it would do. Without -cert or -compose it reports on every unexpired certificate on
// file for the domain. -compose names every certificate whose evidence proves that
// compose hash.
//
// A named certificate that must not be revoked stops the whole run before anything is
// done. That is one being served now, by the live side or a standby, and one whose
// release the registry still approves (or cannot say). One with no evidence of its
// release, or whose release no deployment of the registry says is retired, is refused
// too unless -accept-undecided says a person decided it. Then every side that publishes
// an address has to show what it serves, or -gone has to say its CVM is deleted.
//
// The challenge is answered at an ops record of its own in the delegation zone, which
// the issuance switch names for a few minutes (withChallenge). The run refuses while
// the switch is not on the live side: a deployment is then using it. It always gives
// the switch back; for a run that was killed, -restore does, and removes the record.
//
// Environment: CF_API_TOKEN, a Cloudflare token for the delegation zone, and with
// -apply ACME_REVOKE_KEY, the PEM private key of the ACME account to revoke with. The
// account needs nothing but the key; it is registered on first use. DOMAIN, CF_ZONE,
// DELEGATION_ZONE and the rest of switch.sh's settings come from -env-file.
//
// Exit codes: 0 done, or a report in which every named certificate can be revoked; 1
// refused, or a revocation failed; 2 caller mistake.
package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/acme"

	"github.com/0gfoundation/0g-pc-e2ee/client/certcheck"
	"github.com/0gfoundation/0g-pc-e2ee/client/evidence"
	"github.com/0gfoundation/0g-pc-e2ee/client/registry"
)

// run is one invocation, with what a test replaces.
type run struct {
	names           names
	archive         archive
	cf              *cloudflare
	acme            *acme.Client
	perCert         time.Duration // how long revoking one certificate may take
	verify          evidence.ArchiveConfig
	acceptUndecided bool
	log             io.Writer
	gone            []string // sides whose CVM the operator says is deleted

	// served is every certificate being served now, by certID, and by what. silent are
	// the sides that publish an address and showed none.
	served map[string]string
	silent []string

	// registry is the GATEWAY record in each deployment, judged as of now.
	registry func(ctx context.Context, compose [32]byte) []registry.Verdict
	now      func() time.Time
	sleep    func(context.Context, time.Duration) error
	probe    func(ctx context.Context, host string, verify bool) (*x509.Certificate, error)
	visible  func(ctx context.Context, zone, name, value string) error
}

// document is what -out writes: the run's record, for 0g-pc-records.
type document struct {
	Version       int       `json:"version"`
	Domain        string    `json:"domain"`
	Environment   string    `json:"environment"`
	Applied       bool      `json:"applied"`
	GeneratedAt   time.Time `json:"generated_at"`
	ACMEDirectory string    `json:"acme_directory"`
	Certificates  []*target `json:"certificates"`
}

func (r *run) logf(format string, a ...any) { fmt.Fprintf(r.log, format+"\n", a...) }

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(command(ctx, os.Stdout, os.Args[1:]))
}

// errUsage is a mistake in how the command was called.
var errUsage = errors.New("usage")

func command(ctx context.Context, out io.Writer, args []string) int {
	err := invoke(ctx, out, args)
	switch {
	case err == nil:
		return 0
	case errors.Is(err, flag.ErrHelp):
		return 2
	}
	fmt.Fprintf(out, "certrevoke: %v\n", err)
	if errors.Is(err, errUsage) {
		return 2
	}
	return 1
}

func invoke(ctx context.Context, out io.Writer, args []string) error {
	fl := flag.NewFlagSet("certrevoke", flag.ContinueOnError)
	fl.SetOutput(out)
	env := fl.String("env-file", "", "deploy/phala/env/<target>.env: DOMAIN, DELEGATION_ZONE and the other settings switch.sh reads")
	dir := fl.String("archive", "", "checkout of 0g-pc-records' evidence branch")
	certs := fl.String("cert", "", "SHA-256 of each certificate to revoke, separated by commas or spaces")
	composes := fl.String("compose", "", "compose hash of each release whose certificates to revoke, separated by commas or spaces")
	accept := fl.Bool("accept-undecided", false, "also revoke named certificates whose release is unproven or that the registry does not say is retired")
	gone := fl.String("gone", "", "sides whose CVM is deleted, though their DNS records remain (a,b,c), separated by commas or spaces")
	apply := fl.Bool("apply", false, "do it; without this the run only reports")
	restore := fl.Bool("restore", false, "only give the issuance switch back to the live side, if a run that died left it lent")
	outFile := fl.String("out", "", "write the run's record (JSON) to this file")
	rpcURL := fl.String("rpc-url", "", "JSON-RPC endpoint for the registry's chain (default: the chain's public endpoint)")
	directory := fl.String("directory", letsEncrypt, "the CA's ACME directory")
	timeout := fl.Duration("timeout", 20*time.Minute, "overall timeout")
	if err := fl.Parse(args); err != nil {
		return flag.ErrHelp // fl has printed what was wrong and the usage
	}
	usage := func(format string, a ...any) error {
		return fmt.Errorf("%w: "+format, append([]any{errUsage}, a...)...)
	}
	if fl.NArg() > 0 {
		return usage("unexpected argument %q", fl.Arg(0))
	}

	get, err := envFile(*env)
	if err != nil {
		return usage("%v", err)
	}
	r := &run{log: out, acceptUndecided: *accept, now: time.Now, sleep: sleep, visible: authoritative}
	// No default: a file without DOMAIN must not mean mainnet.
	if r.names.domain = strings.ToLower(get("DOMAIN", "")); r.names.domain == "" {
		return usage("DOMAIN is not set: pass -env-file")
	}
	zone := get("CF_ZONE", "integratenetwork.work")
	r.names.zone = get("DELEGATION_ZONE", zone)
	r.names.txtPrefix = get("TXT_PREFIX", "_dstack-app-address")
	r.names.baseSuffixes = strings.Fields(get("PLATFORM_BASE_SUFFIX", "phala.network"))
	a, b, c := get("SIDE_A_LABEL", "a"), get("SIDE_B_LABEL", "b"), get("SIDE_C_LABEL", "c")
	r.names.labels = []string{a, b, c}
	base := func(k string) string { return strings.TrimPrefix(strings.TrimPrefix(get(k, ""), "_."), "gw.") }
	r.names.fallbackBase = map[string]string{a: base("PLATFORM_BASE"), b: base("PLATFORM_BASE"), c: base("PLATFORM_BASE_COLD")}
	r.probe = probeTLS(r.names.domain)

	r.gone = list(*gone)
	for _, l := range r.gone {
		if !slices.Contains(r.names.labels, l) {
			return usage("-gone: no side %q", l)
		}
	}

	token := get("CF_API_TOKEN", "")
	if token == "" {
		return usage("CF_API_TOKEN is not set (a Cloudflare token for %s)", zone)
	}
	r.cf = &cloudflare{api: cloudflareAPI, token: token, zone: zone, client: &http.Client{}}

	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	if *restore {
		return r.restore(ctx)
	}

	req := request{certs: list(*certs), composes: list(*composes), apply: *apply}
	for _, h := range append(append([]string{}, req.certs...), req.composes...) {
		if !sha256Hex.MatchString(h) {
			return usage("%q is not a SHA-256 in hex", h)
		}
	}
	if *apply && len(req.certs)+len(req.composes) == 0 {
		return usage("-apply needs -cert or -compose")
	}
	if *dir == "" {
		return usage("-archive is not set (a checkout of 0g-pc-records' evidence branch)")
	}
	r.archive = archive{fsys: os.DirFS(*dir), domain: r.names.domain}
	r.acme = &acme.Client{
		DirectoryURL: *directory, UserAgent: "0g-certrevoke",
		HTTPClient: &http.Client{Timeout: 30 * time.Second}, RetryBackoff: backoff,
	}
	r.perCert = time.Minute
	if *apply {
		pemKey := get("ACME_REVOKE_KEY", "")
		if pemKey == "" {
			return usage("ACME_REVOKE_KEY is not set (the PEM private key of the ACME account to revoke with)")
		}
		if r.acme.Key, err = parseAccountKey(pemKey); err != nil {
			return usage("ACME_REVOKE_KEY: %v", err)
		}
	}
	environment := get("REGISTRY_ENV", "")
	opts := certcheck.Options{Domain: r.names.domain, Environment: environment, RPCURL: *rpcURL, Timeout: 2 * time.Minute, Log: out}
	if r.verify, err = certcheck.Config(ctx, opts); err != nil {
		return usage("%v", err)
	}
	reg, err := certcheck.NewRegistry(opts)
	if err != nil {
		return usage("%v", err)
	}
	r.registry = func(ctx context.Context, compose [32]byte) []registry.Verdict {
		return reg.CheckEach(ctx, registry.KindGateway, compose, nil, r.now())
	}
	// Whether an old release was approved is not asked here, only whether it is now, so
	// the stand-in's list of releases is not needed.
	r.verify.LoadReleases = func() ([]evidence.ExpectedCompose, error) {
		return nil, errors.New("not read by certrevoke")
	}

	targets, err := r.revoke(ctx, req)
	if *outFile != "" && targets != nil {
		if environment == "" {
			environment, _ = certcheck.DomainEnvironment(r.names.domain)
		}
		b, merr := json.MarshalIndent(document{
			Version: 1, Domain: r.names.domain, Environment: environment, Applied: *apply,
			GeneratedAt: r.now().UTC().Truncate(time.Second), ACMEDirectory: *directory, Certificates: targets,
		}, "", "  ")
		if merr == nil {
			merr = os.WriteFile(*outFile, append(b, '\n'), 0o644)
		}
		err = errors.Join(err, merr)
	}
	return err
}

// request is what a run was asked for.
type request struct {
	certs, composes []string
	apply           bool
}

// revoke decides about every certificate asked for and, with apply, revokes them. The
// targets are returned with an error too, once there are any: some may be revoked.
func (r *run) revoke(ctx context.Context, req request) ([]*target, error) {
	if err := r.archive.load(); err != nil {
		return nil, err
	}
	sw, err := readSwitches(ctx, r.cf, r.names)
	if err != nil {
		return nil, err
	}
	r.logf("\n%s: side %s is live", r.names.domain, sw.live)
	if err := r.readServed(ctx, sw); err != nil {
		return nil, err
	}
	targets, err := r.targets(ctx, req)
	if err != nil {
		return targets, err
	}
	var todo []*target
	refused := 0
	r.logf("")
	for _, t := range targets {
		r.logf("%-7s %s  serial %s, expires %s\n        %s", t.Action, t.CertSHA256, t.Serial, t.NotAfter.Format(time.DateOnly), t.Detail)
		switch t.Action {
		case actRevoke:
			todo = append(todo, t)
		case actRefuse:
			refused++
		}
	}
	r.logf("")
	if len(req.certs)+len(req.composes) == 0 {
		r.logf("%d certificate(s) could be revoked; name them with -cert or -compose", len(todo))
		return targets, nil
	}
	if refused > 0 {
		return targets, fmt.Errorf("%d certificate(s) must not be revoked; nothing was done", refused)
	}
	if len(todo) == 0 {
		r.logf("nothing to revoke")
		return targets, nil
	}
	// The switch on another side means a deployment is under way there and its ingress
	// is about to need it.
	if home := r.names.acmeSide(sw.live); !strings.EqualFold(sw.acme.Content, home) {
		return targets, fmt.Errorf("the issuance switch is on %s, not on the live side (%s): wait for the deployment using it, or run `switch.sh acme live`", sw.acme.Content, home)
	}
	if !req.apply {
		r.logf("dry run: would lend the issuance switch to %s, validate, give it back to %s, and revoke %d certificate(s)", r.names.ops(), sw.acme.Content, len(todo))
		return targets, nil
	}

	release, err := r.authorize(ctx, sw)
	defer release()
	if err != nil {
		return targets, fmt.Errorf("%w; nothing was revoked", err)
	}
	if err := r.revokeAll(ctx, todo); err != nil {
		return targets, err
	}
	r.logf("the CA publishes them in its next CRLs; `pcverify cert` reports them as revoked from then on")
	return targets, nil
}

// targets are the certificates the request names, each once, assessed.
func (r *run) targets(ctx context.Context, req request) ([]*target, error) {
	out := []*target{}
	seen := map[string]bool{}
	add := func(t *target) {
		if !seen[t.CertSHA256] {
			seen[t.CertSHA256] = true
			out = append(out, t)
		}
	}
	for _, c := range req.certs {
		t, err := r.assess(ctx, c)
		if err != nil {
			return nil, err
		}
		if t.CertSHA256 != c {
			r.logf("%s is a precertificate; its certificate is %s", c, t.CertSHA256)
		}
		add(t)
	}
	if len(req.certs) > 0 && len(req.composes) == 0 {
		return out, nil
	}

	// Everything on file. One that cannot be read is no reason to give up on the rest,
	// but may be one of those asked for.
	for sum, err := range r.archive.unreadable {
		r.logf("warning: certificate %s cannot be read from the archive, so it is left out: %v", sum, err)
	}
	for _, c := range r.archive.all() {
		if seen[c] {
			continue
		}
		t, err := r.assess(ctx, c)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			r.logf("warning: certificate %s cannot be checked, so it is left out: %v", c, err)
			continue
		}
		if len(req.composes) == 0 { // the report on everything of this domain's own
			if t.Detail != "expired" && !t.foreign {
				add(t)
			}
			continue
		}
		// Claimed is enough to be listed: assess refuses what is not proven.
		if slices.ContainsFunc(req.composes, func(h string) bool { return slices.Contains(t.claims, h) }) {
			add(t)
		}
	}
	for _, h := range req.composes {
		if !slices.ContainsFunc(out, func(t *target) bool { return slices.Contains(t.claims, h) }) {
			return out, fmt.Errorf("no unexpired certificate on file belongs to release %s; nothing was done", h)
		}
	}
	return out, nil
}

// restore gives the issuance switch back to the live side after a run that died.
func (r *run) restore(ctx context.Context) error {
	now, err := r.cf.cname(ctx, r.names.acmeSwitch())
	if err != nil {
		return err
	}
	if now == nil || !strings.EqualFold(now.Content, r.names.ops()) {
		r.logf("the issuance switch is not lent")
		return r.clearOps(ctx)
	}
	sw, err := readSwitches(ctx, r.cf, r.names)
	if err != nil {
		return err
	}
	if err := r.giveBack(ctx, r.names.acmeSide(sw.live), now.TTL); err != nil {
		return err
	}
	return r.clearOps(ctx)
}

func sleep(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

// list splits a flag's digests, which may be copied from a browser's certificate view
// (upper case, colons).
func list(s string) []string {
	fs := strings.FieldsFunc(s, func(c rune) bool { return c == ',' || c == ' ' || c == '\n' || c == '\t' })
	for i := range fs {
		fs[i] = strings.ToLower(strings.ReplaceAll(fs[i], ":", ""))
	}
	return fs
}

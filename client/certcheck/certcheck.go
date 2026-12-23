// Package certcheck configures the archived-certificate check (protocol/GATEWAY-EVIDENCE.md
// §6–§8) the way `pcverify cert` runs it, so that anything else judging a certificate
// (a test, a service republishing the result) uses the same configuration: DCAP against the
// record's collateral captures, Sigstore timestamps against the current trust root,
// approval by the domain's environment's registry, or the stand-in where it has none,
// and revocation by the CA's current CRL.
package certcheck

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/dcap"
	"github.com/0gfoundation/0g-pc-e2ee/client/evidence"
	"github.com/0gfoundation/0g-pc-e2ee/client/provenance"
	"github.com/0gfoundation/0g-pc-e2ee/client/registry"
	"github.com/0gfoundation/0g-pc-e2ee/client/release"
)

// Options are a run's settings. The zero value of each field is the default.
type Options struct {
	// Domain is the gateway domain, lowercase, without a trailing dot.
	Domain string
	// Environment is the registry environment (mainnet, staging). Empty: the one the
	// domain is pinned to (DomainEnvironment); a domain not pinned must name one.
	Environment string
	// RPCURL is the JSON-RPC endpoint for the registry's chain. Empty: its public one.
	RPCURL string
	// Online also checks each quote against collateral as Intel serves it now, from
	// PCCSURL when set, otherwise Intel PCS.
	Online  bool
	PCCSURL string
	// ReleaseRepo and ReleaseAsset are where the stand-in reads the released compose
	// files; ReleaseAPI is the GitHub API base. Empty: release.Default*.
	ReleaseRepo, ReleaseAsset, ReleaseAPI string
	// OSImages are the stand-in's approved OS images. Nil: the embedded allowlist.
	OSImages []evidence.OSImage
	// NoRevocation skips the check of each certificate against its CA's CRL (§6.4),
	// which otherwise runs for every certificate that has a record. A certificate that
	// has not expired is then at best attestation_incomplete.
	NoRevocation bool
	// Timeout bounds each request to GitHub and to Sigstore's TUF repository. The
	// registry reads share the deadline of the context given to Config; a CRL download
	// has a shorter bound of its own (evidence.NewRevocationChecker).
	Timeout time.Duration
	// Log receives one line per approval source, as pcverify prints them. Nil: none.
	Log io.Writer
}

// domainEnvironments are the gateways whose registry environment is known (§8). The
// production domain is pinned: its certificates are never judged by another
// environment's registry, whose publisher may hold a weaker key.
var domainEnvironments = map[string]string{
	"router-api.0g.ai":         registry.EnvMainnet,
	"router-api-staging.0g.ai": registry.EnvStaging,
}

// DomainEnvironment is the registry environment domain is pinned to, if any.
func DomainEnvironment(domain string) (string, bool) {
	env, ok := domainEnvironments[domain]
	return env, ok
}

// PinnedDomains lists the domains DomainEnvironment knows, sorted.
func PinnedDomains() []string {
	out := make([]string, 0, len(domainEnvironments))
	for d := range domainEnvironments {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

// DefaultRPC is the public JSON-RPC endpoint of each registry chain.
var DefaultRPC = registry.DefaultRPC

// Config assembles the verifier. Registry reads are bounded by ctx, which should carry
// the run's deadline. An error is a caller mistake (an environment the domain may not
// use, an empty allowlist); a source that cannot be read is reported in the result.
func Config(ctx context.Context, o Options) (evidence.ArchiveConfig, error) {
	log := o.Log
	if log == nil {
		log = io.Discard
	}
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
	// Timestamps verify against Sigstore's current trust root, fetched over TUF on first
	// use, or the snapshot embedded in this build when TUF cannot be reached.
	pv, err := provenance.New(release.NewHTTPClient(o.Timeout), o.Timeout)
	if err != nil {
		return cfg, err
	}
	cfg.VerifyTimestamp = func(digest [32]byte, bundle []byte) (time.Time, string, error) {
		ts, err := pv.VerifyTimestamp(digest, bundle)
		return ts.Time, ts.Signer, err
	}
	if o.Online {
		cfg.CurrentQuote = func(raw []byte) evidence.CurrentQuoteCheck {
			c := dcap.VerifyCurrent(raw, o.PCCSURL)
			return evidence.CurrentQuoteCheck{Ran: c.Ran, Revoked: c.Revoked, Err: c.Err}
		}
	}

	// The CA's CRL, named by the certificate (§6.4). Fetched once per URL per run;
	// a run over many certificates of one CRL shard reads it once.
	check := evidence.RevocationChecker(evidence.SkipRevocation)
	if !o.NoRevocation {
		check = evidence.NewRevocationChecker(evidence.RevocationOptions{})
	}
	cfg.Revocation = func(leaf *x509.Certificate, chains [][]*x509.Certificate) evidence.RevocationCheck {
		return check(ctx, leaf, chains)
	}

	reg, err := newRegistry(o)
	if err != nil {
		return cfg, err
	}
	cfg.Registry = func(kind uint8, digest [32]byte, issued time.Time) registry.Verdict {
		// Bounded by the run's deadline, not a fresh one per read. Gateway and OS image
		// records have an empty scope (§8).
		return reg.Check(ctx, kind, digest, nil, issued)
	}
	if len(reg.Deployments) == 0 {
		fmt.Fprintf(log, "registry           %s: none deployed yet: the stand-in decides V4 and V6\n", reg.Env)
	} else {
		fmt.Fprintf(log, "registry           %s, chain %d, %d deployment(s), read through %s\n", reg.Env, reg.ChainID, len(reg.Deployments), reg.RPC.URL)
	}

	// The stand-in (§8), for certificates the registry does not cover: the OS images
	// this build carries, and every published release, not the newest N, since the
	// certificate may be old and a genuine old deployment must not read as a mismatch.
	// The list is read only when the stand-in first needs it: once an environment has a
	// deployment, a run normally never does. One that cannot be read in full leaves V6
	// incomplete rather than failing it.
	cfg.OSImages = o.OSImages
	if cfg.OSImages == nil {
		if cfg.OSImages, err = evidence.BuiltinOSImages(); err != nil {
			return cfg, fmt.Errorf("OS-image allowlist: %w", err)
		}
	}
	if len(cfg.OSImages) == 0 {
		return cfg, errors.New("OS-image allowlist: no images")
	}
	repo, asset := or(o.ReleaseRepo, release.DefaultRepo), or(o.ReleaseAsset, release.DefaultAsset)
	var (
		once  sync.Once
		files []evidence.ExpectedCompose
		ferr  error
	)
	cfg.LoadReleases = func() ([]evidence.ExpectedCompose, error) {
		once.Do(func() {
			rctx, cancel := context.WithTimeout(ctx, o.Timeout)
			defer cancel()
			files, ferr = Releases(rctx, release.NewHTTPClient(o.Timeout), or(o.ReleaseAPI, release.DefaultAPIBase), repo, asset, log)
			if ferr != nil {
				fmt.Fprintf(log, "releases           could not be read: %v\n", ferr)
			} else {
				fmt.Fprintf(log, "releases           all %d published release(s) of %s (%s)\n", len(files), repo, asset)
			}
		})
		return files, ferr
	}
	return cfg, nil
}

// newRegistry is the domain's environment's registry (§8).
func newRegistry(o Options) (*registry.Registry, error) {
	env := o.Environment
	known, isKnown := domainEnvironments[o.Domain]
	switch {
	case env == "" && !isKnown:
		return nil, fmt.Errorf("no registry environment is known for %s: pass -environment (mainnet or staging)", o.Domain)
	case env == "":
		env = known
	case isKnown && env != known:
		return nil, fmt.Errorf("%s belongs to the %s registry, not %s", o.Domain, known, env)
	case !isKnown && env == registry.EnvMainnet:
		return nil, fmt.Errorf("only %s is judged by the mainnet registry", "router-api.0g.ai")
	}
	reg, err := registry.New(env, o.RPCURL)
	if err != nil {
		return nil, err
	}
	if o.RPCURL == "" {
		reg.RPC.URL = DefaultRPC[reg.ChainID]
	}
	if reg.RPC.URL == "" {
		return nil, fmt.Errorf("no default RPC endpoint for chain %d: pass -rpc-url", reg.ChainID)
	}
	return reg, nil
}

// Releases reads the compose file of every published release of repo, labelled by tag.
func Releases(ctx context.Context, hc *http.Client, api, repo, asset string, warn io.Writer) ([]evidence.ExpectedCompose, error) {
	assets, err := release.FetchAllComposeAssets(ctx, release.Config{
		HTTP: hc, Repo: repo, Asset: asset, APIBase: api,
	}, warn)
	if err != nil {
		return nil, err
	}
	out := make([]evidence.ExpectedCompose, 0, len(assets))
	for _, a := range assets {
		out = append(out, evidence.ExpectedCompose{Label: a.Tag, Content: a.Content})
	}
	return out, nil
}

func or(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

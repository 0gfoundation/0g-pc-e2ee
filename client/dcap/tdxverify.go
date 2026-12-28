// Package dcap fills the protocol/attest quote-parser seam with a real Intel
// TDX (DCAP) verifier backed by go-tdx-guest.
//
// It lives in the client module rather than protocol on purpose: go-tdx-guest is
// a heavy, Go-specific dependency, while protocol is kept lean and portable (it
// may gain a Rust/TS port). The seam (protocol/attest.WithQuoteParser) is exactly
// the boundary that lets the heavy verifier plug in from here.
//
// Division of labor:
//   - go-tdx-guest does the DCAP cryptography: the quote's signature chain up to
//     the Intel SGX root, the Quoting-Enclave identity, and the platform TCB
//     status (the last two need collateral — TCB Info / QE Identity / CRLs).
//   - measurement + report_data extraction reuses protocol/attest.ParseTDXQuoteBody,
//     whose byte offsets are pinned by a real-vector KAT, so extraction stays
//     under our control and identical to the rest of the codebase.
//
// Fail-closed: NewQuoteParser only extracts (and returns) keys after verification
// succeeds; any verification error propagates and the candidate is skipped.
package dcap

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	attest "github.com/0gfoundation/0g-pc-e2ee/protocol/attest"
	"github.com/google/go-tdx-guest/verify"
	"github.com/google/go-tdx-guest/verify/trust"
)

// Config controls the DCAP verification NewQuoteParser performs.
type Config struct {
	// Getter fetches DCAP collateral (TCB Info, QE Identity, CRLs). In production
	// point it at a PCCS/Intel PCS; in hermetic tests inject one backed by
	// captured fixtures so a fixed snapshot verifies offline. Nil uses
	// go-tdx-guest's default (network http.Get against Intel PCS).
	Getter trust.HTTPSGetter
	// Now is the time verification uses to check certificate and collateral
	// validity. Freeze it against a captured collateral snapshot so a hermetic
	// test is deterministic (collateral has issueDate/nextUpdate). Zero means
	// time.Now().
	Now time.Time
	// SkipRevocation disables CRL (revocation) checking. Revocation is checked by
	// DEFAULT: a PCK certificate Intel has revoked (e.g. after a platform-key
	// compromise) must not pass on a confidentiality-critical path. Set this only
	// for an environment that genuinely cannot reach the CRLs, accepting that
	// revoked platforms would then verify.
	SkipRevocation bool
	// PCCSBaseURL, when set, rewrites Intel PCS collateral URLs to this PCCS base
	// (e.g. "https://pccs.phala.network") so collateral is fetched from a mirror
	// instead of api.trustedservices.intel.com — for a deployment that cannot or
	// prefers not to reach Intel PCS directly. Only the host is swapped; the path
	// and query (FMSPC, ca, encoding) are preserved. It covers the TCB Info, QE
	// Identity, and PCK CRL; the root-CA CRL is fetched from a different Intel host
	// and is not rewritten (see pccsRewriteGetter). Empty fetches from Intel PCS.
	PCCSBaseURL string
	// CollateralTTL, when positive, memoizes successful collateral fetches by URL
	// for this long, so the DCAP path does not re-fetch the same TCB Info / QE
	// Identity / CRLs for every provider and every warmer sweep (dedup is by URL,
	// which is by FMSPC for the platform-specific TCB Info). It is bounded because
	// collateral is time-sensitive — most sharply, a cached CRL delays observing a
	// fresh revocation until the entry expires — so this is the accepted
	// revocation-lag window. Zero disables caching (fetch every verification).
	CollateralTTL time.Duration
}

// ErrCollateralUnavailable distinguishes a transport failure from a rejected
// quote. Both are verification failures. Only TeeTLS cleartext routing uses
// this distinction to apply its bounded outage grace.
var ErrCollateralUnavailable = errors.New("DCAP collateral unavailable")

// go-tdx-guest formats getter errors without wrapping them. Observe the
// fetch itself per verification, never by matching untrusted error strings.
// A malformed document or a successful fallback is not a transport failure.
type collateralProbe struct {
	inner       trust.HTTPSGetter
	unavailable bool
}

func (g *collateralProbe) Get(u string) (map[string][]string, []byte, error) {
	return g.GetContext(context.Background(), u)
}

func (g *collateralProbe) GetContext(ctx context.Context, u string) (map[string][]string, []byte, error) {
	h, b, err := trust.GetWith(ctx, g.inner, u)
	var ne net.Error
	g.unavailable = errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout()
	return h, b, err
}

// NewQuoteParser returns a parser for protocol/attest.WithQuoteParser: it
// DCAP-verifies the raw quote and, only on success, extracts the measurement and
// report_data. Collateral fetching is always enabled — the QE-identity and TCB
// checks require it — so a Getter (network or fixture) must be able to serve it.
func NewQuoteParser(cfg Config) func([]byte) (attest.Measurement, [64]byte, error) {
	return newQuoteParser(cfg, false)
}

// NewTeeTLSQuoteParser performs the same verification as NewQuoteParser,
// additionally reporting collateral outages to the TeeTLS cleartext gate.
func NewTeeTLSQuoteParser(cfg Config) func([]byte) (attest.Measurement, [64]byte, error) {
	return newQuoteParser(cfg, true)
}

func newQuoteParser(cfg Config, trackOutages bool) func([]byte) (attest.Measurement, [64]byte, error) {
	// Build the collateral getter ONCE, outside the closure, so a caching getter's
	// memo persists across every parse call — that is what dedups collateral across
	// providers and warmer sweeps.
	getter := cfg.effectiveGetter()
	return func(raw []byte) (attest.Measurement, [64]byte, error) {
		opts := verify.DefaultOptions()
		opts.GetCollateral = true
		opts.CheckRevocations = !cfg.SkipRevocation
		opts.Getter = getter
		var probe collateralProbe
		if trackOutages {
			probe.inner = getter
			opts.Getter = &probe
		}
		if !cfg.Now.IsZero() {
			// go-tdx-guest split the single verification "now" into a per-collateral
			// TimeSet; our Config.Now is one frozen instant for every validity check
			// (hermetic tests pin it against a captured snapshot), so apply it to all
			// five fields.
			opts.Now = &verify.TimeSet{
				PckCertChain: cfg.Now,
				TcbInfo:      cfg.Now,
				QeIdentity:   cfg.Now,
				PckCrl:       cfg.Now,
				RootCaCrl:    cfg.Now,
			}
		}

		if err := verify.RawTdxQuote(raw, opts); err != nil {
			if probe.unavailable {
				err = fmt.Errorf("%w: %w", ErrCollateralUnavailable, err)
			}
			return attest.Measurement{}, [64]byte{}, fmt.Errorf("dcap: quote verification failed: %w", err)
		}

		// Only reached once the quote is proven genuine; extract with our own
		// KAT-pinned parser rather than trusting a second decoder.
		body, err := attest.ParseTDXQuoteBody(raw)
		if err != nil {
			return attest.Measurement{}, [64]byte{}, fmt.Errorf("dcap: extract verified quote body: %w", err)
		}
		return body.Measurement, body.ReportData, nil
	}
}

package route

// provideros.go judges the OS image a provider's CVM booted against the 0G Private
// Computer registry: is there a PROVIDER_OS_IMAGE record in force now for its boot chain,
// SHA-256(MRTD ‖ RTMR1 ‖ RTMR2) (0g-pc-trust registry/README.md, Provider OS image).
//
// WHY. Hop 3 decided from the allowlist built into this binary
// (client/evidence/brokerimages.json): adding or retiring an image is a release, and the
// list is nowhere a third party can see what was approved when. The registry holds the
// same decision publicly, with a lifecycle (retire, revoke, compromised). The move came in
// two steps, the way the compose check moved: first judged BESIDE the list, which still
// decided, so any provider the two disagreed on showed up first; then given the decision
// wherever a registry is deployed (WithProviderOSDecides).
//
// WHO DECIDES. Where the environment has a registry deployed, the registry: decideOS turns
// its answer into hop 3's verdict while the quote is verified, and under
// ZG_GATEWAY_ATTEST_ENFORCE a provider whose image it does not approve is refused there,
// as an unlisted boot chain was. Elsewhere — mainnet, until its registry is deployed —
// the built-in list decides, in attest.Verifier, and this is observed only. Either way the
// verdict is recorded (ProviderIdentity.ProviderOSRecord) and counted with the list's
// verdict beside it (zg_gateway_provider_os_record_checks_total{verdict, list}), and a
// disagreement is logged at warn.
//
// FAIL-CLOSED where it decides, as the provider checks are (enforce.go): no record, a
// record not in force, and equally a registry that cannot be read refuse the candidate
// under enforce. What softens it is the judge: an image is read once for every provider
// on it, its answer is held between reads and survives failed reads for osRecordGrace, so
// only an image never seen before waits on the registry, and that wait is bounded
// (providerEnforceWait).
//
// ONE RECORD PER IMAGE. A PROVIDER_OS_IMAGE record has an empty scope, so the registry is
// read once per digest, however many providers boot that image; the reads are held and
// rechecked on providerrecord.go's cadence, by the same background judge.

import (
	"context"
	"encoding/hex"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/metrics"
	"github.com/0gfoundation/0g-pc-e2ee/client/registry"
)

// ProviderOSChecker reads the registry's answer for one OS image digest now
// (registry.Providers).
type ProviderOSChecker interface {
	CheckProviderOS(ctx context.Context, digest [32]byte) registry.Verdict
}

// WithProviderOSRecords makes the Router judge each verified provider's OS image against
// the registry c reads, beside the built-in allowlist. It is meaningful only with
// WithQuoteVerification, which yields the boot chain. nil leaves the check off, and every
// record then reports it as VerdictNotChecked.
func WithProviderOSRecords(c ProviderOSChecker, logger *slog.Logger) Option {
	return func(r *Router) {
		if c == nil {
			return
		}
		if logger == nil {
			logger = slog.Default()
		}
		r.osRecords = newOSRecordJudge(c, logger)
	}
}

// WithProviderOSDecides gives hop 3 to the registry WithProviderOSRecords reads, in place
// of the built-in allowlist: a provider's boot chain is trusted when its PROVIDER_OS_IMAGE
// record is in force, and with enforce one that is not is refused while its quote is
// verified. Give it only for an environment with a registry deployed; the quote verifier
// should then compare its allowlist in warn mode, so the list is reported and never
// decides. Without WithProviderOSRecords it refuses every provider under enforce: the
// fail-closed reading of a check that cannot run.
func WithProviderOSDecides(enforce bool) Option {
	return func(r *Router) { r.osDecides, r.osEnforce = true, enforce }
}

func newOSRecordJudge(c ProviderOSChecker, logger *slog.Logger) *judge[[32]byte, registry.Verdict] {
	approved := func(v registry.Verdict) bool { return v.Outcome == registry.Approved }
	ask := func(d [32]byte) registry.Verdict {
		ctx, cancel := context.WithTimeout(context.Background(), recordCheckTimeout)
		defer cancel()
		v := c.CheckProviderOS(ctx, d)
		logger.Debug("provider OS image read from the registry", "digest", hex.EncodeToString(d[:]),
			"outcome", v.Outcome, "detail", v.Detail)
		return v
	}
	recheck := func(v registry.Verdict) (time.Duration, bool) {
		if approved(v) {
			return recordRecheckPass, true
		}
		return recordRecheck, true
	}
	j := newJudge(ask, recheck, approved, maxRecordChecks, maxJudgedRecords)
	j.failed = func(v registry.Verdict) bool { return v.Outcome == registry.Unknown }
	j.grace = osRecordGrace
	return j
}

// osRecordGrace is how long an OS image's answer outlives failures to read the registry
// again — a day, where the compose check's recordGrace is an hour, because this check
// decides hop 3 under ZG_GATEWAY_ATTEST_ENFORCE, which is on: past the grace, a registry
// nobody can read refuses every provider whose quote is verified again, so an RPC
// outage of a few hours would otherwise be an outage of the gateway. (A chain that stops
// producing blocks is not one: its RPC still answers at the last finalized block.)
// Holding an answer
// longer costs one thing — a record revoked while the registry cannot be read takes
// effect when it can be read again — and a held answer is never a new approval: it is
// only what the registry last said, and it is re-read as soon as the chain answers.
const osRecordGrace = 24 * time.Hour

// osFacts is what one quote verification established for the OS record check.
type osFacts struct {
	// digest is SHA-256(MRTD ‖ RTMR1 ‖ RTMR2) of the verified quote; have is false for
	// facts no verification produced.
	digest [32]byte
	have   bool
	// list is the built-in allowlist's verdict on the same boot chain (quoteFacts.
	// measurement), and image the name of the entry it matched, kept here so the
	// observation can say whether the two agree.
	list  Verdict
	image string
}

// osRecordVerdict is the judgement of one boot chain against its registry record.
type osRecordVerdict struct {
	verdict Verdict
	// recordID is the id of the record looked up, 0x-hex, or "" when none could be.
	recordID string
	why      []string
	pending  bool
	key      [32]byte
}

// judgeOSRecord judges f. With start, a digest with no answer held, or one due to be read
// again, is sent for one in the background.
//
//   - pass: a PROVIDER_OS_IMAGE record for this image is in force now.
//   - no_match: the record exists and is not in force — revoked, marked compromised,
//     retired, or still in its timelock.
//   - no_baseline: there is no record for this image, or the environment has no
//     registry deployed.
//   - unavailable: the registry could not be read, or has not been read yet.
//   - not_checked: this process was not given a registry.
func (r *Router) judgeOSRecord(f osFacts, start bool) osRecordVerdict {
	switch {
	case r.osRecords == nil:
		return osRecordVerdict{verdict: VerdictNotChecked}
	case !f.have:
		return osRecordVerdict{verdict: VerdictUnavailable, why: []string{"no verified boot chain"}}
	}
	id := registry.RecordID(registry.KindProviderOSImage, registry.PlatformDstack, f.digest, nil)
	v := osRecordVerdict{recordID: "0x" + hex.EncodeToString(id[:]), key: f.digest}
	got, ok := r.osRecords.held(f.digest, start)
	switch {
	case !ok:
		v.verdict, v.pending = VerdictUnavailable, true
		v.why = []string{"the registry has not been read for it yet (it is read in the background)"}
	case got.Outcome == registry.Approved:
		v.verdict = VerdictPass
	case got.Outcome == registry.NotCovered, got.Outcome == registry.Rejected && got.Record == nil:
		v.verdict, v.why = VerdictNoBaseline, []string{got.Detail}
	case got.Outcome == registry.Rejected:
		v.verdict, v.why = VerdictNoMatch, []string{got.Detail}
	default:
		v.verdict, v.why = VerdictUnavailable, []string{got.Detail}
	}
	return v
}

func (r *Router) awaitOSRecord(ctx context.Context, f osFacts) osRecordVerdict {
	v := r.judgeOSRecord(f, true)
	if v.pending {
		wctx, cancel := context.WithTimeout(ctx, r.enforceWait())
		r.osRecords.wait(wctx, v.key)
		cancel()
		v = r.judgeOSRecord(f, false)
	}
	return v
}

// decideOS is hop 3 where the registry decides: the verdict on f's boot chain is the
// registry's answer, waited for within ctx and enforceWait when the image has not been
// read yet. It returns the measurement verdict and the image name to report beside it —
// the allowlist entry's name, a label only, and only when the registry approves — and,
// under osEnforce, the error that refuses a provider the registry does not approve.
//
// no_baseline (no record for the image) is no_match here: where the registry decides, an
// image with no record is one nobody approved, which is what an unlisted boot chain was.
// A registry that could not be read is unavailable, which under enforce refuses too.
func (r *Router) decideOS(ctx context.Context, quoteURL string, f osFacts) (Verdict, string, error) {
	v := r.awaitOSRecord(ctx, f)
	if v.verdict == VerdictPass {
		return VerdictPass, f.image, nil
	}
	m := VerdictNoMatch
	if v.verdict == VerdictUnavailable || v.verdict == VerdictNotChecked {
		m = VerdictUnavailable
	}
	why := strings.Join(v.why, "; ")
	if r.osEnforce {
		r.logger.Warn("provider refused: the registry does not approve its OS image (attest enforce)",
			"quote_url", quoteURL, "registry", v.verdict, "digest", hex.EncodeToString(f.digest[:]),
			"record", v.recordID, "allowlist", f.list, "why", why)
		return m, "", upstream(0, refusal(fmt.Errorf("provider quote: OS image %x is not approved by the registry: %s (%s)",
			f.digest[:], v.verdict, why)))
	}
	metrics.MeasurementUntrusted()
	r.logger.Warn("sealing to provider whose OS image the registry does not approve (attest warn mode)",
		"quote_url", quoteURL, "registry", v.verdict, "digest", hex.EncodeToString(f.digest[:]),
		"record", v.recordID, "allowlist", f.list, "why", why)
	return m, "", nil
}

// observeOSRecord judges a provider's OS image for one verification, and counts and logs
// the outcome once the registry has answered (or recordObserveWait has passed), off the
// caller's goroutine. observeRecord calls it, so it runs once per verification and
// provider, as the compose observation does.
func (r *Router) observeOSRecord(address string, f osFacts) {
	v := r.judgeOSRecord(f, true)
	if !v.pending {
		r.countOSRecord(address, f, v)
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), recordObserveWait)
		defer cancel()
		r.osRecords.wait(ctx, v.key)
		r.countOSRecord(address, f, r.judgeOSRecord(f, false))
	}()
}

// countOSRecord counts v beside the list's verdict, and logs where they disagree: the
// providers on which the one that does not decide would decide otherwise.
func (r *Router) countOSRecord(address string, f osFacts, v osRecordVerdict) {
	metrics.ProviderOSRecord(string(v.verdict), string(f.list))
	if v.verdict == VerdictNotChecked || v.verdict == VerdictUnavailable {
		r.logger.Debug("provider's OS image could not be checked against the registry",
			"provider", address, "record", v.recordID, "why", strings.Join(v.why, "; "))
		return
	}
	if (v.verdict == VerdictPass) == (f.list == VerdictPass) {
		return
	}
	decides := "the allowlist decides"
	if r.osDecides {
		decides = "the registry decides"
	}
	r.logger.Warn("provider's OS image: the registry and the built-in allowlist disagree ("+decides+")",
		"provider", address, "registry", v.verdict, "allowlist", f.list, "image", f.image,
		"digest", hex.EncodeToString(f.digest[:]), "record", v.recordID, "why", strings.Join(v.why, "; "))
}

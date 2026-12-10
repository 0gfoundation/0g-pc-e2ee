package route

// provideros.go judges the OS image a provider's CVM booted against the 0G Private
// Computer registry: is there a PROVIDER_OS_IMAGE record in force now for its boot chain,
// SHA-256(MRTD ‖ RTMR1 ‖ RTMR2) (0g-pc-trust registry/README.md, Provider OS image).
//
// WHY. Hop 3 decides today from the allowlist built into this binary
// (client/evidence/brokerimages.json): adding or retiring an image is a release, and the
// list is nowhere a third party can see what was approved when. The registry holds the
// same decision publicly, with a lifecycle (retire, revoke, compromised). This is the
// first step of moving hop 3 there, the way the compose check moved: judged BESIDE the
// list, which still decides, so any provider the two disagree on shows up before the
// registry is given the decision.
//
// OBSERVED ONLY. Nothing here refuses a provider: attest.Verifier's list does, under
// ZG_GATEWAY_ATTEST_ENFORCE. The verdict is recorded (ProviderIdentity.ProviderOSRecord),
// counted with the list's verdict beside it (zg_gateway_provider_os_record_checks_total
// {verdict, list}), and a disagreement is logged at warn.
//
// ONE RECORD PER IMAGE. A PROVIDER_OS_IMAGE record has an empty scope, so the registry is
// read once per digest, however many providers boot that image; the reads are held and
// rechecked on providerrecord.go's cadence, by the same background judge.

import (
	"context"
	"encoding/hex"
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
	j.grace = recordGrace
	return j
}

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
// providers that switching hop 3 to the registry would newly refuse or newly admit.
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
	r.logger.Warn("provider's OS image: the registry and the built-in allowlist disagree (the allowlist decides)",
		"provider", address, "registry", v.verdict, "allowlist", f.list, "image", f.image,
		"digest", hex.EncodeToString(f.digest[:]), "record", v.recordID, "why", strings.Join(v.why, "; "))
}

package route

// enforce.go turns the provider checks into a gate: with WithProviderEnforce, a provider
// is sealed to only when both judgements of what it runs pass — the compose it booted
// has a registry record in force for this provider (providerrecord.go) and the broker
// build it runs now is an accepted release whose keys are the quote's
// (runtimerelease.go).
//
// TOGETHER OR NOT AT ALL. Each check alone passes the providers the other one judges: a
// provider that never swapped its broker has no runtime image record, so the runtime
// check has nothing to say about it, and the compose says nothing about what the
// controller swapped in since boot. So there is one switch for both, and a runtime
// not_checked — no runtime image record, the compose's pin runs — passes only because
// the record then vouches for that pin.
//
// It is the switch for requests this gateway does not seal as well, where the provider is
// the router's to pick and is refused by naming it to the router (cleartext.go).
//
// FAIL-CLOSED, as -onchain-enforce is. Anything but a pass refuses the candidate:
// no_match, and equally no_baseline (no record for this compose and provider) and
// unavailable (a check that did not run). There is deliberately no knob to relax the
// second kind — a gate that lapses whenever the registry or Sigstore's TUF has a bad
// minute is not one anything may call enforced. What softens it is caching: an accepted
// release is judged once for the life of the process, a record's answer is held between
// reads and survives failed reads for a while (recordGrace), so only a build or compose
// never seen before depends on its source answering, and that wait is bounded
// (providerEnforceWait).
//
// The address the record is keyed by comes from the router's preview, which is
// untrusted; it is the on-chain check that binds it to this enclave's signer. So the
// binaries refuse this switch without -onchain-enforce (proxycli), and it means nothing
// in direct-broker mode, where there is no address at all.

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/metrics"
)

// WithProviderEnforce makes the Router refuse a candidate whose provider checks do not
// both pass (see the file comment). It is meaningful only with WithQuoteVerification,
// WithReleaseVerifier and WithProviderRecords, and with on-chain enforcement binding
// the provider's address; without the release verifier or the registry every candidate
// is refused, which is the fail-closed reading of a check that cannot run.
func WithProviderEnforce(enforce bool) Option {
	return func(r *Router) { r.providerEnforce = enforce }
}

// providerEnforceWait bounds how long enforcement waits for the verdicts a judgement is
// missing — a build or a compose seen for the first time, which its source has not been
// asked about yet. Past it the check did not run, and the candidate is refused; the check
// carries on in the background, so the next request finds it.
const providerEnforceWait = 15 * time.Second

// enforceWait is providerEnforceWait, or a test's shorter bound.
func (r *Router) enforceWait() time.Duration {
	if r.providerEnforceWaitTO > 0 {
		return r.providerEnforceWaitTO
	}
	return providerEnforceWait
}

// providerPasses judges whether a verified provider passes both checks, waiting, within
// ctx and enforceWait, for any verdict the two judgements are missing. It returns why it
// does not pass, one entry per check that failed — empty is a pass — and counts and logs
// nothing: the request path refuses on it (refuseProvider), and a warmer sweep only
// lowers readiness.
func (r *Router) providerPasses(ctx context.Context, address string, facts quoteFacts) (failed map[string]string,
	rt runtimeVerdict, rec recordVerdict) {
	var missing [][2]string
	r.judgeRuntime(facts.runtime, lookup{start: true, missing: &missing})
	rec = r.judgeRecord(address, facts.record, true)
	if len(missing) > 0 && r.releases != nil || rec.pending {
		wctx, cancel := context.WithTimeout(ctx, r.enforceWait())
		for _, b := range missing {
			r.releases.await(wctx, b[0], b[1])
		}
		if rec.pending {
			r.records.wait(wctx, rec.key)
		}
		cancel()
	}

	rt = r.judgeRuntime(facts.runtime, lookup{})
	rec = r.judgeRecord(address, facts.record, false)
	failed = map[string]string{}
	if !r.runtimePasses(rt.verdict) {
		failed["runtime_release"] = fmt.Sprintf("runtime_release %s (%s)", rt.verdict, strings.Join(rt.why, "; "))
	}
	if rec.verdict != VerdictPass {
		failed["provider_record"] = fmt.Sprintf("provider_record %s (%s)", rec.verdict, strings.Join(rec.why, "; "))
	}
	return failed, rt, rec
}

// runtimePasses reports whether a runtime release verdict is one a provider may be used
// on. not_checked is a pass only with a release verifier: then it means no runtime image
// record, and the provider's registry record vouches for the pinned image. Without one it
// means the check never ran.
func (r *Router) runtimePasses(v Verdict) bool {
	return v == VerdictPass || v == VerdictNotChecked && r.releases != nil
}

// refuseProvider is the request path's gate: nil when the provider passes, otherwise the
// error that refuses the candidate — counted by check and logged at warn.
func (r *Router) refuseProvider(ctx context.Context, address string, facts quoteFacts) error {
	failed, rt, rec := r.providerPasses(ctx, address, facts)
	if len(failed) == 0 {
		return nil
	}
	why := make([]string, 0, len(failed))
	for _, check := range []string{"runtime_release", "provider_record"} {
		if f, ok := failed[check]; ok {
			metrics.ProviderEnforceRefusal(check)
			why = append(why, f)
		}
	}
	r.logger.Warn("provider refused: what it runs did not pass the provider checks (provider enforce)",
		"provider", address, "running", rt.running, "record", rec.recordID, "why", strings.Join(why, "; "))
	return upstream(0, refusal(fmt.Errorf("provider %s refused (provider enforce): %s", address, strings.Join(why, "; "))))
}

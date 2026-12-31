package route

// providerrecord.go judges what a provider's CVM booted against the 0G Private Computer
// registry (PCRegistry, 0g-pc-trust): is there a PROVIDER_COMPOSE record for this compose,
// run by this provider address, in force now. It is the comparison pcverify -provider
// makes for registered providers. TeeTLS lines and tool lines each have a kind of their
// own, both unscoped: PROVIDER_TEETLS_COMPOSE and PROVIDER_TOOL_COMPOSE. No kind stands
// in for another.
//
// WHY. Hop 3 pins the guest OS and says nothing about the containers inside it. The
// compose hash in the quote pins WHICH manifest booted; a record says that manifest was
// reviewed and that this operator is admitted to run it (0g-pc-trust registry/README.md).
// Together with the runtime check (runtimerelease.go) it covers what runs: the record for
// what booted, RTMR3 for what the controller swapped in since.
//
// ONLY THE HASH. The record is keyed by the compose hash the verified quote binds, so
// nothing the provider wrote is parsed to judge it: the app-compose the reply carries is
// read only to draw the container list (containersOf), never to decide.
//
// OBSERVED here, like the runtime check: the verdict is recorded
// (ProviderIdentity.ProviderRecord), counted and logged. Provider enforce (enforce.go)
// makes the two a gate together.
//
// OFF THE REQUEST PATH. The registry is read in the background (judge.go), once per
// (provider, compose hash) and again when the answer is due: a pass every
// recordRecheckPass, so a revocation is seen within it; anything else every
// recordRecheck, so a new record is. A read that fails keeps the last answer for up to
// recordGrace, so an RPC outage does not flip a provider's verdict back and forth.
//
// WHICH REGISTRY. Each environment has its own registry, and a record approves only in
// the one it is in. The binaries take the environment from the gateway's domain
// (proxycli), so a CVM cannot be pointed at a registry other than the one its certificate's
// domain is pinned to without serving that other domain.

import (
	"context"
	"encoding/hex"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/chain"
	"github.com/0gfoundation/0g-pc-e2ee/client/metrics"
	"github.com/0gfoundation/0g-pc-e2ee/client/registry"
)

// ProviderRecordChecker reads the registry's answer for one provider's compose now
// (registry.Providers).
type ProviderRecordChecker interface {
	CheckProvider(ctx context.Context, composeHash [32]byte, provider [20]byte) registry.Verdict
}

// WithProviderRecords makes the Router judge each verified provider's compose against
// the registry c reads. It is meaningful only with WithQuoteVerification, which yields the
// compose hash. nil leaves the check off, and every record then reports it as
// VerdictNotChecked.
func WithProviderRecords(c ProviderRecordChecker, logger *slog.Logger) Option {
	return func(r *Router) {
		if c == nil {
			return
		}
		if logger == nil {
			logger = slog.Default()
		}
		r.records = newRecordJudge(c, logger)
	}
}

// Bounds and cadence of the record judge, which a provider can exercise: it chooses the
// compose its quote binds.
const (
	maxRecordChecks   = 4
	maxJudgedRecords  = 1024
	recordRecheckPass = 5 * time.Minute
	recordRecheck     = time.Minute
	// recordCheckTimeout bounds one registry read, so a slot is never held for long.
	recordCheckTimeout = 30 * time.Second
	// recordObserveWait bounds how long observing waits for a verdict before it counts
	// what it has.
	recordObserveWait = recordCheckTimeout + 5*time.Second
	// recordGrace is how long an answer outlives failures to read the registry again.
	// Under enforce a failed read would otherwise refuse every provider the moment its
	// pass came due; past this, a registry nobody can read stops vouching.
	recordGrace = time.Hour
)

// A provider-only checker cannot authorize TeeTLS.
type teeTLSRecordChecker interface {
	CheckTeeTLSCompose(context.Context, [32]byte) registry.Verdict
}

// Nor can it authorize a tool line.
type toolRecordChecker interface {
	CheckToolCompose(context.Context, [32]byte) registry.Verdict
}

type recordKey struct {
	kind     uint8    // a registry.Kind…Compose
	provider [20]byte // zero for the unscoped kinds
	hash     [32]byte
}

func newRecordJudge(c ProviderRecordChecker, logger *slog.Logger) *judge[recordKey, registry.Verdict] {
	approved := func(v registry.Verdict) bool { return v.Outcome == registry.Approved }
	ask := func(k recordKey) registry.Verdict {
		ctx, cancel := context.WithTimeout(context.Background(), recordCheckTimeout)
		defer cancel()
		switch k.kind {
		case registry.KindProviderTeeTLSCompose:
			checker, ok := c.(teeTLSRecordChecker)
			if !ok {
				return registry.Verdict{Outcome: registry.Unknown, Detail: "TeeTLS compose checker unavailable"}
			}
			v := checker.CheckTeeTLSCompose(ctx, k.hash)
			logger.Debug("TeeTLS compose read from the registry", "compose_hash", hex.EncodeToString(k.hash[:]), "outcome", v.Outcome, "detail", v.Detail)
			return v
		case registry.KindProviderToolCompose:
			checker, ok := c.(toolRecordChecker)
			if !ok {
				return registry.Verdict{Outcome: registry.Unknown, Detail: "tool compose checker unavailable"}
			}
			v := checker.CheckToolCompose(ctx, k.hash)
			logger.Debug("tool compose read from the registry", "compose_hash", hex.EncodeToString(k.hash[:]), "outcome", v.Outcome, "detail", v.Detail)
			return v
		}
		v := c.CheckProvider(ctx, k.hash, k.provider)
		logger.Debug("provider compose read from the registry", "provider", "0x"+hex.EncodeToString(k.provider[:]),
			"compose_hash", hex.EncodeToString(k.hash[:]), "outcome", v.Outcome, "detail", v.Detail)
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

// recordFacts is what one quote verification established for the record check, kept with
// the other quote facts so a record — and a cache hit — can be judged again later.
type recordFacts struct {
	// kind is the record that must approve the compose. The path that verifies a
	// supply line sets it (teeLine.recordKind), it is never inferred from an address.
	// Zero is an on-chain provider's, KindProviderCompose.
	kind uint8
	// hash is the compose hash the verified quote binds; have is false when its
	// mr_config_id exposes none.
	hash [32]byte
	have bool
	// os is what the OS image record check judges (provideros.go): the verified boot
	// chain's digest, and the built-in allowlist's verdict on it.
	os osFacts
	// observed is shared by every holder of this verification's facts — each request
	// that joined it through the singleflight, every later cache hit, and a warmer sweep
	// that joined it — and says which providers it has been observed for.
	observed *observation
}

// observation records which providers one verification has been observed for, so that
// observeRecord counts and logs it once per verification and provider however many
// requests share it.
//
// Per provider, not just per verification: one endpoint can serve several registrations
// (cn-39 and cn-40 are one CVM), each with its own record, and a token per verification
// alone would observe whichever address happened to come first.
//
// Per verification, not per request: a request is not evidence. "Is this the request
// that verified?" cannot be answered from the request's side — every caller that joins
// a verification through the singleflight sees a cache miss — so the answer lives with
// the verification.
type observation struct {
	mu   sync.Mutex
	seen map[string]bool
}

func newObservation() *observation { return &observation{seen: map[string]bool{}} }

// first reports whether address has not been observed for this verification yet, and
// marks it. A nil observation (facts no verification produced) always reports true.
func (o *observation) first(address string) bool {
	if o == nil {
		return true
	}
	key := chain.ProviderKey(address)
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.seen[key] {
		return false
	}
	o.seen[key] = true
	return true
}

// recordVerdict is the judgement of one compose against one provider's record.
type recordVerdict struct {
	verdict Verdict
	// recordID is the id of the record looked up, 0x-hex, or "" when none could be.
	recordID string
	// why says what decided a verdict other than a pass, for the log.
	why []string
	// pending: no answer is held yet; the read is in flight or due.
	pending bool
	key     recordKey
}

// judgeRecord judges f for address. With start, a record with no answer held, or one due
// to be read again, is sent for one in the background; a read of a record never does.
//
//   - pass: a record for this compose and provider is in force now.
//   - no_match: the record exists and is not in force — revoked, marked compromised,
//     retired, or still in its timelock.
//   - no_baseline: there is no record for this compose and provider, or the environment
//     has no registry deployed. Not a finding: a compose nobody admitted is unverified,
//     not refuted.
//   - unavailable: the check could not run or finish — the quote exposes no compose hash,
//     the address is malformed, the registry could not be read, or it has not been read
//     yet.
//   - not_checked: this process was not given a registry.
func (r *Router) judgeRecord(address string, f recordFacts, start bool) recordVerdict {
	switch {
	case r.records == nil:
		return recordVerdict{verdict: VerdictNotChecked}
	case !f.have:
		return recordVerdict{verdict: VerdictUnavailable,
			why: []string{"the quote's mr_config_id does not expose a compose hash"}}
	}
	provider, err := parseProviderAddress(address)
	if err != nil {
		return recordVerdict{verdict: VerdictUnavailable, why: []string{err.Error()}}
	}
	k := recordKey{kind: f.kind, hash: f.hash}
	var scope []byte
	if k.kind == 0 || k.kind == registry.KindProviderCompose {
		k.kind, k.provider, scope = registry.KindProviderCompose, provider, registry.ProviderScope(provider)
	}
	id := registry.RecordID(k.kind, registry.PlatformDstack, f.hash, scope)
	v := recordVerdict{recordID: "0x" + hex.EncodeToString(id[:]), key: k}
	got, ok := r.records.held(k, start)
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

// awaitRecord is judgeRecord that waits, within ctx and enforceWait, for an answer not
// held yet.
func (r *Router) awaitRecord(ctx context.Context, address string, f recordFacts) recordVerdict {
	v := r.judgeRecord(address, f, true)
	if v.pending {
		wctx, cancel := context.WithTimeout(ctx, r.enforceWait())
		r.records.wait(wctx, v.key)
		cancel()
		v = r.judgeRecord(address, f, false)
	}
	return v
}

// observeRecord judges a provider's compose the first time a verification is used for that
// provider, and counts and logs the outcome once the registry has answered (or
// recordObserveWait has passed), off the caller's goroutine. Every later use of the same
// verification for the same provider — a request that joined it, a cache hit — is a
// no-op, and observeRecord reports whether it observed.
func (r *Router) observeRecord(address string, f recordFacts) bool {
	if !f.observed.first(address) {
		return false
	}
	r.observeOSRecord(address, f.os)
	v := r.judgeRecord(address, f, true)
	if !v.pending {
		r.countRecord(address, v)
		return true
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), recordObserveWait)
		defer cancel()
		r.records.wait(ctx, v.key)
		r.countRecord(address, r.judgeRecord(address, f, false))
	}()
	return true
}

func (r *Router) countRecord(address string, v recordVerdict) {
	metrics.ProviderRecord(string(v.verdict))
	switch v.verdict {
	case VerdictNoMatch:
		r.logger.Warn("provider's compose has a registry record that is not in force",
			"provider", address, "record", v.recordID, "why", strings.Join(v.why, "; "))
	case VerdictNoBaseline, VerdictUnavailable:
		r.logger.Debug("provider's compose is not approved by the registry, or could not be checked",
			"provider", address, "verdict", v.verdict, "record", v.recordID, "why", strings.Join(v.why, "; "))
	}
}

// parseProviderAddress reads a 0x-prefixed 20-byte address.
func parseProviderAddress(s string) ([20]byte, error) {
	var a [20]byte
	h := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(s), "0x"), "0X")
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != len(a) {
		return a, fmt.Errorf("provider address %q is not 20 hex bytes", s)
	}
	copy(a[:], b)
	return a, nil
}

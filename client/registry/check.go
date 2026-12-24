package registry

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"sync"
	"time"
)

// Outcome is the registry's answer for one record (GATEWAY-EVIDENCE.md §8).
type Outcome string

const (
	// NotCovered: the environment has no deployment at the finalized block. The
	// stand-in decides.
	NotCovered Outcome = "not_covered"
	// Approved: approved at issuance and still trusted.
	Approved Outcome = "approved"
	// Rejected: not approved at issuance, or no longer trusted. Detail says which.
	Rejected Outcome = "rejected"
	// Unknown: the chain could not be read, or answered something unusable.
	Unknown Outcome = "unknown"
)

// Verdict is one record checked against the registry.
type Verdict struct {
	Outcome Outcome
	Detail  string
	Env     string
	ChainID uint64
	// Set once the deployment is known.
	Deployment *Deployment
	RecordID   [32]byte
	// Finalized is the block the record was read at.
	Finalized Block
	// Record is set when the record exists.
	Record *Record
	// Backfilled: the certificate was issued before the first deployment, so it was
	// judged by a record published after it (§8, Backfilled records).
	Backfilled bool
}

// State refines the outcome into what someone deploying or retiring the record acts on.
// Of the rejections, only "absent" is a record to propose: the others are a record that
// exists and is either on its way ("pending": published, not in force at the finalized
// block yet) or never to be approved again ("revoked", "compromised", "retired";
// proposing the same digest again would publish nothing).
//
//	approved | not_covered | unknown   the outcome itself
//	absent                              no record for this digest
//	pending                             a record that takes effect after the finalized block
//	compromised | revoked | retired     a record that will not approve again
//	rejected                            any other rejection
func (v Verdict) State() string {
	switch {
	case v.Outcome != Rejected:
		return string(v.Outcome)
	case v.Record == nil:
		return "absent"
	case v.Record.CompromisedFrom != 0:
		return "compromised"
	case v.Record.Rev != 0:
		return "revoked"
	case v.Record.Eff > v.Finalized.Number:
		return "pending"
	case v.Record.Ret != 0:
		return "retired"
	default:
		return string(Rejected)
	}
}

// Registry checks records in one environment's registry.
type Registry struct {
	Env         string
	ChainID     uint64
	Deployments []Deployment
	RPC         *RPC

	mu     sync.Mutex
	chain  bool // the endpoint's chain id was checked
	blocks map[uint64]Block
	final  *Block
	// The first failure to check the chain id or read the finalized block, kept for the
	// rest of the run: every record needs both, and a node that does not answer would
	// otherwise be waited on again for each one.
	chainErr, finalErr error
}

// New returns env's registry with its pinned deployments, read through url.
func New(env, url string) (*Registry, error) {
	e, err := Deployments(env)
	if err != nil {
		return nil, err
	}
	return &Registry{Env: env, ChainID: e.ChainID, Deployments: e.Deployments, RPC: &RPC{URL: url}}, nil
}

// Check applies §8 to the record (kind, PlatformDstack, digest, scope) for a
// certificate issued at issued.
func (g *Registry) Check(ctx context.Context, kind uint8, digest [32]byte, scope []byte, issued time.Time) Verdict {
	v := Verdict{Env: g.Env, ChainID: g.ChainID, RecordID: RecordID(kind, PlatformDstack, digest, scope)}
	if len(g.Deployments) == 0 {
		v.Outcome, v.Detail = NotCovered, fmt.Sprintf("the %s registry has no deployment yet", g.Env)
		return v
	}
	unknown := func(format string, a ...any) Verdict {
		v.Outcome, v.Detail = Unknown, fmt.Sprintf(format, a...)
		return v
	}
	if issued.IsZero() {
		return unknown("the certificate has no issuance time (no embedded SCT), so no deployment can be chosen")
	}
	if err := g.checkChain(ctx); err != nil {
		return unknown("%v", err)
	}
	fin, err := g.finalized(ctx)
	if err != nil {
		return unknown("finalized block: %v", err)
	}
	v.Finalized = fin

	// Which deployment: the last one that existed at the issuance time. A deployment
	// starting after the finalized block does not exist yet. Issued before the first:
	// the first, by its backfilled records.
	if g.Deployments[0].FromBlock > fin.Number {
		v.Outcome = NotCovered
		v.Detail = fmt.Sprintf("the %s registry's first deployment (block %d) is not final yet", g.Env, g.Deployments[0].FromBlock)
		return v
	}
	var dep *Deployment
	for i := range g.Deployments {
		d := &g.Deployments[i]
		if d.FromBlock > fin.Number {
			break
		}
		b, err := g.block(ctx, d.FromBlock)
		if err != nil {
			return unknown("block %d: %v", d.FromBlock, err)
		}
		if !atOrBefore(b, issued) {
			break
		}
		dep = d
	}
	if dep == nil {
		dep = &g.Deployments[0]
		v.Backfilled = true
	}
	return g.judge(ctx, v, dep, kind, digest, scope, issued)
}

// CheckEach is Check against every deployment that exists at the finalized block, oldest
// first, instead of only the one current at issued. A record is retired in the
// deployment that holds it, so one a newer deployment never took over is absent there
// and still in force in its own. A registry that cannot be read, or that has no
// deployment, gives the one verdict Check does.
func (g *Registry) CheckEach(ctx context.Context, kind uint8, digest [32]byte, scope []byte, issued time.Time) []Verdict {
	v := g.Check(ctx, kind, digest, scope, issued)
	if v.Deployment == nil { // it did not get as far as choosing one
		return []Verdict{v}
	}
	var out []Verdict
	for i := range g.Deployments {
		d := &g.Deployments[i]
		if d.FromBlock > v.Finalized.Number {
			break
		}
		out = append(out, g.judge(ctx, Verdict{Env: v.Env, ChainID: v.ChainID, RecordID: v.RecordID, Finalized: v.Finalized},
			d, kind, digest, scope, issued))
	}
	return out
}

// judge is §8's rule for the record in one deployment; v has everything found so far.
func (g *Registry) judge(ctx context.Context, v Verdict, dep *Deployment, kind uint8, digest [32]byte, scope []byte, issued time.Time) Verdict {
	unknown := func(format string, a ...any) Verdict {
		v.Outcome, v.Detail = Unknown, fmt.Sprintf(format, a...)
		return v
	}
	v.Deployment = dep
	fin := v.Finalized

	rec, found, err := g.getRecord(ctx, dep.Address, v.RecordID, fin.Number)
	if err != nil {
		return unknown("getRecord(%x) at %s, block %d: %v", v.RecordID, dep.Address, fin.Number, err)
	}
	if !found {
		v.Outcome, v.Detail = Rejected, fmt.Sprintf("record %x is not in the registry", v.RecordID)
		if v.Backfilled {
			v.Detail += fmt.Sprintf(" (issued %s, before its first deployment, and not backfilled)", issued.UTC().Format(time.RFC3339))
		}
		return v
	}
	v.Record = &rec
	if rec.Kind != kind || rec.Platform != PlatformDstack || rec.Digest != digest || rec.ScopeHash != keccak(scope) {
		return unknown("record %x does not hold the key it is filed under", v.RecordID)
	}

	reject := func(format string, a ...any) Verdict {
		v.Outcome, v.Detail = Rejected, fmt.Sprintf(format, a...)
		return v
	}
	at := func(n uint64) (string, error) {
		b, err := g.block(ctx, n)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("block %d (%s)", n, blockTime(b).Format(time.RFC3339)), nil
	}

	// Still trusted: neither revoked nor compromised, whenever the certificate was
	// issued. Checked first: it is the stronger statement.
	if rec.CompromisedFrom != 0 {
		s, err := at(rec.CompromisedFrom)
		if err != nil {
			return unknown("block %d: %v", rec.CompromisedFrom, err)
		}
		return reject("record %x was compromised from %s", v.RecordID, s)
	}
	if rec.Rev != 0 {
		s, err := at(rec.Rev)
		if err != nil {
			return unknown("block %d: %v", rec.Rev, err)
		}
		return reject("record %x was revoked at %s", v.RecordID, s)
	}

	// Approved at issuance.
	if rec.Eff > fin.Number {
		return reject("record %x takes effect at block %d, after the finalized block %d", v.RecordID, rec.Eff, fin.Number)
	}
	if v.Backfilled {
		// No record could exist at issuance: the backfilled record approves, whatever
		// its eff and ret.
		v.Outcome = Approved
		v.Detail = fmt.Sprintf("issued %s, before the %s registry's first deployment (block %d): backfilled record %x, effective from block %d",
			issued.UTC().Format(time.RFC3339), g.Env, dep.FromBlock, v.RecordID, rec.Eff)
		return v
	}
	eb, err := g.block(ctx, rec.Eff)
	if err != nil {
		return unknown("block %d: %v", rec.Eff, err)
	}
	if !atOrBefore(eb, issued) {
		return reject("record %x took effect at block %d (%s), after the certificate was issued (%s)",
			v.RecordID, rec.Eff, blockTime(eb).Format(time.RFC3339), issued.UTC().Format(time.RFC3339))
	}
	if rec.Ret != 0 {
		rb, err := g.block(ctx, rec.Ret)
		if err != nil {
			return unknown("block %d: %v", rec.Ret, err)
		}
		if atOrBefore(rb, issued) {
			return reject("record %x was retired at block %d (%s), before the certificate was issued (%s)",
				v.RecordID, rec.Ret, blockTime(rb).Format(time.RFC3339), issued.UTC().Format(time.RFC3339))
		}
	}
	v.Outcome = Approved
	v.Detail = fmt.Sprintf("record %x, effective from block %d", v.RecordID, rec.Eff)
	if rec.Ret != 0 {
		v.Detail += fmt.Sprintf(", retired at block %d (after issuance; still trusted)", rec.Ret)
	}
	return v
}

// atOrBefore: block b is at or before t when its timestamp is. Block timestamps are
// whole seconds; t keeps its sub-second part, so a block in the same second as t is
// at or before it.
func atOrBefore(b Block, t time.Time) bool {
	return !blockTime(b).After(t)
}

func blockTime(b Block) time.Time { return time.Unix(int64(b.Timestamp), 0).UTC() }

func (g *Registry) checkChain(ctx context.Context) error {
	g.mu.Lock()
	ok, failed := g.chain, g.chainErr
	g.mu.Unlock()
	if ok || failed != nil {
		return failed
	}
	id, err := g.RPC.ChainID(ctx)
	if err == nil && id != g.ChainID {
		err = fmt.Errorf("the RPC endpoint serves chain %d, not %d", id, g.ChainID)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if err != nil {
		if g.chainErr == nil {
			g.chainErr = err
		}
		return g.chainErr
	}
	g.chain = true
	return nil
}

// finalized is read once per Registry, so every record of a run is read at the same
// block; a failure is kept too.
func (g *Registry) finalized(ctx context.Context) (Block, error) {
	g.mu.Lock()
	f, failed := g.final, g.finalErr
	g.mu.Unlock()
	if f != nil {
		return *f, nil
	}
	if failed != nil {
		return Block{}, failed
	}
	b, err := g.RPC.BlockByTag(ctx, "finalized")
	g.mu.Lock()
	defer g.mu.Unlock()
	switch {
	case g.final != nil: // read concurrently: keep the first, so every record agrees
		return *g.final, nil
	case err != nil:
		if g.finalErr == nil {
			g.finalErr = err
		}
		return Block{}, g.finalErr
	}
	g.final = &b
	return b, nil
}

func (g *Registry) block(ctx context.Context, n uint64) (Block, error) {
	g.mu.Lock()
	b, ok := g.blocks[n]
	g.mu.Unlock()
	if ok {
		return b, nil
	}
	b, err := g.RPC.BlockByNumber(ctx, n)
	if err != nil {
		return Block{}, err
	}
	g.mu.Lock()
	if g.blocks == nil {
		g.blocks = map[uint64]Block{}
	}
	g.blocks[n] = b
	g.mu.Unlock()
	return b, nil
}

// getRecord calls getRecord(id). found is false when the contract reverts with
// UnknownRecord(id); any other revert or failure is an error.
func (g *Registry) getRecord(ctx context.Context, addr string, id [32]byte, at uint64) (Record, bool, error) {
	data := append(selGetRecord[:], id[:]...)
	out, err := g.RPC.Call(ctx, addr, data, at)
	if err != nil {
		if rd, ok := revertData(err); ok {
			want := append(selUnknownRecord[:], id[:]...)
			if bytes.Equal(rd, want) {
				return Record{}, false, nil
			}
			return Record{}, false, fmt.Errorf("reverted with 0x%s", hex.EncodeToString(rd))
		}
		return Record{}, false, err
	}
	if len(out) == 0 {
		return Record{}, false, fmt.Errorf("no code at %s at block %d", addr, at)
	}
	r, err := decodeRecord(out)
	return r, true, err
}

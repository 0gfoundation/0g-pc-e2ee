package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/certcheck"
	"github.com/0gfoundation/0g-pc-e2ee/client/registry"
)

// pcverify record: would a gateway certificate issued NOW be approved by the
// registry for this app-compose? The question deploy-side.sh asks before it creates
// a CVM, because the CVM's ingress issues its certificate on first boot and V6
// (GATEWAY-EVIDENCE.md §6.2, §8) holds that certificate to the record in force at its
// issuance: a CVM created before its record takes effect carries a certificate that
// fails V6 for good.
//
// It is the §8 rule with the issuance time set to now, read at the finalized block,
// so "approved" here means exactly what V6 will say about a certificate issued in the
// next few minutes (a record that is retired in between is the one way they differ).

// recordAnswer is pcverify record's answer, also its -json document.
type recordAnswer struct {
	Environment string `json:"environment"`
	Kind        string `json:"kind"`
	Digest      string `json:"digest"`
	RecordID    string `json:"record_id"`
	// approved | rejected | unknown | not_covered (registry.Outcome).
	Outcome string `json:"outcome"`
	// Found: the registry holds a record for this digest, whatever its state.
	Found bool `json:"found"`
	// State says what a deploy should do about it (recordState).
	State     string `json:"state"`
	Detail    string `json:"detail"`
	Finalized uint64 `json:"finalized_block,omitempty"`
}

// recordState refines the outcome into what a deploy acts on. Of the rejections,
// only "absent" is a record to propose: the others are a record that exists and is
// either on its way ("pending": published, not in force at the finalized block yet)
// or never to be approved again ("revoked", "compromised", "retired"; proposing the
// same digest again would publish nothing).
//
//	approved | not_covered | unknown   the outcome itself
//	absent                              no record for this digest
//	pending                             a record that takes effect after the finalized block
//	compromised | revoked | retired     a record that will not approve again
//	rejected                            any other rejection
func recordState(v registry.Verdict) string {
	switch {
	case v.Outcome != registry.Rejected:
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
		return string(registry.Rejected)
	}
}

// recordCheck reads one GATEWAY record; a variable so tests can answer for the chain.
var recordCheck = func(ctx context.Context, env, rpcURL string, digest [32]byte, now time.Time) (registry.Verdict, error) {
	reg, err := registry.New(env, rpcURL)
	if err != nil {
		return registry.Verdict{}, err
	}
	if rpcURL == "" {
		reg.RPC.URL = certcheck.DefaultRPC[reg.ChainID]
	}
	if reg.RPC.URL == "" && len(reg.Deployments) > 0 {
		return registry.Verdict{}, fmt.Errorf("no default RPC endpoint for chain %d: pass -rpc-url", reg.ChainID)
	}
	return reg.Check(ctx, registry.KindGateway, digest, nil, now), nil
}

func runRecord(ctx context.Context, out io.Writer, args []string) int {
	fs := flag.NewFlagSet("pcverify record", flag.ContinueOnError)
	fs.SetOutput(out)
	environment := fs.String("environment", "", "registry environment: "+strings.Join(registryEnvironments(), " or ")+" (required)")
	kind := fs.String("kind", "gateway", "record kind; only gateway: the file is the CVM's app-compose.json, its SHA-256 the compose hash")
	rpcURL := fs.String("rpc-url", "", "JSON-RPC endpoint for the registry's chain (default: the chain's public endpoint)")
	timeout := fs.Duration("timeout", time.Minute, "overall timeout")
	jsonOut := fs.Bool("json", false, "print one JSON document instead of the report")
	fs.Usage = func() {
		fmt.Fprintln(out, "usage: pcverify record -environment <env> [-json] <app-compose.json>")
		fmt.Fprintln(out, "Exit status: 0 approved for a certificate issued now, 1 not approved, 3 the registry could not answer or is not deployed in that environment.")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *environment == "" || fs.NArg() != 1 {
		fmt.Fprintln(out, "pcverify record: -environment and one app-compose file are required")
		fs.Usage()
		return 2
	}
	if *kind != "gateway" {
		fmt.Fprintf(out, "pcverify record: -kind %q: only gateway is supported\n", *kind)
		return 2
	}
	b, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(out, "pcverify record: %v\n", err)
		return 2
	}
	// A GATEWAY record's file is app-compose.json byte for byte; anything that is not
	// a JSON object is the wrong file, and its hash would be looked up for nothing.
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(b, &obj); err != nil {
		fmt.Fprintf(out, "pcverify record: %s is not an app-compose.json (not a JSON object): %v\n", fs.Arg(0), err)
		return 2
	}
	digest := sha256.Sum256(b)

	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	v, err := recordCheck(ctx, *environment, *rpcURL, digest, time.Now())
	if err != nil {
		fmt.Fprintf(out, "pcverify record: %v\n", err)
		return 2
	}
	res := recordAnswer{
		Environment: *environment, Kind: *kind,
		Digest: hex.EncodeToString(digest[:]), RecordID: hex.EncodeToString(v.RecordID[:]),
		Outcome: string(v.Outcome), Found: v.Record != nil, State: recordState(v),
		Detail: v.Detail, Finalized: v.Finalized.Number,
	}
	if *jsonOut {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
	} else {
		fmt.Fprintf(out, "%s registry, GATEWAY record for compose hash %s\n", res.Environment, res.Digest)
		fmt.Fprintf(out, "  record id: %s\n", res.RecordID)
		if res.Finalized != 0 {
			fmt.Fprintf(out, "  read at:   finalized block %d\n", res.Finalized)
		}
		fmt.Fprintf(out, "  outcome:   %s (%s) — %s\n", res.Outcome, res.State, res.Detail)
	}
	switch v.Outcome {
	case registry.Approved:
		return 0
	case registry.Rejected:
		return 1
	default:
		return 3
	}
}

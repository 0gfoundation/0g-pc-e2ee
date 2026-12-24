package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/client/chain"
	"github.com/0gfoundation/0g-pc-e2ee/client/evidence"
	"github.com/0gfoundation/0g-pc-e2ee/client/registry"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/attest"
)

type stubService struct {
	info chain.ServiceInfo
	err  error
}

func (s stubService) ServiceInfo(context.Context, string) (chain.ServiceInfo, error) {
	return s.info, s.err
}

type stubQuote struct {
	v   attest.Verified
	err error
	// noBaseline makes the stub report an unconfigured allowlist, the state that
	// separates "not in the list" from "there is no list". Default false, i.e. a
	// baseline IS configured, matching the shipped brokerimages.json.
	noBaseline bool
	// The manifest half. Zero value means "the quote exposes no compose_hash", which is
	// the state a V2/V3 mr_config_id is in — deliberately the default, so a test that
	// does not care about the manifest still exercises the skip path rather than
	// silently getting a pass. withManifest builds the populated shape.
	appCompose      []byte
	composeHash     [attest.ComposeHashLen]byte
	haveComposeHash bool
	composeHashErr  error
	appComposeErr   error
	// The runtime half. Nil means "the reply carries no event log" — the skip path, by
	// default, for the same reason as the manifest's. withRuntime builds the read shape.
	runtime    *evidence.RuntimeState
	runtimeErr error
	boot       evidence.BootFacts
}

func (s stubQuote) FetchAndVerify(context.Context, string) (providerQuote, error) {
	if s.err != nil {
		return providerQuote{}, s.err
	}
	hashErr := s.composeHashErr
	if !s.haveComposeHash && hashErr == nil {
		hashErr = errors.New("mr_config_id does not expose compose_hash")
	}
	acErr := s.appComposeErr
	if len(s.appCompose) == 0 && acErr == nil {
		acErr = attest.ErrNoAppCompose
	}
	pq := providerQuote{
		Verified:        s.v,
		ComposeHash:     s.composeHash,
		HaveComposeHash: s.haveComposeHash,
		ComposeHashErr:  hashErr,
		AppCompose:      s.appCompose,
		AppComposeErr:   acErr,
		RuntimeErr:      s.runtimeErr,
	}
	switch {
	case s.runtime != nil:
		pq.Runtime, pq.Boot = *s.runtime, s.boot
	case s.runtimeErr == nil:
		pq.RuntimeErr = evidence.ErrNoEventLog
	}
	return pq, nil
}

// withRuntime gives the stub a runtime state read from a log that replayed.
func (s stubQuote) withRuntime(st evidence.RuntimeState) stubQuote {
	s.runtime = &st
	return s
}

func (s stubQuote) BaselineConfigured() bool { return !s.noBaseline }

// withManifest gives the stub an app-compose and the compose_hash a genuine quote
// would bind to it, so the manifest section runs its real gate rather than being
// stubbed past it. That is the point: the gate is the check, and a fake that returned
// "authenticated" would test nothing.
func (s stubQuote) withManifest(t *testing.T, composeText string, extra map[string]any) stubQuote {
	t.Helper()
	fields := map[string]any{
		"manifest_version":    2,
		"name":                "broker",
		"runner":              "docker-compose",
		"docker_compose_file": composeText,
	}
	for k, v := range extra {
		fields[k] = v
	}
	raw, err := json.Marshal(fields)
	if err != nil {
		t.Fatalf("marshal app-compose: %v", err)
	}
	s.appCompose = raw
	s.composeHash = sha256.Sum256(raw)
	s.haveComposeHash = true
	return s
}

// cleanCompose trips no rule in the reviewer, so a test asserting a verdict is not
// quietly asserting the shape of a finding list.
const cleanCompose = "services:\n  broker:\n    image: ghcr.io/0gfoundation/broker@sha256:" +
	"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n    restart: always\n"

// stubRecords is a registry answering v for every compose lookup, and keeping what it was
// asked; os answers the OS image lookups (nil: approved).
type stubRecords struct {
	v     registry.Verdict
	asked *[]recordAsk
	os    *registry.Verdict
}

func (s stubRecords) CheckProviderOS(context.Context, [32]byte) registry.Verdict {
	if s.os != nil {
		return *s.os
	}
	return admitted.v
}

type recordAsk struct {
	hash     [32]byte
	provider [20]byte
}

func (s stubRecords) CheckProvider(_ context.Context, hash [32]byte, provider [20]byte) registry.Verdict {
	if s.asked != nil {
		*s.asked = append(*s.asked, recordAsk{hash, provider})
	}
	return s.v
}

// The registry's answers, as registry.Check gives them.
var (
	admitted   = stubRecords{v: registry.Verdict{Outcome: registry.Approved, Record: &registry.Record{}}}
	noRecord   = stubRecords{v: registry.Verdict{Outcome: registry.Rejected, Detail: "record is not in the registry"}}
	revoked    = stubRecords{v: registry.Verdict{Outcome: registry.Rejected, Detail: "record 0xab was revoked at block 7", Record: &registry.Record{}}}
	notCovered = stubRecords{v: registry.Verdict{Outcome: registry.NotCovered, Detail: "no deployment"}}
	unreadable = stubRecords{v: registry.Verdict{Outcome: registry.Unknown, Detail: "eth_call: connection refused"}}
)

const (
	// contract is a well-formed address; it names no real deployment.
	contract = "0x00000000000000000000000000000000c0c0c0c0"
	prov     = "0xaabbccddeeff00112233445566778899aabbccdd"
	signer   = "0x99887766554433221100ffeeddccbbaa99887766"
)

// On-chain-only (qc == nil, i.e. -no-quote): the on-chain hop passes, but hops 2–4
// never ran, so the best available verdict is 3. A clean 0 here would be the tool
// claiming an enclave was checked when no quote was even fetched.
func TestReport_OnChainOnly(t *testing.T) {
	cases := []struct {
		name         string
		svc          stubService
		expectSigner string
		wantCode     int
	}{
		{"acknowledged", stubService{info: chain.ServiceInfo{Signer: signer, Acknowledged: true}}, "", 3},
		{"expected matches", stubService{info: chain.ServiceInfo{Signer: signer, Acknowledged: true}}, strings.ToUpper(signer), 3},
		{"expected mismatch", stubService{info: chain.ServiceInfo{Signer: signer, Acknowledged: true}}, "0x0000000000000000000000000000000000000001", 1},
		{"unacknowledged", stubService{info: chain.ServiceInfo{Signer: signer, Acknowledged: false}}, "", 1},
		{"lookup error", stubService{err: errors.New("rpc down")}, "", 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			code := report(context.Background(), &out, tc.svc, nil, prov, contract, "", tc.expectSigner, providerOpts{})
			if code != tc.wantCode {
				t.Errorf("code = %d, want %d\n%s", code, tc.wantCode, out.String())
			}
		})
	}
}

// With a quote checker: full chain including hop-5 cross-check.
func TestReport_WithQuote(t *testing.T) {
	acked := chain.ServiceInfo{URL: "https://prov.example/v1", Signer: signer, Acknowledged: true}
	cases := []struct {
		name     string
		svc      stubService
		qc       stubQuote
		wantCode int
		contains string
	}{
		// 3, not 0: this stub reports no baseline, so the boot chain was never compared.
		// A build whose embedded allowlist has no entries cannot compare, so the run is
		// incomplete however well every other hop went.
		{"hops pass, hop 3 never ran", stubService{info: acked},
			stubQuote{v: attest.Verified{SignerAddr: signer}, noBaseline: true}, 3, "PASS (INCOMPLETE)"},
		{"quote signer mismatch", stubService{info: acked},
			stubQuote{v: attest.Verified{SignerAddr: "0x0000000000000000000000000000000000000002"}}, 1, "FAIL"},
		{"quote fetch/verify error", stubService{info: acked}, stubQuote{err: errors.New("not a genuine TDX quote")}, 1, "FAIL"},
		{"no endpoint on chain", stubService{info: chain.ServiceInfo{Signer: signer, Acknowledged: true}},
			stubQuote{v: attest.Verified{SignerAddr: signer}}, 1, "no endpoint"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			code := report(context.Background(), &out, tc.svc, tc.qc, prov, contract, "", "", providerOpts{})
			if code != tc.wantCode {
				t.Errorf("code = %d, want %d\n%s", code, tc.wantCode, out.String())
			}
			if !strings.Contains(out.String(), tc.contains) {
				t.Errorf("output missing %q:\n%s", tc.contains, out.String())
			}
		})
	}
}

// Provider mode is where the audited boot chains have to come FROM: the allowlist is
// empty, so the only way a first entry ever gets recorded is by reading it off a run
// against a provider. That makes printing all three pinned registers the point of the
// step, not decoration — MRTD alone said a check had not happened without letting
// anyone do something about it.
func TestReport_PrintsTheBootChainInAllowlistShape(t *testing.T) {
	var m attest.Measurement
	for i := range m.MRTD {
		m.MRTD[i], m.RTMR1[i], m.RTMR2[i] = 0x3f, 0xaa, 0x5d
		m.RTMR0[i], m.RTMR3[i] = 0x01, 0x77
	}
	acked := chain.ServiceInfo{URL: "https://prov.example/v1", Signer: signer, Acknowledged: true}

	var out bytes.Buffer
	code := report(context.Background(), &out, stubService{info: acked},
		stubQuote{v: attest.Verified{SignerAddr: signer, Measurement: m}, noBaseline: true},
		prov, contract, "", "", providerOpts{})
	// An unconfigured allowlist is not a verdict on the provider — nothing FAILED — but
	// it is a check that did not run, which is exit 3.
	if code != 3 {
		t.Fatalf("code = %d, want 3\n%s", code, out.String())
	}
	got := out.String()

	for _, want := range []string{
		"- boot chain",                 // not compared, and not dressed up as a ✓
		"no allowlist configured",      // says why, so nobody reads it as a pass
		strings.Repeat("3f", 48),       // mrtd
		strings.Repeat("aa", 48),       // rtmr1
		strings.Repeat("5d", 48),       // rtmr2
		"rtmr0 (vm shape, not pinned)", // shown, labelled as not compared
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output missing %q:\n%s", want, got)
		}
	}
	// RTMR3 must NOT be offered: it carries per-instance events, so pasting it into an
	// entry is exactly the mistake that kept this allowlist unfillable.
	if strings.Contains(got, strings.Repeat("77", 48)) {
		t.Errorf("RTMR3 must not be printed as an allowlist value:\n%s", got)
	}
}

// A configured allowlist that the provider misses is a finding, and must fail the run
// rather than print observed registers and pass. This is the shipped state — the stub
// reports a configured baseline by default — so it guards the ordinary path, not a
// hypothetical one.
func TestReport_BootChainMismatchFails(t *testing.T) {
	acked := chain.ServiceInfo{URL: "https://prov.example/v1", Signer: signer, Acknowledged: true}
	var out bytes.Buffer
	// MeasurementTrusted false with a non-empty allowlist: the provider's image is not
	// one that was audited.
	code := report(context.Background(), &out, stubService{info: acked},
		stubQuote{v: attest.Verified{SignerAddr: signer}}, prov, contract, "", "", providerOpts{})
	if code != 1 {
		t.Errorf("code = %d, want 1\n%s", code, out.String())
	}
	if !strings.Contains(out.String(), "matches no audited image") {
		t.Errorf("output must name the mismatch:\n%s", out.String())
	}
}

// Provider mode must carry the same verdict contract as gateway mode. It is the mode
// where the gap is easiest to miss: gateway mode needs a GitHub outage to skip
// something, while here hop 3 is skipped on EVERY run, so a gate that trusts exit 0
// would be told "verified" by a run that never checked the code root at all.
func TestReport_ProviderVerdicts(t *testing.T) {
	acked := chain.ServiceInfo{URL: "https://prov.example/v1", Signer: signer, Acknowledged: true}
	// Unconfigured on purpose: this is the input the "no allowlist" verdicts describe.
	good := stubQuote{v: attest.Verified{SignerAddr: signer}, noBaseline: true}

	t.Run("allowlist populated and matched is a clean 0", func(t *testing.T) {
		var out bytes.Buffer
		// A manifest AND a record: the run is only complete when the provider's
		// app-compose was read and gated, and the registry admits its compose. A stub
		// missing either belongs in the skip cases below.
		trusted := stubQuote{v: attest.Verified{SignerAddr: signer, MeasurementTrusted: true}}.
			withManifest(t, cleanCompose, nil).withRuntime(evidence.RuntimeState{})
		if code := report(context.Background(), &out, stubService{info: acked}, trusted,
			prov, contract, "", "", providerOpts{records: admitted, registry: "test"}); code != 0 {
			t.Errorf("code = %d, want 0 — every hop ran and passed\n%s", code, out.String())
		}
		if strings.Contains(out.String(), "INCOMPLETE") {
			t.Errorf("a fully-checked run must not be marked incomplete:\n%s", out.String())
		}
	})

	// No registry makes every run incomplete. That is the honest answer — nobody's
	// admission of the compose was looked up — and pinned rather than left to be
	// discovered by someone using this as a gate.
	t.Run("no registry makes the run incomplete", func(t *testing.T) {
		var out bytes.Buffer
		trusted := stubQuote{v: attest.Verified{SignerAddr: signer, MeasurementTrusted: true}}.
			withManifest(t, cleanCompose, nil)
		code := report(context.Background(), &out, stubService{info: acked}, trusted,
			prov, contract, "", "", providerOpts{})
		if code != 3 {
			t.Fatalf("code = %d, want 3\n%s", code, out.String())
		}
		for _, want := range []string{"- registry", "-registry none", "not looked up in the registry"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("output missing %q:\n%s", want, out.String())
			}
		}
		// And -strict makes it fatal, which is what a gate wants.
		var strictOut bytes.Buffer
		if code := report(context.Background(), &strictOut, stubService{info: acked}, trusted,
			prov, contract, "", "", providerOpts{strict: true}); code != 1 {
			t.Errorf("-strict: code = %d, want 1\n%s", code, strictOut.String())
		}
	})

	// What the registry answers maps onto the exit codes the way the gateway maps it onto
	// its verdicts: in force passes; a record that is not in force fails; no record, no
	// registry deployed, or a registry nobody could read leave the run incomplete — a
	// compose nobody admitted is unverified, not refuted. -strict turns each of those
	// into a failure.
	t.Run("the registry's answer decides", func(t *testing.T) {
		trusted := stubQuote{v: attest.Verified{SignerAddr: signer, MeasurementTrusted: true}}.
			withManifest(t, cleanCompose, nil).withRuntime(evidence.RuntimeState{})
		for _, tc := range []struct {
			name         string
			records      stubRecords
			code, strict int
			says         string
		}{
			{"in force", admitted, 0, 0, "✓ registry         admitted: its PROVIDER_COMPOSE record is in force in test"},
			{"revoked", revoked, 1, 1, "✗ registry         its record in test is not in force: record 0xab was revoked at block 7"},
			{"no record", noRecord, 3, 1, "- registry         not admitted: test has no record for this compose and provider"},
			{"no registry deployed", notCovered, 3, 1, "- registry         not checked: test has no registry deployed"},
			{"unreadable", unreadable, 3, 1, "- registry         could not be read: eth_call: connection refused"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				for _, strict := range []bool{false, true} {
					var out bytes.Buffer
					code := report(context.Background(), &out, stubService{info: acked}, trusted, prov, contract, "", "",
						providerOpts{strict: strict, records: tc.records, registry: "test"})
					want := tc.code
					if strict {
						want = tc.strict
					}
					if code != want {
						t.Fatalf("strict=%v: code = %d, want %d\n%s", strict, code, want, out.String())
					}
					if !strings.Contains(out.String(), tc.says) {
						t.Fatalf("output missing %q:\n%s", tc.says, out.String())
					}
				}
			})
		}
	})

	// The OS image's record is looked up beside the allowlist, which still decides: only a
	// record that exists and is not in force changes the run. The report names the record
	// it looked up, keyed by the boot chain's digest and no scope.
	t.Run("the OS image's record is reported beside the allowlist", func(t *testing.T) {
		trusted := stubQuote{v: attest.Verified{SignerAddr: signer, MeasurementTrusted: true}}.
			withManifest(t, cleanCompose, nil).withRuntime(evidence.RuntimeState{})
		id := registry.RecordID(registry.KindProviderOSImage, registry.PlatformDstack,
			evidence.OSImageDigest(attest.BootChainOf(trusted.v.Measurement)), nil)
		for _, tc := range []struct {
			name string
			os   registry.Verdict
			code int
			says string
		}{
			{"in force", admitted.v, 0, "✓ registry os      approved: its PROVIDER_OS_IMAGE record is in force in test"},
			{"revoked", revoked.v, 1, "✗ registry os      its record in test is not in force: record 0xab was revoked at block 7"},
			{"no record", noRecord.v, 0, "- registry os      test has no PROVIDER_OS_IMAGE record for this image (the allowlist decides)"},
			{"no registry deployed", notCovered.v, 0, "- registry os      not checked: test has no registry deployed (the allowlist decides)"},
			{"unreadable", unreadable.v, 0, "- registry os      could not be read: eth_call: connection refused (the allowlist decides)"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var out bytes.Buffer
				code := report(context.Background(), &out, stubService{info: acked}, trusted, prov, contract, "", "",
					providerOpts{records: stubRecords{v: admitted.v, os: &tc.os}, registry: "test"})
				if code != tc.code {
					t.Fatalf("code = %d, want %d\n%s", code, tc.code, out.String())
				}
				for _, want := range []string{tc.says, fmt.Sprintf("os record id     0x%x", id)} {
					if !strings.Contains(out.String(), want) {
						t.Fatalf("output missing %q:\n%s", want, out.String())
					}
				}
			})
		}
	})

	// Where the registry decides hop 3, the OS image's record IS the boot chain verdict,
	// whatever the allowlist says, which is printed beside it and decides nothing. An image
	// with no record, or one not in force, fails; a registry that cannot answer is a check
	// that did not run.
	t.Run("where the registry decides, its record is the boot chain verdict", func(t *testing.T) {
		listed := stubQuote{v: attest.Verified{SignerAddr: signer, MeasurementTrusted: true,
			MeasurementImage: "dstack-x"}}.withManifest(t, cleanCompose, nil).withRuntime(evidence.RuntimeState{})
		unlisted := listed
		unlisted.v.MeasurementTrusted, unlisted.v.MeasurementImage = false, ""
		id := registry.RecordID(registry.KindProviderOSImage, registry.PlatformDstack,
			evidence.OSImageDigest(attest.BootChainOf(listed.v.Measurement)), nil)
		for _, tc := range []struct {
			name  string
			quote stubQuote
			os    registry.Verdict
			code  int
			says  []string
		}{
			{"in force, not listed", unlisted, admitted.v, 0, []string{
				"✓ boot chain       approved: its PROVIDER_OS_IMAGE record is in force in test",
				"allowlist        not listed (the registry decides)"}},
			{"in force, listed", listed, admitted.v, 0, []string{
				"✓ boot chain       approved: its PROVIDER_OS_IMAGE record is in force in test",
				"allowlist        dstack-x (the built-in allowlist lists it; the registry decides)"}},
			{"no record, though listed", listed, noRecord.v, 1, []string{
				"✗ boot chain       test's registry has no PROVIDER_OS_IMAGE record for this image",
				"mrtd"}},
			{"revoked", listed, revoked.v, 1, []string{
				"✗ boot chain       its PROVIDER_OS_IMAGE record in test is not in force: record 0xab was revoked at block 7"}},
			{"unreadable", listed, unreadable.v, 3, []string{
				"- boot chain       not decided: the test registry could not answer: eth_call: connection refused"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var out bytes.Buffer
				code := report(context.Background(), &out, stubService{info: acked}, tc.quote, prov, contract, "", "",
					providerOpts{records: stubRecords{v: admitted.v, os: &tc.os}, registry: "test", osDecides: true})
				if code != tc.code {
					t.Fatalf("code = %d, want %d\n%s", code, tc.code, out.String())
				}
				for _, want := range append(tc.says, fmt.Sprintf("os record id     0x%x", id)) {
					if !strings.Contains(out.String(), want) {
						t.Fatalf("output missing %q:\n%s", want, out.String())
					}
				}
				for _, not := range []string{"registry os", "audited allowlist", "matches no audited image"} {
					if strings.Contains(out.String(), not) {
						t.Fatalf("prints the allowlist's decision (%q) where the registry decides:\n%s", not, out.String())
					}
				}
			})
		}
	})

	// The lookup is the compose hash the quote binds, under this provider's address, and
	// the report names the record it looked up whatever the answer.
	t.Run("the record looked up", func(t *testing.T) {
		trusted := stubQuote{v: attest.Verified{SignerAddr: signer, MeasurementTrusted: true}}.
			withManifest(t, cleanCompose, nil)
		var asked []recordAsk
		var out bytes.Buffer
		report(context.Background(), &out, stubService{info: acked}, trusted, prov, contract, "", "",
			providerOpts{records: stubRecords{v: noRecord.v, asked: &asked}, registry: "test"})
		want, err := parseAddress(prov)
		if err != nil {
			t.Fatal(err)
		}
		if len(asked) != 1 || asked[0].hash != trusted.composeHash || asked[0].provider != want {
			t.Fatalf("asked %+v, want the quote's compose hash under %s", asked, prov)
		}
		id := registry.RecordID(registry.KindProviderCompose, registry.PlatformDstack, trusted.composeHash,
			registry.ProviderScope(want))
		if !strings.Contains(out.String(), fmt.Sprintf("record id        0x%x", id)) {
			t.Errorf("the record id is not named:\n%s", out.String())
		}
	})

	// A record that is not in force carries no review severity — it is not a review
	// finding, and printing it as one would blur the only distinction that matters here.
	t.Run("a refusal is not a review finding", func(t *testing.T) {
		trusted := stubQuote{v: attest.Verified{SignerAddr: signer, MeasurementTrusted: true}}.
			withManifest(t, cleanCompose, nil)
		var out bytes.Buffer
		report(context.Background(), &out, stubService{info: acked}, trusted, prov, contract, "", "",
			providerOpts{records: revoked, registry: "test"})
		for _, line := range strings.Split(out.String(), "\n") {
			if strings.Contains(line, "registry") && (strings.Contains(line, "[blocking]") ||
				strings.Contains(line, "[justify]")) {
				t.Errorf("a registry refusal was printed with a review severity: %q", line)
			}
		}
	})

	t.Run("two gaps are both named, not just the first", func(t *testing.T) {
		var out bytes.Buffer
		// No allowlist AND no manifest. The verdict line exists to disclose what went
		// unchecked, so reporting one of two gaps is the failure mode to guard against.
		code := report(context.Background(), &out, stubService{info: acked}, good,
			prov, contract, "", "", providerOpts{})
		if code != 3 {
			t.Fatalf("code = %d, want 3\n%s", code, out.String())
		}
		for _, want := range []string{"hop 3", "manifest was not read"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("verdict does not name %q:\n%s", want, out.String())
			}
		}
	})

	t.Run("strict turns an unconfigured allowlist into a failure", func(t *testing.T) {
		var out bytes.Buffer
		code := report(context.Background(), &out, stubService{info: acked}, good,
			prov, contract, "", "", providerOpts{strict: true})
		if code != 1 {
			t.Errorf("code = %d, want 1 under -strict\n%s", code, out.String())
		}
		if !strings.Contains(out.String(), "hop 3") {
			t.Errorf("the failure must name the gap:\n%s", out.String())
		}
	})

	t.Run("a real failure stays 1, not 3", func(t *testing.T) {
		var out bytes.Buffer
		bad := stubQuote{v: attest.Verified{SignerAddr: "0x0000000000000000000000000000000000000002"}}
		if code := report(context.Background(), &out, stubService{info: acked}, bad,
			prov, contract, "", "", providerOpts{}); code != 1 {
			t.Errorf("code = %d, want 1\n%s", code, out.String())
		}
		if strings.Contains(out.String(), "INCOMPLETE") {
			t.Errorf("a failed check must not be reported as merely incomplete:\n%s", out.String())
		}
	})
}

// The manifest section has three outcomes and they must stay distinguishable, because
// the whole reason it exists is that hop 3 pins the OS and says nothing about what
// runs inside it. Its gate is the check; its review is not.
func TestReport_Manifest(t *testing.T) {
	acked := chain.ServiceInfo{URL: "https://prov.example/v1", Signer: signer, Acknowledged: true}
	base := stubQuote{v: attest.Verified{SignerAddr: signer, MeasurementTrusted: true}}
	// records nil means no registry, which is a skip — so a subtest asserting exit 0 has
	// to supply one, and one asserting the skip must not.
	runReport := func(t *testing.T, qc stubQuote, strict bool, records providerRecords) (int, string) {
		t.Helper()
		var out bytes.Buffer
		code := report(context.Background(), &out, stubService{info: acked}, qc,
			prov, contract, "", "", providerOpts{strict: strict, records: records, registry: "test"})
		return code, out.String()
	}

	t.Run("authenticated manifest is read and reviewed", func(t *testing.T) {
		code, got := runReport(t, base.withManifest(t, cleanCompose, nil).withRuntime(evidence.RuntimeState{}), false, admitted)
		if code != 0 {
			t.Fatalf("code = %d, want 0\n%s", code, got)
		}
		for _, want := range []string{
			"✓ app-compose",
			"authenticated: sha256 equals the compose_hash the quote binds",
			"compose_hash     ",
			"app_id           ",
			"services         1 (1 pinned by digest, 1 first-party)",
			"broker",
			"first-party",
			"0 blocking, 0 to justify, 0 notes — reported, never a gate",
		} {
			if !strings.Contains(got, want) {
				t.Errorf("output missing %q:\n%s", want, got)
			}
		}
	})

	// The gate. A provider serving a manifest that is not the one its own quote binds
	// is a finding about the provider, so it FAILS — and nothing from inside those
	// bytes may be printed, since none of it is authenticated.
	t.Run("a manifest the quote does not bind fails the run", func(t *testing.T) {
		qc := base.withManifest(t, cleanCompose, nil)
		qc.composeHash[0] ^= 0xff
		code, got := runReport(t, qc, false, nil)
		if code != 1 {
			t.Fatalf("code = %d, want 1\n%s", code, got)
		}
		if !strings.Contains(got, "✗ app-compose") {
			t.Errorf("the mismatch is not marked as a failure:\n%s", got)
		}
		if strings.Contains(got, "compose review") || strings.Contains(got, "services ") {
			t.Errorf("unauthenticated manifest contents were printed:\n%s", got)
		}
	})

	// Absence is a skip, never a pass: a gate reading exit 0 must not be told the
	// manifest was checked when the provider published nothing to check.
	t.Run("skips", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			qc   stubQuote
			says string
		}{
			{"no compose_hash in mr_config_id", base, "exposes no compose_hash"},
			{
				"reply carries no app_compose",
				func() stubQuote {
					q := base.withManifest(t, cleanCompose, nil)
					q.appCompose = nil
					return q
				}(),
				"carries no app_compose",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				code, got := runReport(t, tc.qc, false, nil)
				if code != 3 {
					t.Fatalf("code = %d, want 3\n%s", code, got)
				}
				if !strings.Contains(got, "- app-compose") {
					t.Errorf("the skip is not marked as one:\n%s", got)
				}
				if !strings.Contains(got, tc.says) {
					t.Errorf("output does not say why it was skipped (%q):\n%s", tc.says, got)
				}
				if code, got := runReport(t, tc.qc, true, nil); code != 1 {
					t.Errorf("-strict: code = %d, want 1\n%s", code, got)
				}
			})
		}
	})

	// The registry lookup needs only the hash the quote binds, so a provider that serves no
	// app-compose text is still looked up — the run stays incomplete for the text it did
	// not serve.
	t.Run("no app_compose is still looked up", func(t *testing.T) {
		q := base.withManifest(t, cleanCompose, nil)
		q.appCompose = nil
		code, got := runReport(t, q, false, admitted)
		if code != 3 || !strings.Contains(got, "✓ registry") {
			t.Fatalf("code = %d, want 3 with the record found\n%s", code, got)
		}
	})

	// The block fingerprints are how a reviewer compares services across providers, so the
	// report has to carry them — and BOTH, because a broker release moves the image and
	// nothing else.
	t.Run("block fingerprints", func(t *testing.T) {
		_, got := runReport(t, base.withManifest(t, cleanCompose, nil), false, nil)
		if !strings.Contains(got, "block          ") {
			t.Errorf("no block fingerprint in the report:\n%s", got)
		}
		if !strings.Contains(got, "block-no-image ") {
			t.Errorf("no image-held-out fingerprint in the report:\n%s", got)
		}
		// Off by default: the canonical text is long, and only a reviewer comparing needs it.
		if strings.Contains(got, "      | ") {
			t.Errorf("canonical block text printed without -blocks:\n%s", got)
		}
	})

	t.Run("-blocks prints the canonical text", func(t *testing.T) {
		var out bytes.Buffer
		code := report(context.Background(), &out, stubService{info: acked},
			base.withManifest(t, cleanCompose, nil).withRuntime(evidence.RuntimeState{}), prov, contract, "", "",
			providerOpts{blocks: true, records: admitted, registry: "test"})
		if code != 0 {
			t.Fatalf("code = %d, want 0\n%s", code, out.String())
		}
		got := out.String()
		for _, want := range []string{"      | image:", "      | restart: always"} {
			if !strings.Contains(got, want) {
				t.Errorf("output missing %q:\n%s", want, got)
			}
		}
		// cleanCompose's block has nothing outside the image, so the two forms differ only
		// by the image key and the no-image text is worth printing; what must NOT happen is
		// the label appearing when the forms are identical (asserted below).
	})

	// The image-held-out form is what stays put across broker releases — the reason the
	// split exists — so -blocks prints it too.
	t.Run("-blocks prints the image-held-out form too", func(t *testing.T) {
		// The cn-20 shape: the digest is copied into an environment variable, so the two
		// forms differ in more than the image line.
		digest := strings.Repeat("e", 64)
		doc := "services:\n  0g-controller:\n    image: ghcr.io/0gfoundation/0g-serving-broker@sha256:" +
			digest + "\n    environment:\n      - IMAGE_DIGEST=sha256:" + digest + "\n"
		var out bytes.Buffer
		report(context.Background(), &out, stubService{info: acked},
			base.withManifest(t, doc, nil), prov, contract, "", "", providerOpts{blocks: true})
		got := out.String()
		if !strings.Contains(got, "      | no-image: ") {
			t.Fatalf("the image-held-out text was not printed:\n%s", got)
		}
		// It must be the reduced text, not a second copy of the full one.
		noImagePart := got[strings.Index(got, "| no-image: "):]
		if strings.Contains(noImagePart, digest) {
			t.Errorf("the held-out form still carries the digest:\n%s", noImagePart)
		}

		// And when the two forms are identical there is nothing to label — matching the
		// fingerprint lines, which already skip block-no-image in that case.
		var plain bytes.Buffer
		report(context.Background(), &plain, stubService{info: acked},
			base.withManifest(t, "services:\n  a:\n    restart: always\n", nil),
			prov, contract, "", "", providerOpts{blocks: true})
		if strings.Contains(plain.String(), "no-image: ") {
			t.Errorf("a service with no image printed a held-out form:\n%s", plain.String())
		}
	})

	// A block with no canonical form must say so where its fingerprint would be, not go
	// blank — a missing line reads as "nothing to report".
	t.Run("a block that cannot be pinned says so", func(t *testing.T) {
		// The one block docker compose loads that has no canonical form: it carries the
		// image hold-out's placeholder (client/evidence/compose/composeblock.go).
		doc := "services:\n  broker:\n    image: mysql:8.0\n    environment:\n      - X=<image-held-out>\n"
		_, got := runReport(t, base.withManifest(t, doc, nil), false, nil)
		if !strings.Contains(got, "cannot be pinned") {
			t.Errorf("an unpinnable block printed no reason:\n%s", got)
		}
	})

	// The review reports and does not adjudicate. A manifest full of blocking findings
	// still exits 0 — deliberately: these rules are heuristics about a manifest we did
	// not write, and wiring them to an exit code refuses a provider for being unusual.
	// The registry record is what decides; this is what its reviewer reads.
	t.Run("findings are printed and gate nothing", func(t *testing.T) {
		// A manifest with three blocking findings that the registry ADMITS. Exit 0 is then a
		// strong statement of the split: this deployment is the one we approved, and the
		// review's opinion of it — however dim — does not change that.
		dirty := "services:\n  broker:\n    image: mysql:8.0\n    privileged: true\n"
		code, got := runReport(t, base.withManifest(t, dirty, map[string]any{
			"allowed_envs": []string{"DSTACK_AUTHORIZED_KEYS"},
		}).withRuntime(evidence.RuntimeState{}), false, admitted)
		if code != 0 {
			t.Fatalf("code = %d, want 0 — the review must not gate\n%s", code, got)
		}
		for _, want := range []string{
			"[blocking] broker.privileged",
			"[blocking] broker.image",
			"[blocking] app-compose.allowed_envs",
			"blocking,",
			"reported, never a gate",
			"third-party",
		} {
			if !strings.Contains(got, want) {
				t.Errorf("output missing %q:\n%s", want, got)
			}
		}
		// A ✓/✗ on the review line would read as a verdict on findings that carry none.
		for _, line := range strings.Split(got, "\n") {
			if strings.Contains(line, "compose review") && (strings.Contains(line, "✓") || strings.Contains(line, "✗")) {
				t.Errorf("the review line carries a verdict mark: %q", line)
			}
		}
	})
}

// -strict demands every check; -no-quote switches hops 2-4 off. Rejected as a caller
// mistake, the same way -strict with -releases 0 is.
func TestRun_StrictRejectsNoQuote(t *testing.T) {
	var out bytes.Buffer
	code := run(context.Background(), &out, []string{"-provider", prov, "-strict", "-no-quote"})
	if code != 2 {
		t.Errorf("exit = %d, want 2\n%s", code, out.String())
	}
	if !strings.Contains(out.String(), "-no-quote") {
		t.Errorf("the rejection must name the conflicting flag:\n%s", out.String())
	}
}

// Flags that could not do what they say are the caller's mistake (exit 2), found before
// anything is asked of the chain or the provider.
func TestRun_PreAckAndKMSRootUsage(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		says string
	}{
		{"-pre-ack without the quote", []string{"-provider", prov, "-pre-ack", "-no-quote"}, "drop -no-quote"},
		{"-expect-kms-root without the quote", []string{"-provider", prov, "-expect-kms-root", "phala", "-no-quote"}, "drop -no-quote"},
		{"-pre-ack for a gateway", []string{"-gateway", "gw.test", "-pre-ack"}, "are for -provider"},
		{"-expect-kms-root for a gateway", []string{"-gateway", "gw.test", "-expect-kms-root", "phala"}, "are for -provider"},
		{"an unknown KMS", []string{"-provider", prov, "-expect-kms-root", "phalla"}, "neither a KMS known here (phala) nor hex"},
		// `-expect-kms-root "$ROOT"` with ROOT unset must not read as "do not check".
		{"an empty KMS root", []string{"-provider", prov, "-expect-kms-root", ""}, "no KMS root given"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			if code := run(context.Background(), &out, tc.args); code != 2 {
				t.Errorf("exit = %d, want 2\n%s", code, out.String())
			}
			if !strings.Contains(out.String(), tc.says) {
				t.Errorf("output missing %q:\n%s", tc.says, out.String())
			}
		})
	}
}

// -pre-ack takes the acknowledgement out of the verdict and nothing else: every other
// failure still fails, every other gap is still a gap, and a run that passes says it is
// not a full pass.
func TestReport_PreAck(t *testing.T) {
	unacked := chain.ServiceInfo{URL: "https://prov.example/v1", Signer: signer}
	acked := unacked
	acked.Acknowledged = true
	good := stubQuote{v: attest.Verified{SignerAddr: signer, MeasurementTrusted: true}}.
		withManifest(t, cleanCompose, nil).withRuntime(evidence.RuntimeState{})
	wrongSigner, wrongOS, badLog := good, good, good
	wrongSigner.v.SignerAddr = "0x0000000000000000000000000000000000000002"
	wrongOS.v.MeasurementTrusted = false
	badLog.runtime, badLog.runtimeErr = nil, errors.New("the event log does not replay to the quote's RTMR3")

	const waived = "- acknowledged     false (-pre-ack: not counted)"
	for _, tc := range []struct {
		name         string
		info         chain.ServiceInfo
		quote        stubQuote
		records      stubRecords
		off          bool
		code, strict int
		says         []string
	}{
		{name: "without the flag", info: unacked, quote: good, records: admitted, off: true, code: 1, strict: 1,
			says: []string{"✗ acknowledged     false", "FAIL"}},
		{name: "everything else passes", info: unacked, quote: good, records: admitted, code: 0, strict: 0,
			says: []string{waived, "PASS (PRE-ACK)", "run again without -pre-ack"}},
		// Nothing was waived, so it is the full claim.
		{name: "already acknowledged", info: acked, quote: good, records: admitted, code: 0, strict: 0,
			says: []string{"✓ acknowledged     true", "\nPASS\n"}},
		// The chain still names the signer of the broker being replaced.
		{name: "another signer", info: unacked, quote: wrongSigner, records: admitted, code: 1, strict: 1,
			says: []string{waived, "✗ quote signer == on-chain signer", "FAIL"}},
		{name: "an OS image not listed", info: unacked, quote: wrongOS, records: admitted, code: 1, strict: 1,
			says: []string{waived, "matches no audited image", "FAIL"}},
		{name: "a log that does not replay", info: unacked, quote: badLog, records: admitted, code: 1, strict: 1,
			says: []string{waived, "✗ event log", "FAIL"}},
		{name: "a revoked record", info: unacked, quote: good, records: revoked, code: 1, strict: 1,
			says: []string{waived, "✗ registry", "FAIL"}},
		{name: "no record", info: unacked, quote: good, records: noRecord, code: 3, strict: 1,
			says: []string{waived, "not admitted in the test registry"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, strict := range []bool{false, true} {
				var out bytes.Buffer
				code := report(context.Background(), &out, stubService{info: tc.info}, tc.quote, prov, contract, "", "",
					providerOpts{strict: strict, records: tc.records, registry: "test", preAck: !tc.off})
				want := tc.code
				if strict {
					want = tc.strict
				}
				if code != want {
					t.Fatalf("strict=%v: code = %d, want %d\n%s", strict, code, want, out.String())
				}
				for _, s := range tc.says {
					if !strings.Contains(out.String(), s) {
						t.Fatalf("strict=%v: output missing %q:\n%s", strict, s, out.String())
					}
				}
				if code != 0 && strings.Contains(out.String(), "PRE-ACK)") {
					t.Fatalf("strict=%v: a run that did not pass says PRE-ACK:\n%s", strict, out.String())
				}
				// An incomplete run names the waiver with its other gaps; under -strict the
				// verdict names what failed it, which the waiver does not.
				if named := strings.Contains(out.String(), "acknowledgement was not counted"); named != (code == 3) {
					t.Fatalf("strict=%v: waiver named in the verdict = %v\n%s", strict, named, out.String())
				}
			}
		})
	}
}

// -expect-kms-root is a check the caller asked for: any other KMS fails the run, and so
// does a provider whose log cannot say. Without it nothing about the KMS is judged.
func TestReport_ExpectKMSRoot(t *testing.T) {
	acked := chain.ServiceInfo{URL: "https://prov.example/v1", Signer: signer, Acknowledged: true}
	phala, err := evidence.ParseKMSRoot("phala")
	if err != nil {
		t.Fatal(err)
	}
	quote := func(kp evidence.KeyProvider) stubQuote {
		q := stubQuote{v: attest.Verified{SignerAddr: signer, MeasurementTrusted: true}}.
			withManifest(t, cleanCompose, nil).withRuntime(evidence.RuntimeState{})
		q.boot = evidence.BootFacts{KeyProvider: kp}
		return q
	}
	noLog := quote(evidence.KeyProvider{})
	noLog.runtime = nil

	for _, tc := range []struct {
		name  string
		quote stubQuote
		want  *evidence.KMSRoot
		code  int
		says  string
	}{
		{"expected", quote(evidence.KeyProvider{Kind: "kms", ID: phala.Key}), &phala, 0, "✓ kms root         the expected phala"},
		{"another KMS", quote(evidence.KeyProvider{Kind: "kms", ID: "3059ab"}), &phala, 1, "✗ kms root         not the expected phala"},
		{"another KMS, nothing expected", quote(evidence.KeyProvider{Kind: "kms", ID: "3059ab"}), nil, 0, "(not judged)"},
		{"not a KMS", quote(evidence.KeyProvider{Kind: "local"}), &phala, 1, "the key provider is local, not a KMS"},
		{"not logged", quote(evidence.KeyProvider{}), &phala, 1, "names no key provider"},
		{"no event log", noLog, &phala, 1, "✗ kms root         not shown to be the expected phala"},
		{"no event log, nothing expected", noLog, nil, 3, "- event log        not served"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			code := report(context.Background(), &out, stubService{info: acked}, tc.quote, prov, contract, "", "",
				providerOpts{records: admitted, registry: "test", kmsRoot: tc.want})
			if code != tc.code {
				t.Fatalf("code = %d, want %d\n%s", code, tc.code, out.String())
			}
			if !strings.Contains(out.String(), tc.says) {
				t.Fatalf("output missing %q:\n%s", tc.says, out.String())
			}
		})
	}
}

// -endpoint overrides the on-chain URL.
func TestReport_EndpointOverride(t *testing.T) {
	var out bytes.Buffer
	svc := stubService{info: chain.ServiceInfo{URL: "https://from-chain/v1", Signer: signer, Acknowledged: true}}
	code := report(context.Background(), &out, svc,
		stubQuote{v: attest.Verified{SignerAddr: signer}, noBaseline: true},
		prov, "0xc", "https://override/v1", "", providerOpts{})
	// 3 because hop 3 never ran; this test is about the endpoint line, not the verdict.
	if code != 3 {
		t.Fatalf("code = %d, want 3\n%s", code, out.String())
	}
	if !strings.Contains(out.String(), "https://override/v1 (from -endpoint)") {
		t.Errorf("expected endpoint override in output:\n%s", out.String())
	}
}

func TestRun_MissingProvider(t *testing.T) {
	var out bytes.Buffer
	if code := run(context.Background(), &out, []string{"-no-quote", "-chain-rpc-url", "http://127.0.0.1:0"}); code != 2 {
		t.Errorf("missing -provider: exit = %d, want 2", code)
	}
}

func TestQuoteURLFromEndpoint(t *testing.T) {
	cases := map[string]string{
		"https://h/v1":                  "https://h/v1/quote?legacy=false",
		"https://h":                     "https://h/v1/quote?legacy=false",
		"https://h/v1/chat/completions": "https://h/v1/quote?legacy=false",
		"http://h:8080/":                "http://h:8080/v1/quote?legacy=false",
	}
	for in, want := range cases {
		got, err := quoteURLFromEndpoint(in)
		if err != nil {
			t.Errorf("%q: %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
	for _, bad := range []string{"", "ftp://h", "not a url", "https://"} {
		if _, err := quoteURLFromEndpoint(bad); err == nil {
			t.Errorf("%q: want error", bad)
		}
	}
}

// stubVerifier is an evidence.ReleaseVerifier with one answer for every build.
type stubVerifier struct {
	repo    string
	verdict evidence.ReleaseVerdict
}

func (s stubVerifier) Repository() string { return s.repo }

func (s stubVerifier) Verify(_, _ string) evidence.ReleaseVerdict { return s.verdict }

// What the runtime section does with each state the RTMR3 reader can return. The reader
// itself is tested against real logs in client/evidence; this is the verdict wiring.
func TestReport_Runtime(t *testing.T) {
	acked := chain.ServiceInfo{URL: "https://prov.example/v1", Signer: signer, Acknowledged: true}
	const repo = "ghcr.io/0gfoundation/0g-serving-broker"
	running := "sha256:" + strings.Repeat("d", 64)
	encPub := make([]byte, 32)
	encPub[0] = 7
	var key [32]byte
	copy(key[:], encPub)
	image := func(signer string) evidence.RuntimeState {
		return evidence.RuntimeState{Runtime: 2, ImageUpdates: 1,
			Image: &evidence.ImageRecord{Repository: repo, Digest: running, Signer: signer, EncPub: key, Index: 2}}
	}
	accepts := stubVerifier{repo: repo, verdict: evidence.ReleaseVerdict{Status: evidence.ReleaseAccepted,
		Release: evidence.BrokerRelease{Version: "v9.9.9", Digest: running, Commit: "c0ffee"}}}
	rejects := stubVerifier{repo: repo, verdict: evidence.ReleaseVerdict{Reason: "it is signed by docker-publish.yml"}}
	unavailable := stubVerifier{repo: repo, verdict: evidence.ReleaseVerdict{Status: evidence.ReleaseUnavailable,
		Reason: "the registry did not answer"}}

	for _, tc := range []struct {
		name         string
		st           *evidence.RuntimeState
		err          error
		rels         evidence.ReleaseVerifier
		code, strict int
		says         []string
	}{
		{name: "no event log", code: 3, strict: 1, says: []string{"- event log        not served",
			"the RTMR3 event log was not read"}},
		{name: "a log that does not replay", err: errors.New("the event log does not replay to the quote's RTMR3"),
			code: 1, strict: 1, says: []string{"✗ event log        the event log does not replay"}},
		{name: "no record: the manifest's image runs", st: &evidence.RuntimeState{Runtime: 1}, code: 0, strict: 0,
			says: []string{"✓ event log        replays to the quote's RTMR3 (1 runtime entry after system-ready)",
				"the image the manifest pins"}},
		{name: "a swap to a release", st: ptr(image(signer)), rels: accepts, code: 0, strict: 0,
			says: []string{repo + "@" + running + " (zg-image-update, runtime entry 2; 1 image record since boot)",
				"✓ running release  verified release v9.9.9 (commit c0ffee)", "✓ running keys"}},
		{name: "a swap to a branch build", st: ptr(image(signer)), rels: rejects, code: 1, strict: 1,
			says: []string{"✗ runtime          the running broker build " + repo + "@" + running,
				"is not an accepted release: it is signed by docker-publish.yml"}},
		{name: "a swap nobody could check", st: ptr(image(signer)), rels: unavailable, code: 3, strict: 1,
			says: []string{"- runtime          not checked: the running broker build"}},
		{name: "keys that are not report_data's", st: ptr(image("0x" + strings.Repeat("1", 40))), rels: accepts,
			code: 1, strict: 1, says: []string{"is not the signer " + signer + " in report_data"}},
		{name: "a record this reader does not know", st: &evidence.RuntimeState{Runtime: 1, Unknown: []string{"zg-new"}},
			code: 3, strict: 1, says: []string{"not checked: the event log has record(s) this pcverify does not know (zg-new)"}},
		{name: "upstreams are reported, not judged", code: 0, strict: 0, st: &evidence.RuntimeState{Runtime: 1,
			Upstreams: &evidence.UpstreamSet{Members: []evidence.Upstream{{Name: "local", URL: "http://broker:8000/v1"},
				{Name: "api", URL: "https://api.example.com/v1", Identity: "openai"}}}},
			says: []string{"upstreams        2 (reported, not judged)", "inside the CVM (service broker)",
				"https://api.example.com/v1 identity=openai — outside the CVM"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			qc := stubQuote{v: attest.Verified{SignerAddr: signer, EncPub: encPub, MeasurementTrusted: true},
				runtime: tc.st, runtimeErr: tc.err}.withManifest(t, cleanCompose, nil)
			for _, strict := range []bool{false, true} {
				var out bytes.Buffer
				code := report(context.Background(), &out, stubService{info: acked}, qc, prov, contract, "", "",
					providerOpts{strict: strict, records: admitted, registry: "test", releases: tc.rels})
				want := tc.code
				if strict {
					want = tc.strict
				}
				if code != want {
					t.Fatalf("strict=%v: code = %d, want %d\n%s", strict, code, want, out.String())
				}
				for _, s := range tc.says {
					if !strings.Contains(out.String(), s) {
						t.Fatalf("output missing %q:\n%s", s, out.String())
					}
				}
				// The registry admits the compose here, so no confinement caveat.
				if strings.Contains(out.String(), "caveat") {
					t.Fatalf("a caveat on a confined deployment:\n%s", out.String())
				}
			}
		})
	}

	// Without a compose the registry admits, an image record is reported with the caveat
	// that only a reviewed compose establishes who can write records.
	t.Run("a compose not admitted carries the caveat", func(t *testing.T) {
		qc := stubQuote{v: attest.Verified{SignerAddr: signer, EncPub: encPub, MeasurementTrusted: true}}.
			withManifest(t, cleanCompose, nil).withRuntime(image(signer))
		var out bytes.Buffer
		if code := report(context.Background(), &out, stubService{info: acked}, qc, prov, contract, "", "",
			providerOpts{releases: rejects}); code != 1 {
			t.Fatalf("code = %d, want 1: the running build is judged admitted or not\n%s", code, out.String())
		}
		if !strings.Contains(out.String(), "caveat           the records are as trustworthy as the confinement of dstack.sock") {
			t.Fatalf("no caveat:\n%s", out.String())
		}
	})
}

func ptr[T any](v T) *T { return &v }

// -registry takes an environment, a gateway domain pinned to one (the registry that
// gateway reads), or none; anything else is a caller mistake, not a silent default.
func TestRegistryEnv(t *testing.T) {
	for _, tc := range []struct{ in, want, err string }{
		{"mainnet", "mainnet", ""},
		{" Staging ", "staging", ""},
		{"router-api.0g.ai", "mainnet", ""},
		{"router-api-staging.0g.ai", "staging", ""},
		{"none", "", ""},
		{"", "", ""},
		{"galileo", "", "neither an environment"},
		{"example.com", "", "no environment is pinned"},
	} {
		got, err := registryEnv(tc.in)
		switch {
		case tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)):
			t.Errorf("%q: err %v, want %q", tc.in, err, tc.err)
		case tc.err == "" && (err != nil || got != tc.want):
			t.Errorf("%q: %q %v, want %q", tc.in, got, err, tc.want)
		}
	}
}

// Every hop can hold for an SPML provider, whose broker is an enclave. The run is
// incomplete all the same: none of them is about the GPU.
func TestReport_SPMLIsNotAPass(t *testing.T) {
	info := chain.ServiceInfo{URL: "https://prov.example/v1", Signer: signer, Acknowledged: true}
	good := stubQuote{v: attest.Verified{SignerAddr: signer, MeasurementTrusted: true}}.
		withManifest(t, cleanCompose, nil).withRuntime(evidence.RuntimeState{})
	for verifiability, want := range map[string]int{"TeeML": 0, chain.VerifiabilitySPML: 3} {
		info.Verifiability = verifiability
		var out bytes.Buffer
		code := report(context.Background(), &out, stubService{info: info}, good, prov, "0xc", "", "", providerOpts{records: admitted})
		if code != want {
			t.Errorf("%s: exit = %d, want %d\n%s", verifiability, code, want, out.String())
		}
		if got := strings.Contains(out.String(), "the GPU is outside the TEE"); got != (want == 3) {
			t.Errorf("%s: says so = %v\n%s", verifiability, got, out.String())
		}
	}
}

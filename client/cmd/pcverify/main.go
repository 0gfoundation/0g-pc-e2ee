// Command pcverify is a read-only diagnostic for the two halves of the 0G Private
// Computer trust story. It has two modes, exactly one of which must be selected.
//
// # -provider: the provider trust chain
//
// Checks a provider against docs/design/trust-chain.md in one shot: it
// DCAP-verifies the provider's TDX quote (hops 2–4 — genuine TDX, boot chain,
// report_data) and grounds the quote-bound signer in the on-chain
// InferenceServing registry (hop 5 — SPEC §4.4 step 3). It is the pre-enable gate
// for the sidecar/gateway -onchain / -attest modes: run it against the chain and
// provider you will point them at to confirm the whole chain lines up before
// flipping on enforcement.
//
// Hop 3 is decided the way the gateway reading the same -registry environment decides
// it. Where that environment has a 0G Private Computer registry deployed, the boot
// chain's PROVIDER_OS_IMAGE record decides: no record, or one not in force, FAILS the
// run, and a registry that cannot answer is a 3; the embedded allowlist is printed beside
// it and decides nothing. Elsewhere (mainnet, the default -registry, until its registry
// is deployed) it compares against the embedded allowlist the sealing path enforces
// (client/evidence/brokerimages.json). An image that is not listed FAILS the run. When
// that file has no entries the comparison cannot run at all, and the report says so
// and returns 3 rather than passing — so a run can never read as "audited" on the
// strength of an allowlist that was never consulted. Either way the observed boot
// chain is printed in the shape an entry wants — MRTD, RTMR1, RTMR2, the three
// registers attest.BootChain pins — because that is how the next entry gets recorded.
// RTMR3 is not offered as a candidate value: it carries per-instance events, so
// pinning it would pin one CVM. RTMR0 is shown, labelled as not compared.
//
// Hop 3 pins the OS and stops there, so the run then reads WHAT RUNS INSIDE it. Two
// providers on one allowlisted image can run entirely different containers, because
// mr_config_id commits to the app-compose the operator chose. The reply's app-compose
// is checked against the compose_hash that register carries — a mismatch means the
// provider served a manifest its own enclave did not boot, and fails the run — and
// what it authenticated is then printed: every service with its image reference,
// whether that reference is digest-pinned, whether it comes from our namespace or
// upstream, and a structural review of the manifest (client/evidence's
// composereview.go). The review REPORTS and never gates: its rules are heuristics
// about a manifest we did not write, and a heuristic wired to an exit code refuses a
// provider for being unusual. It is there for the human who reviews a compose before the
// registry admits it (0g-pc-trust registry/README.md), and it keeps reporting after.
// A provider that publishes no app_compose at all is a 3, not a pass.
//
// Beside each service the run prints its CANONICAL BLOCK fingerprint — two of them:
// `block` covers everything the deployment decided, and `block-no-image` is the half
// that does not move when the broker ships a new image digest (see
// client/evidence/compose/composeblock.go). The fingerprints make a sweep across
// providers able to say which services are identical fleet-wide, and let a reviewer see
// which services of a new compose match ones already admitted. -blocks prints the
// canonical text itself; it is a comparison form, not deployable YAML.
//
// What ADJUDICATES the manifest is the 0G Private Computer registry: the compose hash
// the verified quote binds is looked up as a PROVIDER_COMPOSE record for this provider
// address (-registry picks the environment, mainnet by default; a gateway's domain names
// the registry that gateway reads). The lookup needs only the hash, so it runs even when
// the provider serves no app-compose text. A record in force passes; a record that is
// revoked, compromised, retired or still in its timelock FAILS the run; no record at all
// is not a finding — nobody admitted it, which is not the same claim as "it was refused"
// — and the run says so and exits 3. It is the check the gateway makes
// (client/route/providerrecord.go).
//
// The manifest is what the CVM BOOTED, and the controller can swap the broker's image and
// change its config afterwards, recording each change in RTMR3 first. So the run then
// replays the reply's event log into the verified quote's RTMR3 — a log that does not
// replay fails — and reads the controller's records (client/evidence's rtmr3.go): the
// build the last zg-image-update names must be an accepted release, for every provider,
// recorded or not, and its signer and enc_pub must be report_data's. A record this
// reader does not know, or a reply with no event log, leaves the run incomplete. The
// upstream set and config hash the records carry are printed, not judged.
//
//	pcverify -provider 0x... [-chain-rpc-url ...] [-serving-contract 0x...]
//	         [-endpoint https://...] [-expect-signer 0x...] [-no-quote]
//	         [-pccs-url https://...] [-blocks] [-registry mainnet|staging|<domain>|none]
//	         [-registry-rpc-url https://...] [-expect-kms-root phala|<hex>] [-pre-ack]
//
// The provider's serving endpoint is read from the chain (Service.url), so
// -endpoint is only needed to override it. -no-quote restricts the run to the
// on-chain hop (no provider contact), matching the earlier on-chain-only tool.
//
// The CVM's keys come from a KMS the compose does not name, so any other KMS passes every
// check above. The run prints the root key the guest logged in RTMR3; -expect-kms-root
// makes it a check, against a KMS known by name (client/evidence/kmsroot.go) or a root
// public key. Any other KMS fails, and so does a log that does not say which.
//
// -pre-ack is for the run that decides whether to acknowledge: a new broker registers its
// signer itself, which clears the acknowledgement, and the gateway seals nothing to it
// until it has one again. Without the flag that run always fails, whatever the enclave is.
// With it a missing acknowledgement is printed and not counted, every other check stands,
// and a run where all of them pass ends in PASS (PRE-ACK), exit 0. Run it again without
// the flag once acknowledged.
//
// # -gateway: the cloud-TEE gateway's own attestation
//
// Checks the gateway endpoint itself — a hop the provider chain does not cover.
// The gateway emits no quote of its own; its identity rests on the dstack-ingress
// cert-binding quote published at https://<domain>/evidences/
// (docs/design/cloud-gateway.md §6.1). This mode automates what
// deploy/phala/README.md "Verify" describes by hand: verify the bundle against its
// own sha256sum.txt, DCAP-verify quote.json, confirm its report_data binds that
// manifest, and — the load-bearing step — confirm the certificate the domain
// actually serves is the one the quote committed to.
//
//	pcverify -gateway pc-gateway.example.com [-pccs-url https://...]
//	         [-allow-untrusted-cert]
//	         [-expect-compose-file docker-compose.release.yml | -releases N]
//	         [-app-compose app-compose.json | -app-id <40 hex> [-base-domain <cluster>.phala.network]]
//	         [-cloud-api-base https://... | -no-cloud-api] [-no-endpoint-compose]
//	         [-no-dns-discovery] [-os-image-allowlist osimages.json]
//
// Code identity — which configuration, and so which images, the CVM booted — comes
// from the same verified quote: its mr_config_id carries
// compose_hash = SHA-256(app-compose.json), so no event-log replay is involved. It
// needs no extra arguments. The app_id comes from the served domain's
// _dstack-app-address TXT record — the record the platform itself routes by, because
// an app_id is NOT compose_hash[:20] once the app has been upgraded — and the
// app-compose is fetched first from the endpoint itself (`https://<domain>/v1/gateway/
// app-compose`, which the cloud gateway serves), then from Phala Cloud's public
// attestations API, then from the CVM's guest agent at `<app_id>-8090.<base-domain>`
// (base domain derived from the served domain's CNAME chain). The endpoint comes
// first because it is the one source that needs nothing from the platform: in
// 2026-11 both platform paths stopped answering anonymous callers (a 401, and a
// dropped connection on every node). An endpoint that answers 404 does not publish
// its manifest and costs nothing. Whichever answers, the bytes are checked against
// compose_hash before anything in them is believed, which is why none of these
// sources — the endpoint included — has to be trusted.
//
// -app-compose supplies those bytes from a file instead and skips both lookups;
// -app-id pins the app_id when the TXT record cannot be read; -base-domain overrides
// the derived domain; -no-endpoint-compose skips asking the endpoint (to exercise the
// platform paths on their own); -no-cloud-api leaves the guest agent as the only path (a
// self-hosted dstack has no such API); -no-dns-discovery keeps the run to the
// endpoint and the inputs given.
//
// The last step — what SHOULD be running — defaults to -releases 5: the deployment
// matches if its compose text equals any of the newest 5 published releases, and the
// report names which one (its interesting answer is "none of them").
// -expect-compose-file overrides that with a single pinned manifest, a stricter gate;
// -releases 0 skips the comparison entirely. Passing -expect-compose-file and an
// explicit -releases together is rejected — they answer different questions.
//
// Because -releases has a default, its failure mode depends on whether it was asked
// for: a GitHub lookup that fails on a DEFAULT run is advisory and does not fail the
// run (an unreachable or rate-limited API says nothing about the deployment), while an
// explicit -releases N that cannot be satisfied is fatal. Same rule as DNS discovery.
//
// -strict ends that degradation for every optional lookup at once. It is the flag for
// a gate: without it the only way to make a lookup mandatory is to also supply its
// input (-releases N, -base-domain …), which conflates "I require this check" with
// "here is where to look" and leaves a CI author who does not know the platform base
// domain unable to harden the run at all. -strict requires the checks and lets
// discovery keep finding the values. It is rejected together with -releases 0, which
// asks to skip the one comparison whose failure is the finding that matters.
//
// -allow-untrusted-cert accepts a served certificate that does not chain to a public
// root, for ACME-staging deployments. It is purely a verdict decision: the evidence
// fetch never verifies PKI in the first place (it rides the same connection whose
// certificate is being compared), so every check still runs without the flag — what
// the flag changes is whether the reported chain-trust failure blocks the result. It
// relaxes no attestation check, but chain trust is what ties the connection to the
// domain asked for, so waiving it lets an interceptor running its OWN attested CVM
// satisfy every other check with its own quote, bundle and certificate. A run that
// uses the flag prints that caveat. Use it to smoke-test a deployment you operate,
// never to audit an endpoint you do not control.
//
// Underneath all of that sits the OS image. mr_config_id is chosen by the untrusted
// host, so the compose hash means what it says only because the guest OS refuses to
// boot when that register disagrees with the app-compose actually delivered — which
// makes the OS itself part of the chain. The quote's image registers (MRTD, RTMR1,
// RTMR2) are therefore compared against an allowlist embedded in the binary, so
// nothing has to be supplied; -os-image-allowlist overrides it for testing or for
// pinning an image before it is committed. An image that is not listed FAILS the run.
// (An allowlist with no entries at all would instead report "not pinned" and pass, but
// the embedded one has entries and -os-image-allowlist rejects an empty file.)
//
// A pass is only ever as strong as the image pinning inside the compose text it
// authenticates: a floating tag keeps compose_hash identical while the code behind
// the tag changes. The report states which checks were skipped on every run, so a
// partial result cannot be read as a full one.
//
// # cert: a certificate, from archived gateway evidence
//
// Long after the gateway CVM that obtained a certificate is gone, decides from the
// archived records (0g-pc-records' evidence branch) whether an attested gateway running
// approved code obtained it: protocol/GATEWAY-EVIDENCE.md §6. The certificate is named by
// its SHA-256, as Certificate Transparency shows it, or by a certificate file. Details,
// flags and exit codes are in cert.go.
//
//	pcverify cert -domain router-api.0g.ai -archive <records checkout> (<cert_sha256> | <cert.pem> | -all)
//	              [-online] [-pccs-url https://...] [-os-image-allowlist file]
//
// # record: is a gateway's app-compose approved now
//
// Whether a certificate issued now by a gateway CVM running this app-compose.json
// would pass V6: the registry rule (§8) with the issuance time set to now. Asked by
// deploy/phala/deploy-side.sh before it creates a CVM, whose ingress issues its
// certificate on first boot. Details and exit codes are in record.go.
//
//	pcverify record -environment staging [-json] [-rpc-url https://...] <app-compose.json>
//
// # content: one request and its response
//
// Whether a TEE provider received this request and returned this response, from the
// proof ID that the gateway returned for a request sent with X-0G-Proof: content
// (protocol/SPEC.md §8.3). The hashing is local. Details, what a pass does not say, and
// exit codes are in content.go.
//
//	pcverify content -id pf1_... -request request.json -response response.txt
//	                 [-network mainnet|testnet] [-save signature.json | -signature signature.json]
//
// # Shared
//
// -pccs-url applies to whichever mode verifies a quote: it points DCAP collateral
// fetches at a PCCS mirror instead of Intel PCS. It defaults to empty (Intel PCS,
// the authority) rather than to a mirror, because a mirror can serve
// older-but-still-valid CRL / TCB Info — a bounded freshness delegation this tool
// should not take on by default. Pass it when Intel PCS rate-limits a repeated or
// CI run, or to check against the collateral source a deployment actually uses
// (ZG_GATEWAY_PCCS_URL).
//
// Both modes make NO changes and send NOTHING beyond reads: the chain RPC and the
// provider's public /quote, or the public evidence files and one TLS handshake,
// plus whatever DCAP collateral the verifier fetches.
//
// # Exit codes
//
//	0  every check ran and passed (under -pre-ack: every one but the acknowledgement)
//	1  a check failed — including one the caller DEMANDED (-strict, an explicit
//	   -releases N, or -expect-kms-root) that could not be completed: the flags were
//	   usable, the claim just could not be made
//	2  caller mistake (bad flags, an unusable domain, an unreadable file)
//	3  nothing failed, but a check did not RUN
//
// 3 exists because "nothing I checked was wrong" is a weaker claim than "I checked
// everything", and a gate reading only zero/non-zero cannot tell them apart — which
// would let a GitHub outage read as a full pass on the one check that catches a
// deployment running unpublished code. A run that skips something says so on screen
// and returns 3; -strict turns that into 1 instead. Treat 3 as failure in a gate
// unless a partial verification is genuinely acceptable there.
//
// Both modes use it. In provider mode a 3 means one of four things, and the verdict line
// names every one that applies rather than the first: the embedded broker-image allowlist
// has no entry to compare against, so the code root did not run; the provider published
// no app-compose (or a quote whose mr_config_id exposes no compose_hash to gate one
// against), so what runs inside the audited image was not read; the registry has no
// record for the provider's compose (or could not be read), so nobody has admitted what
// it booted; or -no-quote skipped hops 2–4 by request. The third applies to every
// provider until its compose is admitted: one with no record is reported as not
// admitted rather than as failing.
package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/certcheck"
	"github.com/0gfoundation/0g-pc-e2ee/client/chain"
	"github.com/0gfoundation/0g-pc-e2ee/client/dcap"
	"github.com/0gfoundation/0g-pc-e2ee/client/evidence"
	"github.com/0gfoundation/0g-pc-e2ee/client/evidence/compose"
	"github.com/0gfoundation/0g-pc-e2ee/client/provenance"
	"github.com/0gfoundation/0g-pc-e2ee/client/registry"
	"github.com/0gfoundation/0g-pc-e2ee/client/release"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/attest"
)

// maxQuoteBodyBytes bounds the provider /quote response read. It matches
// evidence's guest-agent cap, because the reply carries the same nested documents: the
// quote hex plus a tcb_info holding the whole app-compose (which holds the whole
// docker-compose text) and the RTMR3 event log. A limit that merely fitted the quote
// would truncate the manifest, and the JSON error that followed would be reported as a
// malformed quote — a false accusation against the provider for a bound of ours.
const maxQuoteBodyBytes = 4 << 20

func main() {
	os.Exit(run(context.Background(), os.Stdout, os.Args[1:]))
}

// serviceReader reads a provider's on-chain Service info (URL + signer + ack).
type serviceReader interface {
	ServiceInfo(ctx context.Context, provider string) (chain.ServiceInfo, error)
}

// providerQuote is everything one /v1/quote fetch established, in the order it
// becomes trustworthy.
//
// The three fields are NOT equally believable and the type keeps them apart on
// purpose. Verified is signed by Intel. ComposeHash comes out of the signed report's
// mr_config_id, so it is as good as Verified — but only because it was re-parsed from
// the same authenticated bytes under the measurement-equality guard (see
// FetchAndVerify). AppCompose is the reply's own text: nothing signs it, and it means
// nothing until sha256 over it equals ComposeHash. Collapsing them into one struct
// with one comment is how a caller ends up reading the third as if it were the first.
type providerQuote struct {
	Verified attest.Verified
	// ComposeHash is the compose_hash the verified quote commits to, and HaveComposeHash
	// says whether one was established — evidence.ComposeHashOf reads V1 in the clear
	// and V3 against the reply's replayed event log; a V2 mr_config_id, or a V3 document
	// it cannot rebuild, leaves none, which is not a fault in the quote.
	ComposeHash     [attest.ComposeHashLen]byte
	HaveComposeHash bool
	// ComposeHashErr says why there is no hash, for the report. Distinct from
	// HaveComposeHash because "this layout does not expose one" and "the re-parse
	// disagreed with the verified measurement" are very different findings.
	ComposeHashErr error
	// AppCompose is the reply's app-compose text, UNAUTHENTICATED. It exists to be fed
	// to compose.ReviewCompose together with ComposeHash, which is the only sanctioned
	// use: that call performs the gate, so there is no path here that reads this text
	// without one.
	AppCompose []byte
	// AppComposeErr says why the reply carried none.
	AppComposeErr error
	// Runtime is what the controller's RTMR3 records say the CVM runs now, read from the
	// reply's event log only after it replayed to the VERIFIED quote's RTMR3. RuntimeErr
	// is set instead when it did not: evidence.ErrNoEventLog for a reply without a log
	// (a check that did not run), anything else a finding about the provider.
	Runtime    evidence.RuntimeState
	RuntimeErr error
	// Boot is what the guest logged about the CVM before system-ready — its app_id and
	// where its keys come from — read from the same replayed log; set only when
	// RuntimeErr is nil.
	Boot evidence.BootFacts
}

// quoteChecker fetches a provider's TDX quote from its endpoint and DCAP-verifies
// it. nil disables the quote hops (on-chain only).
type quoteChecker interface {
	FetchAndVerify(ctx context.Context, endpoint string) (providerQuote, error)
	// BaselineConfigured reports whether the verifier holds any expected boot chain,
	// so the report can separate "this image is not in the allowlist" (a finding about
	// the provider) from "there is no allowlist" (a finding about this build). Under
	// warn mode Verified.MeasurementTrusted is false for both, which is why the
	// distinction has to come from here — see attest.Verifier.MeasurementBaselineConfigured,
	// which exists for exactly this caller shape.
	BaselineConfigured() bool
}

func run(ctx context.Context, out io.Writer, args []string) int {
	if len(args) > 0 && args[0] == "cert" {
		return runCert(ctx, out, args[1:])
	}
	if len(args) > 0 && args[0] == "record" {
		return runRecord(ctx, out, args[1:])
	}
	if len(args) > 0 && args[0] == "content" {
		return runContent(ctx, out, args[1:])
	}
	fs := flag.NewFlagSet("pcverify", flag.ContinueOnError)
	fs.SetOutput(out)
	provider := fs.String("provider", "", "provider on-chain account address (0x + 40 hex); selects provider mode")
	chainRPCURL := fs.String("chain-rpc-url", chain.DefaultChainRPCURL, "0G chain JSON-RPC endpoint; a source trusted independently of the router (defaults to 0G mainnet)")
	servingContract := fs.String("serving-contract", chain.DefaultInferenceServingAddress, "InferenceServing contract address")
	endpoint := fs.String("endpoint", "", "provider serving endpoint for the quote fetch (default: read from chain, Service.url)")
	expectSigner := fs.String("expect-signer", "", "if set, require the on-chain teeSignerAddress to equal this")
	expectKMSRoot := fs.String("expect-kms-root", "", "provider mode: require the CVM's keys to come from this KMS — a name ("+strings.Join(evidence.KnownKMSRoots(), ", ")+"), or its root public key (hex DER, as printed on the kms root key line). Fails when the keys come from any other, or the provider's event log does not say")
	preAck := fs.Bool("pre-ack", false, "provider mode: do not count a missing on-chain acknowledgement, for checking a new enclave before acknowledging it. Every other check stands; run again without it afterwards")
	noQuote := fs.Bool("no-quote", false, "skip the TDX quote hops; check only the on-chain signer (no provider contact)")
	registryFlag := fs.String("registry", registry.EnvMainnet, "provider mode: the 0G Private Computer registry to look the provider's compose up in, and, where it is deployed, to decide its OS image (hop 3) by — an environment ("+strings.Join(registryEnvironments(), ", ")+"), or a gateway domain pinned to one ("+strings.Join(certcheck.PinnedDomains(), ", ")+"), for the registry that gateway reads. \"none\" skips the lookup")
	registryRPC := fs.String("registry-rpc-url", "", "provider mode: JSON-RPC endpoint of the registry's chain (default: that chain's public endpoint)")
	blocks := fs.Bool("blocks", false, "provider mode: print each service's canonical block text, not just its fingerprint — the text a reviewer compares across providers (client/evidence/compose/composeblock.go); it is a COMPARISON form, not deployable YAML")
	gateway := fs.String("gateway", "", "cloud-TEE gateway domain (e.g. pc-gateway.example.com); selects gateway mode — verify its /evidences bundle and compare the served certificate")
	pccsURL := fs.String("pccs-url", "", "fetch DCAP collateral (TCB Info, QE Identity, PCK CRL) from this PCCS mirror instead of api.trustedservices.intel.com (e.g. https://pccs.phala.network); the root-CA CRL still comes from Intel. Applies to whichever mode verifies a quote")
	allowUntrustedCert := fs.Bool("allow-untrusted-cert", false, "gateway mode: proceed when the served certificate does not chain to a public root (ACME staging). Relaxes no attestation check, but drops the link between the connection and the domain asked for, so an interceptor running its own attested CVM would still pass — smoke-test your own deployment only")
	appCompose := fs.String("app-compose", "", "gateway mode: path to the CVM's app-compose.json, checked against the compose_hash the quote binds. Its source need not be trusted — the hash anchors it. Takes precedence over both fetch paths")
	baseDomain := fs.String("base-domain", "", "gateway mode: platform base domain (e.g. in1.phala.network) for the guest-agent fallback, `<app_id>-8090.<base-domain>`, used when the Phala Cloud lookup does not answer. Default: derived from the served domain's CNAME chain")
	appID := fs.String("app-id", "", "gateway mode: the dstack app_id to look the app-compose up by. Default: read from the served domain's _dstack-app-address TXT record, falling back to compose_hash's first 20 bytes — which is only the app_id for an app still running the compose it was created with, so pin this if that lookup cannot be made. It only locates the bytes; the compose_hash gate is what accepts them")
	cloudAPIBase := fs.String("cloud-api-base", evidence.DefaultCloudAPIBase, "gateway mode: Phala Cloud API root for the app-compose lookup (GET <base>/apps/<app_id>/attestations)")
	noEndpointCompose := fs.Bool("no-endpoint-compose", false, "gateway mode: do not ask the endpoint for its own app-compose ("+evidence.EndpointAppComposePath+"), leaving only the platform paths; the endpoint's answer is hash-gated like the rest, so this buys no safety and exists to exercise the platform paths on their own")
	noCloudAPI := fs.Bool("no-cloud-api", false, "gateway mode: do not ask Phala Cloud for the app-compose, leaving the guest agent as the only fetch path (a self-hosted dstack cluster, or a run that must not touch Phala's API)")
	osImages := fs.String("os-image-allowlist", "", "gateway mode: read the expected OS-image boot-chain measurements from this file instead of the ones built into the binary (see client/evidence/osimages.json). For testing and for pinning an image before it is committed")
	noDNSDiscovery := fs.Bool("no-dns-discovery", false, "gateway mode: do not derive the platform base domain from DNS; check only what was passed in")
	noRevocation := fs.Bool("no-revocation", false, "gateway mode: do not check the served certificate against its CA's CRL (protocol/GATEWAY-EVIDENCE.md §6.4); the run is then incomplete (exit 3)")
	expectComposeFile := fs.String("expect-compose-file", "", "gateway mode: path to the docker-compose manifest this deployment should be running (a digest-pinned docker-compose.release.yml), compared against the authenticated app-compose's docker_compose_file. Overrides the default -releases lookup")
	expectNetwork := fs.String("expect-network", chain.NetworkMainnet, "gateway mode: the 0G network ("+strings.Join(chain.NetworkNames(), ", ")+") the gateway must report grounding providers against, read from its /v1/gateway/identity over the connection pinned to the quote-bound certificate. Empty skips the check")
	releases := fs.Int("releases", defaultReleases, "gateway mode: accept the deployment if its compose text matches any of the newest N published releases, and report which one. 0 disables the lookup")
	strict := fs.Bool("strict", false, "require every check to RUN, not merely to not fail: anything that would report an advisory \"-\" (exit 3) fails the run instead (exit 1). Gateway mode — a releases or app-compose lookup that cannot be completed; it demands the checks without demanding their inputs, so discovery still supplies them. Provider mode — hop 3, which cannot pass when the audited allowlist has no entry to compare against; the app-compose read, which cannot happen when the provider publishes none; the registry lookup, which cannot pass when the registry has no record for the provider's compose (so -strict fails every provider not admitted there) or cannot be read; and -no-quote, which skips hops 2-4 by request and so cannot be combined with this flag")
	releaseRepo := fs.String("repo", defaultReleaseRepo, "gateway mode: owner/name to read releases from, with -releases")
	releaseAsset := fs.String("release-asset", defaultReleaseAsset, "gateway mode: release asset holding the deployment manifest, with -releases")
	timeout := fs.Duration("timeout", 30*time.Second, "overall timeout")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	// Exactly one mode. They verify unrelated things (a provider's trust chain vs
	// the gateway endpoint's own attestation) and share no flags, so combining them
	// would only hide which one the exit code refers to.
	wantProvider := strings.TrimSpace(*provider) != ""
	wantGateway := strings.TrimSpace(*gateway) != ""
	switch {
	case wantProvider && wantGateway:
		fmt.Fprintln(out, "pcverify: -provider and -gateway are separate modes; pass exactly one")
		return 2
	case !wantProvider && !wantGateway:
		fmt.Fprintln(out, "pcverify: one of -provider (provider trust chain) or -gateway (gateway attestation) is required")
		fs.Usage()
		return 2
	}

	// Both would otherwise be ignored in gateway mode, and -expect-kms-root is a check
	// someone asked for.
	if wantGateway && (flagSet(fs, "expect-kms-root") || *preAck) {
		fmt.Fprintln(out, "pcverify: -expect-kms-root and -pre-ack are for -provider; -gateway does not take them")
		return 2
	}

	if wantGateway {
		gcfg := gatewayConfig{
			pccsURL:            *pccsURL,
			timeout:            *timeout,
			allowUntrustedCert: *allowUntrustedCert,
			appComposePath:     *appCompose,
			baseDomain:         *baseDomain,
			appID:              *appID,
			cloudAPIBase:       *cloudAPIBase,
			noCloudAPI:         *noCloudAPI,
			noEndpointCompose:  *noEndpointCompose,
			noDNSDiscovery:     *noDNSDiscovery,
			noRevocation:       *noRevocation,
			osImagesPath:       *osImages,
			expectComposePath:  *expectComposeFile,
			releases:           *releases,
			releaseRepo:        *releaseRepo,
			releaseAsset:       *releaseAsset,
			// Whether a flag was PASSED, not just what it holds: -releases has a nonzero
			// default, so "the operator asked for this" and "this is what the default does"
			// have to be told apart — it decides both which expectation wins and whether a
			// failed release lookup is fatal.
			releasesSet:      flagSet(fs, "releases"),
			expectComposeSet: flagSet(fs, "expect-compose-file"),
			strict:           *strict,
		}
		// The release lookup happens during construction, so it shares the run's deadline.
		ctx, cancel := context.WithTimeout(ctx, *timeout)
		defer cancel()
		ec, expect, err := newEvidenceChecker(ctx, out, gcfg)
		if err != nil {
			fmt.Fprintf(out, "pcverify: %v\n", err)
			// A lookup the caller demanded and did not get is a failed check, not a
			// caller mistake: the run could not make a claim it was told to make. Every
			// other setup failure here really is exit 2.
			var required errLookupRequired
			if errors.As(err, &required) {
				return fail(out)
			}
			return 2
		}
		return reportGateway(ctx, out, ec, *gateway, *allowUntrustedCert, *strict, expect,
			chainCheck{want: strings.TrimSpace(*expectNetwork), read: httpChainReader{timeout: *timeout, allowUntrustedCert: *allowUntrustedCert}})
	}

	reg, err := chain.NewOnChainRegistry(chain.Config{RPCURL: *chainRPCURL, ContractAddress: *servingContract})
	if err != nil {
		fmt.Fprintf(out, "pcverify: %v\n", err)
		return 2
	}

	// -strict demands every check; -no-quote switches off hops 2–4. Same contradiction
	// as -strict with -releases 0, and rejected the same way rather than by silently
	// honouring one of the two.
	if *strict && *noQuote {
		fmt.Fprintln(out, "pcverify: -strict requires the quote hops; drop -no-quote")
		return 2
	}
	// The KMS is read from the quote's event log, and without the quote -pre-ack would
	// waive the one check left.
	if *noQuote && (flagSet(fs, "expect-kms-root") || *preAck) {
		fmt.Fprintln(out, "pcverify: -expect-kms-root and -pre-ack require the quote hops; drop -no-quote")
		return 2
	}
	// Set but empty is an unset shell variable, not a wish to skip the check.
	var kmsRoot *evidence.KMSRoot
	if flagSet(fs, "expect-kms-root") {
		root, err := evidence.ParseKMSRoot(*expectKMSRoot)
		if err != nil {
			fmt.Fprintf(out, "pcverify: -expect-kms-root: %v\n", err)
			return 2
		}
		kmsRoot = &root
	}

	// Resolved here rather than inside report so a registry nobody has is a caller error
	// (exit 2) before any claim is made about the provider.
	regEnv, err := registryEnv(*registryFlag)
	if err != nil {
		fmt.Fprintf(out, "pcverify: %v\n", err)
		return 2
	}
	var records providerRecords
	osDecides := false
	if regEnv != "" {
		p, err := registry.NewProviders(regEnv, *registryRPC)
		if err != nil {
			fmt.Fprintf(out, "pcverify: -registry %s: %v\n", regEnv, err)
			return 2
		}
		records = p
		// Where the environment has a registry, it decides hop 3, as the gateway's does.
		osDecides = p.Deployed()
	}
	// Broker builds are judged by their signed release provenance, fetched from the image
	// registry and checked against an embedded policy (client/provenance/policy.json) and
	// Sigstore's trust root, fetched over TUF with an embedded snapshot as the fallback.
	// The policy is embedded only — no flag substitutes it — for the reason
	// no flag substitutes the OS-image allowlist: a diagnostic that could be pointed at a
	// friendlier policy would answer a different question from the one it is asked.
	brokerReleases, err := provenance.New(release.NewHTTPClient(*timeout), *timeout)
	if err != nil {
		fmt.Fprintf(out, "pcverify: %v\n", err)
		return 2
	}

	var qc quoteChecker
	if !*noQuote {
		// Usage-class exit (2), not a check failure (1): a malformed embedded allowlist
		// is a defect in this build, and no statement has been made about the provider.
		checker, err := newDCAPChecker(*pccsURL)
		if err != nil {
			fmt.Fprintf(out, "pcverify: %v\n", err)
			return 2
		}
		qc = checker
	}

	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	return report(ctx, out, reg, qc, *provider, *servingContract, *endpoint, *expectSigner,
		providerOpts{strict: *strict, blocks: *blocks, records: records, registry: regEnv, osDecides: osDecides,
			releases: brokerReleases, kmsRoot: kmsRoot, preAck: *preAck})
}

// providerOpts are provider mode's knobs. Grouped rather than added as more trailing
// booleans: report already takes eight parameters, and a caller passing `..., false,
// true)` says nothing about which knob is which.
type providerOpts struct {
	// strict turns every "did not run" into a failure (see verdict).
	strict bool
	// blocks prints each service's canonical block text, not just its fingerprint. It is
	// off by default because the text is long and only one reader needs it: whoever is
	// comparing a provider's services with another's.
	blocks bool
	// records is the registry the provider's compose hash is looked up in, and registry
	// names its environment for the report. Nil looks nothing up: the run says so, and
	// is incomplete.
	records  providerRecords
	registry string
	// osDecides gives hop 3 to the registry's PROVIDER_OS_IMAGE records, in place of the
	// built-in allowlist: set where the -registry environment has a registry deployed,
	// which is where the gateway gives it hop 3 too.
	osDecides bool
	// releases judges broker builds, for the runtime check and the controller exception.
	// Nil judges nothing: those builds are reported as unchecked.
	releases evidence.ReleaseVerifier
	// kmsRoot is the KMS the CVM's keys must come from. Nil judges none: the root key is
	// printed for a reader to compare.
	kmsRoot *evidence.KMSRoot
	// preAck leaves a missing on-chain acknowledgement out of the verdict, and nothing
	// else.
	preAck bool
}

// report runs the checks and prints a per-hop result, returning the process exit code
// on the same contract as gateway mode: 0 every check ran and passed, 1 a check
// failed, 3 nothing failed but a check did not run (see verdict). It takes interfaces
// so tests drive it without a live chain or provider.
//
// Provider mode reaches "did not run" through five doors, and the verdict line names
// every one that applies rather than the first: an allowlist with no entry means the
// boot-chain comparison cannot happen, a provider that publishes no app-compose means
// what runs inside it was not read, a compose the registry has no record for means
// nobody admitted what it booted, -no-quote skips hops 2–4 outright, and an SPML or
// standard provider has a GPU no quote covers. Any of them leaves the run incomplete
// however well every other hop went, which is the distinction a CI gate needs — it would
// otherwise read an unconsulted check as a pass.
//
// The third is deliberately a skip and not a failure: a compose nobody admitted is
// unverified, not refuted. A record that exists and is not in force — revoked, marked
// compromised, retired, still in its timelock — is the failure.
func report(ctx context.Context, out io.Writer, sr serviceReader, qc quoteChecker, provider, contract, endpointOverride, expectSigner string, opts providerOpts) int {
	fmt.Fprintf(out, "provider           %s\n", provider)
	fmt.Fprintf(out, "contract           %s\n", contract)

	// What this run did not cover, for the verdict. -no-quote is a deliberate skip of
	// hops 2–4, which is still a skip: the run says nothing about the enclave.
	//
	// A slice rather than a string because more than one thing can go unchecked in a
	// single run — an unconfigured allowlist AND a provider that publishes no manifest —
	// and reporting only the first would have the verdict line understate the gap it
	// exists to disclose.
	var skipped []string
	if qc == nil {
		skipped = append(skipped, "the quote hops (2-4) did not run (-no-quote), so nothing here is about the enclave")
	}

	info, err := sr.ServiceInfo(ctx, provider)
	if err != nil {
		fmt.Fprintf(out, "%s on-chain lookup    %v\n", mark(false), err)
		return fail(out)
	}
	fmt.Fprintf(out, "  teeSignerAddress %s\n", info.Signer)
	waived := opts.preAck && !info.Acknowledged
	if waived {
		fmt.Fprintf(out, "- acknowledged     false (-pre-ack: not counted)\n")
	} else {
		fmt.Fprintf(out, "%s acknowledged     %v\n", mark(info.Acknowledged), info.Acknowledged)
	}
	ok := info.Acknowledged || waived
	if chain.GPUOutsideTEE(info.Verifiability) {
		// Every hop below can hold: they are about the broker, which is an enclave.
		fmt.Fprintf(out, "- GPU in a TEE     no (on-chain verifiability %s)\n", info.Verifiability)
		skipped = append(skipped, "the GPU is outside the TEE (on-chain verifiability "+info.Verifiability+
			"), so this covers the broker and not where a prompt is computed on; the gateway seals nothing to it")
	}

	if strings.TrimSpace(expectSigner) != "" {
		match := strings.EqualFold(strings.TrimSpace(info.Signer), strings.TrimSpace(expectSigner))
		fmt.Fprintf(out, "%s matches expected %s\n", mark(match), expectSigner)
		ok = ok && match
	}

	if qc != nil {
		endpoint, src := endpointOverride, "from -endpoint"
		if strings.TrimSpace(endpoint) == "" {
			endpoint, src = info.URL, "from chain (Service.url)"
		}
		if strings.TrimSpace(endpoint) == "" {
			fmt.Fprintf(out, "%s quote            no endpoint (not on chain; pass -endpoint or -no-quote)\n", mark(false))
			return fail(out)
		}
		fmt.Fprintf(out, "endpoint           %s (%s)\n", endpoint, src)

		pq, err := qc.FetchAndVerify(ctx, endpoint)
		if err != nil {
			fmt.Fprintf(out, "%s quote            %v\n", mark(false), err)
			return fail(out)
		}
		v := pq.Verified
		fmt.Fprintf(out, "%s quote            genuine TDX (DCAP verified)\n", mark(true))
		// The boot chain, in the shape an allowlist entry wants — MRTD + RTMR1 + RTMR2,
		// the registers attest.BootChain pins. Printing MRTD alone was enough to see
		// that a check did not happen and not enough to do anything about it: nobody
		// could derive an entry from this tool's output, which is the only way the
		// values get recorded in the first place. Gateway mode has printed all three
		// for that reason (reportBootChain), and this is the same need on the hop that
		// still has no allowlist.
		switch {
		case opts.osDecides:
			failed, skip := reportOSDecision(ctx, out, v, opts)
			if failed {
				ok = false
			}
			if skip != "" {
				skipped = append(skipped, skip)
			}
		case v.MeasurementTrusted:
			// A clean match needs only to say so; the registers are the reader's next
			// action only when there is one. The entry's NAME is the exception worth
			// printing: "which audited image is this provider on" is the next question
			// after "is it on one", and the verifier already knows — it reports the entry
			// it matched, so naming it here cannot disagree with the decision above.
			// Unnamed is possible in principle (a policy with no labels) and reads as the
			// bare line this printed before.
			if v.MeasurementImage != "" {
				fmt.Fprintf(out, "%s boot chain       in the audited allowlist (%s)\n", mark(true), v.MeasurementImage)
			} else {
				fmt.Fprintf(out, "%s boot chain       in the audited allowlist\n", mark(true))
			}
		case !qc.BaselineConfigured():
			fmt.Fprintf(out, "- boot chain       not compared (no allowlist configured)\n")
			reportBootChain(out, attest.BootChainOf(v.Measurement))
			reportShapeRegister(out, v.Measurement)
			// The code root did not run. Reported, so the verdict cannot be 0 — this is
			// exactly the "- read as ✓" mistake the exit codes exist to prevent, and here
			// it fires on every run rather than on a bad day.
			skipped = append(skipped, "the boot chain was not compared (hop 3: no audited allowlist configured)")
		default:
			fmt.Fprintf(out, "%s boot chain       matches no audited image\n", mark(false))
			reportBootChain(out, attest.BootChainOf(v.Measurement))
			reportShapeRegister(out, v.Measurement)
			ok = false
		}
		if !opts.osDecides && reportOSRecord(ctx, out, v.Measurement, opts) {
			ok = false
		}
		fmt.Fprintf(out, "  report_data enc  %x\n", v.EncPub)
		fmt.Fprintf(out, "  report_data sgnr %s\n", v.SignerAddr)

		// hop 5: the signer bound in the (genuine) quote must equal the on-chain one.
		match := strings.EqualFold(strings.TrimSpace(v.SignerAddr), strings.TrimSpace(info.Signer))
		fmt.Fprintf(out, "%s quote signer == on-chain signer\n", mark(match))
		ok = ok && match

		// What runs INSIDE the audited image. Hop 3 pins the OS; two providers on one
		// allowlisted image can still run entirely different containers, because
		// mr_config_id commits to the manifest the OPERATOR chose. This is the only place
		// in the tool that reads it.
		man := reportManifest(ctx, out, pq, opts, provider)
		if man.failed {
			ok = false
		}
		skipped = append(skipped, man.skipped...)

		// What runs NOW. The manifest is what the CVM booted; the controller can swap
		// the broker's image and config afterwards, recording each change in RTMR3.
		failed, skip := reportRuntime(out, pq, opts, man)
		if failed {
			ok = false
		}
		skipped = append(skipped, skip...)
	}

	if waived {
		if ok && len(skipped) == 0 {
			// Never a bare PASS: the gateway refuses this provider until it is acknowledged.
			fmt.Fprintln(out, "\nPASS (PRE-ACK) — every other check ran and passed, but the signer is not acknowledged on chain.\n"+
				"  Once it is, run again without -pre-ack.")
			return 0
		}
		// Named beside the other gaps, but not under -strict, which it does not fail.
		if !opts.strict {
			skipped = append(skipped, "the missing acknowledgement was not counted (-pre-ack)")
		}
	}
	return verdict(out, !ok, strings.Join(skipped, "; "), opts.strict)
}

// reportManifest prints the provider's app-compose, hash-gated, and the structural
// review of it. It returns whether a check FAILED and, separately, what went unchecked.
//
// The split between those two return values is the whole design of this section:
//
//   - The gate is a real check with a real verdict. sha256 over the reply's app-compose
//     must equal the compose_hash the verified quote binds. A mismatch means the
//     provider served a manifest that is not the one its own enclave booted, which is a
//     finding about the provider and fails the run.
//   - Absence is a SKIP, not a pass. A provider whose reply carries no app_compose
//     (public_tcbinfo off, an older broker) or whose mr_config_id does not expose a
//     compose_hash has not been checked here, and a gate reading exit 0 must not be
//     told otherwise.
//   - The review itself gates NOTHING. Its rules are heuristics about a manifest we did
//     not write, and a heuristic wired to an exit code refuses a provider for being
//     unusual. It is printed for the human who reviews the compose before the registry
//     admits it; the registry record is what adjudicates. See
//     evidence/compose/composereview.go's header.
//   - The registry lookup (reportRecord) needs only the compose hash, so it runs whether
//     or not the provider serves its app-compose text.
func reportManifest(ctx context.Context, out io.Writer, pq providerQuote, opts providerOpts, provider string) manifestResult {
	dumpBlocks := opts.blocks
	switch {
	case !pq.HaveComposeHash:
		fmt.Fprintf(out, "- app-compose      not read (%s)\n", reason(pq.ComposeHashErr,
			"the quote's mr_config_id exposes no compose_hash"))
		res := manifestResult{skipped: []string{"the provider's manifest was not read (the quote exposes no compose_hash to gate it against)"}}
		return res.with(reportRecord(ctx, out, pq, opts, provider))
	case len(pq.AppCompose) == 0:
		fmt.Fprintf(out, "  compose_hash     %x\n", pq.ComposeHash)
		fmt.Fprintf(out, "- app-compose      not served (%s)\n", reason(pq.AppComposeErr,
			"the /v1/quote reply carries no app_compose"))
		res := manifestResult{skipped: []string{"the provider's manifest was not read (its /v1/quote reply carries no app_compose)"}}
		return res.with(reportRecord(ctx, out, pq, opts, provider))
	}

	review, err := compose.ReviewCompose(pq.AppCompose, pq.ComposeHash, opts.releases)
	if err != nil {
		// The gate, or bytes that are not JSON. Either way nothing below it may be
		// believed, so nothing below it is printed — the registry lookup included: a
		// provider serving a manifest its enclave did not boot has failed already.
		fmt.Fprintf(out, "%s app-compose      %v\n", mark(false), err)
		return manifestResult{failed: true}
	}
	fmt.Fprintf(out, "%s app-compose      authenticated: sha256 equals the compose_hash the quote binds\n", mark(true))
	fmt.Fprintf(out, "  compose_hash     %x\n", pq.ComposeHash)
	fmt.Fprintf(out, "  app_id           %s\n", providerAppID(pq))
	// "none" is a claim, so it is only printed when the manifest actually made it. An
	// unreadable features field renders as such — see ComposeReview.FeaturesUnreadable.
	features := "none"
	switch {
	case review.FeaturesUnreadable:
		features = "<unreadable>"
	case len(review.Features) > 0:
		features = strings.Join(review.Features, ",")
	}
	fmt.Fprintf(out, "  manifest         name=%q runner=%q features=%s\n", review.Name, review.Runner, features)
	// The manifest's WHOLE key surface, not the subset the reviewer has rules for. The
	// two diverge as dstack adds fields, and printing only the checked half is how a
	// review goes quietly stale — the unrecognised ones also appear as findings, but the
	// list is what lets a reader see the shape of the document at a glance.
	fmt.Fprintf(out, "  fields           %s\n", strings.Join(review.Fields, ", "))

	pinned, firstParty := 0, 0
	for _, s := range review.Services {
		if s.Pinned() {
			pinned++
		}
		if s.Origin == evidence.OriginFirstParty {
			firstParty++
		}
	}
	fmt.Fprintf(out, "  services         %d (%d pinned by digest, %d first-party)\n",
		len(review.Services), pinned, firstParty)
	for i, s := range review.Services {
		ref := s.Ref
		if ref == "" {
			ref = "(no image)"
		}
		fmt.Fprintf(out, "    %-24s %-18s %s\n", s.Name, s.Origin, ref)
		// The block's canonical fingerprint, indented under the service it belongs to.
		// Two values: `block` covers everything the deployment decided, `block-no-image`
		// is the half that does not move when the broker ships a new digest. Printing both
		// is what makes a fleet sweep able to say "eleven providers run the same broker
		// block" without printing eleven blocks — and lets the reviewer of a new compose
		// see which of its services are identical to ones already admitted.
		if i < len(review.Blocks) {
			b := review.Blocks[i]
			if !b.Pinnable() {
				fmt.Fprintf(out, "      block          cannot be pinned: %v\n", b.Err)
				continue
			}
			fmt.Fprintf(out, "      block          %s\n", b.Digest)
			if b.DigestNoImage != b.Digest {
				fmt.Fprintf(out, "      block-no-image %s\n", b.DigestNoImage)
			}
			if dumpBlocks {
				// BOTH forms, because comparing broker services across releases means
				// comparing the image-held-out one. Skipped when the two are identical,
				// matching the fingerprint lines.
				dumpBlock(out, "", b.Canonical)
				if b.DigestNoImage != b.Digest {
					dumpBlock(out, "no-image: ", b.CanonicalNoImage)
				}
			}
		}
	}

	// What the services are wired to: one fingerprint per top-level section, and its text
	// under -blocks.
	for _, t := range review.TopLevel {
		if t.Err != nil {
			fmt.Fprintf(out, "    top-level %-14s cannot be pinned: %v\n", t.Key, t.Err)
			continue
		}
		fmt.Fprintf(out, "    top-level %-14s %s\n", t.Key, t.Digest)
		if dumpBlocks {
			dumpBlock(out, "", t.Canonical)
		}
	}

	// The registry lookup, which is the check that ADJUDICATES — printed before the review
	// so a reader meets the verdict before the advice.
	res := manifestResult{}.with(reportRecord(ctx, out, pq, opts, provider))
	for _, s := range review.Services {
		res.services = append(res.services, s.Name)
	}

	// Never a mark on the review line: a ✓ or ✗ would read as a verdict, and the review
	// deliberately has none. The contrast with the registry line above is the whole point.
	fmt.Fprintf(out, "  compose review   %s — reported, never a gate\n", review.Summary())
	for _, f := range review.Findings {
		where := f.Service
		if where == "" {
			where = "app-compose"
		}
		if f.Key != "" {
			where += "." + f.Key
		}
		fmt.Fprintf(out, "    [%s] %s: %s\n", f.Severity, where, f.Detail)
	}
	return res
}

// manifestResult is what reportManifest established, for the verdict and for the runtime
// section after it.
type manifestResult struct {
	// failed and skipped are the section's verdict: a check that failed, and what went
	// unchecked.
	failed  bool
	skipped []string
	// services are the manifest's service names, once it is authenticated: an upstream
	// whose host is one of them is inside the CVM.
	services []string
	// confined is whether the registry admits the compose — the reviewed manifest is what
	// establishes only the controller holds dstack.sock, which is what makes its RTMR3
	// records worth reading.
	confined bool
}

// with folds the registry lookup's result into the section's.
func (m manifestResult) with(r recordResult) manifestResult {
	m.failed = m.failed || r.failed
	if r.skipped != "" {
		m.skipped = append(m.skipped, r.skipped)
	}
	m.confined = r.admitted
	return m
}

// providerAppID is the app_id the guest logged at boot, which the quote vouches for once
// the log replays, and otherwise compose_hash's leading bytes, said to be a guess: they
// are the app_id only for an app still running the compose it was created with, and the
// app_id is what the KMS derives the app's keys from.
func providerAppID(pq providerQuote) string {
	if pq.Boot.AppID != "" {
		return pq.Boot.AppID + " (from the event log)"
	}
	return attest.AppIDFromComposeHash(pq.ComposeHash) + " (compose_hash prefix, a guess: the event log was not read)"
}

// reportRuntime prints what the controller's RTMR3 records say the CVM runs now, and
// returns whether a check FAILED and what went unchecked (evidence/rtmr3.go).
//
// The running broker build is judged for every provider, recorded or not: the record is
// a statement the quote vouches for, and "not a release" needs no registry record to be
// true. The upstream set and the config are printed, not judged.
func reportRuntime(out io.Writer, pq providerQuote, opts providerOpts, man manifestResult) (failed bool, skipped []string) {
	switch {
	case errors.Is(pq.RuntimeErr, evidence.ErrNoEventLog):
		fmt.Fprintf(out, "- event log        not served, so what the CVM runs since boot was not checked\n")
		if opts.kmsRoot != nil {
			// Asked for and not answerable, so a failure rather than a skip, as an explicit
			// -releases that cannot be satisfied is.
			fmt.Fprintf(out, "%s kms root         not shown to be the expected %s: there is no event log to read it from\n",
				mark(false), opts.kmsRoot)
			failed = true
		}
		return failed, []string{"the RTMR3 event log was not read (the /v1/quote reply carries none)"}
	case pq.RuntimeErr != nil:
		fmt.Fprintf(out, "%s event log        %v\n", mark(false), pq.RuntimeErr)
		return true, nil
	}
	st := pq.Runtime
	fmt.Fprintf(out, "%s event log        replays to the quote's RTMR3 (%d runtime entr%s after system-ready)\n",
		mark(true), st.Runtime, plural(st.Runtime, "y", "ies"))
	kmsOK := reportKeyProvider(out, pq.Boot, opts.kmsRoot)
	if len(st.Ignored) > 0 {
		fmt.Fprintf(out, "  ignored          %s before system-ready (not written by a container, not read)\n",
			strings.Join(st.Ignored, ", "))
	}

	c := evidence.CheckRuntime(st, opts.releases, pq.Verified.SignerAddr, pq.Verified.EncPub)
	switch im := st.Image; {
	case im == nil:
		fmt.Fprintf(out, "  running broker   the image the manifest pins (no zg-image-update; judged by the registry record)\n")
	default:
		fmt.Fprintf(out, "  running broker   %s@%s (zg-image-update, runtime entry %d; %d image record%s since boot)\n",
			im.Repository, im.Digest, im.Index, st.ImageUpdates, plural(st.ImageUpdates, "", "s"))
		if v := c.Release; v != nil && v.Status == evidence.ReleaseAccepted {
			fmt.Fprintf(out, "%s running release  verified release %s (commit %s)\n", mark(true), v.Release.Version,
				v.Release.Commit)
		}
		if c.KeysBound {
			fmt.Fprintf(out, "%s running keys     zg-image-update signer and enc_pub == report_data\n", mark(true))
		}
	}
	for _, f := range c.Failures {
		fmt.Fprintf(out, "%s runtime          %s\n", mark(false), f)
	}
	for _, u := range c.Unverified {
		fmt.Fprintf(out, "- runtime          not checked: %s\n", u)
	}

	if st.ConfigUpdates > 0 {
		fmt.Fprintf(out, "  config           %d update%s, last sha256 %s (reported; no config is reviewed)\n",
			st.ConfigUpdates, plural(st.ConfigUpdates, "", "s"), st.LastConfig)
	}
	switch u := st.Upstreams; {
	case u == nil:
		fmt.Fprintf(out, "  upstreams        not recorded by this controller\n")
	case u.Invalidated:
		// Reported under "runtime" above as a check that did not run.
	default:
		inside := map[string]bool{}
		for _, s := range man.services {
			inside[s] = true
		}
		fmt.Fprintf(out, "  upstreams        %d (reported, not judged)\n", len(u.Members))
		for _, m := range u.Members {
			where := "outside the CVM"
			if h := m.Host(); !strings.Contains(h, ".") && inside[h] {
				where = "inside the CVM (service " + h + ")"
			}
			id := ""
			if m.Identity != "" {
				id = " identity=" + m.Identity
			}
			if m.Provider != "" {
				id += " provider=" + m.Provider
			}
			fmt.Fprintf(out, "    %-24s %s%s — %s\n", m.Name, m.URL, id, where)
		}
	}
	if len(st.Instances) > 0 {
		fmt.Fprintf(out, "  instances        %d broker instance(s) changed by the controller\n", len(st.Instances))
	}
	if !man.confined && st.Image != nil {
		// Anything holding dstack.sock can append a record. Only a reviewed compose — one
		// the registry admits — establishes that just the controller does.
		fmt.Fprintf(out, "  caveat           the records are as trustworthy as the confinement of dstack.sock, "+
			"which only a compose the registry admits establishes\n")
	}
	return len(c.Failures) > 0 || !kmsOK, c.Unverified
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// providerRecords reads the registry's answers for one provider now: its compose, and
// its OS image (registry.Providers).
type providerRecords interface {
	CheckProvider(ctx context.Context, composeHash [32]byte, provider [20]byte) registry.Verdict
	CheckProviderOS(ctx context.Context, digest [32]byte) registry.Verdict
}

// reportOSRecord looks the boot chain the verified quote reports up in the registry, as a
// PROVIDER_OS_IMAGE record, and prints the answer beside the allowlist line above it — the
// lookup the gateway observes (route/provideros.go). The built-in allowlist still decides
// hop 3, so only a record that exists and is not in force — revoked, marked compromised,
// retired, or still in its timelock — changes the run: ✗, it fails. No record, no
// registry, or one that cannot be read is said and leaves the verdict to the allowlist.
func reportOSRecord(ctx context.Context, out io.Writer, m attest.Measurement, opts providerOpts) (failed bool) {
	if opts.records == nil {
		fmt.Fprintf(out, "- registry os      not checked (-registry none)\n")
		return false
	}
	digest := evidence.OSImageDigest(attest.BootChainOf(m))
	id := registry.RecordID(registry.KindProviderOSImage, registry.PlatformDstack, digest, nil)
	v := opts.records.CheckProviderOS(ctx, digest)
	switch {
	case v.Outcome == registry.Approved:
		fmt.Fprintf(out, "%s registry os      approved: its PROVIDER_OS_IMAGE record is in force in %s\n", mark(true),
			opts.registry)
	case v.Outcome == registry.NotCovered:
		fmt.Fprintf(out, "- registry os      not checked: %s has no registry deployed (the allowlist decides)\n", opts.registry)
	case v.Outcome == registry.Rejected && v.Record == nil:
		fmt.Fprintf(out, "- registry os      %s has no PROVIDER_OS_IMAGE record for this image (the allowlist decides)\n",
			opts.registry)
	case v.Outcome == registry.Rejected:
		fmt.Fprintf(out, "%s registry os      its record in %s is not in force: %s\n", mark(false), opts.registry, v.Detail)
		failed = true
	default:
		fmt.Fprintf(out, "- registry os      could not be read: %s (the allowlist decides)\n", v.Detail)
	}
	fmt.Fprintf(out, "  os record id     0x%x\n", id)
	return failed
}

// reportOSDecision is hop 3 where the registry decides (opts.osDecides): the boot chain the
// verified quote reports is looked up as a PROVIDER_OS_IMAGE record, and that answer is the
// verdict — the one the gateway reads in the same environment (route/provideros.go,
// decideOS). An image with no record, or whose record is not in force, FAILS the run; a
// registry that cannot be read is reported as not run (exit 3). The built-in allowlist is
// printed beside it, as a report: it names the image when it lists it, and decides nothing.
func reportOSDecision(ctx context.Context, out io.Writer, v attest.Verified, opts providerOpts) (failed bool, skipped string) {
	bc := attest.BootChainOf(v.Measurement)
	digest := evidence.OSImageDigest(bc)
	id := registry.RecordID(registry.KindProviderOSImage, registry.PlatformDstack, digest, nil)
	rv := opts.records.CheckProviderOS(ctx, digest)
	switch {
	case rv.Outcome == registry.Approved:
		fmt.Fprintf(out, "%s boot chain       approved: its PROVIDER_OS_IMAGE record is in force in %s\n", mark(true),
			opts.registry)
	case rv.Outcome == registry.Rejected && rv.Record == nil:
		fmt.Fprintf(out, "%s boot chain       %s's registry has no PROVIDER_OS_IMAGE record for this image\n", mark(false),
			opts.registry)
		failed = true
	case rv.Outcome == registry.Rejected:
		fmt.Fprintf(out, "%s boot chain       its PROVIDER_OS_IMAGE record in %s is not in force: %s\n", mark(false),
			opts.registry, rv.Detail)
		failed = true
	default:
		// Unknown (the chain could not be read) or NotCovered (the deployment is not final
		// yet): the check did not run, which is neither a pass nor a finding.
		fmt.Fprintf(out, "- boot chain       not decided: the %s registry could not answer: %s\n", opts.registry, rv.Detail)
		skipped = fmt.Sprintf("the boot chain was not judged (hop 3: the %s registry could not answer)", opts.registry)
	}
	fmt.Fprintf(out, "  os record id     0x%x\n", id)
	if v.MeasurementTrusted && v.MeasurementImage != "" {
		fmt.Fprintf(out, "  allowlist        %s (the built-in allowlist lists it; the registry decides)\n", v.MeasurementImage)
	} else if v.MeasurementTrusted {
		fmt.Fprintf(out, "  allowlist        listed (the registry decides)\n")
	} else {
		fmt.Fprintf(out, "  allowlist        not listed (the registry decides)\n")
	}
	if rv.Outcome != registry.Approved {
		// The registers a record for this image would be computed against.
		reportBootChain(out, bc)
		reportShapeRegister(out, v.Measurement)
	}
	return failed, skipped
}

// recordResult is what the registry lookup established.
type recordResult struct {
	failed   bool
	skipped  string
	admitted bool
}

// reportRecord looks the compose hash the verified quote binds up in the registry, as a
// PROVIDER_COMPOSE record for this provider, and prints the answer. It is the same lookup
// the gateway makes (route/providerrecord.go), with the same reading:
//
//   - in force: admitted, ✓.
//   - a record that is not in force — revoked, marked compromised, retired, or still in
//     its timelock: ✗, the run fails.
//   - no record, or no registry deployed: not admitted, which is not a finding — the run
//     is incomplete (exit 3), as it is for every check that did not run.
//   - the registry could not be read: incomplete.
func reportRecord(ctx context.Context, out io.Writer, pq providerQuote, opts providerOpts, provider string) recordResult {
	switch {
	case opts.records == nil:
		fmt.Fprintf(out, "- registry         not checked (-registry none)\n")
		return recordResult{skipped: "the compose was not looked up in the registry (-registry none)"}
	case !pq.HaveComposeHash:
		fmt.Fprintf(out, "- registry         not checked (the quote exposes no compose_hash to look up)\n")
		return recordResult{skipped: "the compose was not looked up in the registry (no compose_hash)"}
	}
	addr, err := parseAddress(provider)
	if err != nil {
		fmt.Fprintf(out, "- registry         not checked (%v)\n", err)
		return recordResult{skipped: "the compose was not looked up in the registry (" + err.Error() + ")"}
	}
	id := registry.RecordID(registry.KindProviderCompose, registry.PlatformDstack, pq.ComposeHash,
		registry.ProviderScope(addr))
	v := opts.records.CheckProvider(ctx, pq.ComposeHash, addr)
	var res recordResult
	switch {
	case v.Outcome == registry.Approved:
		fmt.Fprintf(out, "%s registry         admitted: its PROVIDER_COMPOSE record is in force in %s\n", mark(true),
			opts.registry)
		res.admitted = true
	case v.Outcome == registry.NotCovered:
		fmt.Fprintf(out, "- registry         not checked: %s has no registry deployed\n", opts.registry)
		res.skipped = fmt.Sprintf("the compose was not looked up in the registry (%s has none deployed)", opts.registry)
	case v.Outcome == registry.Rejected && v.Record == nil:
		fmt.Fprintf(out, "- registry         not admitted: %s has no record for this compose and provider\n",
			opts.registry)
		res.skipped = fmt.Sprintf("the compose is not admitted in the %s registry (no record)", opts.registry)
	case v.Outcome == registry.Rejected:
		fmt.Fprintf(out, "%s registry         its record in %s is not in force: %s\n", mark(false), opts.registry, v.Detail)
		res.failed = true
	default:
		fmt.Fprintf(out, "- registry         could not be read: %s\n", v.Detail)
		res.skipped = "the registry could not be read"
	}
	fmt.Fprintf(out, "  record id        0x%x\n", id)
	if v.Deployment != nil {
		fmt.Fprintf(out, "  registry         %s on chain %d, read at block %d\n", v.Deployment.Address, v.ChainID,
			v.Finalized.Number)
	}
	return res
}

// registryEnv resolves -registry: an environment name, a gateway domain pinned to one,
// or "none" ("").
func registryEnv(v string) (string, error) {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "" || v == "none" {
		return "", nil
	}
	if strings.Contains(v, ".") {
		env, ok := certcheck.DomainEnvironment(v)
		if !ok {
			return "", fmt.Errorf("-registry %q: no environment is pinned to that domain (pinned: %s)", v,
				strings.Join(certcheck.PinnedDomains(), ", "))
		}
		return env, nil
	}
	for _, e := range registryEnvironments() {
		if v == e {
			return v, nil
		}
	}
	return "", fmt.Errorf("-registry %q is neither an environment (%s), a pinned domain, nor none", v,
		strings.Join(registryEnvironments(), ", "))
}

func registryEnvironments() []string {
	envs, err := registry.Environments()
	if err != nil {
		return nil
	}
	return envs
}

// parseAddress reads a 0x-prefixed 20-byte address.
func parseAddress(s string) ([20]byte, error) {
	var a [20]byte
	b, err := hex.DecodeString(strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(s), "0x"), "0X"))
	if err != nil || len(b) != len(a) {
		return a, fmt.Errorf("provider address %q is not 20 hex bytes", s)
	}
	copy(a[:], b)
	return a, nil
}

// dumpBlock prints one canonical block, line-prefixed so it cannot be mistaken for the
// report's own structure. label names which form it is, and is empty for the full one.
func dumpBlock(out io.Writer, label, canonical string) {
	for i, line := range strings.Split(strings.TrimRight(canonical, "\n"), "\n") {
		prefix := ""
		if i == 0 {
			prefix = label
		}
		fmt.Fprintf(out, "      | %s%s\n", prefix, line)
	}
}

// reason renders err, falling back to a description when there is none. A "-" line
// whose parenthetical reads "(<nil>)" tells a reader nothing about what to do, and the
// fallback keeps that out of the report even if a future caller forgets to set the
// error alongside the flag.
func reason(err error, fallback string) string {
	if err == nil {
		return fallback
	}
	return err.Error()
}

func fail(out io.Writer) int {
	fmt.Fprintln(out, "\nFAIL")
	return 1
}

func mark(ok bool) string {
	if ok {
		return "✓"
	}
	return "✗"
}

// providerBootChains loads the audited broker OS-image allowlist for -provider mode:
// one entry per image, as attest.BootChain (MRTD + RTMR1 + RTMR2) rather than a full
// Measurement, so an entry pins a version rather than a single CVM.
//
// It reads the SAME embedded client/evidence/brokerimages.json the gateway and the
// sidecar enforce against, deliberately: a diagnostic that answered from its own copy
// of the allowlist could report a provider as acceptable while the sealing path
// refuses it, which is worse than having no diagnostic. Where those values come from
// is that file's header; trust-chain.md hop 3's open question — where the expected
// values are PUBLISHED — is answered by embedding them here beside the gateway's own.
//
// A malformed file is returned as an error for main to report, not swallowed into an
// empty allowlist: an empty one silently turns the boot-chain comparison into "not
// configured", and a diagnostic that hides its own broken input is misleading in the
// direction that matters.
func providerBootChains() (attest.BootChainPolicy, error) {
	images, err := evidence.BuiltinBrokerImages()
	if err != nil {
		return attest.BootChainPolicy{}, err
	}
	return evidence.BootChainPolicyOf(images), nil
}

// dcapChecker is the real quoteChecker: it GETs the provider's /quote and
// DCAP-verifies it (genuine TDX + TCB + report_data binding). Measurement runs in
// warn mode so the tool REPORTS an out-of-allowlist boot chain rather than erroring:
// a read-only diagnostic should print what it saw, and erroring would say nothing
// about the provider beyond "not in the list", which the report states more usefully.
type dcapChecker struct {
	http     *http.Client
	verifier *attest.Verifier
}

// newDCAPChecker builds the provider-mode verifier. pccsURL (when non-empty)
// points collateral fetches at a PCCS mirror instead of Intel PCS — the same knob
// the gateway mode and the sidecar/gateway binaries take, so a run of either mode
// can be aimed at the collateral source the deployment actually uses.
func newDCAPChecker(pccsURL string) (*dcapChecker, error) {
	policy, err := providerBootChains()
	if err != nil {
		return nil, err
	}
	return &dcapChecker{
		http: &http.Client{Timeout: 20 * time.Second},
		verifier: attest.New(
			policy,
			attest.WithQuoteParser(dcap.NewQuoteParser(dcap.Config{PCCSBaseURL: pccsURL})),
			attest.WithMeasurementMode(attest.ModeWarn),
		),
	}, nil
}

// BaselineConfigured delegates to the verifier rather than re-reading the embedded
// file: one source, so the report cannot disagree with what the comparison used.
func (c *dcapChecker) BaselineConfigured() bool {
	return c.verifier.MeasurementBaselineConfigured()
}

// FetchAndVerify runs the whole quote fetch: verify first, then read the two
// application-identity values out of what was verified.
//
// Order is the security argument, not a style choice. The reply's app-compose is read
// only after c.verifier.Verify has succeeded, and it is returned UNGATED for
// reportManifest to hash — so no code path here can act on provider-chosen text. The
// compose hash is taken from a structural re-parse of the same raw quote, admitted
// only when its measurement equals the verified one: that guard is what makes
// mr_config_id "in the signed report" rather than "read from bytes nobody checked".
// route.composeHashOf carries the long form of the argument; this is the same shape,
// which is deliberate — a diagnostic that derived compose_hash differently from the
// sealing path could report a manifest the gateway never authenticated.
func (c *dcapChecker) FetchAndVerify(ctx context.Context, endpoint string) (providerQuote, error) {
	reply, err := c.fetchQuoteReply(ctx, endpoint)
	if err != nil {
		return providerQuote{}, err
	}
	raw, err := attest.DecodeQuoteResponse(reply)
	if err != nil {
		return providerQuote{}, err
	}
	verified, err := c.verifier.Verify(raw)
	if err != nil {
		return providerQuote{}, err
	}
	pq := providerQuote{Verified: verified}

	switch qb, err := attest.ParseTDXQuoteBody(raw); {
	case err != nil:
		pq.ComposeHashErr = fmt.Errorf("cannot structurally re-parse the verified quote: %w", err)
	case qb.Measurement != verified.Measurement:
		// Unreachable with the wired parser, which extracts through this same function —
		// and that is exactly why it is checked rather than assumed. It earns its place
		// against a future decoder that derives the measurement some other way, where "the
		// bytes I read describe the TD you verified" stops being self-evident.
		pq.ComposeHashErr = errors.New("the structural re-parse disagrees with the verified measurement")
	default:
		hash, err := evidence.ComposeHashOf(qb.MRConfigID, reply, verified.Measurement.RTMR3)
		if err != nil {
			pq.ComposeHashErr = err
		} else {
			pq.ComposeHash, pq.HaveComposeHash = hash, true
		}
	}

	if ac, err := attest.AppComposeFromQuoteResponse(reply); err != nil {
		pq.AppComposeErr = err
	} else {
		pq.AppCompose = ac
	}
	// The same reply, so the log cannot belong to another quote; and the RTMR3 it must
	// replay to is the verified one, never a value read out of the reply.
	pq.Runtime, pq.RuntimeErr = evidence.ReadRuntimeState(reply, verified.Measurement.RTMR3)
	if pq.RuntimeErr == nil {
		pq.Boot, _ = evidence.BootFactsOf(reply, verified.Measurement.RTMR3) // the log just replayed
	}
	return pq, nil
}

// fetchQuoteReply GETs the provider's /quote and returns the raw JSON reply. The reply
// rather than just the decoded quote: the app-compose rides in the same body, and
// fetching twice would let a provider serve a manifest belonging to a different quote.
func (c *dcapChecker) fetchQuoteReply(ctx context.Context, endpoint string) ([]byte, error) {
	quoteURL, err := quoteURLFromEndpoint(endpoint)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, quoteURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch quote: %w", err)
	}
	defer resp.Body.Close()
	// One byte past the cap, so hitting it is DETECTED rather than delivered as a
	// truncated document: silent truncation would surface downstream as invalid JSON and
	// be reported as a bad quote.
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxQuoteBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read quote: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("quote endpoint returned %d", resp.StatusCode)
	}
	if len(body) > maxQuoteBodyBytes {
		return nil, fmt.Errorf("quote reply from %s is larger than %d bytes", quoteURL, maxQuoteBodyBytes)
	}
	return body, nil
}

// quoteURLFromEndpoint turns a provider endpoint into its DCAP quote URL.
func quoteURLFromEndpoint(endpoint string) (string, error) {
	base, err := v1BaseFromEndpoint(endpoint)
	if err != nil {
		return "", err
	}
	return base + "/quote?legacy=false", nil
}

// v1BaseFromEndpoint normalizes a provider endpoint to its /v1 base, mirroring
// client/route.
func v1BaseFromEndpoint(endpoint string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil {
		return "", fmt.Errorf("%q is not a valid URL: %w", endpoint, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("%q is not an http(s) URL", endpoint)
	}
	if u.Host == "" {
		return "", fmt.Errorf("%q has no host", endpoint)
	}
	base := strings.TrimSuffix(u.Path, "/")
	switch {
	case strings.HasSuffix(base, "/chat/completions"):
		base = strings.TrimSuffix(base, "/chat/completions")
	case strings.HasSuffix(base, "/v1"):
		// already the /v1 base
	default:
		base += "/v1"
	}
	return u.Scheme + "://" + u.Host + base, nil
}

// Package proxycli holds the startup wiring shared by the two client-core
// binaries — the local sidecar (cmd/sidecar) and the cloud-TEE gateway
// (cmd/gateway). Both are the SAME client core wrapped as an OpenAI-compatible
// proxy; they differ only in how they listen (local vs enclave), whether they
// surface upstream error detail, and which operational routes they mount. The
// route-and-seal plumbing between those differences is identical, so it lives
// here once instead of being copied into each main.
//
// Each binary registers the shared flags with its own env prefix and default
// listen address, parses, then calls Build to get a wired *core.Client. Every
// parameter can be set two ways: an explicit command-line flag or a
// <PREFIX>_* environment variable used only as the flag's default, so
// precedence is: explicit flag > environment variable > built-in default. Env
// config is the primary path for the TEE/dstack deployment, where the compose
// file's `environment:` block is measured into the CVM attestation; flags stay
// convenient for local runs and one-off overrides.
package proxycli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/certcheck"
	"github.com/0gfoundation/0g-pc-e2ee/client/chain"
	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/dcap"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/evidence"
	"github.com/0gfoundation/0g-pc-e2ee/client/metrics"
	"github.com/0gfoundation/0g-pc-e2ee/client/provenance"
	"github.com/0gfoundation/0g-pc-e2ee/client/registry"
	"github.com/0gfoundation/0g-pc-e2ee/client/release"
	"github.com/0gfoundation/0g-pc-e2ee/client/route"
	"github.com/0gfoundation/0g-pc-e2ee/client/sig"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/attest"
)

// ShutdownTimeout bounds how long Serve waits for in-flight requests to drain
// after a shutdown signal before it forces the listener closed. It is sized to a
// typical orchestrator stop grace (Docker defaults to 10s, Kubernetes to 30s; the
// dstack/Phala deployment sends SIGTERM on stop), so ordinary buffered
// completions finish cleanly while a long-lived SSE stream — which can otherwise
// run up to the router's whole-stream cap (~59 min) — is cut rather than stalling the
// redeploy. A cut stream is unavoidable on any bounded-grace shutdown; the
// alternative (waiting out the stream) would make every deploy hang for minutes.
const ShutdownTimeout = 30 * time.Second

// IdleTimeout bounds how long a keep-alive connection may sit between requests.
// Leaving it unset means there is NO bound, which is easy to misread: net/http
// falls back to ReadTimeout when IdleTimeout is zero (Server.idleTimeout), and
// with both zero the serve loop CLEARS the read deadline before waiting for the
// next request — ReadHeaderTimeout does not start until that request's first byte
// arrives (see the comment above the bufr.Peek in net/http.(*conn).serve). So the
// 10s header timeout on these servers never fires on an idle connection: each one
// holds a goroutine and its read/write buffers until the peer disconnects, which
// in a fixed-memory CVM nothing else here caps.
//
// It is also the only one of the three server timeouts usable on these binaries.
// WriteTimeout is an absolute deadline from the start of the request, so it would
// truncate SSE streams — the primary response shape. ReadTimeout is the same for
// the read side, capping request bodies, and doubles as the idle timeout anyway.
// IdleTimeout applies only BETWEEN requests, so it can cut neither a stream nor an
// upload.
//
// Sized deliberately LONG, and not to be shrunk casually. The gateway sits behind
// dstack-ingress's HAProxy, whose backend keep-alive lives in a third-party image
// we do not configure. A backend that closes idle connections sooner than the
// proxy in front of it hits the classic reuse race — the proxy dispatches onto a
// connection already closing — and POST /v1/chat/completions is not idempotent, so
// HAProxy will not retry it. The symptom would be sporadic 502s at LOW traffic,
// when connections finally get a chance to idle. 120s sits well above a usual
// proxy keep-alive (1-60s) while still bounding accumulation.
const IdleTimeout = 120 * time.Second

// Serve runs srv until an interrupt or termination signal (SIGINT / SIGTERM)
// arrives, then shuts it down gracefully: it stops accepting new connections and
// waits up to ShutdownTimeout for in-flight requests to finish before forcing the
// listener closed. Both proxy binaries call it so their lifecycle — signal
// handling, drain window, and the ErrServerClosed vs real-error distinction —
// stays identical instead of being re-implemented in each main.
//
// It returns nil once a signal-triggered shutdown completes (whether the drain
// finished or timed out and was forced), and a non-nil error only when
// ListenAndServe fails for a reason other than the expected http.ErrServerClosed
// (e.g. the listen address is already bound). The caller logs it and sets the
// process exit code.
func Serve(srv *http.Server, logger *slog.Logger) error {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)
	return serve(srv, logger, sigCh)
}

// ServeListener is Serve on a listener the caller built — the gateway wraps its
// listener to read the PROXY protocol header dstack-ingress sends (see
// cmd/internal/proxyproto). srv.Addr is ignored; lifecycle is identical to Serve.
func ServeListener(srv *http.Server, ln net.Listener, logger *slog.Logger) error {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)
	return serveWith(srv, func() error { return srv.Serve(ln) }, logger, sigCh)
}

// serve is the signal-source-independent core of Serve. It takes the trigger
// channel as a parameter so a test can drive the drain path deterministically
// without sending a real process signal (which would race every other test in
// the binary). Production always feeds it an os/signal-backed channel via Serve.
func serve(srv *http.Server, logger *slog.Logger, sigCh <-chan os.Signal) error {
	return serveWith(srv, srv.ListenAndServe, logger, sigCh)
}

// serveWith is serve with the accept loop supplied: srv.ListenAndServe, or
// srv.Serve on a caller-built listener.
func serveWith(srv *http.Server, run func() error, logger *slog.Logger, sigCh <-chan os.Signal) error {
	// ListenAndServe blocks until Shutdown/Close, so run it in a goroutine and
	// report its outcome here. A clean shutdown surfaces as ErrServerClosed, which
	// is normal (not an error); anything else is a genuine listen/serve failure
	// that the select below returns to the caller synchronously.
	errCh := make(chan error, 1)
	go func() {
		err := run()
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		errCh <- err
	}()

	select {
	case err := <-errCh:
		// The server exited before any signal — a bind/listen failure. Return it;
		// there is nothing to drain.
		return err
	case sig := <-sigCh:
		logger.Info("shutdown signal received, draining in-flight requests",
			"signal", sig.String(), "grace", ShutdownTimeout)
	}

	ctx, cancel := context.WithTimeout(context.Background(), ShutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		// The grace window elapsed with requests still in flight (typically a
		// long-lived SSE stream). Force the listener and idle connections closed so
		// the process can exit promptly; the stream is cut, which is inherent to a
		// bounded-grace shutdown.
		logger.Warn("graceful shutdown timed out, forcing close", "err", err)
		_ = srv.Close()
	} else {
		logger.Info("graceful shutdown complete")
	}
	// Wait for ListenAndServe to return (it now yields ErrServerClosed → nil) so we
	// don't race the goroutine as the process exits.
	return <-errCh
}

// onchainCacheTTL bounds how long an on-chain teeSignerAddress lookup is reused.
// A provider's acknowledged signer changes only on re-registration, so a few
// minutes trades a stale-signer window for far fewer chain RPCs per request.
const onchainCacheTTL = 5 * time.Minute

// onchainCacheGrace is how long past onchainCacheTTL an entry stays usable when
// the chain RPC is failing (chain.Cached's grace window). It is generous on
// purpose: the value it protects is near-static, while the outage it prevents is
// total — the resolver grounds every candidate on the request path, so without a
// grace window an unreachable RPC fails every request. A cached reading can only
// ever CONFIRM a signer, never condemn one, so lengthening this does not widen
// what a cached entry is allowed to decide.
const onchainCacheGrace = 30 * time.Minute

// NewLogger builds the process logger both proxy binaries share: human-readable
// text records to stdout, at Info and above. Centralizing it here keeps the
// sidecar and gateway on one format, level, and sink so their logs don't drift.
// It is handed to Build (so the core's redaction-safe open-failure diagnostics
// use it too) and to each binary's access-log middleware, so every line a proxy
// emits — startup, per-request, and AEAD-failure — shares the same shape.
func NewLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
}

// Flags holds the startup parameters common to both proxy binaries, populated
// by flag.Parse after RegisterFlags. Callers read Listen to bind their server
// and pass the rest to Build.
type Flags struct {
	Listen          *string
	RouterURL       *string
	providerURL     *string
	attestOn        *bool
	attestEnforce   *bool
	onchainOn       *bool
	onchainEnforce  *bool
	verifyResponses *bool
	network         *string
	chainRPCURL     *string
	servingContract *string
	warmOn          *bool
	pccsURL         *string
	runtimeReleases *bool
	providerEnforce *bool
	teeDiscovery    *bool
	toolLines       *bool
	providerReg     *string
	providerRegRPC  *string
	respBind        *bool
	contentProof    *bool
}

// defaultWarmInterval is the refresh-ahead period of the background quote-cache
// warmer (-warm). Not a flag: nothing ever set it to anything else. It sits
// under the route package's quote-cache TTL (5m) so a cached entry is
// re-verified before it expires and requests keep hitting a warm cache (see
// route.RunWarmer).
const defaultWarmInterval = 4 * time.Minute

// defaultCollateralTTL is how long DCAP collateral (TCB Info / QE Identity /
// CRLs) is memoized by URL when -attest is on, so the verify path does not
// re-fetch the same collateral for every provider and every warmer sweep. It is
// deliberately bounded: a cached CRL delays observing a fresh revocation until it
// expires, so this is the accepted revocation-lag window — long enough to dedup
// across a warmer cycle and the ~dozens of providers, far under collateral's
// nextUpdate. Not a flag: nothing ever set it to anything else.
const defaultCollateralTTL = time.Hour

// RegisterFlags declares the shared startup flags on fs and returns a Flags
// whose pointers are filled by fs.Parse. envPrefix (e.g. "ZG_GATEWAY",
// "ZG_SIDECAR") selects the environment variables consulted for each flag's
// default: <envPrefix>_LISTEN, _ROUTER_URL, _PROVIDER_URL,
// _ATTEST, _ATTEST_ENFORCE, _ONCHAIN, _ONCHAIN_ENFORCE, _NETWORK,
// _CHAIN_RPC_URL, _SERVING_CONTRACT, _WARM, _PCCS_URL, _RUNTIME_RELEASES,
// _PROVIDER_ENFORCE, _TEETLS, _TEETOOL, _RESP_BIND, _CONTENT_PROOF.
// defaultListen is the built-in listen address used when neither the flag nor
// <envPrefix>_LISTEN is set.
//
// defaultRouterURL is the same for -router-url, and it is a parameter for the
// same reason defaultListen is: the two binaries need different values and
// neither can be derived from envPrefix. The sidecar wants the public entry
// (route.DefaultRouterURL); the gateway IS the public entry, so it wants the
// router's own name (route.DefaultRouterCloudURL) and would otherwise
// proxy to itself. Both constants document the split.
func RegisterFlags(fs *flag.FlagSet, envPrefix, defaultListen, defaultRouterURL string) *Flags {
	env := func(name string) string { return envPrefix + "_" + name }
	return &Flags{
		Listen:    fs.String("listen", envOr(env("LISTEN"), defaultListen), fmt.Sprintf("address to listen on (env %s)", env("LISTEN"))),
		RouterURL: fs.String("router-url", envOr(env("ROUTER_URL"), defaultRouterURL), fmt.Sprintf("0G router base URL/domain (the route-preview path is appended) (env %s)", env("ROUTER_URL"))),
		providerURL: fs.String("provider-url", envOr(env("PROVIDER_URL"), ""),
			fmt.Sprintf("direct-broker mode: seal each request straight to this provider endpoint, skipping the router's route-preview (for an environment with a broker but no centralized router, e.g. dev); the provider's enc key + signer are fetched from its broker's /v1/e2ee/pubkey. Empty keeps the default router mode (env %s)", env("PROVIDER_URL"))),
		attestOn: fs.Bool("attest", envBool(env("ATTEST"), false),
			fmt.Sprintf("DCAP-verify each provider's TDX quote and seal only to the verified enc key (instead of trusting the router-supplied pubkey endpoint) (env %s)", env("ATTEST"))),
		attestEnforce: fs.Bool("attest-enforce", envBool(env("ATTEST_ENFORCE"), false),
			fmt.Sprintf("with -attest, reject a provider whose OS image is not approved instead of only warning. What approves it is the 0G Private Computer registry where -provider-registry names an environment with one deployed (its PROVIDER_OS_IMAGE records), and otherwise the allowlist built into this binary (client/evidence/brokerimages.json); the startup log says which, and names the allowlist's entries. Turn this on only once every provider being routed to is on an approved image (env %s)", env("ATTEST_ENFORCE"))),
		onchainOn: fs.Bool("onchain", envBool(env("ONCHAIN"), false),
			fmt.Sprintf("cross-check each provider's quote-bound TEE signer against its acknowledged on-chain teeSignerAddress in the InferenceServing registry (SPEC §4.4 step 3); requires -attest (env %s)", env("ONCHAIN"))),
		onchainEnforce: fs.Bool("onchain-enforce", envBool(env("ONCHAIN_ENFORCE"), false),
			fmt.Sprintf("with -onchain, skip a provider whose on-chain signer is missing/unacknowledged/mismatched instead of only warning (env %s)", env("ONCHAIN_ENFORCE"))),
		verifyResponses: fs.Bool("verify-responses", envBool(env("VERIFY_RESPONSES"), false),
			fmt.Sprintf("verify each response's §8 TEE signature (trust-chain hop 11), fetched directly from the provider's broker endpoint, fail-closed against the quote-bound signer; requires -attest, and -onchain additionally grounds that signer on-chain (env %s)", env("VERIFY_RESPONSES"))),
		network: fs.String("network", envOr(env("NETWORK"), ""),
			fmt.Sprintf("0G network whose InferenceServing registry grounds providers (%s), naming the JSON-RPC endpoint and the contract together as a fixed pair; excludes -chain-rpc-url and -serving-contract. Empty means mainnet unless those two say otherwise (env %s)", strings.Join(chain.NetworkNames(), ", "), env("NETWORK"))),
		chainRPCURL: fs.String("chain-rpc-url", envOr(env("CHAIN_RPC_URL"), ""),
			fmt.Sprintf("0G chain JSON-RPC endpoint for on-chain signer lookups; must be a source trusted independently of the router. Empty means 0G mainnet's (%s) (env %s)", chain.DefaultChainRPCURL, env("CHAIN_RPC_URL"))),
		servingContract: fs.String("serving-contract", envOr(env("SERVING_CONTRACT"), ""),
			fmt.Sprintf("InferenceServing contract address for on-chain signer lookups and the recorded deployments' key. Empty means 0G mainnet's (%s) (env %s)", chain.DefaultInferenceServingAddress, env("SERVING_CONTRACT"))),
		warmOn: fs.Bool("warm", envBool(env("WARM"), false),
			fmt.Sprintf("run a background warmer that pre-verifies every provider's quote and refreshes it ahead of expiry, so requests hit a warm cache instead of paying the DCAP verify inline; requires -attest and -onchain (env %s)", env("WARM"))),
		pccsURL: fs.String("pccs-url", envOr(env("PCCS_URL"), ""),
			fmt.Sprintf("with -attest, fetch Intel PCS collateral (TCB Info, QE Identity, PCK CRL) from this PCCS base (e.g. https://pccs.phala.network) instead of api.trustedservices.intel.com; the root-CA CRL still comes from Intel (env %s)", env("PCCS_URL"))),
		runtimeReleases: fs.Bool("runtime-releases", envBool(env("RUNTIME_RELEASES"), true),
			fmt.Sprintf("with -attest, judge the broker build each provider's CVM runs now (its RTMR3 runtime records) against the broker's signed release provenance (client/provenance/policy.json), fetching it from ghcr.io and Sigstore's trust root from tuf-repo-cdn.sigstore.dev in the background; observed and logged, and a gate only under -provider-enforce. false for a host with no egress to those (env %s)", env("RUNTIME_RELEASES"))),
		providerEnforce: fs.Bool("provider-enforce", envBool(env("PROVIDER_ENFORCE"), false),
			fmt.Sprintf("seal only to a provider whose compose has a record in force in the -provider-registry registry and whose broker build running now is an accepted release; skip any other, including one with no record and one whose checks could not run. Requires -attest, -onchain-enforce (which binds the router-supplied address the record is keyed by), -runtime-releases and -provider-registry; not in direct-broker mode. In the gateway it covers requests that are not sealed too: the router is told not to send them to a TEE provider that does not pass, which also requires -warm. Turn it on only once every TEE provider has a record and is on a release, those of unsealed models included (env %s)", env("PROVIDER_ENFORCE"))),
		teeDiscovery: fs.Bool("teetls", envBool(env("TEETLS"), false), "discover TeeTLS through the public provider catalog (requires provider enforcement and response verification)"),
		toolLines: fs.Bool("teetool", envBool(env("TEETOOL"), false),
			fmt.Sprintf("run server tools on the tool machines (TeeTool) listed by the public provider catalog, and on no tool broker registered on chain. Every machine needs a PROVIDER_OS_IMAGE and a PROVIDER_TOOL_COMPOSE record in force, whatever -provider-enforce says. Requires -attest, -verify-responses and -provider-registry naming an environment with a registry deployed: without them tool calls have no provider and the rest runs as before. It turns no tool on: -seal-models does (env %s)", env("TEETOOL"))),
		providerReg: fs.String("provider-registry", envOr(env("PROVIDER_REGISTRY"), ""),
			fmt.Sprintf("with -attest, judge each provider's compose against the PROVIDER_COMPOSE records of this environment's 0G Private Computer registry: an environment (%s), or a gateway domain pinned to one (%s), so the registry follows the domain the gateway's certificate is for. A domain pinned to none leaves the check off. Observed and logged, and a gate only under -provider-enforce. Empty: off (env %s)", strings.Join(registryEnvironments(), ", "), strings.Join(certcheck.PinnedDomains(), ", "), env("PROVIDER_REGISTRY"))),
		providerRegRPC: fs.String("provider-registry-rpc-url", envOr(env("PROVIDER_REGISTRY_RPC_URL"), ""),
			fmt.Sprintf("JSON-RPC endpoint of the -provider-registry environment's chain. Empty: its public endpoint (env %s)", env("PROVIDER_REGISTRY_RPC_URL"))),
		respBind: fs.Bool("resp-bind", envBool(env("RESP_BIND"), true),
			fmt.Sprintf("seal requests with the response binding (SPEC §7.6) to every provider whose quote, read by the -warm warmer at the provider's on-chain URL, advertises it, so a stream the router substitutes is refused at its first frame instead of after the whole stream; inert without -warm, which is the only source it trusts. false is the kill switch (env %s)", env("RESP_BIND"))),
		contentProof: fs.Bool("content-proof", envBool(env("CONTENT_PROOF"), false),
			fmt.Sprintf("serve X-0G-Proof: content, a proof of one request and its response that an outside party can check (SPEC §8.3). Such a request goes only to a provider whose quote, read by the -warm warmer at the provider's on-chain URL, offers it, and fails when none does; requires -warm and -verify-responses. Off, the header is refused (env %s)", env("CONTENT_PROOF"))),
	}
}

// Built is the wired client core plus the handles a caller needs to run the
// background quote-cache warmer. Clients holds one sealing client per surface
// this binary serves, keyed by endpoint.Endpoint.Path — the key a server mounts
// by. The remaining fields are warmer wiring, populated only when -warm is set
// (nil/zero otherwise): router is the resolver whose cache is warmed, and
// resolver is the CONCRETE on-chain registry (not the caching SignerRegistry
// wrapper), because the warmer needs its ServiceInfo method to resolve each
// chain provider's endpoint. Callers pass the whole struct to StartWarmer;
// only Clients is needed to serve requests.
type Built struct {
	// Clients is one *core.Client per served surface, keyed by the row's Path. A
	// client is a SEALING CONTEXT bound to one request shape — its profile fixes
	// which field must be sealed and which the response must seal — so there is
	// one per row rather than one shared; they are cheap (no transport, cache or
	// verifier of their own — those live on the one shared router).
	//
	// A row of endpoint.All that is absent here is one this build does not serve.
	// The gateway mounts an explicit refusal for it rather than leaving the path
	// unmounted, because its catch-all is a cleartext reverse proxy to the router.
	//
	// Direct-broker mode holds only the chat client: that mode seals to one
	// configured broker URL whose paths route.NewDirect derives as chat, so any
	// other surface would seal to a chat endpoint.
	Clients map[string]*core.Client
	// ToolClients is one *core.Client per tool row ServesTools named
	// (endpoint.Tools), keyed by the tool's name (Endpoint.Tool), in router
	// mode; nil otherwise. They are not surfaces: only the gateway's tool loop
	// calls them.
	ToolClients  map[string]*core.Client
	router       *route.Router
	resolver     route.EndpointResolver
	warmInterval time.Duration
	// verifiesQuotes records whether provider quotes are DCAP-verified (-attest), so
	// ProviderIdentities can say whether there will ever be a verdict to report.
	verifiesQuotes bool
	// checksProviders records whether providers are judged against a registry, and
	// providerEnforce whether that is a gate, for CleartextProviders.
	checksProviders, providerEnforce bool
	// toolLines records whether tool requests go to tool lines (-teetool), which
	// CleartextProviders then keeps out of the other requests.
	toolLines bool
	// signatures is the fetcher every client verifies with; nil without -verify-responses.
	signatures *route.SignatureFetcher
	// chainRoot is the on-chain root the flags resolved to (see Flags.chainRoot).
	chainRoot chain.Network
}

// ChainRoot returns the JSON-RPC endpoint and InferenceServing contract this process
// grounds providers against (with -onchain) and keys recorded deployments by (with
// -attest), and the network they were named as — "" when -chain-rpc-url or
// -serving-contract set them instead.
func (b *Built) ChainRoot() chain.Network { return b.chainRoot }

// RouterMode reports whether the clients route through the router: false in
// direct-broker mode (-provider-url), where there is no tool to reach.
func (b *Built) RouterMode() bool { return b.router != nil }

// VerifiesQuotes reports whether provider quotes are DCAP-verified (-attest).
func (b *Built) VerifiesQuotes() bool { return b.verifiesQuotes }

// ProviderIdentities returns the read side of the per-provider verification records
// the router accumulates — what this process verified about each provider it sealed
// to (see route.ProviderIdentity) — for a caller that publishes them (the gateway's
// provider-identity endpoint).
//
// It returns nil when this build can never produce a record, so the caller can leave
// the surface unmounted rather than serve a route that only ever 404s. Two such
// builds: direct-broker mode, which pins no on-chain provider address to key a
// record by, and any build without -attest, where nothing is verified and the only
// honest report is no report at all.
func (b *Built) ProviderIdentities() route.ProviderIdentitySource {
	if b.router == nil || !b.verifiesQuotes {
		return nil
	}
	return b.router
}

// CleartextProviders applies the provider checks to the requests a binary forwards
// unsealed (route/cleartext.go); only the gateway forwards any. Call it before
// StartWarmer, which runs its sweep. -provider-enforce makes it a gate, as it does the
// checks on sealed requests.
//
// It returns nil when there is nothing to judge from: no registry (-provider-registry), or
// no warmer. Under -provider-enforce, which brings the registry, a missing warmer is an
// error instead: the gate would cover sealed requests and silently not the others.
func (b *Built) CleartextProviders(logger *slog.Logger) (route.CleartextProviders, error) {
	if b.router == nil || !b.checksProviders || b.resolver == nil || b.warmInterval <= 0 {
		if b.providerEnforce {
			return nil, errors.New("-provider-enforce requires -warm here (requests that are not sealed are judged by what the warmer verified)")
		}
		if b.toolLines {
			return b.router.CleartextProviders(logger), nil
		}
		return nil, nil
	}
	return b.router.CleartextProviders(logger), nil
}

// NoneSealable returns route.Router.NoneSealable, by which the gateway tells that a model
// chosen for "0g/auto" has nobody to seal the request to; nil in direct-broker mode, which
// does not route.
func (b *Built) NoneSealable() func(ctx context.Context, addresses []string) bool {
	if b.router == nil {
		return nil
	}
	return b.router.NoneSealable
}

// BuildOption states something about the BINARY that Build cannot infer from the
// flags — today, which sealed surfaces it actually mounts.
type BuildOption func(*buildConfig)

type buildConfig struct {
	serves []endpoint.Endpoint
	tools  []endpoint.Endpoint
}

// ServesTools builds the clients of the named tool rows (endpoint.Tools, by
// Endpoint.Tool; a name no row has is ignored) beside the surfaces', for the
// gateway's tool loop, and warms the tool fleet: only the tools turned on, so
// nothing is built or warmed for one that is off. Router mode only: in
// direct-broker mode there is no tool to reach, and Built.ToolClients stays
// empty. A call with names replaces the tools an earlier one named; a call
// with none changes nothing.
func ServesTools(names ...string) BuildOption {
	return func(c *buildConfig) {
		if len(names) == 0 {
			return
		}
		c.tools = nil
		for _, ep := range endpoint.Tools {
			if slices.Contains(names, ep.Tool) {
				c.tools = append(c.tools, ep)
			}
		}
	}
}

// Serves declares which sealed surfaces this binary mounts. Three things follow
// from the list, and all are wrong when assumed:
//
//   - a sealing client is built per row, and only per row. A binary that never
//     serves a surface should not hold a client for it.
//   - the background warmer enumerates each row's fleet. Warming a fleet the
//     binary will never seal to buys nothing and takes on that enumeration's
//     failure modes for free.
//
// The gateway passes endpoint.All. The sidecar mounts chat only and passes
// nothing, which is the default.
func Serves(eps ...endpoint.Endpoint) BuildOption {
	return func(c *buildConfig) { c.serves = append(c.serves, eps...) }
}

// servedSurfaces is the one place the served set is decided. It defaults an
// empty request to chat (the sidecar's shape), collapses duplicates by Path so
// composing Serves options twice cannot warm a fleet twice, and in direct-broker
// mode narrows to chat alone: route.NewDirect derives the broker's paths as
// chat, so any other surface would seal to a chat endpoint.
//
// Build reads the result for warming and for client construction on BOTH the
// router and direct paths (via sealingClients), so those cannot disagree about
// what this binary serves. Keep it that way: a path that restates the narrowing
// instead of reading it is free to drift from this one.
func servedSurfaces(requested []endpoint.Endpoint, directMode bool) []endpoint.Endpoint {
	if directMode {
		return []endpoint.Endpoint{endpoint.Chat}
	}
	if len(requested) == 0 {
		return []endpoint.Endpoint{endpoint.Chat}
	}
	seen := make(map[string]struct{}, len(requested))
	out := make([]endpoint.Endpoint, 0, len(requested))
	for _, ep := range requested {
		if _, dup := seen[ep.Path]; dup {
			continue
		}
		seen[ep.Path] = struct{}{}
		out = append(out, ep)
	}
	return out
}

// sealingClients builds one client per served row against one resolver, keyed by
// the row's Path.
//
// A client is a SEALING CONTEXT bound to one request shape — its profile fixes
// which field must be sealed and which the response must seal — which is a real
// per-surface property, unlike the resolver's caches. They are cheap: no
// transport, no cache, no verifier of their own.
//
// Both of Build's paths call it, which is the point: the router path and the
// direct-broker path differ ONLY in the resolver they hand it, so neither can
// grow a per-row rule the other lacks. Nothing here names a row — what a surface
// is comes from endpoint.All, whether it is served from Serves, and what it seals
// from its profile.
func sealingClients(r core.Resolver, served []endpoint.Endpoint, coreOpts []core.Option) map[string]*core.Client {
	clients := make(map[string]*core.Client, len(served))
	for _, ep := range served {
		clients[ep.Path] = core.NewWithResolver(r,
			append(append([]core.Option{}, coreOpts...), core.WithEndpoint(ep))...)
	}
	return clients
}

// VerifiesResponses reports whether -verify-responses is set: whether the clients
// Build makes will check each response's signature.
func (f *Flags) VerifiesResponses() bool { return *f.verifyResponses }

// ContentProofs reports whether -content-proof is set: whether the front end should
// serve requests that ask for a content proof (openaiproxy.ProofGuard).
func (f *Flags) ContentProofs() bool { return *f.contentProof }

// Build validates the parsed flags and constructs the wired client core: a
// per-request route resolver (optionally DCAP-verifying each provider's TDX
// quote) feeding one core.Client per served row. label is used only for the
// verifier's log line ("<label>: TDX quote verification ...") so the two
// binaries identify themselves. A redaction-safe debug logger is always attached
// (field names and byte lengths only, never plaintext or key material); it
// writes to the process log and never reaches the end user.
//
// It returns a *Built: the clients to serve, plus (when -warm is set) the router
// and concrete on-chain resolver StartWarmer needs to run the background
// quote-cache warmer.
//
// It exits the process via os.Exit(1) (after logging through logger) on an
// invalid flag combination — the same fail-loud behavior both mains had inline —
// so a misconfigured proxy never starts with, say, attestation silently off.
// logger is also attached as the core's debug logger, so open-failure
// diagnostics share the binary's format and sink.
func (f *Flags) Build(label string, logger *slog.Logger, opts ...BuildOption) *Built {
	var bc buildConfig
	for _, o := range opts {
		o(&bc)
	}
	// Decide the served set ONCE, here, and let everything below read it: the
	// warmer's service types and both clients-map paths.
	directMode := strings.TrimSpace(*f.providerURL) != ""
	served := servedSurfaces(bc.serves, directMode)
	// Direct-broker mode (-provider-url set) skips the router and seals straight to
	// one fixed provider — for an environment with a broker but no centralized
	// router (dev). It reuses the pubkey/quote fetch but not the router-only steps:
	// on-chain grounding needs the provider's on-chain address the router preview
	// would supply, and the warmer enumerates providers via the router — so both are
	// rejected. These checks come before the router-mode interdependency checks
	// below so a direct-mode operator gets the direct-mode message (not, say,
	// "-onchain requires -attest") for the same flag combination.
	if directMode && *f.onchainOn {
		logger.Error("-onchain is not supported in direct-broker mode (-provider-url); run without -provider-url to route through the router")
		os.Exit(1)
	}
	if directMode && *f.warmOn {
		logger.Error("-warm is not supported in direct-broker mode (-provider-url); the warmer enumerates providers via the router")
		os.Exit(1)
	}
	// Fail loudly rather than silently give NO attestation when the operator asked
	// for the strictest mode: -attest-enforce is meaningless without -attest.
	if *f.attestEnforce && !*f.attestOn {
		logger.Error("-attest-enforce requires -attest")
		os.Exit(1)
	}
	// On-chain grounding needs a quote-bound signer to check (so -attest), a
	// stricter mode needs the check on (so -onchain), and the check needs an RPC.
	if *f.onchainEnforce && !*f.onchainOn {
		logger.Error("-onchain-enforce requires -onchain")
		os.Exit(1)
	}
	if *f.onchainOn && !*f.attestOn {
		logger.Error("-onchain requires -attest (the signer must come from a verified quote)")
		os.Exit(1)
	}
	root, err := f.chainRoot()
	if err != nil {
		logger.Error(err.Error())
		os.Exit(1)
	}
	// Response verification anchors on the provider's signer. In router mode that
	// signer is only trustworthy when it came from a verified quote (the router is
	// untrusted), so -verify-responses requires -attest. In direct-broker mode there
	// is no router in the path: the signer comes from the broker the operator pointed
	// at directly (-provider-url), so verifying responses against it is meaningful
	// without -attest.
	if *f.verifyResponses && !*f.attestOn && !directMode {
		logger.Error("-verify-responses requires -attest (the signer must come from a verified quote)")
		os.Exit(1)
	}
	if *f.warmOn && (!*f.attestOn || !*f.onchainOn) {
		logger.Error("-warm requires -attest and -onchain")
		os.Exit(1)
	}
	// The warmer is the only source of which providers make proofs, and the signature
	// fetch the only place a missing one is noticed.
	if *f.contentProof && (!*f.warmOn || !*f.verifyResponses) {
		logger.Error("-content-proof requires -warm and -verify-responses")
		os.Exit(1)
	}
	// The provider registry follows the gateway's domain when given one (providerRegistryEnv).
	regEnv, regErr := providerRegistryEnv(*f.providerReg)
	switch {
	case regErr != nil:
		logger.Error("provider registry", "err", regErr)
		os.Exit(1)
	case regEnv != "" && !*f.attestOn:
		logger.Error("-provider-registry requires -attest (the record is keyed by the compose hash the verified quote binds)")
		os.Exit(1)
	case *f.providerReg != "" && regEnv == "":
		logger.Warn("-provider-registry names a domain pinned to no environment: the provider record check is off",
			"provider_registry", *f.providerReg)
	}
	// Provider enforce gates on a record keyed by the provider's address, which the
	// router supplies and only on-chain enforce binds to the enclave; on the release
	// verdicts -runtime-releases fetches; and on a quote to read both from. Direct-broker
	// mode has no address at all. Without any of these every candidate would be refused,
	// or worse, judged against a record the router chose, so the combination fails loud.
	if *f.providerEnforce {
		switch {
		case directMode:
			logger.Error("-provider-enforce is not supported in direct-broker mode (-provider-url): there is no provider address to look a recorded deployment up by")
			os.Exit(1)
		case !*f.attestOn:
			logger.Error("-provider-enforce requires -attest (the checks read the verified quote)")
			os.Exit(1)
		case !*f.onchainEnforce:
			logger.Error("-provider-enforce requires -onchain-enforce (the router supplies the provider address the recorded deployment is keyed by; only on-chain enforce binds it to the enclave)")
			os.Exit(1)
		case !*f.runtimeReleases:
			logger.Error("-provider-enforce requires -runtime-releases (without release verdicts no provider can pass)")
			os.Exit(1)
		case regEnv == "":
			logger.Error("-provider-enforce requires -provider-registry naming an environment, or a domain pinned to one (without a registry no provider can pass)",
				"provider_registry", *f.providerReg)
			os.Exit(1)
		}
	}

	// Route per request: pick the provider via the router and derive its enc key +
	// signer from the broker, so no provider key is pinned up front. The router
	// withholds the sealed fields from the control-plane preview call, so the
	// prompt never reaches it in cleartext there either.
	//
	// route.WithSensitiveFields is deliberately NOT passed. Its argument would be
	// one fixed set applied to the single shared router, which permanently
	// overrides route.New's derivation of the withheld set from the request's
	// service type. The preview body is everything NOT withheld, so a stale set
	// does not fail — it uploads the payload. Leaving the option off keeps the
	// withheld set tied to the row by construction, which is the only form that
	// stays correct as rows are added.
	var routeOpts []route.Option
	var lines *route.TeeLines
	if *f.teeDiscovery {
		if !*f.providerEnforce || !*f.verifyResponses {
			logger.Error("-teetls requires -provider-enforce and -verify-responses")
			os.Exit(1)
		}
		lines = route.NewTeeLines(dcap.Config{PCCSBaseURL: *f.pccsURL, CollateralTTL: defaultCollateralTTL}, logger)
		routeOpts = append(routeOpts, route.WithTeeLines(lines))
	}
	checksProviders, registryDeployed := false, false
	if *f.attestOn {
		// Hop 3 — which OS images a provider may boot — is decided by the registry where
		// the environment has one deployed, and by the allowlist built into this binary
		// where it has not (mainnet, until its registry is deployed). Where the registry
		// decides, the verifier compares the allowlist in warn mode, so the list is still
		// reported beside the registry and never refuses anyone; -attest-enforce then
		// refuses what the registry does not approve.
		var records *registry.Providers
		if regEnv != "" {
			records = providerRecords(label, regEnv, *f.providerRegRPC, *f.providerEnforce, logger)
		}
		osDecides := records != nil && records.Deployed()
		registryDeployed = osDecides
		if lines != nil && !osDecides {
			logger.Error("TeeTLS enforcement requires a deployed provider registry")
			os.Exit(1)
		}
		routeOpts = append(routeOpts, route.WithQuoteVerification(
			newVerifier(label, *f.attestEnforce && !osDecides, *f.pccsURL, defaultCollateralTTL, logger), logger))
		if *f.runtimeReleases {
			routeOpts = append(routeOpts, route.WithReleaseVerifier(newReleaseVerifier(label, *f.providerEnforce, logger),
				logger))
		}
		checksProviders = records != nil
		if records != nil {
			routeOpts = append(routeOpts, route.WithProviderRecords(records, logger), route.WithProviderOSRecords(records, logger))
		}
		if osDecides {
			routeOpts = append(routeOpts, route.WithProviderOSDecides(*f.attestEnforce))
		}
		logger.Info("provider OS image check", "label", label, "decided_by", osDecisionSource(osDecides),
			"environment", regEnv, "enforce", *f.attestEnforce)
		if *f.providerEnforce {
			routeOpts = append(routeOpts, route.WithProviderEnforce(true))
			logger.Info("provider enforce enabled: a provider is sealed to only when its compose has a registry "+
				"record in force and its running broker build is an accepted release", "label", label)
		}
	}
	// resolver is the CONCRETE on-chain registry the warmer uses to resolve each
	// provider's endpoint via ServiceInfo. The route's grounding uses the caching
	// wrapper (chain.Cached) instead — it only needs AcknowledgedSigner — so the
	// two are deliberately different values off the same underlying registry.
	var resolver route.EndpointResolver
	if *f.onchainOn {
		reg, err := chain.NewOnChainRegistry(chain.Config{RPCURL: root.RPCURL, ContractAddress: root.ServingContract})
		if err != nil {
			logger.Error("on-chain registry", "err", err)
			os.Exit(1)
		}
		resolver = reg
		routeOpts = append(routeOpts,
			route.WithOnChainVerification(chain.Cached(reg, onchainCacheTTL, onchainCacheGrace), *f.onchainEnforce, logger))
		logger.Info("on-chain signer grounding enabled", "label", label,
			"enforce", *f.onchainEnforce, "network", networkLabel(root),
			"rpc", root.RPCURL, "contract", root.ServingContract, "cache_ttl", onchainCacheTTL, "cache_grace", onchainCacheGrace)
	}
	toolLines, toolOpts := f.buildToolLines(label, directMode, registryDeployed, len(bc.tools) > 0, logger)
	// Shared by every client. Nothing per-row goes here — the row itself travels
	// via core.WithEndpoint, and each client derives its sealed set from that
	// row's profile. No WithUnboundFields either: each row has its own default
	// (none on a tool row), and passing one here would set it on every row,
	// unbinding `model` on the tool rows.
	coreOpts := []core.Option{
		core.WithDebugLogger(logger),
		// Meter response-open failures. The counter lives in client/metrics and is
		// only exported by the gateway's /metrics listener; the sidecar increments it
		// harmlessly but never serves it. The route/dcap layers meter themselves by
		// importing client/metrics directly (they already pull heavy deps); core stays
		// metrics-library-free via this hook, mirroring WithDebugLogger.
		core.WithMetrics(metrics.CoreMetrics{}),
	}
	var signatures *route.SignatureFetcher
	if *f.verifyResponses {
		// Fetch the signature straight from the provider's broker endpoint (the
		// router does not proxy /v1/proxy/signature); verify fail-closed against the
		// resolver-grounded signer via the shared proof contract. The same fetcher
		// works in direct-broker mode — it already talks to Provider.Endpoint, which
		// the direct resolver sets to the provider URL.
		signatures = lines.SignatureFetcher().WithToolLines(toolLines)
		coreOpts = append(coreOpts, core.WithResponseVerification(signatures, sig.Recover))
		logger.Info("response signature verification enabled", "label", label, "direct", directMode, "onchain_grounded", *f.onchainOn)
	}

	// Direct-broker mode: seal straight to the one configured provider, no router
	// preview. The warmer stays off (no provider list to enumerate), so Built holds
	// only the client.
	if directMode {
		directRes, err := route.NewDirect(*f.providerURL, routeOpts...)
		if err != nil {
			logger.Error("invalid -provider-url", "url", *f.providerURL, "err", err)
			os.Exit(1)
		}
		logger.Info("direct-broker mode enabled (no router)", "label", label, "provider_url", *f.providerURL, "attest", *f.attestOn)
		// Built from `served` rather than from a restated endpoint.Chat, so this
		// branch cannot disagree with servedSurfaces about what it serves — that
		// function has already narrowed it to chat alone, because NewDirect derives
		// the broker's paths as chat and any other row would seal to a chat
		// endpoint. The gateway refuses the rest explicitly rather than leaving them
		// to its catch-all.
		return &Built{Clients: sealingClients(directRes, served, coreOpts), chainRoot: root}
	}

	// ONE router. It is one 0G Router, at one URL, serving every endpoint — so
	// one connection pool, one pubkey cache, one quote cache, one verifier, one
	// warmer. What differs per endpoint (which providers to rank, which fields to
	// withhold from the preview, which upstream path to POST to) travels with
	// each Resolve instead, because it describes the request rather than this
	// connection.
	//
	// The warmer is told which service types this BINARY serves, not every type the
	// router knows: warming a fleet we will never seal to buys nothing and takes on
	// that enumeration's failure modes for free. It de-duplicates by address, so a
	// provider serving several surfaces is verified once.
	warmTypes := make([]string, 0, len(served))
	for _, ep := range served {
		warmTypes = append(warmTypes, ep.ServiceType)
	}
	// The response binding is decided only from what the warmer reads at each
	// provider's on-chain URL (route/respbind.go), so it is wired only with it.
	routerOpts := append(append([]route.Option{}, routeOpts...), route.WithWarmServiceTypes(warmTypes...))
	routerOpts = append(routerOpts, toolOpts...)
	for _, ep := range bc.tools {
		if len(toolOpts) > 0 {
			break // the tool lines are warmed instead (route.WithToolLines)
		}
		// The enabled tools' providers, and no other tool's, are warmed for
		// their quotes and response binding but not counted: readiness stays
		// what it is without tools. A tool's providers are those of its service
		// type whose canonical_id is the tool's name (what the preview names
		// as their model).
		routerOpts = append(routerOpts, route.WithExtraWarmModels(ep.ServiceType, ep.Tool))
	}
	if *f.warmOn && resolver != nil && *f.respBind {
		routerOpts = append(routerOpts, route.WithResponseBinding())
		logger.Info("response binding enabled for providers that advertise it", "label", label)
	}
	if *f.contentProof {
		routerOpts = append(routerOpts, route.WithContentProofs())
		logger.Info("content proofs enabled, with the providers that offer them", "label", label)
	}
	router := route.New(*f.RouterURL, routerOpts...)

	b := &Built{Clients: sealingClients(router, served, coreOpts), router: router, verifiesQuotes: *f.attestOn,
		checksProviders: checksProviders, providerEnforce: *f.providerEnforce, toolLines: toolLines != nil, signatures: signatures, chainRoot: root}
	if len(bc.tools) > 0 {
		b.ToolClients = make(map[string]*core.Client, len(bc.tools))
		for _, ep := range bc.tools {
			b.ToolClients[ep.Tool] = core.NewWithResolver(router,
				append(append([]core.Option{}, coreOpts...), core.WithEndpoint(ep))...)
		}
	}
	if *f.warmOn {
		b.resolver = resolver
		b.warmInterval = defaultWarmInterval
	}
	return b
}

// buildToolLines is -teetool: the tool lines, and the router option that sends tool requests
// to them alone. What they need and this process lacks turns off the tool lines and nothing
// else, with a warning. Tool requests are then left without a provider rather than sent to
// a broker on chain, so the option is given either way.
func (f *Flags) buildToolLines(label string, directMode, registryDeployed, toolsOn bool, logger *slog.Logger) (*route.TeeLines, []route.Option) {
	if !*f.toolLines {
		return nil, nil
	}
	var missing string
	switch {
	case directMode:
		missing = "router mode (-provider-url is set)"
	case !*f.attestOn:
		missing = "-attest"
	case !*f.verifyResponses:
		missing = "-verify-responses"
	case !registryDeployed:
		missing = "-provider-registry naming an environment with a registry deployed"
	case !toolsOn:
		logger.Warn("-teetool is set but no tool is on (-seal-models has no tool: entry): tool lines are off", "label", label)
		return nil, []route.Option{route.WithToolLines(nil)}
	}
	if missing != "" {
		logger.Error("-teetool: tool lines are off and tool calls will find no provider", "label", label, "requires", missing)
		metrics.WarmerReadyToolLines(0) // no warmer will, and it is what the alert watches
		return nil, []route.Option{route.WithToolLines(nil)}
	}
	lines := route.NewToolLines(dcap.Config{PCCSBaseURL: *f.pccsURL, CollateralTTL: defaultCollateralTTL}, logger)
	logger.Info("tool lines enabled: tool calls go only to machines whose OS image and compose have a registry record in force", "label", label)
	return lines, []route.Option{route.WithToolLines(lines)}
}

// warmStateMaxAge bounds how long Readiness will trust the last sweep, counted
// from whichever is later: when a sweep last FINISHED, or when one last STARTED.
// At three intervals (12m by default) a missed tick does not flap the answer,
// while a warmer that has genuinely stopped turns not-ready well before an
// operator would notice by hand — and a sweep that is simply taking a long time
// keeps the answer alive while it runs.
const warmStateMaxAge = 3

// Readiness reports whether this process could currently serve a sealed request,
// as distinct from whether its HTTP server is up. It returns nil when there is
// nothing to assert — no warmer configured, so no sweep data exists — and callers
// treat a nil func as "always ready".
//
// Blue/green cutover requires a recent chain sweep with at least one prepared
// provider. When TeeTLS discovery is enabled its own sweep must also have
// prepared at least one line, and a verified line must still be available.
//
// Under -onchain-enforce a freshly started side has no cached signer readings.
// A chain RPC outage therefore prevents cutover until the chain sweep succeeds.
//
// It exists for the blue/green standby probe: with on-chain grounding enforced, a
// side that cannot read the chain serves nothing, and the deploy must not point
// traffic at it while the live side is still serving from a warm cache. It is
// deliberately NOT what the container healthcheck asks — see the /healthz vs
// /readyz split in cmd/gateway.
func (b *Built) Readiness() func() error {
	if b.warmInterval <= 0 || b.router == nil {
		return nil
	}
	router, interval := b.router, b.warmInterval
	return func() error {
		chain, tee := router.ReadinessStates()
		return readinessFromSweeps(chain, tee, interval)
	}
}

// TeeTLSReadinessError means the chain sweep passed and only the TeeTLS
// sweep failed. Emergency cutovers can distinguish it without parsing text.
type TeeTLSReadinessError struct{ Cause error }

func (e *TeeTLSReadinessError) Error() string { return "TeeTLS: " + e.Cause.Error() }
func (e *TeeTLSReadinessError) Unwrap() error { return e.Cause }

func readinessFromSweeps(chain route.WarmState, tee *route.WarmState, interval time.Duration) error {
	if tee == nil {
		return readinessFromWarmState(chain, interval)
	}
	if err := readinessFromWarmState(chain, interval); err != nil {
		return fmt.Errorf("on-chain providers: %w", err)
	}
	if err := readinessFromWarmState(*tee, interval); err != nil {
		return &TeeTLSReadinessError{Cause: err}
	}
	return nil
}

// readinessFromWarmState is the decision Readiness makes, split from the plumbing
// so it can be exercised across every sweep state without a live warmer. The
// reasons are phrased for a human reading a failed probe: switch.sh prints the
// body, and "0 of 7 prepared" calls for a different look than "no sweep yet".
func readinessFromWarmState(s route.WarmState, interval time.Duration) error {
	if s.At.IsZero() {
		return errors.New("no warmer sweep has completed yet")
	}
	// Age from the later of "finished" and "started", so a sweep that is merely
	// SLOW does not read as a warmer that has STALLED. Sweep duration scales with
	// the provider count — a DCAP verify plus a chain read each, serially, both
	// slower precisely when the upstreams are unwell — so a fixed multiple of the
	// interval is not a safe proxy for "something is wrong". Judging on the finish
	// time alone would report a process not-ready for being busy re-confirming what
	// it is still serving happily from cache. A sweep that hangs outright still ages
	// out, because Started stops advancing too.
	last := s.At
	if s.Started.After(last) {
		last = s.Started
	}
	if age := time.Since(last); age > warmStateMaxAge*interval {
		return fmt.Errorf("no warmer sweep has finished or started for %s (interval %s)",
			age.Truncate(time.Second), interval)
	}
	if s.Ready == 0 {
		return fmt.Errorf("no provider is usable: 0 of %d prepared by the last sweep", s.Total)
	}
	return nil
}

// StartWarmer launches the background quote-cache warmer in a goroutine and
// returns a stop function the caller defers (or calls before exit) to halt the
// loop and wait for it to drain on shutdown. When -warm was not configured it
// is a no-op that returns a no-op stop, so callers can wire it unconditionally.
// The warmer re-verifies every provider's quote on a refresh-ahead interval so
// requests hit a warm cache; a per-provider failure is logged and skipped, and
// shutdown (stop) cancels the loop without evicting still-good entries.
func (b *Built) StartWarmer(logger *slog.Logger) (stop func()) {
	if b.warmInterval <= 0 || b.router == nil {
		return func() {}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		b.router.RunWarmer(ctx, b.warmInterval, b.resolver)
	}()
	logger.Info("quote-cache warmer started", "interval", b.warmInterval)
	return func() {
		cancel()
		// Wait for the loop to unwind, but only briefly: an in-flight refresh runs
		// on a detached context (route.quoteVerifyTimeout, ~60s) that cancel() does
		// not abort, and holding up process exit that long would blow the shutdown
		// grace. Its cache write is harmless — the process is exiting — so cap the
		// wait and let the goroutine finish on its own if it is mid-verify.
		select {
		case <-done:
		case <-time.After(warmerStopGrace):
			logger.Warn("quote-cache warmer still draining at shutdown; exiting anyway")
		}
	}
}

// osDecisionSource names what decides hop 3, for the startup log.
func osDecisionSource(registryDecides bool) string {
	if registryDecides {
		return "registry (PROVIDER_OS_IMAGE records)"
	}
	return "built-in allowlist (client/evidence/brokerimages.json)"
}

// warmerStopGrace bounds how long StartWarmer's stop waits for the warmer loop
// to unwind at shutdown before letting the process exit regardless. Kept small
// so a warmer mid-verify (on its own detached, ~60s-bounded context) never
// stretches shutdown past the orchestrator's stop grace.
const warmerStopGrace = 2 * time.Second

// newVerifier builds the per-request TDX quote verifier. Quote authenticity
// (genuine TDX + TCB UpToDate + report_data binding) is always enforced; only
// the measurement-allowlist decision is governed by enforce vs warn.
//
// The allowlist is the embedded client/evidence/brokerimages.json — one entry per
// audited OS image, each computed from a published release rather than read off a
// deployment (that file's header carries the provenance per entry). A provider whose
// boot chain is absent is logged and used under warn, refused under enforce.
//
// A malformed embedded allowlist is FATAL rather than an empty one. Degrading to
// empty would silently drop the check in warn mode, and in enforce mode it would
// report our own broken file as "every provider runs unaudited code" — the exact
// conflation attest.ErrMeasurementPolicyNotConfigured exists to keep apart. It is a
// build-time mistake in this repository, so it is also caught by a test.
//
// pccsURL (when non-empty) points DCAP collateral fetches at a PCCS mirror
// instead of Intel PCS, and collateralTTL (when positive) memoizes that
// collateral by URL so it is not re-fetched for every provider and warmer sweep.
// Both are shared once across all verifications (the caching getter's memo lives
// for the process lifetime), so they dedup across the whole provider fleet.
func newVerifier(label string, enforce bool, pccsURL string, collateralTTL time.Duration, logger *slog.Logger) *attest.Verifier {
	mode := attest.ModeWarn
	if enforce {
		mode = attest.ModeEnforce
	}
	images, err := evidence.BuiltinBrokerImages()
	if err != nil {
		// Through logger, not log.Fatalf: every other startup failure in Build reports
		// this way, and the logger writes to STDOUT (newLogger). A log.Fatalf here would
		// put the one fatal line that says "this build's allowlist is broken" on stderr,
		// in a different format, i.e. the one place an operator tailing the process's
		// stdout would not see it.
		logger.Error("embedded broker-image allowlist is malformed", "err", err)
		os.Exit(1)
	}
	// Name the entries rather than count them: an operator reading this line at
	// startup is checking that the build carries the images they expect, and a bare
	// count cannot tell "the one we audited" from "some other one".
	names := make([]string, 0, len(images))
	for _, img := range images {
		names = append(names, img.Name)
	}
	// "(none)" rather than an empty value: an operator scanning this line must be able
	// to tell "this build carries no entry" from a formatting glitch, and that state is
	// exactly the one that makes enforce refuse every provider.
	listed := "(none)"
	if len(names) > 0 {
		listed = strings.Join(names, ",")
	}
	logger.Info("TDX quote verification enabled", "label", label, "enforce", enforce,
		"allowlist", listed, "allowlist_entries", len(images),
		"collateral_source", collateralSource(pccsURL), "collateral_ttl", collateralTTL)
	return attest.New(
		evidence.BootChainPolicyOf(images),
		attest.WithQuoteParser(dcap.NewQuoteParser(dcap.Config{
			PCCSBaseURL:   pccsURL,
			CollateralTTL: collateralTTL,
		})),
		attest.WithMeasurementMode(mode),
	)
}

// chainRoot resolves the on-chain root from -network, -chain-rpc-url and
// -serving-contract. A network names both values, so it cannot be combined with
// either: one of them overriding half of a named pair is a root nobody named. Without
// a network, each value defaults to mainnet's, and the root is named mainnet only
// when neither was overridden.
func (f *Flags) chainRoot() (chain.Network, error) {
	name := strings.TrimSpace(*f.network)
	rpc := strings.TrimSpace(*f.chainRPCURL)
	contract := strings.TrimSpace(*f.servingContract)
	if name != "" {
		if rpc != "" || contract != "" {
			return chain.Network{}, errors.New("-network names the JSON-RPC endpoint and the contract together; " +
				"do not also set -chain-rpc-url or -serving-contract")
		}
		n, err := chain.LookupNetwork(name)
		if err != nil {
			return chain.Network{}, fmt.Errorf("-network: %w", err)
		}
		return n, nil
	}
	n, err := chain.LookupNetwork(chain.NetworkMainnet)
	if err != nil {
		return chain.Network{}, err
	}
	if rpc != "" || contract != "" {
		n.Name = ""
	}
	if rpc != "" {
		n.RPCURL = rpc
	}
	if contract != "" {
		n.ServingContract = contract
	}
	return n, nil
}

// networkLabel is how a log line names a root: its network, or "custom".
func networkLabel(n chain.Network) string {
	if n.Name == "" {
		return "custom"
	}
	return n.Name
}

// collateralSource names where DCAP collateral is fetched from, for the startup
// log line: the configured PCCS mirror, or Intel PCS when none is set.
func collateralSource(pccsURL string) string {
	if strings.TrimSpace(pccsURL) != "" {
		return pccsURL
	}
	return "intel-pcs"
}

// envOr returns the value of environment variable key, or def if it is unset.
// An explicitly-set-but-empty variable is honored as empty rather than treated
// as unset, so we branch on presence via LookupEnv.
//
// The distinction only bites where the DEFAULT is non-empty, and it bites hard
// there: `ZG_GATEWAY_ALLOWED_ORIGINS=` is how an operator turns browser access
// off, and treating it as unset would silently restore the shipped allowlist —
// the opposite of what was asked. Same shape for ZG_GATEWAY_DSTACK_SOCKET.
func envOr(key, def string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return def
}

// EnvOr exposes envOr to a binary registering its OWN (non-shared) flag — the
// gateway's -metrics-listen / -allowed-origins — so a one-off flag keeps the same
// precedence and the same set-but-empty semantics as every shared flag here,
// instead of each main re-deciding what an empty env var means.
func EnvOr(key, def string) string { return envOr(key, def) }

// EnvBool is EnvOr's boolean counterpart, for a binary registering its OWN
// boolean flag (the gateway's -pprof): same precedence, and the same fail-loud
// treatment of an unparseable value as every shared flag here.
func EnvBool(key string, def bool) bool { return envBool(key, def) }

// EnvIntOr is EnvOr's integer counterpart, for a binary registering its OWN
// integer flag (the gateway's -max-inflight): same precedence, same fail-loud
// treatment of a set-but-unparseable value.
func EnvIntOr(key string, def int) int { return envInt(key, def) }

// envInt parses an integer environment variable. An unset or empty variable falls
// back to def; a set-but-unparseable one is fatal rather than silently defaulting,
// so a typo in a concurrency ceiling cannot quietly restore the built-in value
// while the operator believes they changed it.
func envInt(key string, def int) int {
	v, ok := os.LookupEnv(key)
	// Empty reads as unset. For a string an empty value can be the setting itself
	// (see envOr), but no integer is spelled "", and it is what a compose entry of
	// the form KEY=${KEY:-} delivers when the deployment sets nothing — the only
	// way to leave a variable overridable from the encrypted env while keeping the
	// built-in default (ZG_GATEWAY_MAX_INFLIGHT).
	if !ok || strings.TrimSpace(v) == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		log.Fatalf("invalid %s=%q: must be an integer", key, v)
	}
	return n
}

// envBool parses a boolean environment variable (accepting the same forms as
// the -flag=bool syntax: 1/t/T/TRUE/true, 0/f/F/FALSE/false, etc.). An unset
// variable falls back to def; a set-but-unparseable value is fatal rather than
// silently defaulting, so a typo like ZG_GATEWAY_ATTEST=yes cannot quietly leave
// attestation off.
func envBool(key string, def bool) bool {
	v, ok := os.LookupEnv(key)
	if !ok {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		log.Fatalf("invalid %s=%q: must be a boolean (true/false)", key, v)
	}
	return b
}

// providerRegistryEnv resolves -provider-registry: an environment name, or a gateway
// domain pinned to one (certcheck.DomainEnvironment). A domain pinned to none returns ""
// and no error — the check is off, as for a test deployment on a domain of its own — but
// a name that is neither a domain nor an environment is a mistake.
func providerRegistryEnv(v string) (string, error) {
	v = strings.ToLower(strings.TrimSpace(v))
	switch {
	case v == "":
		return "", nil
	case strings.Contains(v, "."):
		env, _ := certcheck.DomainEnvironment(v)
		return env, nil
	}
	for _, e := range registryEnvironments() {
		if v == e {
			return v, nil
		}
	}
	return "", fmt.Errorf("-provider-registry %q is neither an environment (%s) nor a domain", v,
		strings.Join(registryEnvironments(), ", "))
}

func registryEnvironments() []string {
	envs, err := registry.Environments()
	if err != nil {
		return nil
	}
	return envs
}

// providerRecords is the registry the provider record check reads. It reads the chain
// itself: the deployments it reads are the ones embedded in this build
// (client/registry/deployments.json), and the endpoint is trusted for the chain's state,
// as the on-chain grounding's is.
//
// It exits on an error, which means the embedded deployments are malformed — a defect in
// this build — or there is no endpoint for the environment's chain.
func providerRecords(label, env, rpcURL string, enforce bool, logger *slog.Logger) *registry.Providers {
	p, err := registry.NewProviders(env, rpcURL)
	if err != nil {
		logger.Error("provider registry", "err", err)
		os.Exit(1)
	}
	d, _ := registry.Deployments(env)
	addrs := make([]string, 0, len(d.Deployments))
	for _, x := range d.Deployments {
		addrs = append(addrs, x.Address)
	}
	logger.Info("provider record check enabled", "label", label, "enforce", enforce, "environment", env,
		"chain_id", p.ChainID, "rpc", p.URL, "deployments", strings.Join(addrs, ","))
	if len(addrs) == 0 {
		logger.Warn("the provider registry has no deployment yet: every provider is reported no_baseline",
			"environment", env)
	}
	return p
}

// releaseCheckTimeout bounds one build's provenance fetch from the registry. The check
// runs in the background (route.WithReleaseVerifier), so this caps a slot's hold, not a
// request's latency.
const releaseCheckTimeout = 30 * time.Second

// newReleaseVerifier is the broker release policy the runtime check judges against: the
// same embedded policy and Sigstore verifier pcverify uses (client/provenance), so a
// build pcverify calls a release is the build this process calls one.
//
// It exits on an error, which means an embedded file is malformed — a defect in this
// build, the same class as an unparseable boot-chain allowlist.
func newReleaseVerifier(label string, enforce bool, logger *slog.Logger) *provenance.Verifier {
	v, err := provenance.New(release.NewHTTPClient(releaseCheckTimeout), releaseCheckTimeout)
	if err != nil {
		logger.Error("broker release policy", "err", err)
		os.Exit(1)
	}
	logger.Info("runtime release check enabled", "label", label, "enforce", enforce,
		"repository", v.Repository())
	return v
}

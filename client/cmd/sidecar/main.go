// Command sidecar is the local sidecar form: the client core wrapped as a
// localhost OpenAI-compatible proxy. Run it and point any OpenAI SDK at it via
// base_url; it routes each request through the 0G router, seals the sensitive
// request fields to the chosen provider, and opens the sealed response, so your
// app keeps talking plain OpenAI.
//
// Like the gateway, the sidecar is route-oriented by default: per request it asks
// the router which provider to use (POST /v1/routing/preview) and fetches that
// provider's enc key + signer from the broker (GET /v1/e2ee/pubkey), so no
// provider key is configured up front. Unlike the gateway it runs on the user's
// own machine (no new trust party) and surfaces upstream error detail for local
// debugging.
//
// It also supports a direct-broker mode for an environment that has a broker but
// no centralized router (dev): set -provider-url (ZG_SIDECAR_PROVIDER_URL) to a
// provider endpoint and the sidecar skips route-preview, fetches that provider's
// enc key + signer from its broker's /v1/e2ee/pubkey, and POSTs the sealed request
// straight to the broker's own /v1/proxy/chat/completions. -verify-responses works
// in this mode without -attest (the signer comes from the broker you pointed at,
// not an untrusted router); on-chain grounding and the warmer are router-only.
//
// Startup wiring (flags, env-var defaults, route/seal plumbing) is shared with
// the gateway via client/cmd/internal/proxycli; the sidecar keeps only its own
// listen default (localhost:8787), the ZG_SIDECAR_* env prefix, and the verbose
// upstream errors. Every parameter can be set via flag or a ZG_SIDECAR_* env var
// (flag > env > built-in default).
package main

import (
	"flag"
	"net/http"
	"os"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/cmd/internal/proxycli"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/openaiproxy"
	"github.com/0gfoundation/0g-pc-e2ee/client/route"
)

func main() {
	// The public entry, which is where a client belongs: it resolves to the
	// gateway, so a sidecar pointed here gets the gateway's sealing on everything
	// it does not seal itself. (The gateway's own default is different — see
	// route.DefaultRouterCloudURL.)
	f := proxycli.RegisterFlags(flag.CommandLine, "ZG_SIDECAR", "localhost:8787", route.DefaultRouterURL)
	flag.Parse()

	// One shared logger for startup, per-request, and the core's open-failure
	// diagnostics — the same text-to-stdout logger the gateway uses, so the two
	// forms don't drift (see proxycli.NewLogger). The debug logger it attaches
	// records a redaction-safe summary of any response open (AEAD) failure — the
	// operator-only counterpart to the opaque "message authentication failed" the
	// caller sees (field names/lengths only, no plaintext or key material).
	logger := proxycli.NewLogger()
	// "sidecar" only labels the attestation log line.
	built := f.Build("sidecar", logger)

	// Start the background quote-cache warmer (a no-op unless -warm is set) so
	// requests hit a warm cache instead of paying the DCAP verify inline; stop it
	// on shutdown before the process exits.
	stopWarmer := built.StartWarmer(logger)

	// Single-user and local, so surfacing the raw upstream body in errors aids
	// debugging and never leaves the user's machine (localhost); the gateway
	// deliberately does not do this. The access-log middleware is the same one the
	// gateway runs — no reason for the local form to log differently.
	// ProofGuard answers X-0G-Proof as the gateway does (-content-proof).
	handler := openaiproxy.LogRequests(logger, openaiproxy.ProofGuard(f.ContentProofs(),
		openaiproxy.Handler(built.Clients[endpoint.Chat.Path], openaiproxy.WithVerboseUpstreamErrors())))
	srv := &http.Server{
		Addr:              *f.Listen,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,     // mitigate slow-header (Slowloris) clients
		IdleTimeout:       proxycli.IdleTimeout, // bound idle keep-alives; unset means unbounded
	}
	// Serve until a shutdown signal, then drain in-flight requests gracefully
	// (shared with the gateway so both forms handle SIGINT/SIGTERM identically). A
	// clean shutdown returns nil; only a real listen failure is a fatal error.
	logger.Info("sidecar listening", "listen", *f.Listen, "router_url", *f.RouterURL)
	err := proxycli.Serve(srv, logger)
	stopWarmer()
	if err != nil {
		logger.Error("sidecar server exited", "err", err)
		os.Exit(1)
	}
}

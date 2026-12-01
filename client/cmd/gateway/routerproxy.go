package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"strconv"
	"strings"

	"github.com/0gfoundation/0g-pc-e2ee/client/clientip"
	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/openaiproxy"
)

// newRouterProxy builds the gateway's catch-all: a reverse proxy that forwards
// every request NOT matched by a more specific route (the sealed
// POST /v1/chat/completions, plus /healthz) straight to the 0G
// router. Go's ServeMux serves the most specific pattern, so mounting this at
// "/" only ever catches otherwise-unmatched paths — it never shadows the sealed
// chat route. It lets a no-install / browser / thin client reach the router's
// non-sealed OpenAI surface (model catalog and discovery — GET /v1/models,
// /v1/service-types, /v1/providers) through the one origin it already talks to,
// instead of getting a 404 from the mux.
//
// SECURITY: this is a CLEARTEXT passthrough — it carries no E2EE seal, so the
// router sees whatever transits it in the clear. Every response it produces is
// marked X-0G-E2EE: none (openaiproxy.MarkE2EE, applied where this handler is
// mounted), so "the router read this one" is something a caller can see rather
// than infer.
//
// What may travel it is one of two things, and the difference is whether anybody
// DECIDED:
//
//   - Metadata and discovery, always. The model catalog and the provider list
//     carry no prompt, and this path exists for them.
//   - A sealed surface's sub-resources, and only because the global-entry
//     topology leaves a caller no other door
//     (see the endpoint.All loop in main.go). That content IS read by the router;
//     the marker is what keeps it disclosed rather than silent.
//
// Everything else must not. If a content-bearing endpoint that must stay
// end-to-end encrypted is later added to the router (e.g. /v1/completions, which
// carries the prompt), it MUST get its own row in endpoint.All and its own seal
// path — routing it through this proxy would hand that content to the untrusted
// router in the clear, defeating the gateway's whole purpose.
//
// A sealed surface's own POST never reaches here, in ANY spelling of its path. An
// earlier version of this note claimed that for "either spelling (with or without
// a trailing slash)", which was wrong and was wrong in the direction that matters:
// `%2F` and a differently-cased segment are two more spellings, both of them
// matched no pattern, and both of them arrived here with the prompt in the clear.
// sealedNamespaceGuard (main.go) now folds every spelling to the registered one
// before the mux matches, so the claim holds by construction rather than by
// enumeration — do not narrow it back to a list.
func newRouterProxy(target *url.URL, logger *slog.Logger) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		// Every request this proxy makes goes to the one router host, so it needs the
		// same server-sized idle-connection pool as the sealed path. Left nil,
		// ReverseProxy falls through to the process-global http.DefaultTransport and
		// its 2 idle connections per host — which would make this the one gateway path
		// still throttled that way, and the one sharing a pool with whatever else
		// happens to use the global default. It is not per-chat, but it IS per page
		// load for the browser clients this catch-all exists to serve (the model
		// catalog and discovery fan-out), so the concurrency is real.
		Transport: core.NewPooledTransport(),
		Rewrite: func(pr *httputil.ProxyRequest) {
			// Route the outbound to the router, preserving any base path on the
			// configured URL (…/api + /v1/models → …/api/v1/models) and merging query
			// params. SetURL also clears Out.Host, so the Transport sends the router's
			// host as the Host header (its TLS SNI / vhost routing needs that, not the
			// gateway's own listen host). We deliberately do NOT SetXForwarded: it
			// would hand the untrusted router our internal hostname, and an
			// X-Forwarded-For the router has no way to tell from a client's own.
			pr.SetURL(target)
			// The client's address, signed so the router can tell it from a forgery,
			// and the client program's name next to it (clientip). Stamp also drops
			// any X-0G-Client-IP set or X-0G-Client the client sent, which
			// ReverseProxy would otherwise copy through with every other inbound header.
			clientip.Stamp(pr.Out)
		},
		ModifyResponse: func(resp *http.Response) error {
			// The router runs its own CORS middleware off its own allowlist, and this
			// proxy copies upstream headers verbatim — so without this the browser would
			// see two Access-Control-Allow-Origin values (a hard failure: "contains
			// multiple values") whenever both the router and the gateway allowed the
			// origin, and the router's verdict whenever they disagreed. Strip them and
			// let the gateway's own middleware (openaiproxy.CORS, which wraps this
			// handler) be the single authority for what a browser may reach here.
			openaiproxy.StripCORSHeaders(resp.Header)
			// Same class of bug as the doubled CORS header above, and the same fix. The
			// E2EE marker is set on w.Header() before this proxy runs (MarkE2EE), and
			// ReverseProxy copies upstream headers with Add — so a router that ever
			// emitted this name would APPEND to ours, and a client reading the header
			// would see two contradictory values on one response. The router does not send
			// it today; this makes that fact stop mattering.
			openaiproxy.StripTransitHeaders(resp.Header)
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			// A transport-level failure reaching the router — this fires only when the
			// round trip never produced a response (connection refused, TLS, timeout); a
			// router that answers with its own 4xx/5xx is a successful proxy round trip
			// and passes through verbatim, never reaching here. The default handler logs
			// to a std logger the gateway doesn't use, so emit one redaction-safe line
			// (method and path only, no headers or body) and return 502 as the SAME JSON
			// envelope the sealed path uses, so a thin client parses errors identically
			// across both paths. The message is generic (the transport err — which can
			// carry the router host/port — goes only to the enclave log), and the source
			// is "upstream": like the sealed path, a failure reaching the router is
			// attributed upstream, not to a fault in this proxy.
			logger.Error("router passthrough failed", "method", r.Method, "path", openaiproxy.RedactJobPath(r.URL.Path), "err", err)
			openaiproxy.WriteError(w, http.StatusBadGateway, "upstream", "upstream request failed")
		},
	}
}

// rejectSourceFileProbes keeps repository metadata and dotenv file requests
// out of the Router upstream on cleartext passthrough paths.
func rejectSourceFileProbes(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// URL.Path is already decoded by net/http. Match whole segments so an
		// ordinary API identifier ending in ".git" can still pass through.
		segments := strings.Split(strings.ToLower(r.URL.Path), "/")
		for _, segment := range segments {
			switch segment {
			case ".git", ".git-credentials", ".github", ".gitlab-ci.yml", ".svn", ".hg", ".env":
			default:
				if !strings.HasPrefix(segment, ".env.") {
					continue
				}
			}
			probeNotFound(w, r)
			return
		}
		if isFileProbe(r.URL.Path) {
			probeNotFound(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// isFileProbe reports a request for a file rather than for one of the Router's
// API paths. The Router serves JSON by path (/v1/..., /status, /healthz) and has
// no static file surface, so when a scanner asks the Router's host for a file —
// gcp-credentials.json, .aws/credentials, bedrock/credentials.json, config/gcp.json
// — the answer can only be the Router's plain 404. Answering it here keeps the
// untrusted Router, and its rate limits, out of the path. On 2026-12-01 the
// gateway forwarded about 80 such credential-file probes per window (Router
// #4732, #4736).
//
// A file name is recognised by its extension or by living in a dot-directory
// (".aws/credentials", ".s3cfg"). The Router's own prefixes are exempt because an
// API path may end in a dotted name that is not a file (a model id, a version);
// that also exempts "/v1/<file>", which the Router answers with the same 404.
func isFileProbe(requestPath string) bool {
	lower := strings.ToLower(requestPath)
	// A path published as a file is one: the catalog allowlist names those the
	// gateway serves or caches by name.
	if cacheableCatalogPaths[lower] {
		return false
	}
	segments := strings.Split(lower, "/")
	if apiPath(segments) {
		return false
	}
	for i := len(segments) - 1; i >= 0; i-- {
		segment := segments[i]
		if segment == "" {
			continue
		}
		// Trailing junk a scanner appends to the same name ("%00", a space, ";",
		// a dot) is not part of it: strip it before reading the extension.
		name := strings.TrimRightFunc(segment, func(r rune) bool {
			return r <= ' ' || r == '\x7f' || r == '.' || r == ';'
		})
		return fileExtensions[path.Ext(name)] || strings.HasPrefix(segment, ".") || inDotDirectory(segments[:i])
	}
	return false
}

// inDotDirectory reports whether one of the segments above a file name is a
// dot-directory (".config/gcloud/credentials").
func inDotDirectory(parent []string) bool {
	for _, segment := range parent {
		if len(segment) > 1 && segment[0] == '.' {
			return true
		}
	}
	return false
}

var fileExtensions = map[string]bool{
	".json": true, ".yaml": true, ".yml": true, ".toml": true, ".ini": true, ".cfg": true, ".env": true,
	".pem": true, ".key": true, ".php": true, ".asp": true, ".aspx": true, ".jsp": true, ".txt": true,
	".xml": true, ".bak": true, ".old": true, ".save": true, ".tfvars": true, ".tfrc": true, ".js": true,
}

// apiPath is a path the Router serves from its own routes, plus its swagger docs
// (mounted when the Router does not run in release mode).
func apiPath(segments []string) bool {
	if len(segments) < 2 {
		return false
	}
	switch segments[1] {
	case "v1", "status", "healthz", "swagger":
		return true
	}
	return false
}

func probeNotFound(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	http.NotFound(w, r)
}

// maxKeylessPollBytes bounds how much of a keyless poll answer is read to check
// it. A cleartext completed image job is the provider's JSON (the router reads
// the broker's answer through a 32 MiB cap); a larger answer is refused rather
// than relayed unchecked.
const maxKeylessPollBytes = 48 << 20

// newKeylessPollProxy is the cleartext passthrough for a poll whose job id has
// no key segment (SPEC §7.5.4): a job this gateway did not seal, relayed as the
// catch-all would — with one check. A keyless poll answered with a SEALED frame
// is refused: without the key it cannot be opened, and relaying it would hand
// the caller ciphertext labelled as a cleartext result.
func newKeylessPollProxy(target *url.URL, logger *slog.Logger) http.Handler {
	p := newRouterProxy(target, logger)
	// Ask the router for an uncompressed answer. The check below reads the body
	// as JSON; a gzip'd one would not parse, and would be relayed unchecked.
	// (ReverseProxy forwards the caller's Accept-Encoding, and a Transport only
	// decompresses what it asked to be compressed itself.)
	rewrite := p.Rewrite
	p.Rewrite = func(pr *httputil.ProxyRequest) {
		rewrite(pr)
		pr.Out.Header.Del("Accept-Encoding")
	}
	strip := p.ModifyResponse
	p.ModifyResponse = func(resp *http.Response) error {
		if err := strip(resp); err != nil {
			return err
		}
		// Not asked for, so not expected; but a body this proxy cannot read as sent
		// is a body it cannot check, and an unchecked one is not relayed.
		if ce := resp.Header.Get("Content-Encoding"); ce != "" && !strings.EqualFold(ce, "identity") {
			return errKeylessPollUnreadable
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxKeylessPollBytes+1))
		_ = resp.Body.Close()
		if err != nil || len(body) > maxKeylessPollBytes {
			return errKeylessPollUnreadable
		}
		var top map[string]json.RawMessage
		if json.Unmarshal(body, &top) == nil {
			if _, sealed := top["_e2ee"]; sealed {
				return errKeylessPollSealed
			}
		}
		resp.Body = io.NopCloser(bytes.NewReader(body))
		resp.ContentLength = int64(len(body))
		resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
		return nil
	}
	fallback := p.ErrorHandler
	p.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		switch {
		case errors.Is(err, errKeylessPollSealed):
			openaiproxy.WriteError(w, http.StatusBadGateway, "gateway",
				"this job's result is end-to-end encrypted; poll it with the job id the submit returned, which carries its key")
		case errors.Is(err, errKeylessPollUnreadable):
			openaiproxy.WriteError(w, http.StatusBadGateway, "upstream", "poll response unreadable or too large")
		default:
			fallback(w, r, err)
		}
	}
	return p
}

var (
	errKeylessPollSealed     = errors.New("keyless poll answered with a sealed frame")
	errKeylessPollUnreadable = errors.New("keyless poll answer unreadable")
)

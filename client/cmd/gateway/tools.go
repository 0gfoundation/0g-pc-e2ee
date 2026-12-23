package main

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/cmd/internal/proxycli"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/openaiproxy"
)

// The tool loop's settings' built-in values (design v3 K20). None turns a tool
// on: only a `tool:` entry of -seal-models does (sealModels.toolsOn).
const (
	// defaultToolLoopMaxInFlight is -tool-loop-max-inflight's: a quarter of the
	// small machine's -max-inflight (32), until a load test of the loop sets it.
	defaultToolLoopMaxInFlight = 8
	// defaultToolLoopMaxPDF is -tool-loop-max-pdf-inflight's: four 7 MiB PDFs in
	// flight, a few hundred MiB at most.
	defaultToolLoopMaxPDF = 4
	// defaultFileCacheTTL and defaultFileCacheBytes are -file-cache-ttl's and
	// -file-cache-bytes': an hour, and 256 MiB of parsed text.
	defaultFileCacheTTL   = time.Hour
	defaultFileCacheBytes = 256 << 20
)

// toolsGuard keeps the tools namespace (endpoint.ToolsPath) off the cleartext
// catch-all, whatever -seal-models says (design v3 K10). Exactly `GET
// /v1/tools`, the router's catalog, and its HEAD go on to the catch-all as on
// main; every other method, spelling or path in the namespace is refused here
// with 404 (contract v2 §4.3), unread and unforwarded, since a request there
// may carry a tool's input that the router must not see in the clear. Running
// a tool is the tool loop's, inside a chat request.
//
// It decides by endpoint.ToolsRefused: on the decoded path, as sent and
// cleaned, without regard to case (so `/V1/tools`, `/v1/tools/`,
// `//v1/tools/run` and `/v1/x/../tools` are refused, whichever of them ServeMux
// would match), and on the path as spelled (URL.RawPath). The RawPath check is
// required: `/v1%2Ftools` decodes to the catalog's path, and only its spelling
// tells it apart. A path that only begins with the letters, such as
// `/v1/tools-x`, `/v1/tools.` or `/v1/tools;x/run`, is not in the namespace and
// is forwarded as on main.
func toolsGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !endpoint.ToolsRefused(r.Method, r.URL.Path, r.URL.RawPath) {
			next.ServeHTTP(w, r)
			return
		}
		openaiproxy.RefuseToolsPath(w, r)
	})
}

// toolLoopLimits are -tool-loop-max-inflight and -tool-loop-max-pdf-inflight.
type toolLoopLimits struct{ requests, pdfs int }

// parseToolLoopLimits checks the two limits: 0 is no cap of the loop's own,
// as for -max-inflight, and a negative value fails startup rather than quietly
// meaning no cap.
func parseToolLoopLimits(requests, pdfs int) (toolLoopLimits, error) {
	if requests < 0 || pdfs < 0 {
		return toolLoopLimits{}, fmt.Errorf("-tool-loop-max-inflight %d / -tool-loop-max-pdf-inflight %d: must not be negative", requests, pdfs)
	}
	return toolLoopLimits{requests: requests, pdfs: pdfs}, nil
}

// fileCacheConfig is -file-cache-ttl and -file-cache-bytes: either at 0 turns
// the tool loop's cache of parsed PDF text off.
type fileCacheConfig struct {
	ttl   time.Duration
	bytes int64
}

// parseFileCacheConfig reads -file-cache-ttl and -file-cache-bytes. A value
// that does not parse, or is negative, fails startup rather than quietly
// running with another cache than the one configured.
func parseFileCacheConfig(ttl string, bytes int64) (fileCacheConfig, error) {
	d, err := time.ParseDuration(ttl)
	if err != nil {
		return fileCacheConfig{}, fmt.Errorf("-file-cache-ttl %q: %w", ttl, err)
	}
	if d < 0 || bytes < 0 {
		return fileCacheConfig{}, fmt.Errorf("-file-cache-ttl %q / -file-cache-bytes %d: must not be negative", ttl, bytes)
	}
	return fileCacheConfig{ttl: d, bytes: bytes}, nil
}

// envOrNonEmpty is the env value of key, or def when it is unset or empty: an
// empty value is the default, as for the integer knobs (a compose file's
// KEY=${KEY:-}).
func envOrNonEmpty(key, def string) string {
	if v := strings.TrimSpace(proxycli.EnvOr(key, "")); v != "" {
		return v
	}
	return def
}

// gatewayBuildOptions are what the gateway builds its clients with: every
// surface, and the rows of the tools -seal-models turns on when responses are
// verified (verify), the loop's precondition (design v3 K2, K3). Without it no
// tool row is built: its providers would be warmed for a loop that cannot run.
func gatewayBuildOptions(s sealModels, verify bool) []proxycli.BuildOption {
	opts := []proxycli.BuildOption{proxycli.Serves(endpoint.All...)}
	if s.toolsOn() && verify {
		opts = append(opts, proxycli.ServesTools(s.toolNames()...))
	}
	return opts
}

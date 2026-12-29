package main

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/cmd/internal/proxycli"
	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/openaiproxy"
	"github.com/0gfoundation/0g-pc-e2ee/client/toolloop"
)

// The tool loop's settings' built-in values (design v3 K20). None turns a tool
// on: only a `tool:` entry of -seal-models does (sealModels.toolsOn).
const (
	// defaultToolLoopMaxInFlight is -tool-loop-max-inflight's, until a load test
	// of the loop sets it. It keeps the loop, whose requests last longest, from
	// taking every slot of -max-inflight, which counts them too; where that is
	// no larger (a small machine) it does not, and main logs so. Of a loop
	// request, the caller's body is held as it came (toolloop's conversation),
	// but a round's buffered answer is held decoded, which for an answer of many
	// tiny values is many times its size (at most 16 MiB sealed). One with files
	// holds their bytes too until they are read, a PDF's also while it waits for
	// its turn, and then their text beside the body.
	defaultToolLoopMaxInFlight = 64
	// defaultToolLoopMaxPerCaller is -tool-loop-max-per-caller's: a quarter of
	// the cap above.
	defaultToolLoopMaxPerCaller = 16
	// defaultToolLoopMaxPDF is -tool-loop-max-pdf-inflight's: four 7 MiB PDFs in
	// flight, a few hundred MiB at most. Those waiting for a slot are bounded by
	// the caps above alone.
	defaultToolLoopMaxPDF = 4
	// defaultToolLoopMaxPDFPerCaller is -tool-loop-max-pdf-per-caller's: half of
	// the cap above. A PDF that takes its whole time and is refused costs its
	// sender nothing, so without it one key could keep every slot.
	defaultToolLoopMaxPDFPerCaller = 2
	// defaultToolLoopMaxOCR is -tool-loop-max-ocr-inflight's: two requests of the
	// most pages and some.
	defaultToolLoopMaxOCR = 24
	// defaultFileCacheTTL and defaultFileCacheBytes are -file-cache-ttl's and
	// -file-cache-bytes': an hour, and 256 MiB of parsed text (and pictures of scanned pages).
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

// toolLoopLimits are -tool-loop-max-inflight, -tool-loop-max-per-caller,
// -tool-loop-max-pdf-inflight, -tool-loop-max-pdf-per-caller and
// -tool-loop-max-ocr-inflight.
type toolLoopLimits struct{ requests, perCaller, pdfs, pdfsPerCaller, ocrPages int }

// sharesAll reports whether loop requests can take every slot of -max-inflight,
// maxInFlight (0: no such cap, so none to take).
func (l toolLoopLimits) sharesAll(maxInFlight int) bool {
	return maxInFlight > 0 && (l.requests == 0 || l.requests >= maxInFlight)
}

// oneCallerTakesAll reports whether one API key's loop requests can take every
// slot of the loop's own cap (none: no slot of its own to take).
func (l toolLoopLimits) oneCallerTakesAll() bool {
	return l.requests > 0 && (l.perCaller == 0 || l.perCaller >= l.requests)
}

// oneCallerTakesAllPDFs is oneCallerTakesAll of the PDFs parsed at once: a caller
// has one at a time in each of its requests, so perCaller bounds them too.
func (l toolLoopLimits) oneCallerTakesAllPDFs() bool {
	return l.pdfs > 0 && (l.pdfsPerCaller == 0 || l.pdfsPerCaller >= l.pdfs) && (l.perCaller == 0 || l.perCaller >= l.pdfs)
}

// parseToolLoopLimits checks the limits: 0 is no cap of the loop's own,
// as for -max-inflight, and a negative value fails startup rather than quietly
// meaning no cap.
func parseToolLoopLimits(l toolLoopLimits) (toolLoopLimits, error) {
	if l.requests < 0 || l.perCaller < 0 || l.pdfs < 0 || l.pdfsPerCaller < 0 || l.ocrPages < 0 {
		return toolLoopLimits{}, fmt.Errorf("-tool-loop-max-inflight %d / -tool-loop-max-per-caller %d / -tool-loop-max-pdf-inflight %d / -tool-loop-max-pdf-per-caller %d / -tool-loop-max-ocr-inflight %d: must not be negative",
			l.requests, l.perCaller, l.pdfs, l.pdfsPerCaller, l.ocrPages)
	}
	return l, nil
}

// fileCacheConfig is -file-cache-ttl and -file-cache-bytes: either at 0 turns
// the tool loop's cache of parsed PDF text off.
type fileCacheConfig struct {
	ttl   time.Duration
	bytes int64
}

// tooSmall reports whether the cache is on and yet what is kept of one PDF may
// not fit: its text, and with ocr the pictures of its scanned pages.
func (c fileCacheConfig) tooSmall(ocr bool) bool {
	least := int64(toolloop.MaxFileText)
	if ocr {
		least = toolloop.MaxScannedFile
	}
	return c.ttl > 0 && c.bytes > 0 && c.bytes < least
}

// loopClients are the clients of the loop's tools: those of the tool rows and,
// for file_ocr, the chat surface's, which its calls are requests on.
func loopClients(s sealModels, rows, surfaces map[string]*core.Client) map[string]*core.Client {
	if !s.tools[toolloop.ToolFileOCR] {
		return rows
	}
	out := map[string]*core.Client{toolloop.ToolFileOCR: surfaces[endpoint.Chat.Path]}
	for row, c := range rows {
		out[row] = c
	}
	return out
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
	if rows := s.toolRows(); len(rows) > 0 && verify {
		opts = append(opts, proxycli.ServesTools(rows...))
	}
	return opts
}

// toolLoopFor is the tool loop of the tools s turns on, nil when none is
// (design v3 K6a: then nothing of the loop is mounted). unavailable is why
// the loop cannot run on this gateway, "" when it can (K3, K19): responses
// not verified (-verify-responses), quotes not verified (-attest), no router
// to reach the tools (direct-broker mode), or a tool's client missing, which
// is said of the requests that need that tool alone. A request the loop would
// serve is then refused with 501 (E8), unless its caller sent
// X-0G-Encrypted-Transit: preferred.
func toolLoopFor(s sealModels, verify, attest, routerMode bool, tools map[string]*core.Client, limits toolLoopLimits, cache fileCacheConfig) (loop *openaiproxy.ToolLoop, unavailable string) {
	if !s.toolsOn() {
		return nil, ""
	}
	on := map[string]bool{}
	for name, row := range toolEntryNames {
		if s.tools[row] {
			on[name] = true
		}
	}
	switch {
	case !verify:
		unavailable = "-verify-responses is off"
	case !attest:
		unavailable = "-attest is off"
	case !routerMode:
		unavailable = "direct-broker mode (-provider-url): there is no router to reach the tools"
	}
	loop = &openaiproxy.ToolLoop{On: on, Tools: tools, MaxInFlight: limits.requests, MaxPerCaller: limits.perCaller, MaxPDFInFlight: limits.pdfs, MaxPDFPerCaller: limits.pdfsPerCaller, MaxOCRInFlight: limits.ocrPages,
		FileCacheTTL: cache.ttl, FileCacheBytes: cache.bytes, Unavailable: unavailable}
	// The reason is the loop's own, whichever it refuses on: those checked
	// here, or one the loop checks (a tool's client missing among them).
	return loop, loop.Reason()
}

// toolLoopNames are the tools l turns on, by their -seal-models name, sorted.
func toolLoopNames(l *openaiproxy.ToolLoop) []string {
	var out []string
	if l != nil {
		for name, on := range l.On {
			if on {
				out = append(out, name)
			}
		}
	}
	slices.Sort(out)
	return out
}

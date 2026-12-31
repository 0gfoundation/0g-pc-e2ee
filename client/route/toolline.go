package route

// toolline.go is what sets the tool machines (tool lines, TeeTool) apart from the TeeTLS
// lines, whose discovery, quote checks and cache they share (teetls.go, TeeLines).
//
//   - They are listed only by GET /v1/providers?service_type=tool. A tool line is an
//     address in that catalog that also has the 0x00000002 prefix: neither alone makes one.
//   - They name no vendor, so a request carries no _teetls_route, and a signature no
//     routing proof.
//   - Their checks are always enforced, whatever -teetls, -provider-enforce and
//     -runtime-releases say: the OS image needs a PROVIDER_OS_IMAGE record in force and the
//     compose a PROVIDER_TOOL_COMPOSE one (Kind 5). There is no runtime release check:
//     nothing on the machine can replace an image its compose pins.
//   - A tool request goes to a tool line only, never to a tool broker on chain, and an
//     inference request never goes to a tool line.
//
// Kind 5 approves the code. Anyone can boot an approved compose, so like Kind 4 it does
// not show that 0G operates the machine.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/dcap"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/metrics"
	"github.com/0gfoundation/0g-pc-e2ee/client/registry"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/proof"
)

const (
	toolLineAddressPrefix = "0x00000002"
	// maxToolLines bounds the catalog. Every line goes in the block header of a request that
	// is not sealed, of which the router takes 100 addresses.
	maxToolLines = 32
)

// toolServiceType is the one service type every tool row has.
var toolServiceType = endpoint.WebSearch.ServiceType

func isToolLineAddress(address string) bool {
	return strings.HasPrefix(strings.ToLower(address), toolLineAddressPrefix)
}

// NewToolLines is NewTeeLines for the tool lines.
func NewToolLines(cfg dcap.Config, logger *slog.Logger) *TeeLines {
	d := NewTeeLines(cfg, logger)
	d.tool = true
	return d
}

// WithToolLines sends tool requests to the tool lines alone. With a nil lines the tool
// lines were asked for and cannot be used, and every tool request is left without a
// provider: it must not go to a broker on chain instead. It needs WithProviderRecords and
// WithProviderOSRecords, without which no line passes.
func WithToolLines(lines *TeeLines) Option {
	return func(r *Router) {
		r.toolLinesOnly, r.tools = true, lines
		if lines != nil && r.logger == nil {
			r.logger = lines.logger
		}
	}
}

func (r *Router) toolEnforced() bool {
	return r.tools != nil && r.osRecords != nil && r.records != nil
}

// kindName is what a log line or an error calls l.
func (l *teeLine) kindName() string {
	if l.tool {
		return "TeeTool"
	}
	return "TeeTLS"
}

// recordKind is the registry record that must approve l's compose.
func (l *teeLine) recordKind() uint8 {
	if l.tool {
		return registry.KindProviderToolCompose
	}
	return registry.KindProviderTeeTLSCompose
}

// toolOrigins is the origin of each tool line the catalog lists, "" where its rows
// disagree: a line has a row for each of its tools.
func toolOrigins(pl providerListResponse) (map[string]string, error) {
	origins := make(map[string]string)
	for _, row := range pl.Data {
		addr := strings.ToLower(row.Address)
		if row.ServiceType != toolServiceType || !isToolLineAddress(addr) || !isAddress(addr) {
			continue
		}
		if old, ok := origins[addr]; ok && old != row.Endpoint {
			origins[addr] = ""
		} else {
			origins[addr] = row.Endpoint
		}
		if len(origins) > maxToolLines {
			return nil, errors.New("too many tool lines")
		}
	}
	return origins, nil
}

// toolLineAddresses is every address the catalog lists as a tool line, usable or not.
func (r *Router) toolLineAddresses() []string {
	if r.tools == nil {
		return nil
	}
	var out []string
	for addr := range r.tools.snapshot() {
		out = append(out, addr)
	}
	return out
}

// splitToolLines takes the tool lines out of an inference request's candidates.
func (r *Router) splitToolLines(providers []previewProvider) (rest, tools []previewProvider) {
	listed := r.toolLineAddresses()
	if len(listed) == 0 {
		return providers, nil
	}
	for _, p := range providers {
		if slices.Contains(listed, strings.ToLower(p.Address)) {
			tools = append(tools, p)
		} else {
			rest = append(rest, p)
		}
	}
	return rest, tools
}

// toolLineProvider is the provider a tool request is sealed to: q's keys, and l's own
// endpoint for the signature. The response is always bound, as the machine refuses a
// request without _bind. The empty identity takes one the caller forwarded off the
// request: the router refuses a tool request that has one.
func toolLineProvider(l *teeLine, p previewProvider, up string, q quoteResult) core.Provider {
	none := ""
	return core.Provider{
		ToolLine: true,
		URL:      up, Endpoint: l.Endpoint, Address: p.Address,
		RouterProviderIdentity: &none, Model: p.CanonicalID,
		EncPubKey: q.encPub, SignerAddr: q.signer, BindResponse: true,
	}
}

// approveToolCompose requires the PROVIDER_TOOL_COMPOSE record of l's compose. approveLine
// has checked the OS image.
func (r *Router) approveToolCompose(ctx context.Context, l *teeLine, f recordFacts) error {
	v := r.awaitRecord(ctx, l.Address, f)
	if v.verdict == VerdictPass {
		return nil
	}
	why := strings.Join(v.why, "; ")
	r.logger.Warn("tool line refused: the registry does not approve its compose",
		"line", l.Address, "registry", v.verdict, "record", v.recordID, "why", why)
	return upstream(0, refusal(fmt.Errorf("TeeTool compose not approved: %s (%s)", v.verdict, why)))
}

// decodeToolProof reads a tool line's signature. A reply that does not decode, or names a
// signer other than the quote's, is refused here as invalid and not as missing. Whether the
// signature is one, and is over this request and response, core checks.
func decodeToolProof(body []byte, p core.Provider) (proof.ChatSignature, error) {
	var s proof.ChatSignature
	if json.Unmarshal(body, &s) != nil {
		return proof.ChatSignature{}, errors.New("invalid TeeTool proof")
	}
	if !strings.EqualFold(s.SigningAddress, p.SignerAddr) {
		return proof.ChatSignature{}, errors.New("TeeTool proof is by another signer")
	}
	return s, nil
}

// warmToolLines is a full sweep of the tool lines: the catalog, then every line's quote and
// approvals. Readiness and the warmer's own counters do not include them, so the gauge and
// the warnings are what says a tool cannot run.
func (r *Router) warmToolLines(ctx context.Context) {
	if err := r.refreshCatalog(ctx, r.tools, true); err != nil && ctx.Err() == nil {
		r.tools.logger.Warn("warmer: tool line catalog unavailable", "err", err)
	} else if err == nil {
		for addr, line := range r.tools.snapshot() {
			if line == nil {
				r.tools.logger.Warn("warmer: tool line refused: its endpoint in the catalog is missing, is no Phala origin, or differs between its rows", "line", addr)
			}
		}
	}
	r.verifyLines(ctx, r.tools, true)
	if ready, total := r.publishReadyToolLines(ctx); ready == 0 && ctx.Err() == nil {
		r.tools.logger.Warn("warmer: no tool line is usable, tool calls will fail", "listed", total)
	}
}

// recheckToolLines tries the lines that are not ready again, between sweeps.
func (r *Router) recheckToolLines(ctx context.Context) {
	r.verifyLines(ctx, r.tools, false)
	r.publishReadyToolLines(ctx)
}

func (r *Router) publishReadyToolLines(ctx context.Context) (ready, total int) {
	ready, total = r.countReady(r.tools)
	if ctx.Err() == nil {
		metrics.WarmerReadyToolLines(ready)
	}
	return ready, total
}

func (r *Router) runToolWarmer(ctx context.Context, interval time.Duration) {
	runLineWarmer(ctx, interval, r.warmToolLines, r.recheckToolLines)
}

package main

import (
	"bytes"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/openaiproxy"
)

// toolRows is every tool, so a tool added later is held to the same rules.
func toolRows(t *testing.T) []endpoint.Endpoint {
	t.Helper()
	var rows []endpoint.Endpoint
	for _, ep := range endpoint.All {
		if ep.Tool != "" {
			rows = append(rows, ep)
		}
	}
	if len(rows) < 3 {
		t.Fatalf("%d tool rows, want web-search, web-fetch and file-parse at least", len(rows))
	}
	return rows
}

const toolArgs = `{"url":"` + toolSecret + `","filename":"` + toolSecret + `","file_data":"` + toolSecret + `"}`

// One `tool:*` serves every tool; without it none is, and either way the
// arguments stay here. The log and the refusals do not carry them either.
func TestEveryToolIsSealedOrRefused(t *testing.T) {
	for _, ep := range toolRows(t) {
		for _, csv := range []string{"", ep.Tool, "tool:*", "*"} {
			for _, transit := range []string{"", "off", "preferred"} {
				var log bytes.Buffer
				rr := &recordingRouter{reply: `{"providers":[{"address":"0x` + strings.Repeat("a", 40) +
					`","canonical_id":"` + ep.Tool + `","endpoint":"http://127.0.0.1:1"}]}`}
				gw := toolsGateway(t, rr, entryPolicy{sealModels: mustSealModels(t, csv)}, slog.New(slog.NewJSONHandler(&log, nil)))
				resp, e, raw := toolCall(t, http.MethodPost, gw.URL+ep.Path, toolArgs, transit)
				gw.Close() // flushes the log
				paths, _, bodies := rr.snapshot()
				if served := csv == "tool:*" || csv == "*"; served {
					if resp.StatusCode != http.StatusBadGateway || len(paths) != 1 || paths[0] != "POST /v1/routing/preview" {
						t.Errorf("%s, %q, %q: status %d, the router saw %v: %s", ep.Tool, csv, transit, resp.StatusCode, paths, raw)
					}
				} else if resp.StatusCode != http.StatusNotImplemented || e["code"] != "tools_not_enabled" || len(paths) != 0 {
					t.Errorf("%s, %q, %q: status %d, the router saw %v: %s", ep.Tool, csv, transit, resp.StatusCode, paths, raw)
				}
				if strings.Contains(strings.Join(bodies, "")+log.String()+raw, toolSecret) {
					t.Errorf("%s, %q, %q: the arguments left the sealed path", ep.Tool, csv, transit)
				}
			}
		}
	}
}

// toolCap is the body cap a tool's surface applies.
func toolCap(ep endpoint.Endpoint) int {
	if ep.MaxRequestBytes > 0 {
		return int(ep.MaxRequestBytes)
	}
	return openaiproxy.MaxRequestBytes
}

// argsOfSize is a tool body of exactly n bytes.
func argsOfSize(n int) string {
	const open, closing = `{"file_data":"`, `"}`
	return open + strings.Repeat("A", n-len(open)-len(closing)) + closing
}

// A body over the tool's cap is a 413 and goes nowhere: not even under a seal
// list, where a model's body may be up to twice the size because it may be
// cleartext. Text tools have a cap far below the file tool's.
func TestToolBodyOverTheCapIsRefused(t *testing.T) {
	for _, ep := range toolRows(t) {
		for _, csv := range []string{"*", "tool:*", "0gm-1.0-35b-a3b,tool:*"} {
			for _, transit := range []string{"", "off", "preferred"} {
				rr := &recordingRouter{}
				gw := toolsGateway(t, rr, entryPolicy{sealModels: mustSealModels(t, csv)}, discardLogger())
				resp, e, raw := toolCall(t, http.MethodPost, gw.URL+ep.Path, argsOfSize(toolCap(ep)+1), transit)
				if resp.StatusCode != http.StatusRequestEntityTooLarge || e["message"] != "request body too large" {
					t.Errorf("%s, %q, %q: status %d: %.200s", ep.Tool, csv, transit, resp.StatusCode, raw)
				}
				wantNothingSent(t, rr)
			}
		}
	}
	for _, ep := range []endpoint.Endpoint{endpoint.WebSearch, endpoint.WebFetch} {
		if got := toolCap(ep); got != 64<<10 {
			t.Errorf("%s: cap %d, want 64 KiB", ep.Tool, got)
		}
	}
	if got := toolCap(endpoint.FileParse); got != openaiproxy.MaxRequestBytes {
		t.Errorf("file-parse: cap %d, want MaxRequestBytes", got)
	}
}

// A body at the cap is read and sealed: the router sees only the preview.
func TestToolBodyAtTheCapIsServed(t *testing.T) {
	for _, ep := range toolRows(t) {
		rr := &recordingRouter{}
		gw := toolsGateway(t, rr, entryPolicy{sealModels: mustSealModels(t, "tool:*")}, discardLogger())
		resp, _, raw := toolCall(t, http.MethodPost, gw.URL+ep.Path, argsOfSize(toolCap(ep)), "")
		paths, _, _ := rr.snapshot()
		if resp.StatusCode == http.StatusRequestEntityTooLarge || len(paths) != 1 || paths[0] != "POST /v1/routing/preview" {
			t.Errorf("%s: status %d, the router saw %v: %.200s", ep.Tool, resp.StatusCode, paths, raw)
		}
	}
}

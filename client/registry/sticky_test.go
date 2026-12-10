package registry

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// A failure to check the chain id or read the finalized block is kept for the run:
// later records are Unknown at once instead of each waiting on the node again.
func TestCheckKeepsChainAndFinalizedFailures(t *testing.T) {
	for _, c := range []struct {
		name   string
		answer func(method string) (status int, result string)
		calls  int // requests over the whole run
		hasWhy string
	}{
		{"node down", func(string) (int, string) { return http.StatusServiceUnavailable, "" }, 1, "eth_chainId"},
		{"wrong chain", func(string) (int, string) { return http.StatusOK, `"0x1"` }, 1, "serves chain 1, not 16602"},
		{"finalized unreadable", func(m string) (int, string) {
			if m == "eth_chainId" {
				return http.StatusOK, `"0x40da"`
			}
			return http.StatusOK, `null`
		}, 2, "finalized block"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var mu sync.Mutex
			var methods []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req struct {
					ID     json.RawMessage `json:"id"`
					Method string          `json:"method"`
				}
				_ = json.NewDecoder(r.Body).Decode(&req)
				mu.Lock()
				methods = append(methods, req.Method)
				mu.Unlock()
				status, result := c.answer(req.Method)
				w.WriteHeader(status)
				if status == http.StatusOK {
					_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(req.ID) + `,"result":` + result + `}`))
				}
			}))
			defer srv.Close()

			g := &Registry{Env: EnvStaging, ChainID: ChainTestnet,
				Deployments: []Deployment{{Address: "0x5FbDB2315678afecb367f032d93F642f64180aa3", FromBlock: 11}},
				RPC:         &RPC{URL: srv.URL}}
			issued := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
			// Two certificates' worth of records: V4 and V6 each.
			for i := 0; i < 4; i++ {
				v := g.Check(context.Background(), uint8(i%2), digest32("a1"), nil, issued)
				if v.Outcome != Unknown || !strings.Contains(v.Detail, c.hasWhy) || v.Deployment != nil {
					t.Fatalf("check %d: %s %q, deployment %v; want unknown naming %q, no deployment", i, v.Outcome, v.Detail, v.Deployment, c.hasWhy)
				}
			}
			if len(methods) != c.calls {
				t.Errorf("%d requests %v, want %d", len(methods), methods, c.calls)
			}
		})
	}
}

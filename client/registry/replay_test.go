package registry

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// The scenario (testdata/record.sh): two real PCRegistry deployments on anvil, chain
// 16602, every record with an empty scope. Times are seconds after t0.
//
//	100  deploy reg1             600  retire b1
//	200  publish a1 (gateway)    700  revoke c1
//	300  publish b1              800  markCompromised e1 from its eff
//	400  publish c1              1000 deploy reg2 (reg1 ends)
//	500  publish e1 (os image)   1050 reg2: os image timelock 200 blocks
//	                             1100 publish a2 in reg2
//	later, in reg2: publish 91 (os image), final but its eff is not; then publish 92,
//	not final. "late" is the last block's time.
//
// A certificate issued before 100 is judged by reg1's records as backfilled ones.
type scenario struct {
	T0          int64        `json:"t0"`
	Late        int64        `json:"late"`
	Deployments []Deployment `json:"deployments"`
}

type checkCase struct {
	name    string
	chainID uint64
	kind    uint8
	digest  string // hex, left-padded to 32 bytes
	scope   []byte
	at      int64 // issuance, seconds after t0; -1: the late publication's time
	want    Outcome
	detail  string // substring of Detail
	dep     int    // index of the deciding deployment; -1 none
}

var checkCases = []checkCase{
	{"approved", ChainTestnet, KindGateway, "a1", nil, 250, Approved, "effective from block", 0},
	{"issued before effective", ChainTestnet, KindGateway, "a1", nil, 150, Rejected, "after the certificate was issued", 0},
	{"issued in the same second as eff", ChainTestnet, KindGateway, "a1", nil, 200, Approved, "", 0},
	{"before the first deployment, backfilled", ChainTestnet, KindGateway, "a1", nil, 50, Approved, "backfilled record", 0},
	{"before the first deployment, backfilled and retired", ChainTestnet, KindGateway, "b1", nil, 50, Approved, "backfilled record", 0},
	{"before the first deployment, not backfilled", ChainTestnet, KindGateway, "ff", nil, 50, Rejected, "not backfilled", 0},
	{"before the first deployment, backfilled and revoked", ChainTestnet, KindGateway, "c1", nil, 50, Rejected, "was revoked at block", 0},
	{"retired, issued before", ChainTestnet, KindGateway, "b1", nil, 350, Approved, "still trusted", 0},
	{"retired, issued after", ChainTestnet, KindGateway, "b1", nil, 650, Rejected, "was retired at block", 0},
	{"revoked", ChainTestnet, KindGateway, "c1", nil, 450, Rejected, "was revoked at block", 0},
	{"compromised", ChainTestnet, KindOSImage, "e1", nil, 550, Rejected, "was compromised from block", 0},
	{"unknown digest", ChainTestnet, KindGateway, "ff", nil, 250, Rejected, "is not in the registry", 0},
	{"wrong kind", ChainTestnet, KindOSImage, "a1", nil, 250, Rejected, "is not in the registry", 0},
	{"wrong scope", ChainTestnet, KindGateway, "a1", ProviderScope([20]byte{19: 0xaa}), 250, Rejected, "is not in the registry", 0},
	{"records are not carried over", ChainTestnet, KindGateway, "a1", nil, 1150, Rejected, "is not in the registry", 1},
	{"second deployment", ChainTestnet, KindGateway, "a2", nil, 1150, Approved, "", 1},
	{"second deployment's record, issued under the first", ChainTestnet, KindGateway, "a2", nil, 900, Rejected, "is not in the registry", 0},
	{"effective after the finalized block", ChainTestnet, KindOSImage, "91", nil, -1, Rejected, "after the finalized block", 1},
	{"published after the finalized block", ChainTestnet, KindGateway, "92", nil, -1, Rejected, "is not in the registry", 1},
	{"wrong chain", ChainMainnet, KindGateway, "a1", nil, 250, Unknown, "serves chain 16602, not 16661", -1},
}

func (s scenario) issued() time.Time { return time.Unix(s.T0+250, 0) }

func loadScenario(t *testing.T) scenario {
	t.Helper()
	raw, err := os.ReadFile("testdata/scenario.json")
	if err != nil {
		t.Fatal(err)
	}
	var s scenario
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

func digest32(h string) [32]byte {
	var d [32]byte
	b, err := decodeHex("0x" + strings.Repeat("0", 64-len(h)) + h)
	if err != nil {
		panic(err)
	}
	copy(d[:], b)
	return d
}

func (c checkCase) run(s scenario, url string, hc *http.Client) Verdict {
	g := &Registry{Env: EnvStaging, ChainID: c.chainID, Deployments: s.Deployments, RPC: &RPC{URL: url, Client: hc}}
	at := c.at
	if at < 0 {
		at = s.Late - s.T0
	}
	// Half a second in, as an SCT has milliseconds a block timestamp does not.
	issued := time.Unix(s.T0+at, 500e6)
	return g.Check(context.Background(), c.kind, digest32(c.digest), c.scope, issued)
}

func (c checkCase) assert(t *testing.T, s scenario, v Verdict) {
	t.Helper()
	if v.Outcome != c.want || !strings.Contains(v.Detail, c.detail) {
		t.Errorf("%s: %s %q, want %s containing %q", c.name, v.Outcome, v.Detail, c.want, c.detail)
	}
	if want := strings.HasPrefix(c.name, "before the first deployment"); v.Backfilled != want {
		t.Errorf("%s: backfilled %v, want %v", c.name, v.Backfilled, want)
	}
	switch {
	case c.dep < 0 && v.Deployment != nil:
		t.Errorf("%s: decided by %s, want no deployment", c.name, v.Deployment.Address)
	case c.dep >= 0 && (v.Deployment == nil || v.Deployment.Address != s.Deployments[c.dep].Address):
		t.Errorf("%s: deployment %+v, want %s", c.name, v.Deployment, s.Deployments[c.dep].Address)
	}
}

// rpcKey identifies a request by method and params, ignoring its id.
func rpcKey(body []byte) (string, json.RawMessage, error) {
	var req struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		return "", nil, err
	}
	p := strings.ReplaceAll(string(req.Params), " ", "")
	if p == "" || p == "null" {
		p = "[]"
	}
	return req.Method + " " + p, req.ID, nil
}

// replay serves the RPC traffic record.sh captured.
func replay(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("testdata/rpc.json")
	if err != nil {
		t.Fatal(err)
	}
	var tape map[string]json.RawMessage
	if err := json.Unmarshal(raw, &tape); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		key, id, err := rpcKey(body)
		resp, ok := tape[key]
		if err != nil || !ok {
			http.Error(w, "not recorded: "+key, http.StatusNotFound)
			return
		}
		var env map[string]json.RawMessage
		_ = json.Unmarshal(resp, &env)
		env["jsonrpc"], env["id"] = json.RawMessage(`"2.0"`), id
		_ = json.NewEncoder(w).Encode(env)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// TestCheckReplay runs every case against the RPC traffic record.sh captured.
func TestCheckReplay(t *testing.T) {
	s, url := loadScenario(t), replay(t)
	for _, c := range checkCases {
		c.assert(t, s, c.run(s, url, nil))
	}
}

// A record keeps its own state in the deployment that holds it, whichever is current.
func TestCheckEach(t *testing.T) {
	s, url := loadScenario(t), replay(t)
	for _, c := range []struct {
		name, digest string
		chain        uint64
		at           int64 // seconds after t0
		want         []string
	}{
		{"left behind", "a1", ChainTestnet, 1150, []string{"approved", "absent"}},
		{"only in the second", "a2", ChainTestnet, 1150, []string{"absent", "approved"}},
		{"registry unreadable", "a1", ChainMainnet, 1150, []string{"unknown"}},
	} {
		g := &Registry{Env: EnvStaging, ChainID: c.chain, Deployments: s.Deployments, RPC: &RPC{URL: url}}
		var got []string
		for _, v := range g.CheckEach(context.Background(), KindGateway, digest32(c.digest), nil, time.Unix(s.T0+c.at, 0)) {
			got = append(got, v.State())
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// recorder is an http.RoundTripper that keeps each JSON-RPC answer by request.
type recorder struct {
	mu   sync.Mutex
	tape map[string]json.RawMessage
}

func (rec *recorder) RoundTrip(r *http.Request) (*http.Response, error) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	key, _, err := rpcKey(body)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultTransport.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	out, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		return nil, err
	}
	resp.Body = io.NopCloser(bytes.NewReader(out))
	var env map[string]json.RawMessage
	if err := json.Unmarshal(out, &env); err != nil {
		return nil, fmt.Errorf("%s: %w", key, err)
	}
	delete(env, "id")
	delete(env, "jsonrpc")
	b, _ := json.Marshal(env)
	rec.mu.Lock()
	rec.tape[key] = b
	rec.mu.Unlock()
	return resp, nil
}

func (rec *recorder) write(path string) error {
	keys := make([]string, 0, len(rec.tape))
	for k := range rec.tape {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var buf bytes.Buffer
	buf.WriteString("{\n")
	for i, k := range keys {
		kj, _ := json.Marshal(k)
		fmt.Fprintf(&buf, "  %s: %s", kj, rec.tape[k])
		if i < len(keys)-1 {
			buf.WriteString(",")
		}
		buf.WriteString("\n")
	}
	buf.WriteString("}\n")
	return os.WriteFile(path, buf.Bytes(), 0o644)
}

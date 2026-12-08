package registry

import (
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

// Expected values computed with `cast abi-encode` and `cast keccak` (Foundry 1.5.1).
func TestProviderScopeMatchesABI(t *testing.T) {
	got := hex.EncodeToString(ProviderScope([20]byte{19: 0xaa}))
	if want := "00000000000000000000000000000000000000000000000000000000000000aa"; got != want {
		t.Errorf("scope %s, want %s", got, want)
	}
}

func TestRecordIDMatchesContract(t *testing.T) {
	for _, c := range []struct {
		kind  uint8
		scope []byte
		want  string
	}{
		{KindProviderCompose, ProviderScope([20]byte{19: 0xaa}), "4ac31ce76f8ef035994dfe4894b10c7e29b2a94b919682c8ad12dad4cfefb611"},
		{KindGateway, nil, "c42a7a65102eeec7e620676d33802e911c5126ed58c273e5400d145a3dd74459"},
	} {
		id := RecordID(c.kind, PlatformDstack, digest32("a1"), c.scope)
		if g := hex.EncodeToString(id[:]); g != c.want {
			t.Errorf("kind %d: id %s, want %s", c.kind, g, c.want)
		}
	}
}

func TestDecodeRecordRejectsOutOfRange(t *testing.T) {
	b := make([]byte, 256)
	if _, err := decodeRecord(b); err != nil {
		t.Fatal(err)
	}
	b[30] = 1 // kind wider than uint8
	if _, err := decodeRecord(b); err == nil {
		t.Error("kind > 255 accepted")
	}
	b[30] = 0
	b[4*32+23] = 1 // eff wider than uint64
	if _, err := decodeRecord(b); err == nil {
		t.Error("eff > 2^64 accepted")
	}
	if _, err := decodeRecord(b[:224]); err == nil {
		t.Error("short return accepted")
	}
}

func TestParseDeployments(t *testing.T) {
	const a, b = `"0x5FbDB2315678afecb367f032d93F642f64180aa3"`, `"0x0165878A594ca255338adfa4d48449f69242Eb8F"`
	env := func(ds string) string { return `{"testnet": {"chainId": 16602, "deployments": [` + ds + `]}}` }
	for _, c := range []struct {
		name, json, err string
	}{
		{"empty", env(``), ""},
		{"one", env(`{"address": ` + a + `, "fromBlock": 5, "toBlock": null}`), ""},
		{"two", env(`{"address": ` + a + `, "fromBlock": 5, "toBlock": 9}, {"address": ` + b + `, "fromBlock": 9, "toBlock": null}`), ""},
		{"absent environment", `{"mainnet": {"chainId": 16661, "deployments": []}}`, "names no environment"},
		{"no chain id", `{"testnet": {"deployments": []}}`, "no chainId"},
		{"gap", env(`{"address": ` + a + `, "fromBlock": 5, "toBlock": 8}, {"address": ` + b + `, "fromBlock": 9, "toBlock": null}`), "must end at"},
		{"open middle", env(`{"address": ` + a + `, "fromBlock": 5, "toBlock": null}, {"address": ` + b + `, "fromBlock": 9, "toBlock": null}`), "must end at"},
		{"closed last", env(`{"address": ` + a + `, "fromBlock": 5, "toBlock": 9}`), "must be the one in use"},
		{"empty range", env(`{"address": ` + a + `, "fromBlock": 5, "toBlock": 5}`), "not after"},
		{"bad address", env(`{"address": "0x12", "fromBlock": 5, "toBlock": null}`), "40 hex"},
	} {
		_, err := parseDeployments([]byte(c.json), EnvTestnet)
		if (c.err == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), c.err)) {
			t.Errorf("%s: err %v, want %q", c.name, err, c.err)
		}
	}
	names, err := Environments()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(names, ",") != "mainnet,staging,testnet" {
		t.Errorf("embedded environments %v", names)
	}
	for _, c := range []struct {
		env   string
		chain uint64
	}{{EnvMainnet, ChainMainnet}, {EnvTestnet, ChainTestnet}, {EnvStaging, ChainTestnet}} {
		e, err := Deployments(c.env)
		if err != nil || e.ChainID != c.chain {
			t.Errorf("embedded %s: %+v, %v; want chain %d", c.env, e, err, c.chain)
		}
	}
}

func TestCheckUnreachable(t *testing.T) {
	s := scenario{T0: 1800000000, Deployments: []Deployment{{Address: "0x5FbDB2315678afecb367f032d93F642f64180aa3", FromBlock: 1}}}
	v := checkCase{chainID: ChainTestnet, digest: "a1", at: 250}.run(s, "http://127.0.0.1:1", nil)
	if v.Outcome != Unknown {
		t.Errorf("unreachable RPC: %s %q, want unknown", v.Outcome, v.Detail)
	}
	g := &Registry{ChainID: ChainTestnet}
	if v := g.Check(t.Context(), 0, digest32("a1"), nil, s.issued()); v.Outcome != NotCovered {
		t.Errorf("no deployment: %s, want not covered", v.Outcome)
	}
	if v := g.Check(t.Context(), 0, digest32("a1"), nil, time.Time{}); v.Outcome != NotCovered {
		t.Errorf("no deployment, no issuance time: %s, want not covered", v.Outcome)
	}
	g.Deployments = s.Deployments
	if v := g.Check(t.Context(), 0, digest32("a1"), nil, time.Time{}); v.Outcome != Unknown {
		t.Errorf("no issuance time: %s, want unknown", v.Outcome)
	}
}

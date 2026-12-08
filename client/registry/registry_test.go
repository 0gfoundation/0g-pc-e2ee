package registry

import (
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

// Expected values computed with `cast abi-encode` and `cast keccak` (Foundry 1.5.1).
func TestNetworkScopeMatchesABI(t *testing.T) {
	var p [20]byte
	p[19] = 0xaa
	for _, c := range []struct {
		got  []byte
		want string
	}{
		{NetworkScope("mainnet", p), "0000000000000000000000000000000000000000000000000000000000000040" +
			"0000000000000000000000000000000000000000000000000000000000000080" +
			"0000000000000000000000000000000000000000000000000000000000000007" +
			"6d61696e6e657400000000000000000000000000000000000000000000000000" +
			"0000000000000000000000000000000000000000000000000000000000000001" +
			"00000000000000000000000000000000000000000000000000000000000000aa"},
		{NetworkScope("a-network-name-longer-than-thirty-two-bytes"), "0000000000000000000000000000000000000000000000000000000000000040" +
			"00000000000000000000000000000000000000000000000000000000000000a0" +
			"000000000000000000000000000000000000000000000000000000000000002b" +
			"612d6e6574776f726b2d6e616d652d6c6f6e6765722d7468616e2d7468697274" +
			"792d74776f2d6279746573000000000000000000000000000000000000000000" +
			"0000000000000000000000000000000000000000000000000000000000000000"},
	} {
		if g := hex.EncodeToString(c.got); g != c.want {
			t.Errorf("scope\n got %s\nwant %s", g, c.want)
		}
	}
}

func TestRecordIDMatchesContract(t *testing.T) {
	var p [20]byte
	p[19] = 0xaa
	id := RecordID(KindProviderCompose, PlatformDstack, digest32("a1"), NetworkScope("mainnet", p))
	if g := hex.EncodeToString(id[:]); g != "a1bac6e51fc316f7256f46b8b4175340dfbe24c2d3f02ab2585b2118a3c59e9f" {
		t.Errorf("id %s", g)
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
	for _, c := range []struct {
		name, json, err string
	}{
		{"empty", `{"16602": []}`, ""},
		{"absent chain", `{}`, ""},
		{"one", `{"16602": [{"address": ` + a + `, "fromBlock": 5, "toBlock": null}]}`, ""},
		{"two", `{"16602": [{"address": ` + a + `, "fromBlock": 5, "toBlock": 9}, {"address": ` + b + `, "fromBlock": 9, "toBlock": null}]}`, ""},
		{"gap", `{"16602": [{"address": ` + a + `, "fromBlock": 5, "toBlock": 8}, {"address": ` + b + `, "fromBlock": 9, "toBlock": null}]}`, "must end at"},
		{"open middle", `{"16602": [{"address": ` + a + `, "fromBlock": 5, "toBlock": null}, {"address": ` + b + `, "fromBlock": 9, "toBlock": null}]}`, "must end at"},
		{"closed last", `{"16602": [{"address": ` + a + `, "fromBlock": 5, "toBlock": 9}]}`, "must be the one in use"},
		{"empty range", `{"16602": [{"address": ` + a + `, "fromBlock": 5, "toBlock": 5}]}`, "not after"},
		{"bad address", `{"16602": [{"address": "0x12", "fromBlock": 5, "toBlock": null}]}`, "40 hex"},
	} {
		_, err := parseDeployments([]byte(c.json), ChainTestnet)
		if (c.err == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), c.err)) {
			t.Errorf("%s: err %v, want %q", c.name, err, c.err)
		}
	}
	for _, chain := range []uint64{ChainMainnet, ChainTestnet} {
		if _, err := Deployments(chain); err != nil {
			t.Errorf("embedded deployments.json, chain %d: %v", chain, err)
		}
	}
}

func TestCheckUnreachable(t *testing.T) {
	s := scenario{T0: 1800000000, Deployments: []Deployment{{Address: "0x5FbDB2315678afecb367f032d93F642f64180aa3", FromBlock: 1}}}
	v := checkCase{chainID: ChainTestnet, digest: "a1", network: "testnet", at: 250}.run(s, "http://127.0.0.1:1", nil)
	if v.Outcome != Unknown {
		t.Errorf("unreachable RPC: %s %q, want unknown", v.Outcome, v.Detail)
	}
	g := &Registry{ChainID: ChainTestnet}
	if v := g.Check(t.Context(), 0, digest32("a1"), NetworkScope("testnet"), s.issued()); v.Outcome != NotCovered {
		t.Errorf("no deployment: %s, want not covered", v.Outcome)
	}
	if v := g.Check(t.Context(), 0, digest32("a1"), NetworkScope("testnet"), time.Time{}); v.Outcome != NotCovered {
		t.Errorf("no deployment, no issuance time: %s, want not covered", v.Outcome)
	}
	g.Deployments = s.Deployments
	if v := g.Check(t.Context(), 0, digest32("a1"), NetworkScope("testnet"), time.Time{}); v.Outcome != Unknown {
		t.Errorf("no issuance time: %s, want unknown", v.Outcome)
	}
}

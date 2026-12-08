// Package registry reads approvals from the 0G Private Computer registry contract
// (PCRegistry, in 0gfoundation/0g-pc-trust's contracts/), as GATEWAY-EVIDENCE.md §8
// defines: a record id from (kind, platform, digest, scope), the deployment covering
// a certificate's issuance time, and whether the record was approved then and is
// still trusted now.
//
// It speaks JSON-RPC directly and decodes the two fixed-size answers it needs
// (getRecord, a block's number and timestamp) by hand, so the client module takes on
// no Ethereum library for it.
//
// What it cannot check is the node: one RPC endpoint is trusted for the chain's
// state (§11).
package registry

import (
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"

	"golang.org/x/crypto/sha3"
)

// Chain ids of the networks the registry is deployed on (§8).
const (
	ChainMainnet uint64 = 16661 // 0G mainnet: the production gateway
	ChainTestnet uint64 = 16602 // 0G Galileo testnet: every other environment
)

// Kinds, as numbered in 0g-pc-trust contracts/README.md. Numbers are never reused.
const (
	KindGateway         uint8 = 0
	KindOSImage         uint8 = 1
	KindProviderCompose uint8 = 2
)

// PlatformDstack is "dstack" as a left-aligned, zero-padded bytes32.
var PlatformDstack = Platform("dstack")

// Deployment is one PCRegistry deployment: it decides for issuance times from its
// fromBlock up to, not including, toBlock (nil: the one in use).
type Deployment struct {
	Address   string  `json:"address"`
	FromBlock uint64  `json:"fromBlock"`
	ToBlock   *uint64 `json:"toBlock"`
}

// deploymentsJSON is contracts/deployments.json from 0g-pc-trust, pinned: copied
// from the commit named in this package's README, never fetched.
//
//go:embed deployments.json
var deploymentsJSON []byte

// Deployments returns the deployments pinned for chainID, oldest first. A chain with
// none returns an empty list, not an error: the registry then covers no certificate.
func Deployments(chainID uint64) ([]Deployment, error) {
	return parseDeployments(deploymentsJSON, chainID)
}

func parseDeployments(raw []byte, chainID uint64) ([]Deployment, error) {
	var all map[string][]Deployment
	if err := json.Unmarshal(raw, &all); err != nil {
		return nil, fmt.Errorf("deployments.json: %w", err)
	}
	ds := all[strconv.FormatUint(chainID, 10)]
	for i, d := range ds {
		if _, err := parseAddress(d.Address); err != nil {
			return nil, fmt.Errorf("deployments.json: chain %d entry %d: %w", chainID, i, err)
		}
		if d.ToBlock != nil && *d.ToBlock <= d.FromBlock {
			return nil, fmt.Errorf("deployments.json: chain %d entry %d: toBlock %d is not after fromBlock %d", chainID, i, *d.ToBlock, d.FromBlock)
		}
		if i > 0 {
			prev := ds[i-1]
			if prev.ToBlock == nil || *prev.ToBlock != d.FromBlock {
				return nil, fmt.Errorf("deployments.json: chain %d entry %d: the previous deployment must end at its fromBlock %d", chainID, i, d.FromBlock)
			}
		}
	}
	if n := len(ds); n > 0 && ds[n-1].ToBlock != nil {
		return nil, fmt.Errorf("deployments.json: chain %d: the last deployment has a toBlock; it must be the one in use", chainID)
	}
	if !sort.SliceIsSorted(ds, func(i, j int) bool { return ds[i].FromBlock < ds[j].FromBlock }) {
		return nil, fmt.Errorf("deployments.json: chain %d: not oldest first", chainID)
	}
	return ds, nil
}

// Platform encodes a platform name as the contract stores it.
func Platform(name string) [32]byte {
	var p [32]byte
	copy(p[:], name)
	return p
}

// NetworkScope is the scope of kinds 0-2: abi.encode(string network, address[]
// providers). Gateway and OS image records carry no provider; a provider record
// carries exactly one.
func NetworkScope(network string, providers ...[20]byte) []byte {
	// Head: two offsets. Tail: the string (length, padded bytes), then the array
	// (length, one word per address).
	strWords := (len(network) + 31) / 32
	strPart := 32 * (1 + strWords)
	out := make([]byte, 0, 64+strPart+32*(1+len(providers)))
	out = append(out, word(64)...)
	out = append(out, word(uint64(64+strPart))...)
	out = append(out, word(uint64(len(network)))...)
	padded := make([]byte, 32*strWords)
	copy(padded, network)
	out = append(out, padded...)
	out = append(out, word(uint64(len(providers)))...)
	for _, p := range providers {
		var w [32]byte
		copy(w[12:], p[:])
		out = append(out, w[:]...)
	}
	return out
}

// RecordID is keccak256(abi.encode(uint8 kind, bytes32 platform, bytes32 digest,
// bytes32 keccak256(scope))).
func RecordID(kind uint8, platform, digest [32]byte, scope []byte) [32]byte {
	var enc [128]byte
	enc[31] = kind
	copy(enc[32:], platform[:])
	copy(enc[64:], digest[:])
	sh := keccak(scope)
	copy(enc[96:], sh[:])
	return keccak(enc[:])
}

// Record is PCRegistry's Record. A block of 0 is "not set".
type Record struct {
	Kind            uint8
	Platform        [32]byte
	Digest          [32]byte
	ScopeHash       [32]byte
	Eff             uint64
	Ret             uint64
	Rev             uint64
	CompromisedFrom uint64
}

// decodeRecord reads getRecord's return value: eight static words.
func decodeRecord(b []byte) (Record, error) {
	if len(b) != 8*32 {
		return Record{}, fmt.Errorf("getRecord returned %d bytes, want 256", len(b))
	}
	w := func(i int) []byte { return b[32*i : 32*(i+1)] }
	var r Record
	for i, f := range []struct {
		word   int
		maxLen int
	}{{0, 1}, {4, 8}, {5, 8}, {6, 8}, {7, 8}} {
		for _, c := range w(f.word)[:32-f.maxLen] {
			if c != 0 {
				return Record{}, fmt.Errorf("getRecord word %d (field %d) is out of range", f.word, i)
			}
		}
	}
	r.Kind = w(0)[31]
	copy(r.Platform[:], w(1))
	copy(r.Digest[:], w(2))
	copy(r.ScopeHash[:], w(3))
	r.Eff = binary.BigEndian.Uint64(w(4)[24:])
	r.Ret = binary.BigEndian.Uint64(w(5)[24:])
	r.Rev = binary.BigEndian.Uint64(w(6)[24:])
	r.CompromisedFrom = binary.BigEndian.Uint64(w(7)[24:])
	return r, nil
}

var (
	selGetRecord     = selector("getRecord(bytes32)")
	selUnknownRecord = selector("UnknownRecord(bytes32)")
)

func selector(sig string) [4]byte {
	h := keccak([]byte(sig))
	return [4]byte(h[:4])
}

func keccak(b []byte) [32]byte {
	h := sha3.NewLegacyKeccak256()
	h.Write(b)
	return [32]byte(h.Sum(nil))
}

func word(v uint64) []byte {
	var w [32]byte
	binary.BigEndian.PutUint64(w[24:], v)
	return w[:]
}

func parseAddress(s string) ([20]byte, error) {
	var a [20]byte
	if len(s) != 42 || s[:2] != "0x" {
		return a, fmt.Errorf("address %q is not 0x and 40 hex digits", s)
	}
	for i := 0; i < 20; i++ {
		v, err := strconv.ParseUint(s[2+2*i:4+2*i], 16, 8)
		if err != nil {
			return a, fmt.Errorf("address %q: %w", s, err)
		}
		a[i] = byte(v)
	}
	return a, nil
}

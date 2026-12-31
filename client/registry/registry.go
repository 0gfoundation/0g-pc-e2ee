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

// Chain ids the registry is deployed on (§8).
const (
	ChainMainnet uint64 = 16661 // 0G mainnet: the mainnet environment
	ChainTestnet uint64 = 16602 // 0G Galileo: the staging environment
)

// Environments, each with its own registry contract (§8): a record's environment is
// the contract it is in.
const (
	EnvMainnet = "mainnet"
	EnvStaging = "staging"
)

// Kinds, as numbered in 0g-pc-trust contracts/README.md. Numbers are never reused.
const (
	KindGateway               uint8 = 0
	KindOSImage               uint8 = 1
	KindProviderCompose       uint8 = 2
	KindProviderOSImage       uint8 = 3
	KindProviderTeeTLSCompose uint8 = 4
	KindProviderToolCompose   uint8 = 5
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

// Environment is one environment's entry in deployments.json: the chain it is on and
// its deployments, oldest first.
type Environment struct {
	ChainID     uint64       `json:"chainId"`
	Deployments []Deployment `json:"deployments"`
}

// Environments lists the environments deployments.json names.
func Environments() ([]string, error) {
	all, err := parseAll(deploymentsJSON)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(all))
	for n := range all {
		names = append(names, n)
	}
	sort.Strings(names)
	return names, nil
}

// Deployments returns the pinned entry for env. An environment with no deployment
// yet returns an empty list, not an error: the registry then covers no certificate.
// An environment the file does not name is an error.
func Deployments(env string) (Environment, error) {
	return parseDeployments(deploymentsJSON, env)
}

func parseAll(raw []byte) (map[string]Environment, error) {
	var all map[string]Environment
	if err := json.Unmarshal(raw, &all); err != nil {
		return nil, fmt.Errorf("deployments.json: %w", err)
	}
	return all, nil
}

func parseDeployments(raw []byte, env string) (Environment, error) {
	all, err := parseAll(raw)
	if err != nil {
		return Environment{}, err
	}
	e, ok := all[env]
	if !ok {
		return Environment{}, fmt.Errorf("deployments.json names no environment %q", env)
	}
	if e.ChainID == 0 {
		return Environment{}, fmt.Errorf("deployments.json: %s has no chainId", env)
	}
	if err := checkDeployments(e.Deployments); err != nil {
		return Environment{}, fmt.Errorf("deployments.json: %s: %w", env, err)
	}
	return e, nil
}

func checkDeployments(ds []Deployment) error {
	for i, d := range ds {
		if _, err := parseAddress(d.Address); err != nil {
			return fmt.Errorf("entry %d: %w", i, err)
		}
		if d.ToBlock != nil && *d.ToBlock <= d.FromBlock {
			return fmt.Errorf("entry %d: toBlock %d is not after fromBlock %d", i, *d.ToBlock, d.FromBlock)
		}
		if i > 0 {
			prev := ds[i-1]
			if prev.ToBlock == nil || *prev.ToBlock != d.FromBlock {
				return fmt.Errorf("entry %d: the previous deployment must end at its fromBlock %d", i, d.FromBlock)
			}
		}
	}
	if n := len(ds); n > 0 && ds[n-1].ToBlock != nil {
		return fmt.Errorf("the last deployment has a toBlock; it must be the one in use")
	}
	return nil
}

// Platform encodes a platform name as the contract stores it.
func Platform(name string) [32]byte {
	var p [32]byte
	copy(p[:], name)
	return p
}

// Scopes (§8). Gateway, TeeTLS compose, tool compose and OS image records have an empty scope.
//
// ProviderScope is a provider record's scope: abi.encode(address provider), exactly
// one provider.
func ProviderScope(provider [20]byte) []byte {
	var w [32]byte
	copy(w[12:], provider[:])
	return w[:]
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

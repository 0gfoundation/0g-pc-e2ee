package chain

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
)

// getAllServicesSelector is the 4-byte selector for getAllServices(uint256 offset,
// uint256 limit) on the InferenceServing contract, which returns (Service[], total).
const getAllServicesSelector = "a09cfca9"

const (
	// servicesPage is how many services one call asks for at first, the contract's maximum.
	servicesPage = 50
	// maxServicesCalls bounds the listing against a total that never ends.
	maxServicesCalls = 200
)

// Service is one provider's entry in the InferenceServing registry.
type Service struct {
	// Provider is the provider's account address, in lower case.
	Provider string
	ServiceInfo
}

// Services lists every service registered in the contract, acknowledged or not. It is all
// of them or an error: a caller that acts on a provider being absent must not be handed a
// part of the list as if it were the whole.
//
// This is where the router's own list of on-chain providers comes from, so unlike its
// catalog, which leaves out providers it still routes to, nothing it can route to is
// missing here except the lines its operator configures.
func (r *OnChainRegistry) Services(ctx context.Context) ([]Service, error) {
	var out []Service
	var want uint64
	limit := servicesPage
	for range maxServicesCalls {
		raw, err := r.ethCall(ctx, fmt.Sprintf("0x%s%064x%064x", getAllServicesSelector, len(out), limit))
		if err != nil {
			if limit > 1 && ctx.Err() == nil && !errors.Is(err, errRPCUnavailable) {
				// Anybody can register a service, with strings long enough that a page of
				// them exceeds the node's gas limit or maxRPCBodyBytes. One alone does not.
				limit /= 2
				continue
			}
			return nil, err
		}
		got, total, err := decodeServices(raw)
		if err != nil {
			return nil, err
		}
		if len(out) > 0 && total != want {
			// Removing a service moves another into its place, which may be one that a page
			// already read has passed.
			return nil, errors.New("chain: the service list changed while it was being read")
		}
		want = total
		out = append(out, got...)
		if uint64(len(out)) >= total {
			return out, nil
		}
		if len(got) == 0 {
			break
		}
	}
	return nil, fmt.Errorf("chain: getAllServices returned %d of %d services", len(out), want)
}

// decodeServices decodes a getAllServices return: the offset of the array and the total,
// then the array as its length, one offset per element (from the word after the length),
// and the structs those point at.
func decodeServices(raw []byte) ([]Service, uint64, error) {
	const word = 32
	arr, ok := readWordUint(raw, 0)
	if !ok {
		return nil, 0, fmt.Errorf("chain: getAllServices return too short (%d bytes)", len(raw))
	}
	total, ok := readWordUint(raw, word)
	if !ok {
		return nil, 0, errors.New("chain: getAllServices return has no total")
	}
	n, ok := readWordUint(raw, arr)
	if !ok || n > uint64(len(raw))/word {
		return nil, 0, errors.New("chain: getAllServices array length out of range")
	}
	heads := arr + word
	out := make([]Service, 0, n)
	for i := uint64(0); i < n; i++ {
		rel, ok := readWordUint(raw, heads+i*word)
		if !ok {
			return nil, 0, fmt.Errorf("chain: getAllServices element %d offset out of range", i)
		}
		base := heads + rel
		info, err := decodeServiceInfoAt(raw, base) // bounds-checks the struct head
		if err != nil {
			return nil, 0, fmt.Errorf("getAllServices element %d: %w", i, err)
		}
		out = append(out, Service{Provider: "0x" + hex.EncodeToString(raw[base+12:base+word]), ServiceInfo: info})
	}
	return out, total, nil
}

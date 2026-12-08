package registry

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
)

// RPC is a minimal Ethereum JSON-RPC client: the three methods the check needs.
type RPC struct {
	URL    string
	Client *http.Client // nil: http.DefaultClient

	id atomic.Int64
}

// Block is the part of a block the check reads.
type Block struct {
	Number    uint64
	Timestamp uint64 // seconds since the epoch
}

// rpcError is a JSON-RPC error object. Data carries a revert's return data.
type rpcError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data"`
}

func (e *rpcError) Error() string { return fmt.Sprintf("rpc error %d: %s", e.Code, e.Message) }

// revertData returns the revert's return data, if err is a revert that carries any.
func revertData(err error) ([]byte, bool) {
	var re *rpcError
	if !errors.As(err, &re) || len(re.Data) == 0 {
		return nil, false
	}
	var s string
	if json.Unmarshal(re.Data, &s) != nil {
		return nil, false
	}
	b, err2 := decodeHex(s)
	if err2 != nil {
		return nil, false
	}
	return b, true
}

func (c *RPC) call(ctx context.Context, method string, params []any, out any) error {
	body, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": c.id.Add(1), "method": method, "params": params,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	hc := c.Client
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("%s: %w", method, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("%s: %w", method, err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: HTTP %d", method, resp.StatusCode)
	}
	var env struct {
		Result json.RawMessage `json:"result"`
		Error  *rpcError       `json:"error"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("%s: %w", method, err)
	}
	if env.Error != nil {
		return fmt.Errorf("%s: %w", method, env.Error)
	}
	if len(env.Result) == 0 || string(env.Result) == "null" {
		return fmt.Errorf("%s: empty result", method)
	}
	return json.Unmarshal(env.Result, out)
}

// ChainID is eth_chainId.
func (c *RPC) ChainID(ctx context.Context) (uint64, error) {
	var s string
	if err := c.call(ctx, "eth_chainId", nil, &s); err != nil {
		return 0, err
	}
	return parseQuantity(s)
}

// BlockByTag reads a block by tag ("finalized") or number.
func (c *RPC) BlockByTag(ctx context.Context, tag string) (Block, error) {
	var b struct {
		Number    string `json:"number"`
		Timestamp string `json:"timestamp"`
	}
	if err := c.call(ctx, "eth_getBlockByNumber", []any{tag, false}, &b); err != nil {
		return Block{}, err
	}
	n, err := parseQuantity(b.Number)
	if err != nil {
		return Block{}, fmt.Errorf("block %s number: %w", tag, err)
	}
	ts, err := parseQuantity(b.Timestamp)
	if err != nil {
		return Block{}, fmt.Errorf("block %s timestamp: %w", tag, err)
	}
	return Block{Number: n, Timestamp: ts}, nil
}

// BlockByNumber reads block n.
func (c *RPC) BlockByNumber(ctx context.Context, n uint64) (Block, error) {
	b, err := c.BlockByTag(ctx, quantity(n))
	if err == nil && b.Number != n {
		return Block{}, fmt.Errorf("asked for block %d, got %d", n, b.Number)
	}
	return b, err
}

// Call is eth_call of data against to, at block number at.
func (c *RPC) Call(ctx context.Context, to string, data []byte, at uint64) ([]byte, error) {
	var s string
	params := []any{map[string]string{"to": to, "data": "0x" + hex.EncodeToString(data)}, quantity(at)}
	if err := c.call(ctx, "eth_call", params, &s); err != nil {
		return nil, err
	}
	return decodeHex(s)
}

func quantity(n uint64) string { return "0x" + strconv.FormatUint(n, 16) }

func parseQuantity(s string) (uint64, error) {
	if !strings.HasPrefix(s, "0x") || len(s) < 3 {
		return 0, fmt.Errorf("quantity %q is not 0x-prefixed hex", s)
	}
	return strconv.ParseUint(s[2:], 16, 64)
}

func decodeHex(s string) ([]byte, error) {
	if !strings.HasPrefix(s, "0x") {
		return nil, fmt.Errorf("data %q is not 0x-prefixed", s)
	}
	return hex.DecodeString(s[2:])
}

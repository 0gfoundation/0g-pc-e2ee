package core_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/crypto"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// wideBody is a sealed-response-like JSON object of n top-level members,
// written as bytes (decoding would merge or reorder them).
func wideBody(sealed wire.Response, n int) []byte {
	var b strings.Builder
	b.WriteString("{")
	i := 0
	for k, v := range sealed {
		if i > 0 {
			b.WriteString(",")
		}
		kb, _ := json.Marshal(k)
		b.Write(kb)
		b.WriteString(":")
		b.Write(v)
		i++
	}
	for ; i < n; i++ {
		fmt.Fprintf(&b, `,"m%d":1`, i)
	}
	b.WriteString("}")
	return []byte(b.String())
}

// memberServer answers every request with a sealed response of the row's
// profile padded to n top-level members, and counts the requests.
func memberServer(t *testing.T, p wire.Profile, frame wire.Response, n *atomic.Int32, hits *atomic.Int32) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		body, _ := io.ReadAll(r.Body)
		var env map[string]json.RawMessage
		_ = json.Unmarshal(body, &env)
		eph, err := clientEphPub(env)
		if err != nil {
			t.Errorf("client eph: %v", err)
			return
		}
		var sealed wire.Response
		if p == wire.ProfileTool {
			sealed, err = wire.SealResponseFor(p, eph, frame, nil, "x_0g_trace")
		} else {
			sealed, err = wire.SealResponseFor(p, eph, frame, nil)
		}
		if err != nil {
			t.Errorf("seal: %v", err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(wideBody(sealed, int(n.Load())))
	}))
}

// A tool row counts a 200's top-level members on its bytes before decoding
// them (design v3 L5a): 16384 pass that count (the frame is then refused on
// other grounds, not asserted here), 16385 are refused as
// ErrToolResponseMembers, a 200 that cannot be used, sent once (there is one
// provider here: this shows it is not sent to it again, not that another
// would not be tried). A model row decodes a body of 20000 members as before:
// the count is the tool row's alone.
func TestToolRowCountsMembersBeforeDecoding(t *testing.T) {
	_, encPub, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	ep := endpoint.WebSearch
	name, _ := json.Marshal(ep.Tool)
	frame := wire.Response{"tool": name, "output": json.RawMessage(`{"results":[]}`), "usage": json.RawMessage(`{"units":1}`)}
	var n, hits atomic.Int32
	srv := memberServer(t, wire.ProfileTool, frame, &n, &hits)
	defer srv.Close()
	prov := core.Provider{URL: srv.URL + ep.UpstreamPath, EncPubKey: encPub,
		SignerAddr: "0x0000000000000000000000000000000000000001", Model: ep.Tool}
	c := core.New(prov, core.WithEndpoint(ep))
	call := func() error {
		_, err := c.Complete(context.Background(), wire.Request{"tool": name, "input": json.RawMessage(`{"query":"q"}`)})
		return err
	}

	n.Store(16385)
	hits.Store(0)
	err = call()
	var ce *core.Error
	if !errors.Is(err, core.ErrToolResponseMembers) || !errors.As(err, &ce) || !ce.Unusable {
		t.Fatalf("16385 members: %v, want an unusable ErrToolResponseMembers", err)
	}
	if hits.Load() != 1 {
		t.Errorf("16385 members: %d requests, want 1 (a 200 is not tried again)", hits.Load())
	}

	n.Store(16384)
	if err := call(); err == nil || errors.Is(err, core.ErrToolResponseMembers) {
		t.Fatalf("16384 members: %v, want the count passed (and the frame refused for its size)", err)
	}

	// A body that is not a JSON object is the decode's to refuse, as before.
	n.Store(0)
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `[1,2]`)
	}))
	defer bad.Close()
	prov.URL = bad.URL + ep.UpstreamPath
	_, err = core.New(prov, core.WithEndpoint(ep)).Complete(context.Background(), wire.Request{"tool": name, "input": json.RawMessage(`{"query":"q"}`)})
	if err == nil || errors.Is(err, core.ErrToolResponseMembers) || !strings.Contains(err.Error(), "decode sealed response") {
		t.Errorf("an array body: %v, want the decode's refusal", err)
	}

	// Counted before the decode, not after it: a body past the count that
	// would not decode either is refused for its members.
	wideBad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b strings.Builder
		b.WriteString(`{"m0":1`)
		for i := 1; i < 16385; i++ {
			fmt.Fprintf(&b, `,"m%d":1`, i)
		}
		b.WriteString(`,"x": not json`)
		_, _ = io.WriteString(w, b.String())
	}))
	defer wideBad.Close()
	prov.URL = wideBad.URL + ep.UpstreamPath
	_, err = core.New(prov, core.WithEndpoint(ep)).Complete(context.Background(), wire.Request{"tool": name, "input": json.RawMessage(`{"query":"q"}`)})
	if !errors.Is(err, core.ErrToolResponseMembers) {
		t.Errorf("16385 members, then not JSON: %v, want ErrToolResponseMembers (counted before decoding)", err)
	}

	// The model row: 20000 members are decoded as before (and the members the
	// sender did not seal break its AAD, so it does not open).
	chat := wire.Response{"id": json.RawMessage(`"c"`), "object": json.RawMessage(`"chat.completion"`),
		"choices": json.RawMessage(`[{"index":0,"message":{"role":"assistant","content":"hi"},"finish_reason":"stop"}]`)}
	var cn, chits atomic.Int32
	cn.Store(20000)
	csrv := memberServer(t, wire.ProfileChat, chat, &cn, &chits)
	defer csrv.Close()
	cc := core.New(core.Provider{URL: csrv.URL + endpoint.Chat.UpstreamPath, EncPubKey: encPub,
		SignerAddr: "0x0000000000000000000000000000000000000001", Model: "m"}, core.WithEndpoint(endpoint.Chat))
	_, err = cc.Complete(context.Background(), wire.Request{"model": json.RawMessage(`"m"`),
		"messages": json.RawMessage(`[{"role":"user","content":"hi"}]`)})
	if err == nil || errors.Is(err, core.ErrToolResponseMembers) || !strings.Contains(err.Error(), "open response") {
		t.Errorf("a model row's 20000-member body: %v, want it decoded (and refused as it opens)", err)
	}
	cn.Store(0)
	if _, err := cc.Complete(context.Background(), wire.Request{"model": json.RawMessage(`"m"`),
		"messages": json.RawMessage(`[{"role":"user","content":"hi"}]`)}); err != nil {
		t.Errorf("control: the model row's plain body: %v", err)
	}
}

// The loop's helpers: a client says whether it verifies and which row it is
// for, and WithoutForwardedHeaders clears what an outer context forwarded.
func TestLoopHelpers(t *testing.T) {
	var nilClient *core.Client
	if nilClient.VerifiesResponses() {
		t.Error("a nil client verifies")
	}
	c := core.New(core.Provider{URL: "http://127.0.0.1:1"}, core.WithEndpoint(endpoint.WebSearch))
	if c.VerifiesResponses() {
		t.Error("a client without WithResponseVerification verifies")
	}
	if got := c.Endpoint().Tool; got != endpoint.WebSearch.Tool {
		t.Errorf("Endpoint().Tool = %q", got)
	}
	if v := core.NewWithResolver(nil, core.WithEndpoint(endpoint.Chat), core.WithResponseVerification(&countingFetcher{}, nil)); v.VerifiesResponses() {
		t.Error("a client without a recover func verifies")
	}
	ctx := core.WithForwardedHeaders(context.Background(), http.Header{"X-0g-Provider-Sort": {"price"}})
	if len(core.ForwardedHeadersFrom(core.WithoutForwardedHeaders(ctx))) != 0 {
		t.Error("WithoutForwardedHeaders kept the outer headers")
	}
	if core.BufferedTimeout() <= 0 {
		t.Error("BufferedTimeout is not positive")
	}
}

// WithResponseLimit (design v3 L5, the tool loop's buffered rounds): a model
// row's 200 of exactly the limit is read and opened; one byte more is a 200
// that cannot be used, not read further and not tried again. Without it a 200
// past 16 MiB is read whole, as on main.
func TestResponseLimit(t *testing.T) {
	_, encPub, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	chat := wire.Response{"id": json.RawMessage(`"c"`), "object": json.RawMessage(`"chat.completion"`),
		"choices": json.RawMessage(`[{"index":0,"message":{"role":"assistant","content":"hi"},"finish_reason":"stop"}]`)}
	var size atomic.Int64
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		body, _ := io.ReadAll(r.Body)
		var env map[string]json.RawMessage
		_ = json.Unmarshal(body, &env)
		eph, err := clientEphPub(env)
		if err != nil {
			t.Errorf("client eph: %v", err)
			return
		}
		sealed, err := wire.SealResponseFor(wire.ProfileChat, eph, chat, nil)
		if err != nil {
			t.Errorf("seal: %v", err)
			return
		}
		b, _ := json.Marshal(sealed)
		// Padded with whitespace after the object to exactly size bytes.
		b = append(b, strings.Repeat(" ", int(size.Load())-len(b))...)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(b)
	}))
	defer srv.Close()
	c := core.New(core.Provider{URL: srv.URL + endpoint.Chat.UpstreamPath, EncPubKey: encPub,
		SignerAddr: "0x0000000000000000000000000000000000000001", Model: "m"}, core.WithEndpoint(endpoint.Chat))
	req := wire.Request{"model": json.RawMessage(`"m"`), "messages": json.RawMessage(`[{"role":"user","content":"hi"}]`)}
	const limit = 16 << 20
	limited := core.WithResponseLimit(core.WithoutRetryAfterAnswer(context.Background()), limit)

	size.Store(limit)
	if _, err := c.Complete(limited, req); err != nil {
		t.Errorf("exactly the limit: %v", err)
	}
	size.Store(limit + 1)
	hits.Store(0)
	_, err = c.Complete(limited, req)
	var ce *core.Error
	if !errors.As(err, &ce) || !ce.Unusable || !strings.Contains(err.Error(), "larger than") || hits.Load() != 1 {
		t.Errorf("a byte past the limit: %v (%d requests), want one unusable 200", err, hits.Load())
	}
	// Unset, a model row's 200 is read whole, past 16 MiB too.
	if _, err := c.Complete(core.WithoutRetryAfterAnswer(context.Background()), req); err != nil {
		t.Errorf("no limit, %d bytes: %v", limit+1, err)
	}
	if _, err := c.Complete(context.Background(), req); err != nil {
		t.Errorf("no option at all, %d bytes: %v", limit+1, err)
	}
}

package core_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/sig"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/crypto"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/proof"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// twoProviders is a resolver offering the same provider twice: a call that
// falls back reaches the server twice.
type twoProviders struct{ p core.Provider }

func (t twoProviders) Len() int                                             { return 2 }
func (t twoProviders) Provider(context.Context, int) (core.Provider, error) { return t.p, nil }
func (t twoProviders) Resolve(context.Context, endpoint.Endpoint, wire.Request) (core.Candidates, error) {
	return t, nil
}

// sealedChatServer answers every request with a sealed chat completion,
// padded to size bytes when size is larger, and counts the requests. stall,
// when set, is how long it waits after the first half of the body.
func sealedChatServer(t *testing.T, size *atomic.Int64, stall time.Duration, hits *atomic.Int32) *httptest.Server {
	t.Helper()
	chat := wire.Response{"id": json.RawMessage(`"c"`), "object": json.RawMessage(`"chat.completion"`),
		"choices": json.RawMessage(`[{"index":0,"message":{"role":"assistant","content":"hi"},"finish_reason":"stop"}]`)}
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
		sealed, err := wire.SealResponseFor(wire.ProfileChat, eph, chat, nil)
		if err != nil {
			t.Errorf("seal: %v", err)
			return
		}
		b, _ := json.Marshal(sealed)
		if n := int(size.Load()); n > len(b) {
			b = append(b, strings.Repeat(" ", n-len(b))...)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("ZG-Res-Key", "chatcmpl-x")
		if stall > 0 {
			_, _ = w.Write(b[:len(b)/2])
			w.(http.Flusher).Flush()
			select {
			case <-time.After(stall):
			case <-r.Context().Done():
				return
			}
			b = b[len(b)/2:]
		}
		_, _ = w.Write(b)
	}))
}

var loopChatReq = wire.Request{"model": json.RawMessage(`"m"`), "messages": json.RawMessage(`[{"role":"user","content":"hi"}]`)}

// WithResponseLimit (design v3 L5): a 200 past the limit is never tried on
// another provider, with or without WithoutRetryAfterAnswer: the router may
// have charged for it.
func TestResponseLimitDoesNotFallBack(t *testing.T) {
	_, encPub, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	var size atomic.Int64
	var hits atomic.Int32
	srv := sealedChatServer(t, &size, 0, &hits)
	defer srv.Close()
	c := core.NewWithResolver(twoProviders{core.Provider{URL: srv.URL + endpoint.Chat.UpstreamPath, EncPubKey: encPub,
		SignerAddr: "0x0000000000000000000000000000000000000001", Model: "m"}}, core.WithEndpoint(endpoint.Chat))
	const limit = 1 << 10
	size.Store(limit + 1)
	for name, ctx := range map[string]context.Context{
		"alone":                        core.WithResponseLimit(context.Background(), limit),
		"with WithoutRetryAfterAnswer": core.WithResponseLimit(core.WithoutRetryAfterAnswer(context.Background()), limit),
	} {
		hits.Store(0)
		_, err := c.Complete(ctx, loopChatReq)
		var ce *core.Error
		if !errors.As(err, &ce) || !ce.Unusable || hits.Load() != 1 {
			t.Errorf("%s: %v, %d requests, want one unusable 200", name, err, hits.Load())
		}
	}
}

// blockingFetcher holds a signature fetch until its context ends, or answers
// err at once when err is set.
type blockingFetcher struct {
	n   atomic.Int32
	err error
}

func (f *blockingFetcher) FetchSignature(ctx context.Context, _ core.Provider, _ string) (proof.ChatSignature, error) {
	f.n.Add(1)
	if f.err != nil {
		return proof.ChatSignature{}, f.err
	}
	<-ctx.Done()
	return proof.ChatSignature{}, ctx.Err()
}

// Error.Unfinished (design v3 T2): a 200 whose body read, or whose §8
// signature fetch, the caller's context ended is no complete answer. A
// signature fetch that fails on its own, with the caller's context still
// live, is a 200 that cannot be used, as before; so is a 200 read whole and
// verified, which is no error at all.
func TestUnfinishedAnswer(t *testing.T) {
	_, encPub, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	var size atomic.Int64
	var hits atomic.Int32
	prov := func(srv *httptest.Server) core.Provider {
		return core.Provider{URL: srv.URL + endpoint.Chat.UpstreamPath, EncPubKey: encPub,
			SignerAddr: "0x0000000000000000000000000000000000000001", Model: "m"}
	}
	deadline := func() (context.Context, context.CancelFunc) {
		return context.WithTimeout(core.WithoutRetryAfterAnswer(context.Background()), 300*time.Millisecond)
	}

	// The body read cut by the caller's deadline.
	size.Store(4 << 10)
	slow := sealedChatServer(t, &size, 5*time.Second, &hits)
	defer slow.Close()
	ctx, cancel := deadline()
	_, err = core.New(prov(slow), core.WithEndpoint(endpoint.Chat)).Complete(ctx, loopChatReq)
	cancel()
	var ce *core.Error
	if !errors.As(err, &ce) || !ce.Unfinished || ce.Unusable {
		t.Errorf("a body cut by the deadline: %v (%+v), want Unfinished", err, ce)
	}

	// The signature fetch cut by the caller's deadline.
	srv := sealedChatServer(t, &size, 0, &hits)
	defer srv.Close()
	f := &blockingFetcher{}
	c := core.New(prov(srv), core.WithEndpoint(endpoint.Chat), core.WithResponseVerification(f, sig.Recover))
	ctx, cancel = deadline()
	_, err = c.Complete(ctx, loopChatReq)
	cancel()
	ce = nil
	if !errors.As(err, &ce) || !ce.Unfinished || !ce.Unusable || f.n.Load() != 1 {
		t.Errorf("a signature fetch cut by the deadline: %v (%+v), %d fetches, want Unfinished (and Unusable, as before)", err, ce, f.n.Load())
	}

	// A fetch failing on its own: unusable, not Unfinished.
	f = &blockingFetcher{err: errors.New("no signature")}
	c = core.New(prov(srv), core.WithEndpoint(endpoint.Chat), core.WithResponseVerification(f, sig.Recover))
	ctx, cancel = deadline()
	_, err = c.Complete(ctx, loopChatReq)
	cancel()
	ce = nil
	if !errors.As(err, &ce) || ce.Unfinished || !ce.Unusable {
		t.Errorf("a fetch that failed: %v (%+v), want Unusable only", err, ce)
	}
}

// A nil client serves no row (the tool loop asks before it checks for nil).
func TestNilClientEndpoint(t *testing.T) {
	var c *core.Client
	if ep := c.Endpoint(); ep.Tool != "" || ep.Path != "" {
		t.Errorf("a nil client's endpoint %+v", ep)
	}
}

package core_test

import (
	"context"
	"encoding/json"
	"fmt"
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

type countingFetcher struct{ n atomic.Int32 }

func (f *countingFetcher) FetchSignature(context.Context, core.Provider, string) (proof.ChatSignature, error) {
	f.n.Add(1)
	return proof.ChatSignature{}, fmt.Errorf("not reached in this test")
}

// A tool response whose cleartext is past the tool profile's bound is refused
// as it is opened, before anything computes its AAD or the §8 binding hash
// (which costs seconds on a wide object of this size): the signature is not
// even fetched. So a router answering a huge frame cannot hold the gateway.
func TestToolResponseIsBoundedBeforeItIsVerified(t *testing.T) {
	_, encPub, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	ep := endpoint.Tools[0]
	var wide strings.Builder
	wide.WriteString("{")
	for i := 0; i < 60000; i++ {
		if i > 0 {
			wide.WriteString(",")
		}
		fmt.Fprintf(&wide, `"k%d":1`, i)
	}
	wide.WriteString("}")
	var addWide atomic.Bool
	addWide.Store(true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var env map[string]json.RawMessage
		_ = json.Unmarshal(body, &env)
		eph, err := clientEphPub(env)
		if err != nil {
			t.Errorf("client eph: %v", err)
			return
		}
		name, _ := json.Marshal(ep.Tool)
		frame := wire.Response{"tool": name, "output": json.RawMessage(`{"results":[]}`), "usage": json.RawMessage(`{"units":1}`)}
		sealed, err := wire.SealResponseFor(wire.ProfileTool, eph, frame, nil, "x_0g_trace")
		if err != nil {
			t.Errorf("seal: %v", err)
			return
		}
		// Wide cleartext the router added: past the bound, and in what the §8
		// binding hash would canonicalize. (An unbound x_0g_trace is neither.)
		if addWide.Load() {
			sealed["x_wide"] = json.RawMessage(wide.String())
		}
		w.Header().Set("ZG-Res-Key", "k")
		_ = json.NewEncoder(w).Encode(sealed)
	}))
	defer srv.Close()
	f := &countingFetcher{}
	c := core.New(core.Provider{URL: srv.URL + ep.UpstreamPath, EncPubKey: encPub,
		SignerAddr: "0x0000000000000000000000000000000000000001", Model: ep.Tool},
		core.WithEndpoint(ep), core.WithResponseVerification(f, sig.Recover))
	name, _ := json.Marshal(ep.Tool)
	start := time.Now()
	_, err = c.Complete(context.Background(), wire.Request{"tool": name, "input": json.RawMessage(`{"query":"q"}`)})
	if err == nil {
		t.Fatal("an oversized tool response was accepted")
	}
	if f.n.Load() != 0 {
		t.Error("the signature was fetched for a response that should not have opened")
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("refusing it took %v", d)
	}
	if !strings.Contains(err.Error(), "outside its ciphertext") {
		t.Errorf("refused for another reason: %v", err)
	}

	// Control: the same response without it opens and goes on to be verified.
	addWide.Store(false)
	_, _ = c.Complete(context.Background(), wire.Request{"tool": name, "input": json.RawMessage(`{"query":"q"}`)})
	if f.n.Load() != 1 {
		t.Errorf("a conforming response was not verified: %d fetches", f.n.Load())
	}
}

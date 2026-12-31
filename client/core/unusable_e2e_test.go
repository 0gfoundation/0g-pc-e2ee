package core_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/crypto"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/proof"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

type fetcherFunc func() (proof.ChatSignature, error)

func (f fetcherFunc) FetchSignature(context.Context, core.Provider, string) (proof.ChatSignature, error) {
	return f()
}

// Why a tool's 200 could not be used is told by its mark, one at most, and the
// mark changes nothing in the error's text: a signature that could not be had,
// one that came and is wrong (the fetcher's ErrInvalidRoutingProof too) or a
// body that does not open, a body too large or not an object; one cut off while
// it was read has none.
func TestToolUnusableAnswerMarks(t *testing.T) {
	_, encPub, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	ep := endpoint.WebSearch
	name, _ := json.Marshal(ep.Tool)
	marks := map[string]error{"unavailable": core.ErrSignatureUnavailable, "not authentic": core.ErrResponseNotAuthentic, "malformed": core.ErrResponseMalformed}
	for _, tc := range []struct {
		name  string
		key   string // ZG-Res-Key
		body  string // "" for a sealed answer
		cut   bool
		fetch func() (proof.ChatSignature, error)
		mark  string
		text  string
	}{
		{name: "no key", mark: "unavailable", text: "response verification enabled but no ZG-Res-Key header"},
		{name: "fetch fails", key: "k", fetch: func() (proof.ChatSignature, error) { return proof.ChatSignature{}, errors.New("404") },
			mark: "unavailable", text: "fetch signature: 404"},
		{name: "invalid proof", key: "k", fetch: func() (proof.ChatSignature, error) { return proof.ChatSignature{}, core.ErrInvalidRoutingProof },
			mark: "not authentic", text: "invalid routing proof"},
		{name: "wrong signature", key: "k", fetch: func() (proof.ChatSignature, error) { return proof.ChatSignature{Text: "x"}, nil },
			mark: "not authentic", text: "response signature: "},
		{name: "does not open", key: "k", body: `{"tool":"web-search"}`, mark: "not authentic", text: "open response: "},
		{name: "not an object", key: "k", body: `[1]`, mark: "malformed", text: "decode sealed response: "},
		{name: "too large", key: "k", body: strings.Repeat(" ", int(ep.MaxResponseBytes)+1), mark: "malformed", text: "tool response is larger than "},
		{name: "cut off", key: "k", body: `{"tool":`, cut: true, text: "read provider response: "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				if tc.key != "" {
					w.Header().Set("ZG-Res-Key", tc.key)
				}
				if tc.cut {
					w.Header().Set("Content-Length", "100")
				}
				if tc.body != "" {
					_, _ = io.WriteString(w, tc.body)
					return
				}
				var env map[string]json.RawMessage
				_ = json.Unmarshal(body, &env)
				eph, err := clientEphPub(env)
				if err != nil {
					t.Error(err)
					return
				}
				sealed, err := wire.SealResponseFor(wire.ProfileTool, eph, wire.Response{"tool": name,
					"output": json.RawMessage(`{"results":[]}`), "usage": json.RawMessage(`{"units":1}`)}, nil, "x_0g_trace")
				if err != nil {
					t.Error(err)
					return
				}
				_ = json.NewEncoder(w).Encode(sealed)
			}))
			defer srv.Close()
			fetch := tc.fetch
			if fetch == nil {
				fetch = func() (proof.ChatSignature, error) {
					t.Error("signature fetched")
					return proof.ChatSignature{}, errors.New("not expected")
				}
			}
			c := core.New(core.Provider{URL: srv.URL + ep.UpstreamPath, EncPubKey: encPub, SignerAddr: "0x0000000000000000000000000000000000000001", Model: ep.Tool},
				core.WithEndpoint(ep), core.WithResponseVerification(fetcherFunc(fetch), func(string, []byte) (string, error) { return "0x2", nil }))
			resp, err := c.Complete(context.Background(), wire.Request{"tool": name, "input": json.RawMessage(`{"query":"q"}`)})
			var ce *core.Error
			if resp != nil || !errors.As(err, &ce) || !ce.Unusable || ce.Unfinished {
				t.Fatalf("%v %v, want an unusable 200", resp, err)
			}
			for n, m := range marks {
				if errors.Is(err, m) != (n == tc.mark) {
					t.Errorf("%v: %s is %v", err, n, errors.Is(err, m))
				}
			}
			if !strings.HasPrefix(ce.Err.Error(), tc.text) {
				t.Errorf("text %q, want it to begin %q", ce.Err.Error(), tc.text)
			}
			for _, m := range marks {
				if strings.Contains(err.Error(), m.Error()) {
					t.Errorf("the mark is in the text: %v", err)
				}
			}
		})
	}
}

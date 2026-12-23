package openaiproxy_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/openaiproxy"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/crypto"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// itemResolver offers its items in order: a provider, or the error preparing
// it gives (a key that could not be fetched).
type itemResolver []any

func (l itemResolver) Resolve(context.Context, endpoint.Endpoint, wire.Request) (core.Candidates, error) {
	return itemCands(l), nil
}

type itemCands []any

func (l itemCands) Len() int { return len(l) }
func (l itemCands) Provider(_ context.Context, i int) (core.Provider, error) {
	if p, ok := l[i].(core.Provider); ok {
		return p, nil
	}
	return core.Provider{}, l[i].(error)
}

// A sealed stream the gateway serves as on main (no tool loop): A answers 200
// as an event stream, with its own X-Request-ID, and drops before the first
// frame; the walk goes on to B, whose key cannot be fetched. Checked against
// what 618ecad (main plus the protocol) gives for the same request: the
// caller gets a 502 with neither A's X-Request-ID nor an X-Provider; the
// access log line has model, provider and attempts as main's, and neither
// upstream_status nor router_request_id, since main records a stream's
// header only once a frame is committed (design v3 §8.1, core/stream.go, N2).
// The rest of the line is not compared.
func TestAccessLog_StreamDroppedBeforeFirstFrameThenKeyFetchFails(t *testing.T) {
	_, encPub, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	signer := "0x" + strings.Repeat("a", 40)
	hits := 0
	routed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.Header().Set("X-Request-ID", "rtr-a-200")
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
	}))
	defer routed.Close()
	keyFailed := &core.Error{Stage: core.StageUpstream, Err: errors.New("fetch e2ee key of 0xb: 503")}
	c := core.NewWithResolver(itemResolver{
		core.Provider{URL: routed.URL, EncPubKey: encPub, SignerAddr: signer, Address: "0xa"},
		keyFailed,
	})
	line, rec := logOne(t, openaiproxy.Handler(c),
		chatRequest(`{"model":"glm-5","stream":true,"messages":[{"role":"user","content":"hi"}]}`))
	if hits != 1 {
		t.Fatalf("A was sent %d requests", hits)
	}
	if rec.Code != http.StatusBadGateway {
		t.Errorf("caller got %d: %s", rec.Code, rec.Body)
	}
	if got := rec.Header().Get("X-Request-ID"); strings.Contains(got, "rtr-a-200") {
		t.Errorf("caller's X-Request-ID %q names A's 200", got)
	}
	if got := rec.Header().Get("X-Provider"); got != "" {
		t.Errorf("caller's X-Provider = %q", got)
	}
	want := map[string]any{
		"model":    "glm-5",
		"provider": "0xa",
		"attempts": float64(1),
	}
	for k, v := range want {
		if line[k] != v {
			t.Errorf("%s = %v, want %v", k, line[k], v)
		}
	}
	for _, k := range []string{"upstream_status", "router_request_id"} {
		if v, ok := line[k]; ok {
			t.Errorf("line carries %s = %v: main records nothing of a 200 dropped before its first frame", k, v)
		}
	}
}

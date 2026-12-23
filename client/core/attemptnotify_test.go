package core

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/crypto"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

func TestAttemptNotifyCallsTheInnermost(t *testing.T) {
	var outer, inner []string
	ctx := WithAttemptNotify(context.Background(), func(p Provider) { outer = append(outer, p.Address) })
	notifySending(ctx, Provider{Address: "a"})
	notifySending(WithAttemptNotify(ctx, func(p Provider) { inner = append(inner, p.Address) }), Provider{Address: "b"})
	notifySending(context.Background(), Provider{Address: "c"})
	if len(outer) != 1 || outer[0] != "a" || len(inner) != 1 || inner[0] != "b" {
		t.Errorf("outer %v inner %v", outer, inner)
	}
}

// The notice says a sealed request is about to go out: a request that could
// not be sealed to the provider is never announced.
func TestAttemptNotifyOnlyOnceSealed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":{"message":"no","code":"bad"}}`, http.StatusBadRequest)
	}))
	defer srv.Close()
	_, pub, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	req := wire.Request{
		"model":    json.RawMessage(`"m"`),
		"messages": json.RawMessage(`[{"role":"user","content":"hi"}]`),
	}
	for _, tc := range []struct {
		name string
		key  crypto.PublicKey
		want int
	}{{"seal fails", crypto.PublicKey{1, 2, 3}, 0}, {"sealed", pub, 1}} {
		c := NewWithResolver(fixedResolver{listCandidates{{URL: srv.URL, EncPubKey: tc.key,
			Address: "0xC0FFEE0000000000000000000000000000000001", SignerAddr: "0xd45b4301940B297F76d6e622c1CeA2AE660617d4"}}})
		n := 0
		ctx := WithAttemptNotify(context.Background(), func(Provider) { n++ })
		if _, err := c.Complete(ctx, req); err == nil {
			t.Fatalf("%s: no error", tc.name)
		}
		if n != tc.want {
			t.Errorf("%s: Complete notified %d times", tc.name, n)
		}
		n = 0
		_ = c.CompleteStream(ctx, req, func(wire.Response) error { return nil })
		if n != tc.want {
			t.Errorf("%s: Stream notified %d times", tc.name, n)
		}
		n = 0
		a := NewWithResolver(fixedResolver{listCandidates{{URL: srv.URL, EncPubKey: tc.key,
			Address: "0xC0FFEE0000000000000000000000000000000001", SignerAddr: "0xd45b4301940B297F76d6e622c1CeA2AE660617d4"}}},
			WithEndpoint(endpoint.AsyncImage))
		_, _, _ = a.SubmitAsync(ctx, wire.Request{"model": json.RawMessage(`"m"`), "prompt": json.RawMessage(`"a cat"`),
			"response_format": json.RawMessage(`"b64_json"`)})
		if n != tc.want {
			t.Errorf("%s: SubmitAsync notified %d times", tc.name, n)
		}
	}
}

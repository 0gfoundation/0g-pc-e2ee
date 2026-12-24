package chain

import (
	"context"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const (
	vfProvider = "0x3d2f0eeb6cb7f8edddaa7c41a54d4d512f47e9e9"
	vfSigner   = "0x1122334455667788990011223344556677889900"
)

// vfRegistry serves raw as every getService return.
func vfRegistry(t *testing.T, raw []byte) *OnChainRegistry {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":"0x` + hex.EncodeToString(raw) + `"}`))
	}))
	t.Cleanup(srv.Close)
	reg, err := NewOnChainRegistry(Config{RPCURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	return reg
}

func vfService(verifiability string) []byte {
	return encodeService(vfProvider, "chatbot", "https://p.example", "0G-AI/0GM", verifiability, `{"a":1}`,
		1, 2, 3, vfSigner, true)
}

func TestGPUOutsideTEE(t *testing.T) {
	for v, want := range map[string]bool{
		"SPML": true, "spml": true, " SPML ": true,
		"standard": true, "Standard ": true,
		"TeeML": false, "OpML": false, "": false,
	} {
		if got := GPUOutsideTEE(v); got != want {
			t.Errorf("GPUOutsideTEE(%q) = %v, want %v", v, got, want)
		}
	}
}

// Both readers carry the chain's verifiability, and so does every answer the cache gives:
// live, a hit, and a stale entry kept by the grace window. A cache that dropped it would
// turn an SPML provider into an ordinary one from its second request on.
func TestVerifiability_ReachesTheCaller(t *testing.T) {
	ctx := context.Background()
	reg := vfRegistry(t, vfService(VerifiabilitySPML))
	info, err := reg.ServiceInfo(ctx, vfProvider)
	if err != nil || info.Verifiability != VerifiabilitySPML || info.URL != "https://p.example" {
		t.Fatalf("ServiceInfo = %+v, %v", info, err)
	}

	now := time.Unix(1000, 0)
	c := newTestCache(reg, time.Minute, DefaultGrace, &now)
	for _, step := range []struct {
		name          string
		cached, stale bool
		before        func()
	}{
		{"live", false, false, func() {}},
		{"hit", true, false, func() {}},
		{"stale", true, true, func() { now = now.Add(2 * time.Minute); reg.rpcURL = "http://127.0.0.1:0" }},
	} {
		step.before()
		got, err := c.AcknowledgedSigner(ctx, vfProvider)
		if err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		if got.Verifiability != VerifiabilitySPML || !strings.EqualFold(got.Address, vfSigner) || !got.Acknowledged {
			t.Errorf("%s: got %+v", step.name, got)
		}
		if got.Cached != step.cached || got.Stale != step.stale {
			t.Errorf("%s: cached/stale = %v/%v, want %v/%v", step.name, got.Cached, got.Stale, step.cached, step.stale)
		}
	}
}

// A return whose verifiability cannot be read is a failed lookup, not a signer with an
// unknown type: the caller would otherwise seal to it.
func TestVerifiability_UnreadableFailsTheLookup(t *testing.T) {
	raw := vfService(VerifiabilitySPML)
	for i := 32 + slotVerifiability*32; i < 32+(slotVerifiability+1)*32; i++ {
		raw[i] = 0xff
	}
	reg := vfRegistry(t, raw)
	if got, err := reg.AcknowledgedSigner(context.Background(), vfProvider); err == nil {
		t.Errorf("AcknowledgedSigner = %+v, want an error", got)
	}
	if got, err := reg.ServiceInfo(context.Background(), vfProvider); err == nil {
		t.Errorf("ServiceInfo = %+v, want an error", got)
	}
}

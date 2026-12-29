package route

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/metrics"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

func approveTestLine(t *testing.T, r *Router, line *teeLine) {
	t.Helper()
	u, _ := deriveQuoteURL(line.Endpoint)
	facts := quoteFacts{record: recordFacts{have: true, observed: newObservation(), hash: [32]byte{1}, os: osFacts{have: true, digest: [32]byte{2}}}}
	line.verifier.quoteCache.put(u, quoteResult{facts: facts})
	if err := r.approveLine(t.Context(), line, facts); err != nil {
		t.Fatal(err)
	}
}

func TestTeePreviewExcludesUnverifiedFallback(t *testing.T) {
	for _, changed := range []bool{false, true} {
		t.Run(fmt.Sprintf("reused-address=%t", changed), func(t *testing.T) {
			lines, old := registryLine(t)
			addr := slAddr("00000001", 2)
			if changed {
				addr = old.Address
			}
			next := strings.Replace(old.Endpoint, "1111", "2222", 1)
			r := testTeeRouter(t, "https://router.test", lines)
			gate := r.CleartextProviders(discardLogger()).(*cleartextGate)
			approveTestLine(t, r, old)
			r.finishSweep(&r.teeWarmState, 1, 1)
			r.http = &http.Client{Transport: teeRoundTrip(func(req *http.Request) (*http.Response, error) {
				status, body := 200, ""
				switch req.URL.Path {
				case providersPath:
					status = 503
				case previewPath:
					if req.Header.Get(ProviderBlockHeader) != "" {
						body = `{"providers":[]}`
					} else {
						body = fmt.Sprintf(`{"object":"routing.preview","service_type":"chatbot","providers":[{"address":%q,"provider_identity":"alpha","endpoint":%q}]}`, addr, next)
					}
				default:
					t.Fatal("unexpected inference")
				}
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			c := core.NewWithResolver(r, core.WithEndpoint(endpoint.Chat))
			ctx := core.WithPlaintextPermitted(core.WithCredential(context.Background(), "Bearer test"))
			if err := c.Sealable(ctx, wire.Request{"model": json.RawMessage(`"m"`)}); !errors.Is(err, core.ErrNoEncryptedProvider) {
				t.Fatalf("Standard fallback should remain possible: %v", err)
			}
			checkBlocked := func() {
				t.Helper()
				h := http.Header{}
				BlockProviders(h, gate.Blocked())
				if h.Get(ProviderBlockHeader) != addr || !gate.verdict(addr).refused() {
					t.Fatalf("expected only %s blocked: %v %s", addr, h, gate.verdict(addr))
				}
				_, s := r.ReadinessStates()
				if (s.Ready == 0) != changed {
					t.Fatalf("stale readiness %+v", s)
				}
			}
			checkBlocked()
			lines.publish(map[string]string{old.Address: old.Endpoint}) // stale success
			checkBlocked()
			origins := map[string]string{old.Address: old.Endpoint}
			origins[addr] = next
			lines.publish(origins)
			checkBlocked() // discovery alone cannot release it
			approveTestLine(t, r, lines.snapshot()[addr])
			if len(gate.Blocked()) != 0 || gate.verdict(addr) != cleartextPass {
				t.Fatal("verified replacement still blocked")
			}
			if !changed && lines.snapshot()[old.Address] != old {
				t.Fatal("unrelated approval discarded")
			}
		})
	}
}

func TestTeePendingBoundAndRollback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lines, l := registryLine(t)
		preview := func(a, e string) bool { return lines.observePreview([]previewProvider{{Address: a, Endpoint: e}}) }
		preview(l.Address, "https://invalid.example")
		time.Sleep(time.Second)
		lines.publish(map[string]string{l.Address: l.Endpoint})
		preview(l.Address, "")
		if lines.gateLines(false)[l.Address] != nil {
			t.Fatal("absence of hint cleared conflict")
		}
		preview(l.Address, l.Endpoint)
		if lines.gateLines(false)[l.Address] != l {
			t.Fatal("rollback not recognized")
		}
		for i := range maxPendingTeeLines {
			if !preview(slAddr("00000001", i+100), "") {
				t.Fatal("capacity reached early")
			}
		}
		if preview(slAddr("00000001", 999), "") || len(lines.pending) != maxPendingTeeLines {
			t.Fatal("overflow allowed")
		}
		time.Sleep(teeDiscoveryTTL)
		lines.publish(nil)
		if len(lines.pending) != 0 {
			t.Fatal("absent lines retained forever")
		}
	})
}

func TestTeeProbeRequiresCurrentVendorAndQuote(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lines, l := registryLine(t)
		r := testTeeRouter(t, "https://router.test", lines)
		approveTestLine(t, r, l)
		r.finishSweep(&r.warmState, 2, 3)
		r.finishSweep(&r.teeWarmState, 1, 1)
		at, pass := r.teeWarmState.At, l.passedAt
		check := func(want, total int) {
			t.Helper()
			chain, s := r.ReadinessStates()
			if chain.Ready != 2 || chain.Total != 3 || s.At != at || s.Ready != want || s.Total != total || pass != l.passedAt {
				t.Fatalf("probe changed state: %+v %+v", chain, s)
			}
		}
		time.Sleep(time.Second)
		check(1, 1)
		for _, vendor := range []string{"", "bad:name", "alpha"} {
			r.http = &http.Client{Transport: teeRoundTrip(func(*http.Request) (*http.Response, error) {
				body := fmt.Sprintf(`{"data":[{"address":%q,"service_type":"chatbot","endpoint":%q,"provider_identity":%q},{"address":%q,"service_type":"text-to-speech","trust_mode":"standard","provider_identity":"beta"}]}`, l.Address, l.Endpoint, vendor, l.Address)
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			if err := r.refreshTeeCatalog(t.Context(), true); err != nil {
				t.Fatal(err)
			}
			if vendor == "alpha" {
				check(1, 1)
			} else {
				check(0, 1)
			}
		}
		time.Sleep(defaultQuoteTTL)
		check(0, 1)
		lines.publish(nil)
		check(0, 0)
	})
}

func TestTeeCleartextPendingRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lines, l := registryLine(t)
		r := testTeeRouter(t, "https://router.test", lines)
		gate := r.CleartextProviders(discardLogger()).(*cleartextGate)
		approveTestLine(t, r, l)
		time.Sleep(defaultQuoteTTL + time.Second)
		if r.lineReady(l) || slices.Contains(gate.Blocked(), l.Address) || gate.verdict(l.Address) != cleartextPass {
			t.Fatal("pending quote must only have cleartext grace")
		}
		u, _ := deriveQuoteURL(l.Endpoint)
		l.quoteFailed(u, upstream(0, refusal(errors.New("invalid signature"))))
		if !gate.verdict(l.Address).refused() || !slices.Contains(gate.Blocked(), l.Address) {
			t.Fatal("rejected quote kept grace")
		}
	})
}

func TestTeeQuoteNetworkFailures(t *testing.T) {
	denied := checkTeePeer("tcp", "127.0.0.1:443", nil)
	for _, tc := range []struct {
		err       error
		temporary bool
	}{
		{&net.DNSError{Err: "server misbehaving", IsTemporary: true}, true},
		{&net.DNSError{Err: "no such host", IsNotFound: true}, true},
		{syscall.EHOSTUNREACH, true}, {syscall.ENETUNREACH, true},
		{x509.UnknownAuthorityError{}, false}, {denied, false}, {syscall.EACCES, false},
	} {
		e := upstream(0, &url.Error{Op: "Get", URL: "https://example.test", Err: &net.OpError{Op: "dial", Net: "tcp", Err: tc.err}})
		if teeQuoteUnavailable(e) != tc.temporary {
			t.Errorf("wrong verdict for %v", e)
		}
	}
}

func TestTeeKeyRecoveryWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, l := registryLine(t)
		chain := New("")
		u, _ := deriveQuoteURL(l.Endpoint)
		if !l.verifier.mayReverifyQuote(u) || !chain.mayReverifyQuote(u) {
			t.Fatal("first rotation rejected")
		}
		time.Sleep(29 * time.Second)
		if l.verifier.mayReverifyQuote(u) {
			t.Fatal("no limit on repeated mismatches")
		}
		time.Sleep(time.Second)
		if !l.verifier.mayReverifyQuote(u) || chain.mayReverifyQuote(u) {
			t.Fatal("wrong recovery window")
		}
	})
}

func TestTeeReadinessMetric(t *testing.T) {
	lines, l := registryLine(t)
	r := testTeeRouter(t, "https://router.test", lines)
	approveTestLine(t, r, l)
	for _, want := range []string{"1", "0"} {
		r.recheckTeeLines(t.Context(), false)
		w := httptest.NewRecorder()
		metrics.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
		if !strings.Contains(w.Body.String(), "zg_gateway_warmer_ready_teetls_lines "+want+"\n") {
			t.Fatalf("missing TeeTLS ready count %s", want)
		}
		lines.publish(nil)
	}
}

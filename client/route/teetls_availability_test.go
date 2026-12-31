package route

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/dcap"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/registry"
)

func TestTeePreviewRefreshBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lines, l := registryLine(t)
		missing := slAddr("00000001", 2)
		lines.publish(map[string]string{l.Address: l.Endpoint, missing: ""})
		r := testTeeRouter(t, "https://router.test", lines)
		r.registry = slChain{}
		var calls atomic.Int32
		r.http = &http.Client{Transport: teeRoundTrip(func(req *http.Request) (*http.Response, error) {
			calls.Add(1)
			<-req.Context().Done()
			return nil, req.Context().Err()
		})}
		vendor := "alpha"
		blocked := previewProvider{Address: missing, ProviderIdentity: &vendor}
		changed := previewProvider{Address: l.Address, ProviderIdentity: &vendor, Endpoint: l.Endpoint + "/other"}
		chain := previewProvider{Address: slAddr("7", 1)}
		healthy := previewProvider{Address: l.Address, ProviderIdentity: &vendor}
		start := time.Now()
		for _, list := range [][]previewProvider{{chain, blocked}, {blocked, chain}, {changed, chain}, {blocked, healthy}} {
			got, skipped, _ := r.dropUnsealable(t.Context(), list, &endpoint.Chat)
			if len(got) != 1 || len(skipped) != 1 || (got[0].Address != chain.Address && got[0].line != l) || time.Since(start) != 0 {
				t.Fatalf("healthy alternative delayed or lost: %v after %v", got, time.Since(start))
			}
		}
		synctest.Wait()
		if calls.Load() != 1 {
			t.Fatal("expected one shared background refresh", calls.Load())
		}
		// An SPML provider is not a sealable alternative.
		outside := previewProvider{Address: slAddr("5", 1)}
		got, _, spml := r.dropUnsealable(t.Context(), []previewProvider{blocked, outside, changed}, &endpoint.Chat)
		if len(got) != 0 || len(spml) != 1 || time.Since(start) != morePreviewTimeout {
			t.Fatal("expected a single bounded wait across the whole preview", time.Since(start))
		}
		time.Sleep(r.attemptTimeout() - morePreviewTimeout)
		synctest.Wait()
		// A slow failure still leaves a full cooldown, even under traffic.
		for range 2 {
			before := time.Now()
			r.dropUnsealable(t.Context(), []previewProvider{blocked}, &endpoint.Chat)
			if time.Since(before) != 0 || calls.Load() != 1 {
				t.Fatal("a slow refresh consumed its own cooldown")
			}
			time.Sleep(teeRefreshCooldown / 2)
		}
		r.dropUnsealable(t.Context(), []previewProvider{blocked, chain}, &endpoint.Chat)
		synctest.Wait()
		if calls.Load() != 2 {
			t.Fatal("cooldown did not end")
		}
		time.Sleep(r.attemptTimeout())
	})
}

func TestTeeCleartextGrace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lines, l := registryLine(t)
		r := testTeeRouter(t, "https://router.test", lines)
		gate := r.CleartextProviders(discardLogger())
		blocked := func() bool { return slices.Contains(gate.Blocked(), l.Address) }
		u, _ := deriveQuoteURL(l.Endpoint)
		down := upstream(http.StatusServiceUnavailable, errors.New("offline"))
		l.quoteFailed(u, down)
		if !blocked() {
			t.Fatal("cold line inherited grace")
		}
		facts := quoteFacts{record: recordFacts{have: true, hash: [32]byte{1}, os: osFacts{have: true, digest: [32]byte{2}}}}
		pass := func() {
			facts.record.observed = newObservation()
			l.verifier.quoteCache.put(u, quoteResult{facts: facts})
			if err := r.approveLine(t.Context(), l, facts); err != nil || blocked() {
				t.Fatalf("approved line blocked: %v", err)
			}
		}
		pass()
		l.quoteFailed(u, down)
		if _, ok := l.verifier.quoteCache.get(u); ok || r.lineReady(l) || blocked() {
			t.Fatal("cleartext grace must neither preserve keys nor count as ready")
		}
		time.Sleep(cleartextGrace / 2)
		lines.publish(map[string]string{l.Address: l.Endpoint})
		time.Sleep(cleartextGrace/2 - time.Second)
		lines.publish(map[string]string{l.Address: l.Endpoint})
		if lines.snapshot()[l.Address] != l {
			t.Fatal("test must preserve the original catalog entry")
		}
		l.quoteFailed(u, upstream(0, refusal(dcap.ErrCollateralUnavailable)))
		if blocked() {
			t.Fatal("collateral timeout ended grace early")
		}
		time.Sleep(time.Second)
		if !blocked() {
			t.Fatal("another outage or cleartext check extended grace")
		}
		pass()
		l.quoteFailed(u, context.DeadlineExceeded)
		if blocked() {
			t.Fatal("timeout blocked an approved address")
		}
		lines.publish(map[string]string{l.Address: strings.Replace(l.Endpoint, "1111", "2222", 1)})
		if !blocked() {
			t.Fatal("grace crossed an endpoint change")
		}
	})
}

func TestTeeCleartextNegativeCancelsGrace(t *testing.T) {
	for _, tc := range []struct {
		name    string
		failure error
		compose registry.Verdict
	}{
		{"invalid quote", upstream(0, refusal(errors.New("bad signature"))), prApproved},
		{"malformed response", upstream(0, errors.New("malformed")), prApproved},
		{"forbidden", upstream(http.StatusForbidden, errors.New("forbidden")), prApproved},
		{"revoked during outage", io.ErrUnexpectedEOF, prRevoked},
		{"approval removed during outage", io.ErrUnexpectedEOF, prAbsent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lines, l := registryLine(t)
			r := testTeeRouter(t, "https://router.test", lines)
			gate := r.CleartextProviders(discardLogger())
			u, _ := deriveQuoteURL(l.Endpoint)
			facts := quoteFacts{record: recordFacts{have: true, hash: [32]byte{1}, os: osFacts{have: true, digest: [32]byte{2}}}}
			l.verifier.quoteCache.put(u, quoteResult{facts: facts})
			if err := r.approveLine(t.Context(), l, facts); err != nil {
				t.Fatal(err)
			}
			l.quoteFailed(u, io.ErrUnexpectedEOF)
			if len(gate.Blocked()) != 0 {
				t.Fatal("no grace for interrupted fetch")
			}
			setRecord := func(v registry.Verdict) {
				r.records.mu.Lock()
				defer r.records.mu.Unlock()
				r.records.m[recordKey{hash: facts.record.hash, kind: registry.KindProviderTeeTLSCompose}].verdict = v
			}
			l.quoteFailed(u, tc.failure)
			setRecord(tc.compose)
			if !slices.Contains(gate.Blocked(), l.Address) {
				t.Fatal("negative verdict got grace")
			}
			setRecord(prUnreadable)
			l.quoteFailed(u, context.DeadlineExceeded)
			if !slices.Contains(gate.Blocked(), l.Address) {
				t.Fatal("later outage restored a rejected line")
			}
		})
	}
}

func TestTeeProofBodyErrors(t *testing.T) {
	for _, tc := range []struct {
		name, body       string
		readErr, wantErr error
		attempts         int
	}{
		{"interrupted", "{", io.ErrUnexpectedEOF, io.ErrUnexpectedEOF, sigFetchAttempts},
		{"oversized", strings.Repeat("x", maxSignatureBytes+1), nil, nil, 1},
		{"invalid proof", "{}", nil, core.ErrInvalidRoutingProof, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				lines, l := registryLine(t)
				var requests int
				lines.client.Transport = teeRoundTrip(func(req *http.Request) (*http.Response, error) {
					requests++
					if req.Method != "GET" || req.URL.String() != l.Endpoint+"/v1/signature/abc" {
						t.Errorf("unexpected request: %v", req.URL)
					}
					var b io.Reader = strings.NewReader(tc.body)
					if tc.readErr != nil {
						b = io.MultiReader(b, iotest.ErrReader(tc.readErr))
					}
					return &http.Response{StatusCode: 200, Body: io.NopCloser(b)}, nil
				})
				p := core.Provider{Address: l.Address, Endpoint: l.Endpoint, SignerAddr: qvSignerStr, TeeRoute: &core.TeeRoutePolicy{Vendor: "alpha"}}
				_, err := lines.SignatureFetcher().FetchSignature(t.Context(), p, "abc")
				if err == nil || (tc.wantErr != nil && !errors.Is(err, tc.wantErr)) || requests != tc.attempts {
					t.Fatalf("got %v in %d attempts", err, requests)
				}
			})
		})
	}
}

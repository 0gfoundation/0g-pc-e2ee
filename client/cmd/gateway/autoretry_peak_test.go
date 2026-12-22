//go:build peakprofile

// Measures what the "0g/auto" retry (autoretry.go) costs in memory per
// in-flight request, against the same request with the retry off. Same method
// and caveats as inflight_peak_test.go, whose helpers this uses; run with:
//
//	go test -tags peakprofile ./cmd/gateway/ -run TestAutoRetryPeak -v -timeout 10m
//
// Each cell runs the whole gateway (newHandler) with K auto requests at once,
// on the sealed path (the chosen models are sealed; a static provider stands in
// for the enclave) or the cleartext one (the chosen models are not; the fake
// router answers the chat request). Three shapes:
//
//   - off:     -auto-retry off; the first attempt is held at the barrier.
//   - on:      -auto-retry on, the first attempt is not refused; held at the
//     barrier like off. Costs the caller's body more than off.
//   - retried: the first attempt is refused for length, the retry preview
//     names another model, and the SECOND attempt is held at the barrier. The
//     sample covers the whole run, so the switch between attempts is in it.
//
// The factor is peak live heap per request over the body size, as there.
// Measured 2026-12-18 (K=8 and K=32; GC moves a cell by several bodies between
// runs, so these are ranges over several sets of runs):
//
//	sealed, 9.9 MiB:  off 7.5-11.4x  on 8.6-11.8x   retried 9.6-15.4x
//	clear, 18 MiB:    off 4.7-6.2x   on 5.0-6.0x    retried 4.3-7.5x
//
// The ranges overlap, but on costs about one body more than off: over 20
// interleaved runs a cell, sealed, the means were 9.1x off and 10.8x on at K=8,
// 8.4x and 9.5x at K=32. It is the caller's body, kept to retry from: with it
// dropped (and so no retry possible) on measured 8.8x and 8.2x. It is freed once
// the first attempt's answer starts, or the second attempt's body is made from
// it, so a long stream does not hold it. A retried sealed request costs a few
// bodies more than off at its peak, while the second attempt is prepared.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/crypto"
)

// streamContains reports whether r's bytes contain pat, reading through a small
// window so the upstream keeps nothing of the body.
func streamContains(r io.Reader, pat []byte) bool {
	buf := make([]byte, 32<<10)
	carry := 0
	found := false
	for {
		n, err := r.Read(buf[carry:])
		if !found && bytes.Contains(buf[:carry+n], pat) {
			found = true
		}
		if keep := len(pat) - 1; carry+n > keep {
			copy(buf, buf[carry+n-keep:carry+n])
			carry = keep
		} else {
			carry += n
		}
		if err != nil {
			return found
		}
	}
}

// heldBarrier holds every request it is given until k have arrived, then for
// holdFor, as measurePeak's upstream does.
type heldBarrier struct {
	k         int64
	in, maxIn atomic.Int64
	once      sync.Once
	all       chan struct{}
}

func newHeldBarrier(k int) *heldBarrier { return &heldBarrier{k: int64(k), all: make(chan struct{})} }

func (b *heldBarrier) hold(w http.ResponseWriter) {
	n := b.in.Add(1)
	for {
		cur := b.maxIn.Load()
		if n <= cur || b.maxIn.CompareAndSwap(cur, n) {
			break
		}
	}
	if n >= b.k {
		b.once.Do(func() { close(b.all) })
	}
	select {
	case <-b.all:
	case <-time.After(barrierTimeout):
	}
	time.Sleep(holdFor)
	b.in.Add(-1)
	w.WriteHeader(http.StatusBadGateway)
	_, _ = io.WriteString(w, `{"error":{"message":"held and dropped"}}`)
}

const peakRefusal = `{"error":{"message":"too long","code":"context_length_exceeded","metadata":{"refusal_reason":"context_length","requested_tokens":"300000"}}}`

func measureAutoRetryPeak(t *testing.T, sealedPath bool, shape string, k, bodyBytes int) peakResult {
	t.Helper()
	first, second := clearModel, clearToo
	if sealedPath {
		first, second = sealedModel, sealedToo
	}
	refuseFirst := shape == "retried"
	barrier := newHeldBarrier(k)
	firstMarker := []byte(`"model":"` + first + `"`)
	// answer is the upstream for one chat attempt, either path.
	answer := func(w http.ResponseWriter, r *http.Request) {
		isFirst := streamContains(r.Body, firstMarker)
		if isFirst && refuseFirst {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, peakRefusal)
			return
		}
		barrier.hold(w)
	}
	router := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/routing/preview":
			var body struct {
				Auto map[string]any `json:"auto"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			model := first
			if _, retry := body.Auto["retry_reason"]; retry {
				model = second
			}
			fmt.Fprintf(w, `{"providers":[{"address":"0xp"}],"auto":{"model":%q}}`, model)
		case endpoint.Chat.Path:
			answer(w, r)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer router.Close()
	provider := httptest.NewServer(http.HandlerFunc(answer))
	defer provider.Close()

	_, encPub, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	clients := map[string]*core.Client{endpoint.Chat.Path: core.New(core.Provider{
		URL: provider.URL, EncPubKey: encPub, SignerAddr: "0x000000000000000000000000000000000000dEaD",
	}, core.WithEndpoint(endpoint.Chat))}
	gw := httptest.NewServer(newHandler(clients, mustURL(t, router.URL), testOrigins(), "", "",
		noInFlightCap, nil, nil, nil, discardLogger(),
		withEntryPolicy(entryPolicy{sealModels: mustSealModels(t, sealedModel+","+sealedToo), autoRetry: shape != "off"})))
	defer gw.Close()

	shared, ct := chatBody(bodyBytes)
	shared = bytes.Replace(shared, []byte(`"model":"mock-model"`), []byte(`"model":"0g/auto"`), 1)

	client := &http.Client{Transport: &http.Transport{MaxIdleConns: k * 2, MaxIdleConnsPerHost: k * 2}}
	defer client.CloseIdleConnections()

	debug.FreeOSMemory()
	sample := newHeapSample()
	baseline := heapLive(sample)
	stop := make(chan struct{})
	peakCh := make(chan uint64, 1)
	go func() {
		local := newHeapSample()
		var peak uint64
		for {
			select {
			case <-stop:
				peakCh <- peak
				return
			default:
			}
			if live := heapLive(local); live > peak {
				peak = live
			}
			time.Sleep(samplePeriod)
		}
	}()
	release := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < k; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-release
			req, _ := http.NewRequest(http.MethodPost, gw.URL+endpoint.Chat.Path, bytes.NewReader(shared))
			req.Header.Set("Content-Type", ct)
			req.Header.Set("Authorization", "Bearer sk-user-key")
			resp, err := client.Do(req)
			if err != nil {
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}()
	}
	close(release)
	wg.Wait()
	close(stop)
	peak := <-peakCh

	var factor float64
	if peak > baseline {
		factor = float64(peak-baseline) / float64(k) / float64(bodyBytes)
	}
	path := "clear"
	if sealedPath {
		path = "sealed"
	}
	return peakResult{
		name: "auto " + path + " " + shape, concurrency: k, bodyBytes: bodyBytes,
		maxConcurrent: barrier.maxIn.Load(), baseline: baseline, peak: peak, factor: factor,
	}
}

func TestAutoRetryPeak(t *testing.T) {
	const MiB = 1 << 20
	// Under each path's cap: the sealed one's (MaxRequestBytes), and for the
	// cleartext one a body only it can carry.
	bodies := map[bool]int{true: 10*MiB - 64<<10, false: 18 * MiB}
	for _, sealedPath := range []bool{true, false} {
		for _, k := range []int{8, 32} {
			for _, shape := range []string{"off", "on", "retried"} {
				for run := 0; run < 2; run++ {
					res := measureAutoRetryPeak(t, sealedPath, shape, k, bodies[sealedPath])
					t.Log(res)
					if res.maxConcurrent != int64(k) {
						t.Errorf("%s: only %d of %d held at once; the cell is invalid", res.name, res.maxConcurrent, k)
					}
				}
			}
		}
	}
}

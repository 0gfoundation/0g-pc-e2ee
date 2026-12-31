package route

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/dcap"
)

type teeRoundTrip func(*http.Request) (*http.Response, error)

func (f teeRoundTrip) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func catalogReply(address string) *http.Response {
	body := fmt.Sprintf(`{"data":[{"address":%q,"endpoint":%q,"service_type":"chatbot","provider_identity":"alpha"}]}`, address, testTeeOrigin)
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}
}

func TestTeeCatalogCancellationIsPerCaller(t *testing.T) {
	for _, cancelFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("cancelFirst=%t", cancelFirst), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				lines := NewTeeLines(dcap.Config{}, discardLogger())
				r := testTeeRouter(t, "https://router.test", lines)
				addr := testLine(t).Address
				release := make(chan struct{})
				var calls atomic.Int32
				r.http = &http.Client{Transport: teeRoundTrip(func(req *http.Request) (*http.Response, error) {
					calls.Add(1)
					if _, ok := req.Context().Deadline(); !ok {
						t.Error("unbounded catalog fetch")
					}
					select {
					case <-req.Context().Done():
						return nil, req.Context().Err()
					case <-release:
						return catalogReply(addr), nil
					}
				})}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				start := func(c context.Context, scheduled bool) <-chan error {
					done := make(chan error, 1)
					go func() { done <- r.refreshTeeCatalog(c, scheduled) }()
					synctest.Wait()
					return done
				}
				var cancelled, survivor <-chan error
				if cancelFirst {
					cancelled = start(ctx, false)
					survivor = start(t.Context(), true)
				} else {
					survivor = start(t.Context(), false)
					cancelled = start(ctx, true)
				}
				cancel()
				synctest.Wait()
				select {
				case err := <-cancelled:
					if !errors.Is(err, context.Canceled) {
						t.Errorf("cancelled: %v", err)
					}
				default:
					t.Error("cancelled waiter stuck")
				}
				close(release)
				if err := <-survivor; err != nil {
					t.Errorf("other waiter: %v", err)
				}
				if lines.snapshot()[addr] == nil || calls.Load() != 1 {
					t.Fatalf("expected one shared refresh, calls=%d", calls.Load())
				}
			})
		})
	}
}

func TestTeeRecheckSchedule(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lines := NewTeeLines(dcap.Config{}, discardLogger())
		var quotes, catalogs atomic.Int32
		lines.client.Transport = teeRoundTrip(func(*http.Request) (*http.Response, error) {
			quotes.Add(1)
			return nil, errors.New("offline")
		})
		r := testTeeRouter(t, "https://router.test", lines)
		addr := testLine(t).Address
		r.http = &http.Client{Transport: teeRoundTrip(func(*http.Request) (*http.Response, error) {
			catalogs.Add(1)
			return catalogReply(addr), nil
		})}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go r.runTeeWarmer(ctx, 4*time.Minute, true)
		synctest.Wait()
		start := r.WarmState()
		time.Sleep(29 * time.Second)
		synctest.Wait()
		if start.Total != 1 || start.Ready != 0 || quotes.Load() != 1 {
			t.Fatalf("initial %+v, hits %d", start, quotes.Load())
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if quotes.Load() != 2 || catalogs.Load() != 1 || r.WarmState() != start {
			t.Fatal("retry did not isolate quote verification from full sweep")
		}
		lines.publish(nil)
		time.Sleep(30 * time.Second)
		synctest.Wait()
		if quotes.Load() != 2 || r.WarmState().Total != 0 {
			t.Fatal("retried a removed endpoint")
		}
		// At the next full sweep, a retry tick must not duplicate a failed fetch.
		time.Sleep(3 * time.Minute)
		synctest.Wait()
		if quotes.Load() != 3 || catalogs.Load() != 2 || !r.WarmState().At.After(start.At) {
			t.Fatalf("full sweep and retry overlapped: quotes=%d catalogs=%d", quotes.Load(), catalogs.Load())
		}
		cancel()
		synctest.Wait()
	})
}

func TestTeeWarmerBoundsConcurrentQuotes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lines := NewTeeLines(dcap.Config{}, discardLogger())
		release := make(chan struct{})
		var hits atomic.Int32
		lines.client.Transport = teeRoundTrip(func(*http.Request) (*http.Response, error) {
			hits.Add(1)
			<-release
			return nil, errors.New("offline")
		})
		origins := make(map[string]string)
		for i := range 3 * teeWarmWorkers {
			origins[fmt.Sprintf("0x00000001%032x", i)] = fmt.Sprintf("https://%040x-3080.dstack-us.phala.network", i)
		}
		lines.publish(origins)
		r := testTeeRouter(t, "https://router.test", lines)
		go r.verifyLines(t.Context(), r.lines, true)
		synctest.Wait()
		if hits.Load() != teeWarmWorkers {
			t.Errorf("expected %d concurrent requests, got %d", teeWarmWorkers, hits.Load())
		}
		close(release)
		synctest.Wait()
		if int(hits.Load()) != len(origins) {
			t.Errorf("only checked %d of %d lines", hits.Load(), len(origins))
		}
	})
}

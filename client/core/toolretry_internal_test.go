package core

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/crypto"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// toolCandidate is a tool provider at srv answering with answer.
func toolCandidate(t *testing.T, model string, hits *atomic.Int32, answer func(w http.ResponseWriter)) Provider {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		hits.Add(1)
		answer(w)
	}))
	t.Cleanup(srv.Close)
	_, encPub, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	return Provider{URL: srv.URL, EncPubKey: encPub, Address: "0x" + model,
		SignerAddr: "0x000000000000000000000000000000000000dEaD", Model: model}
}

func toolRequest(tool string) wire.Request {
	name, _ := json.Marshal(tool)
	return wire.Request{"tool": name, "input": json.RawMessage(`{"query":"q"}`)}
}

// The router charges a tool run before it answers, so a tool call falls back
// to another candidate only on what the router refused as its own and did not
// charge (contract v2 §5.7, §7): a 200 of any kind, a 5xx with no router code,
// and billing_error are the answer.
func TestToolCallFallsBackOnlyOnTheRoutersOwnRefusals(t *testing.T) {
	ep := endpoint.Tools[0]
	for _, tc := range []struct {
		name     string
		answer   func(w http.ResponseWriter)
		fallback bool
	}{
		{"a 200 that does not open", func(w http.ResponseWriter) { _, _ = io.WriteString(w, `{"tool":"x"}`) }, false},
		{"a 200 cut short", func(w http.ResponseWriter) { _, _ = io.WriteString(w, `{"tool":`) }, false},
		{"a 502 with no router code", func(w http.ResponseWriter) { w.WriteHeader(http.StatusBadGateway) }, false},
		{"a 502 whose JSON error has no code", func(w http.ResponseWriter) {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = io.WriteString(w, `{"error":{}}`)
		}, false},
		{"billing_error", func(w http.ResponseWriter) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `{"error":{"code":"billing_error"}}`)
		}, false},
		{"the router's 503", func(w http.ResponseWriter) {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, `{"error":{"code":"no_available_provider"}}`)
		}, true},
		{"a 429", func(w http.ResponseWriter) { w.WriteHeader(http.StatusTooManyRequests) }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var first, second atomic.Int32
			c := NewWithResolver(fixedResolver{listCandidates{
				toolCandidate(t, ep.Tool, &first, tc.answer),
				toolCandidate(t, ep.Tool, &second, func(w http.ResponseWriter) { w.WriteHeader(http.StatusTeapot) }),
			}}, WithEndpoint(ep))
			_, err := c.Complete(context.Background(), toolRequest(ep.Tool))
			if err == nil {
				t.Fatal("no error")
			}
			if first.Load() != 1 || (second.Load() == 1) != tc.fallback {
				t.Errorf("first %d, second %d, want fallback %v: %v", first.Load(), second.Load(), tc.fallback, err)
			}
		})
	}
}

// A chat 200 that does not open, or is not JSON at all, goes to the next
// candidate, unless the caller asked otherwise (the tool loop's rounds): then
// it is the answer. Either way the error carries no header of the 200, as on
// main (only a tool row's keeps it).
func TestChatRetryAfterAnswer(t *testing.T) {
	for _, tc := range []struct {
		name     string
		ctx      context.Context
		body     string
		fallback bool
	}{
		{"by default", context.Background(), `{"x":1}`, true},
		{"not JSON", context.Background(), `not json`, true},
		{"WithoutRetryAfterAnswer", WithoutRetryAfterAnswer(context.Background()), `{"x":1}`, false},
		{"not JSON, WithoutRetryAfterAnswer", WithoutRetryAfterAnswer(context.Background()), `not json`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var first, second atomic.Int32
			c := NewWithResolver(fixedResolver{listCandidates{
				toolCandidate(t, "m", &first, func(w http.ResponseWriter) {
					w.Header().Set("X-Request-ID", "rid")
					_, _ = io.WriteString(w, tc.body)
				}),
				toolCandidate(t, "m", &second, func(w http.ResponseWriter) { w.WriteHeader(http.StatusTeapot) }),
			}})
			_, err := c.Complete(tc.ctx, wire.Request{"model": json.RawMessage(`"m"`), "messages": json.RawMessage(`[{"role":"user","content":"x"}]`)})
			if err == nil {
				t.Fatal("no error")
			}
			if first.Load() != 1 || (second.Load() == 1) != tc.fallback {
				t.Errorf("first %d, second %d, want fallback %v: %v", first.Load(), second.Load(), tc.fallback, err)
			}
			if !tc.fallback {
				var e *Error
				if !errors.As(err, &e) || !e.Unusable || e.Header != nil {
					t.Errorf("error %#v: want Unusable with no header", err)
				}
			}
		})
	}
}

// A tool row skips, unsent, a candidate the preview names under another tool,
// and with nothing but those it answers ErrNoToolProvider.
func TestToolCallSkipsAnotherToolsProvider(t *testing.T) {
	ep := endpoint.Tools[0]
	other := endpoint.Tools[1].Tool
	var wrong, right atomic.Int32
	c := NewWithResolver(fixedResolver{listCandidates{
		toolCandidate(t, other, &wrong, func(w http.ResponseWriter) { w.WriteHeader(http.StatusTeapot) }),
		toolCandidate(t, ep.Tool, &right, func(w http.ResponseWriter) { w.WriteHeader(http.StatusTeapot) }),
	}}, WithEndpoint(ep))
	_, _ = c.Complete(context.Background(), toolRequest(ep.Tool))
	if wrong.Load() != 0 || right.Load() != 1 {
		t.Errorf("another tool's provider got %d, this tool's %d", wrong.Load(), right.Load())
	}

	c = NewWithResolver(fixedResolver{listCandidates{
		toolCandidate(t, other, &wrong, func(w http.ResponseWriter) { w.WriteHeader(http.StatusTeapot) }),
	}}, WithEndpoint(ep))
	_, err := c.Complete(context.Background(), toolRequest(ep.Tool))
	if !errors.Is(err, ErrNoToolProvider) || wrong.Load() != 0 {
		t.Errorf("only another tool's: %v, sent %d", err, wrong.Load())
	}
}

// A tool 200 the gateway cannot use keeps its headers, so its request id can
// be reported with the charge it may carry.
func TestUnusableToolAnswerKeepsItsRequestID(t *testing.T) {
	ep := endpoint.Tools[0]
	var hits atomic.Int32
	c := NewWithResolver(fixedResolver{listCandidates{
		toolCandidate(t, ep.Tool, &hits, func(w http.ResponseWriter) {
			w.Header().Set("X-Request-ID", "rid-200")
			_, _ = io.WriteString(w, `{"tool":"x"}`)
		}),
	}}, WithEndpoint(ep))
	_, err := c.Complete(context.Background(), toolRequest(ep.Tool))
	var e *Error
	if !errors.As(err, &e) || !e.Unusable || e.Header.Get("X-Request-ID") != "rid-200" {
		t.Errorf("%v", err)
	}
}

// A candidate of another tool is skipped, but beside a real candidate that
// failed, the answer is that failure, not ErrNoToolProvider.
func TestToolCallOtherToolBesideAFailure(t *testing.T) {
	ep := endpoint.Tools[0]
	var other, real atomic.Int32
	c := NewWithResolver(fixedResolver{listCandidates{
		toolCandidate(t, "another-tool", &other, func(w http.ResponseWriter) { w.WriteHeader(http.StatusTeapot) }),
		// A 429 falls back, so the walk ends with nothing left to try.
		toolCandidate(t, ep.Tool, &real, func(w http.ResponseWriter) { w.WriteHeader(http.StatusTooManyRequests) }),
	}}, WithEndpoint(ep))
	_, err := c.Complete(context.Background(), toolRequest(ep.Tool))
	var e *Error
	if errors.Is(err, ErrNoToolProvider) || !errors.As(err, &e) || e.Status != http.StatusTooManyRequests || other.Load() != 0 || real.Load() != 1 {
		t.Errorf("err %v, other %d, real %d", err, other.Load(), real.Load())
	}
	// With only another tool's, it is ErrNoToolProvider, a 503.
	c = NewWithResolver(fixedResolver{listCandidates{
		toolCandidate(t, "another-tool", &other, func(w http.ResponseWriter) { w.WriteHeader(http.StatusTeapot) }),
	}}, WithEndpoint(ep))
	_, err = c.Complete(context.Background(), toolRequest(ep.Tool))
	if !errors.Is(err, ErrNoToolProvider) || !errors.As(err, &e) || e.Status != http.StatusServiceUnavailable {
		t.Errorf("only another tool's: %v", err)
	}
}

// A request whose caller is gone is not sent: nothing is told it is.
func TestNotifySendingSkipsAGoneCaller(t *testing.T) {
	var n int
	ctx, cancel := context.WithCancel(WithAttemptNotify(context.Background(), func(Provider) { n++ }))
	notifySending(ctx, Provider{})
	cancel()
	notifySending(ctx, Provider{})
	if n != 1 {
		t.Errorf("notified %d times, want once: not after the caller went", n)
	}
}

// A tool row binds every field unless told otherwise; told, it keeps what it
// was told.
func TestToolRowUnboundFields(t *testing.T) {
	tool := endpoint.Tools[0]
	if c := NewWithResolver(fixedResolver{}, WithEndpoint(tool)); c.unboundFields == nil || len(c.unboundFields) != 0 {
		t.Errorf("default: %v, want [] (nothing unbound)", c.unboundFields)
	}
	if c := NewWithResolver(fixedResolver{}, WithEndpoint(tool), WithUnboundFields([]string{"x_note"})); !slices.Equal(c.unboundFields, []string{"x_note"}) {
		t.Errorf("given: %v, want [x_note]", c.unboundFields)
	}
}

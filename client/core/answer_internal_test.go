package core

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/crypto"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/proof"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// Tests of what core gives a caller about the answer it got (design v3 §5.2
// C3, C4, C7, L5): when it falls back after an answer, what it records, and
// that without the options that ask for it every row behaves as before.

// answerFunc answers one sealed request; eph is the request's response key.
type answerFunc func(w http.ResponseWriter, eph crypto.PublicKey)

// answering is a candidate at its own server answering with answer, counting
// the requests it got.
func answering(t *testing.T, addr string, hits *atomic.Int32, answer answerFunc) Provider {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		hits.Add(1)
		var env wire.Request
		_ = json.Unmarshal(body, &env)
		var eph crypto.PublicKey
		if meta, err := env.E2EE(); err == nil {
			eph, _ = base64.RawURLEncoding.DecodeString(meta.ClientEphPub)
		}
		answer(w, eph)
	}))
	t.Cleanup(srv.Close)
	_, encPub, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	id := "identity-" + addr
	return Provider{URL: srv.URL, EncPubKey: encPub, Address: addr, RouterProviderIdentity: &id,
		SignerAddr: "0x000000000000000000000000000000000000dEaD", Model: "m"}
}

func chatReq() wire.Request {
	return wire.Request{"model": json.RawMessage(`"m"`), "messages": json.RawMessage(`[{"role":"user","content":"x"}]`)}
}

// status answers code with body, and an X-Request-ID naming the answer.
func status(code int, rid, body string) answerFunc {
	return func(w http.ResponseWriter, _ crypto.PublicKey) {
		w.Header().Set("X-Request-ID", rid)
		w.WriteHeader(code)
		_, _ = io.WriteString(w, body)
	}
}

// sealedChat answers a whole sealed chat completion, with the router's
// x_0g_trace beside it.
func sealedChat(rid string) answerFunc {
	return func(w http.ResponseWriter, eph crypto.PublicKey) {
		frame := wire.Response{"id": json.RawMessage(`"c"`), "object": json.RawMessage(`"chat.completion"`),
			"choices": json.RawMessage(`[{"index":0,"message":{"role":"assistant","content":"hi"},"finish_reason":"stop"}]`)}
		sealed, err := wire.SealResponseFor(wire.ProfileChat, eph, frame, nil, traceField)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		sealed[traceField] = json.RawMessage(`{"request_id":"` + rid + `"}`)
		w.Header().Set("X-Request-ID", rid)
		_ = json.NewEncoder(w).Encode(sealed)
	}
}

// streamFrames answers a sealed event stream of n chunks, the last final; the
// first carries the router's x_0g_trace. cut ends the stream after that many
// frames without its final one (-1: not cut).
func streamFrames(rid string, n, cut int) answerFunc {
	return func(w http.ResponseWriter, eph crypto.PublicKey) {
		sealer, err := wire.NewResponseSealer(eph, traceField)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("X-Request-ID", rid)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		for i := 0; i < n; i++ {
			if i == cut {
				return
			}
			frame := wire.Response{"id": json.RawMessage(`"c"`), "object": json.RawMessage(`"chat.completion.chunk"`),
				"choices": json.RawMessage(`[{"index":0,"delta":{"content":"x"}}]`)}
			sealed, err := sealer.SealFrame(frame, nil, i == n-1)
			if err != nil {
				return
			}
			if i == 0 {
				sealed[traceField] = json.RawMessage(`{"request_id":"` + rid + `"}`)
			}
			b, _ := json.Marshal(sealed)
			_, _ = io.WriteString(w, "data: "+string(b)+"\n\n")
		}
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
	}
}

// A non-streaming model row under WithoutRetryAfterAnswer (C7): a 5xx that is
// not in the router's error shape — an empty, non-JSON body, or JSON with no
// "error" object — may follow a charge, so it is the answer; a 5xx with an
// "error" object, code or not, and a 429, fall back. Without the option every
// one of them falls back, as on main; and a stream's 5xx falls back either way.
func TestModelRowFallbackAfterAnswer(t *testing.T) {
	for _, tc := range []struct {
		name   string
		answer answerFunc
		// fallback under WithoutRetryAfterAnswer, non-streaming
		fallback bool
	}{
		{"an HTML 502", status(http.StatusBadGateway, "a", `<html>bad gateway</html>`), false},
		{"an empty 500", status(http.StatusInternalServerError, "a", ``), false},
		{"a JSON 503 with no error object", status(http.StatusServiceUnavailable, "a", `{"message":"down"}`), false},
		{"a JSON 503 whose error is a string", status(http.StatusServiceUnavailable, "a", `{"error":"down"}`), false},
		{"a JSON 503 whose error is null", status(http.StatusServiceUnavailable, "a", `{"error":null}`), false},
		{"a 502 cut at the read cap", status(http.StatusBadGateway, "a", `{"error":{"message":"`+strings.Repeat("x", maxUpstreamErrorBytes)+`"}}`), false},
		{"a 503 with an error object and no code", status(http.StatusServiceUnavailable, "a", `{"error":{"message":"busy"}}`), true},
		{"a 500 with the router's code", status(http.StatusInternalServerError, "a", `{"error":{"message":"x","code":"upstream_error"}}`), true},
		{"a 429 with no body", status(http.StatusTooManyRequests, "a", ``), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, mode := range []struct {
				name   string
				ctx    context.Context
				stream bool
				want   bool
			}{
				{"default", context.Background(), false, true},
				{"WithoutRetryAfterAnswer", WithoutRetryAfterAnswer(context.Background()), false, tc.fallback},
				{"stream", context.Background(), true, true},
				{"stream, WithoutRetryAfterAnswer", WithoutRetryAfterAnswer(context.Background()), true, true},
			} {
				var first, second atomic.Int32
				c := NewWithResolver(fixedResolver{listCandidates{
					answering(t, "0xa", &first, tc.answer),
					answering(t, "0xb", &second, status(http.StatusTeapot, "b", `{"error":{"message":"no"}}`)),
				}})
				var err error
				if mode.stream {
					err = c.CompleteStream(mode.ctx, chatReq(), func(wire.Response) error { return nil })
				} else {
					_, err = c.Complete(mode.ctx, chatReq())
				}
				if err == nil {
					t.Fatalf("%s: no error", mode.name)
				}
				if first.Load() != 1 || (second.Load() == 1) != mode.want {
					t.Errorf("%s: first %d, second %d, want fallback %v: %v", mode.name, first.Load(), second.Load(), mode.want, err)
				}
			}
		})
	}
}

// A stream's 200 is the answer under WithoutRetryAfterAnswer (C3, C4 items 2
// and 3): whatever goes wrong after it, before any frame was delivered or
// after, ends the call marked Unusable instead of going to the next
// candidate. Without the option the same failures fall back before the first
// frame, as on main. Either way Error.Header is what main carried: only the
// 200 that is not an event stream has one.
func TestStreamAfterAnswer(t *testing.T) {
	notStream := func(w http.ResponseWriter, _ crypto.PublicKey) {
		w.Header().Set("X-Request-ID", "a")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"x"}`)
	}
	dropped := func(w http.ResponseWriter, _ crypto.PublicKey) {
		w.Header().Set("X-Request-ID", "a")
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
	}
	errorFrame := func(w http.ResponseWriter, _ crypto.PublicKey) {
		w.Header().Set("X-Request-ID", "a")
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `data: {"error":{"message":"provider failed","code":"x"}}`+"\n\n")
	}
	readFails := func(w http.ResponseWriter, _ crypto.PublicKey) {
		w.Header().Set("X-Request-ID", "a")
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "data: {\"partial")
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler) // the connection drops mid-frame: a read error
	}
	// A first frame sealed to another key: its setup succeeds (HPKE base mode
	// authenticates no sender), and opening it fails.
	notOpening := func(w http.ResponseWriter, _ crypto.PublicKey) {
		_, other, err := crypto.GenerateRecipientKey()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		streamFrames("a", 3, -1)(w, other)
	}
	garbled := func(w http.ResponseWriter, _ crypto.PublicKey) {
		w.Header().Set("X-Request-ID", "a")
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "data: {not json\n\n")
	}
	for _, tc := range []struct {
		name      string
		answer    answerFunc
		header    bool // Error.Header set, as on main
		delivered bool // a frame reached onFrame before the failure
	}{
		{"a 200 that is not an event stream", notStream, true, false},
		{"dropped before the first frame", dropped, false, false},
		{"an error frame", errorFrame, false, false},
		{"a frame that does not decode", garbled, false, false},
		{"a read that fails mid-frame", readFails, false, false},
		{"a frame that does not open", notOpening, false, false},
		{"cut after a frame", streamFrames("a", 3, 1), false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, mode := range []struct {
				name string
				ctx  context.Context
			}{{"default", context.Background()}, {"WithoutRetryAfterAnswer", WithoutRetryAfterAnswer(context.Background())}} {
				var first, second atomic.Int32
				c := NewWithResolver(fixedResolver{listCandidates{
					answering(t, "0xa", &first, tc.answer),
					answering(t, "0xb", &second, status(http.StatusTeapot, "b", `{"error":{"message":"no"}}`)),
				}})
				frames := 0
				err := c.CompleteStream(mode.ctx, chatReq(), func(wire.Response) error { frames++; return nil })
				want := mode.name == "default" && !tc.delivered
				var e *Error
				if err == nil || !errors.As(err, &e) {
					t.Fatalf("%s: err = %v", mode.name, err)
				}
				if first.Load() != 1 || (second.Load() == 1) != want {
					t.Errorf("%s: first %d, second %d, want fallback %v: %v", mode.name, first.Load(), second.Load(), want, err)
				}
				if want {
					continue // the error is the second candidate's
				}
				if !e.Unusable || (e.Header != nil) != tc.header || e.Status != 0 {
					t.Errorf("%s: %#v, want Unusable, Header set %v", mode.name, e, tc.header)
				}
				if (frames > 0) != tc.delivered {
					t.Errorf("%s: %d frames delivered", mode.name, frames)
				}
			}
		})
	}
}

// What a call records for the caller holding a ResponseMeta (C4 items 5 to 7),
// and that a stream under WithoutRetryAfterAnswer knows its provider from the
// 200 on, but its Header and ResKey still from the first frame, as on main.
func TestAnswerMeta(t *testing.T) {
	t.Run("Complete, success", func(t *testing.T) {
		var a atomic.Int32
		c := NewWithResolver(fixedResolver{listCandidates{answering(t, "0xa", &a, sealedChat("rid-a"))}})
		var m ResponseMeta
		if _, err := c.Complete(WithResponseMeta(context.Background(), &m), chatReq()); err != nil {
			t.Fatal(err)
		}
		if m.AnswerHeader.Get("X-Request-ID") != "rid-a" || string(m.Trace) != `{"request_id":"rid-a"}` || m.Provider != "0xa" ||
			m.RouterProviderIdentity == nil || *m.RouterProviderIdentity != "identity-0xa" {
			t.Errorf("meta = %+v", m)
		}
	})
	t.Run("Complete, the answer the walk keeps", func(t *testing.T) {
		// A's 503 falls back; B cannot be prepared, so it is never sent. The
		// error is A's answer, and so is AnswerHeader, though B came last.
		var a, b atomic.Int32
		c := NewWithResolver(fixedResolver{listCands{items: []any{
			answering(t, "0xa", &a, status(http.StatusServiceUnavailable, "rid-a", `{"error":{"message":"busy"}}`)),
			&Error{Stage: StageUpstream, Err: errors.New("no key for B")},
		}}})
		var m ResponseMeta
		_, err := c.Complete(WithResponseMeta(context.Background(), &m), chatReq())
		var e *Error
		if !errors.As(err, &e) || e.Status != http.StatusServiceUnavailable {
			t.Fatalf("err = %v, want A's 503", err)
		}
		if got := m.AnswerHeader.Get("X-Request-ID"); got != "rid-a" {
			t.Errorf("AnswerHeader names %q, want rid-a", got)
		}
		if m.Header != nil {
			t.Errorf("Header = %v on a failure", m.Header)
		}
		// 429 then 502: the later answer is kept.
		c = NewWithResolver(fixedResolver{listCandidates{
			answering(t, "0xa", &a, status(http.StatusTooManyRequests, "rid-a", ``)),
			answering(t, "0xb", &b, status(http.StatusBadGateway, "rid-b", `{"error":{"message":"x"}}`)),
		}})
		m = ResponseMeta{}
		_, _ = c.Complete(WithResponseMeta(context.Background(), &m), chatReq())
		if got := m.AnswerHeader.Get("X-Request-ID"); got != "rid-b" {
			t.Errorf("429 then 502: AnswerHeader names %q, want rid-b", got)
		}
	})
	t.Run("Complete, an unusable 200", func(t *testing.T) {
		var a atomic.Int32
		c := NewWithResolver(fixedResolver{listCandidates{answering(t, "0xa", &a, status(http.StatusOK, "rid-a", `{"x":1}`))}})
		var m ResponseMeta
		_, err := c.Complete(WithoutRetryAfterAnswer(WithResponseMeta(context.Background(), &m)), chatReq())
		var e *Error
		if !errors.As(err, &e) || !e.Unusable || e.Header != nil {
			t.Fatalf("err = %#v: want Unusable with no Header (main's 502 must not change)", err)
		}
		if got := m.AnswerHeader.Get("X-Request-ID"); got != "rid-a" {
			t.Errorf("AnswerHeader names %q", got)
		}
		// Under WithoutRetryAfterAnswer that 200 is the answer, so its
		// provider is recorded though it failed (as a stream's is); without
		// the option nothing is, as on main.
		if m.Provider != "0xa" || m.RouterProviderIdentity == nil || *m.RouterProviderIdentity != "identity-0xa" {
			t.Errorf("WithoutRetryAfterAnswer: Provider %q identity %v, want 0xa", m.Provider, m.RouterProviderIdentity)
		}
		m = ResponseMeta{}
		_, _ = c.Complete(WithResponseMeta(context.Background(), &m), chatReq())
		if m.Provider != "" || m.RouterProviderIdentity != nil {
			t.Errorf("default: Provider %q identity %v, want none", m.Provider, m.RouterProviderIdentity)
		}
	})
	t.Run("Complete, the caller leaves mid-read", func(t *testing.T) {
		// A sends a 200 and part of its body, then waits; the caller leaves.
		// That is no 200 that could not be used: not Unusable, and B is not
		// tried. The 200 is still the answer the call got: AnswerHeader is its,
		// as a stream's is.
		for _, opt := range []func(context.Context) context.Context{
			func(ctx context.Context) context.Context { return ctx }, WithoutRetryAfterAnswer,
		} {
			sent := make(chan struct{})
			release := make(chan struct{})
			var a, b atomic.Int32
			c := NewWithResolver(fixedResolver{listCandidates{
				answering(t, "0xa", &a, func(w http.ResponseWriter, _ crypto.PublicKey) {
					w.Header().Set("X-Request-ID", "rid-a")
					w.Header().Set("Content-Length", "1000")
					w.WriteHeader(http.StatusOK)
					_, _ = io.WriteString(w, `{"partial`)
					w.(http.Flusher).Flush()
					close(sent)
					<-release
				}),
				answering(t, "0xb", &b, sealedChat("rid-b")),
			}})
			ctx, cancel := context.WithCancel(context.Background())
			go func() { <-sent; time.Sleep(20 * time.Millisecond); cancel() }()
			var m ResponseMeta
			_, err := c.Complete(WithResponseMeta(opt(ctx), &m), chatReq())
			close(release)
			var e *Error
			if !errors.As(err, &e) || e.Unusable || e.Stage != StageUpstream || a.Load() != 1 || b.Load() != 0 {
				t.Errorf("%#v, A sent %d, B sent %d: want a caller's departure, not Unusable", err, a.Load(), b.Load())
			}
			if got := m.AnswerHeader.Get("X-Request-ID"); got != "rid-a" {
				t.Errorf("AnswerHeader names %q, want rid-a", got)
			}
		}
	})
	t.Run("a ResponseMeta reused across calls", func(t *testing.T) {
		// A call that records no provider or trace of its own leaves none of
		// the previous call's behind.
		var a atomic.Int32
		c := NewWithResolver(fixedResolver{listCandidates{answering(t, "0xa", &a, status(http.StatusTeapot, "rid-a", `{"error":{"message":"no"}}`))}})
		for _, stream := range []bool{false, true} {
			old := "old-identity"
			m := ResponseMeta{Provider: "0xold", RouterProviderIdentity: &old, Trace: json.RawMessage(`{"request_id":"old"}`)}
			ctx := WithResponseMeta(context.Background(), &m)
			var err error
			if stream {
				err = c.CompleteStream(ctx, chatReq(), func(wire.Response) error { return nil })
			} else {
				_, err = c.Complete(ctx, chatReq())
			}
			if err == nil || m.Provider != "" || m.RouterProviderIdentity != nil || m.Trace != nil {
				t.Errorf("stream %v: %v, meta %+v: want the old call's provider and trace gone", stream, err, m)
			}
		}
	})
	t.Run("stream, success", func(t *testing.T) {
		var a atomic.Int32
		c := NewWithResolver(fixedResolver{listCandidates{answering(t, "0xa", &a, streamFrames("rid-a", 3, -1))}})
		var m ResponseMeta
		if err := c.CompleteStream(WithResponseMeta(context.Background(), &m), chatReq(), func(wire.Response) error { return nil }); err != nil {
			t.Fatal(err)
		}
		if m.AnswerHeader.Get("X-Request-ID") != "rid-a" || string(m.Trace) != `{"request_id":"rid-a"}` || m.Provider != "0xa" {
			t.Errorf("meta = %+v", m)
		}
	})
	t.Run("stream, the caller's own error", func(t *testing.T) {
		var a atomic.Int32
		c := NewWithResolver(fixedResolver{listCandidates{answering(t, "0xa", &a, streamFrames("rid-a", 3, -1))}})
		var m ResponseMeta
		mine := errors.New("mine")
		if err := c.CompleteStream(WithResponseMeta(context.Background(), &m), chatReq(), func(wire.Response) error { return mine }); err != mine {
			t.Fatalf("err = %v, want onFrame's own", err)
		}
		if got := m.AnswerHeader.Get("X-Request-ID"); got != "rid-a" {
			t.Errorf("AnswerHeader names %q", got)
		}
	})
	t.Run("stream, dropped before the first frame", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			ctx      context.Context
			provider string
		}{{"default", context.Background(), ""}, {"WithoutRetryAfterAnswer", WithoutRetryAfterAnswer(context.Background()), "0xa"}} {
			var a atomic.Int32
			c := NewWithResolver(fixedResolver{listCandidates{answering(t, "0xa", &a, streamFrames("rid-a", 3, 0))}})
			var m ResponseMeta
			err := c.CompleteStream(WithResponseMeta(tc.ctx, &m), chatReq(), func(wire.Response) error { return nil })
			if err == nil {
				t.Fatalf("%s: no error", tc.name)
			}
			if m.Provider != tc.provider || (tc.provider != "") != (m.RouterProviderIdentity != nil) {
				t.Errorf("%s: Provider %q identity %v, want %q", tc.name, m.Provider, m.RouterProviderIdentity, tc.provider)
			}
			if m.Header != nil || m.ResKey != "" {
				t.Errorf("%s: Header %v ResKey %q recorded with no frame committed", tc.name, m.Header, m.ResKey)
			}
			if got := m.AnswerHeader.Get("X-Request-ID"); got != "rid-a" {
				t.Errorf("%s: AnswerHeader names %q", tc.name, got)
			}
		}
	})
	t.Run("an answer, then a seal that fails", func(t *testing.T) {
		// A's 429 falls back; sealing to B fails, which ends the call with B's
		// own error, nothing sent to B. That error is no answer's, so
		// AnswerHeader is not A's (whose 429 is not what the caller is told).
		for _, stream := range []bool{false, true} {
			var a, b atomic.Int32
			unsealable := answering(t, "0xb", &b, status(http.StatusOK, "rid-b", ``))
			unsealable.EncPubKey = crypto.PublicKey{1}
			c := NewWithResolver(fixedResolver{listCandidates{
				answering(t, "0xa", &a, status(http.StatusTooManyRequests, "rid-a", ``)),
				unsealable,
			}})
			var m ResponseMeta
			ctx := WithResponseMeta(context.Background(), &m)
			var err error
			if stream {
				err = c.CompleteStream(ctx, chatReq(), func(wire.Response) error { return nil })
			} else {
				_, err = c.Complete(ctx, chatReq())
			}
			var e *Error
			if !errors.As(err, &e) || e.Stage != StageRequest || a.Load() != 1 || b.Load() != 0 {
				t.Fatalf("stream %v: err = %v after %d, %d sends, want B's seal failure", stream, err, a.Load(), b.Load())
			}
			if m.AnswerHeader != nil {
				t.Errorf("stream %v: AnswerHeader = %v, want none (A's 429 is not the error returned)", stream, m.AnswerHeader)
			}
		}
	})
	t.Run("nothing answered", func(t *testing.T) {
		var a atomic.Int32
		unsealable := answering(t, "0xa", &a, status(http.StatusOK, "a", ``))
		unsealable.EncPubKey = crypto.PublicKey{1}
		c := NewWithResolver(fixedResolver{listCandidates{unsealable}})
		m := ResponseMeta{AnswerHeader: http.Header{"Stale": {"1"}}}
		_, _ = c.Complete(WithResponseMeta(context.Background(), &m), chatReq())
		if m.AnswerHeader != nil || a.Load() != 0 {
			t.Errorf("AnswerHeader %v after %d sends", m.AnswerHeader, a.Load())
		}
	})
}

// WithCandidateFilter on all three calls (C4 item 1, S5a): a refused
// candidate is not sent to; refusing every one is ErrCandidatesFiltered; refusing
// some, with the rest failing before a send, is the walk's own end joined to
// ErrCandidatesFiltered; once something was sent it is not. Unset, nothing
// changes.
func TestCandidateFilterOnEveryCall(t *testing.T) {
	notA := func(p Provider) bool { return p.Address != "0xa" }
	type call func(c *Client, ctx context.Context) error
	calls := map[string]call{
		"Complete": func(c *Client, ctx context.Context) error { _, err := c.Complete(ctx, chatReq()); return err },
		"CompleteStream": func(c *Client, ctx context.Context) error {
			return c.CompleteStream(ctx, chatReq(), func(wire.Response) error { return nil })
		},
		"Sealable": func(c *Client, ctx context.Context) error { return c.Sealable(ctx, chatReq()) },
	}
	for name, do := range calls {
		t.Run(name, func(t *testing.T) {
			var a, b atomic.Int32
			pa := answering(t, "0xa", &a, status(http.StatusTeapot, "a", ``))
			pb := answering(t, "0xb", &b, status(http.StatusTeapot, "b", ``))
			refused := &Error{Stage: StageUpstream, Err: errors.New("no key")}

			// Every candidate refused: nothing sent, and the error is exactly
			// a 503 request-stage ErrCandidatesFiltered, nothing joined to it.
			c := NewWithResolver(fixedResolver{listCandidates{pa}})
			err := do(c, WithCandidateFilter(context.Background(), notA))
			var e *Error
			if !errors.As(err, &e) || e.Stage != StageRequest || e.Status != http.StatusServiceUnavailable ||
				e.Err != ErrCandidatesFiltered || e.Body != "" || e.Header != nil || e.Answer || e.Unusable || a.Load() != 0 {
				t.Errorf("all refused: %#v, sent %d", err, a.Load())
			}
			// One refused, the other cannot be prepared: the walk's end, with
			// ErrCandidatesFiltered. Under preferred too, and never
			// ErrNoEncryptedProvider: the filter narrowed the walk, so that
			// nothing was left to seal to is not that nothing could be sealed.
			for _, ctx := range []context.Context{context.Background(), WithPlaintextPermitted(context.Background())} {
				c = NewWithResolver(fixedResolver{listCands{transit: TransitPreferred, items: []any{pa, refused}}})
				err = do(c, WithCandidateFilter(ctx, notA))
				if !errors.Is(err, ErrCandidatesFiltered) || a.Load() != 0 {
					t.Errorf("some refused, the rest unprepared: %v, sent %d", err, a.Load())
				}
				if errors.Is(err, ErrNoEncryptedProvider) {
					t.Errorf("plaintext permitted %v: %v, want no ErrNoEncryptedProvider", PlaintextPermittedFrom(ctx), err)
				}
			}
			// Refused on the preview, before its fetch: a candidate whose fetch
			// would fail still counts as refused, and is not fetched.
			for _, ctx := range []context.Context{context.Background(), WithPlaintextPermitted(context.Background())} {
				var fetched atomic.Int32
				c = NewWithResolver(fixedResolver{previewCands{
					listCands: listCands{transit: TransitPreferred, items: []any{refused, refused}, calls: &fetched},
					previews:  []Provider{{Address: "0xa"}, {Address: "0xb"}},
				}})
				err = do(c, WithCandidateFilter(ctx, notA))
				if !errors.Is(err, ErrCandidatesFiltered) || errors.Is(err, ErrNoEncryptedProvider) || fetched.Load() != 1 {
					t.Errorf("refused on the preview (permitted %v): %v, %d fetched", PlaintextPermittedFrom(ctx), err, fetched.Load())
				}
			}
			// One refused, the other kept: it answers a 503 that falls back, so the
			// walk ends with nothing left, but after a send.
			pb = answering(t, "0xb", &b, status(http.StatusServiceUnavailable, "b", `{"error":{"message":"x"}}`))
			c = NewWithResolver(fixedResolver{listCandidates{pa, pb}})
			err = do(c, WithCandidateFilter(context.Background(), notA))
			if name == "Sealable" {
				if err != nil {
					t.Errorf("one kept: %v", err)
				}
			} else if errors.Is(err, ErrCandidatesFiltered) || a.Load() != 0 || b.Load() != 1 {
				t.Errorf("one kept, it answered: %v, a %d b %d", err, a.Load(), b.Load())
			}
			// No filter: both tried, as before.
			a.Store(0)
			b.Store(0)
			c = NewWithResolver(fixedResolver{listCandidates{
				answering(t, "0xa", &a, status(http.StatusServiceUnavailable, "a", `{"error":{"message":"x"}}`)), pb}})
			err = do(c, context.Background())
			if errors.Is(err, ErrCandidatesFiltered) {
				t.Errorf("no filter: %v", err)
			}
			if name != "Sealable" && (a.Load() != 1 || b.Load() != 1) {
				t.Errorf("no filter: a %d b %d", a.Load(), b.Load())
			}
		})
	}
}

// A tool row reads at most its MaxResponseBytes of a 200 (L5, D9): past it the
// answer is Unusable, keeps its header, and is not sent again; up to it, it is
// read and judged as before. A model row reads a 200 of any size.
func TestToolRowReadCap(t *testing.T) {
	ep := endpoint.WebSearch
	for _, tc := range []struct {
		n    int64
		over bool
	}{{ep.MaxResponseBytes, false}, {ep.MaxResponseBytes + 1, true}} {
		var first, second atomic.Int32
		body := strings.Repeat("x", int(tc.n))
		c := NewWithResolver(fixedResolver{listCandidates{
			toolCandidate(t, ep.Tool, &first, func(w http.ResponseWriter) {
				w.Header().Set("X-Request-ID", "rid")
				_, _ = io.WriteString(w, body)
			}),
			toolCandidate(t, ep.Tool, &second, func(w http.ResponseWriter) { w.WriteHeader(http.StatusTeapot) }),
		}}, WithEndpoint(ep))
		_, err := c.Complete(context.Background(), toolRequest(ep.Tool))
		var e *Error
		if !errors.As(err, &e) || !e.Unusable || e.Header.Get("X-Request-ID") != "rid" || second.Load() != 0 {
			t.Fatalf("%d bytes: %#v, second %d", tc.n, err, second.Load())
		}
		if over := strings.Contains(err.Error(), "larger than"); over != tc.over {
			t.Errorf("%d bytes: %v, want over the cap %v", tc.n, err, tc.over)
		}
	}

	// A chat 200 well past every tool cap opens as before.
	var a atomic.Int32
	big := strings.Repeat("y", 9<<20)
	c := NewWithResolver(fixedResolver{listCandidates{answering(t, "0xa", &a, func(w http.ResponseWriter, eph crypto.PublicKey) {
		frame := wire.Response{"id": json.RawMessage(`"c"`), "object": json.RawMessage(`"chat.completion"`),
			"choices": json.RawMessage(`[{"index":0,"message":{"role":"assistant","content":"` + big + `"},"finish_reason":"stop"}]`)}
		sealed, err := wire.SealResponseFor(wire.ProfileChat, eph, frame, nil)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(sealed)
	})}})
	out, err := c.Complete(context.Background(), chatReq())
	if err != nil || !strings.Contains(string(out["choices"]), big) {
		t.Errorf("a 9 MiB chat answer: %v", err)
	}
}

// previewCands is listCands that also says what the preview gave for each
// candidate (CandidatePreviewer).
type previewCands struct {
	listCands
	previews []Provider
}

func (p previewCands) Preview(i int) Provider { return p.previews[i] }

// A tool row never goes out in the clear (M2): a walk of other tools'
// candidates and candidates that cannot be prepared ends sealed-only, even
// under WithPlaintextPermitted and a router that prefers plaintext.
func TestToolRowNeverDowngrades(t *testing.T) {
	ep := endpoint.WebSearch
	other := Provider{URL: "http://127.0.0.1:1", EncPubKey: crypto.PublicKey{1}, Address: "0xo", Model: "other_tool"}
	unprepared := &Error{Stage: StageUpstream, Err: errors.New("no key")}
	ctx := WithPlaintextPermitted(context.Background())
	for name, items := range map[string][]any{
		"mixed":            {other, unprepared, other},
		"all unprepared":   {unprepared, unprepared},
		"unprepared first": {unprepared, other},
	} {
		c := NewWithResolver(fixedResolver{listCands{transit: TransitPreferred, items: items}}, WithEndpoint(ep))
		_, err := c.Complete(ctx, toolRequest(ep.Tool))
		if err == nil || errors.Is(err, ErrNoEncryptedProvider) {
			t.Errorf("Complete %s: %v, want a sealed-only end", name, err)
		}
		if err := c.Sealable(ctx, toolRequest(ep.Tool)); err == nil || errors.Is(err, ErrNoEncryptedProvider) {
			t.Errorf("Sealable %s: %v, want a sealed-only end", name, err)
		}
	}
	// A model row in the same walk still may (unchanged).
	c := NewWithResolver(fixedResolver{listCands{transit: TransitPreferred, items: []any{unprepared, unprepared}}})
	if _, err := c.Complete(ctx, chatReq()); !errors.Is(err, ErrNoEncryptedProvider) {
		t.Errorf("model row: %v, want ErrNoEncryptedProvider", err)
	}
}

// CompleteStream on a tool row refuses before anything is resolved or sent
// (M3), as SubmitAsync refuses a row that is not async.
func TestToolRowDoesNotStream(t *testing.T) {
	ep := endpoint.WebSearch
	var hits, fetched atomic.Int32
	p := toolCandidate(t, ep.Tool, &hits, func(w http.ResponseWriter) { _, _ = io.WriteString(w, "{}") })
	c := NewWithResolver(fixedResolver{listCands{items: []any{p}, calls: &fetched}}, WithEndpoint(ep))
	err := c.CompleteStream(context.Background(), toolRequest(ep.Tool), func(wire.Response) error {
		t.Error("a frame was delivered")
		return nil
	})
	var e *Error
	if !errors.As(err, &e) || e.Stage != StageInternal || hits.Load() != 0 || fetched.Load() != 0 {
		t.Errorf("tool row stream: %v, %d sent, %d fetched", err, hits.Load(), fetched.Load())
	}
	// It names the row by its tool: a tool row has no Path.
	if err == nil || !strings.Contains(err.Error(), ep.Tool) {
		t.Errorf("tool row stream: %v, want it to name %q", err, ep.Tool)
	}
}

// A non-stream 200 whose signature does not verify is the answer (H2): one
// attempt, no fallback to the next candidate.
func TestVerifyFailureDoesNotFallBack(t *testing.T) {
	withKey := func(rid string) answerFunc {
		return func(w http.ResponseWriter, eph crypto.PublicKey) {
			w.Header().Set(headerResKey, "key-"+rid)
			sealedChat(rid)(w, eph)
		}
	}
	var a, b atomic.Int32
	pa := answering(t, "0xa", &a, withKey("a"))
	pb := answering(t, "0xb", &b, withKey("b"))
	// A signature that is fetched and does not verify: it signs other text.
	c := NewWithResolver(fixedResolver{listCandidates{pa, pb}}, WithResponseVerification(badSigFetcher{},
		func(string, []byte) (string, error) { return "0x000000000000000000000000000000000000dEaD", nil }))
	var m ResponseMeta
	_, err := c.Complete(WithResponseMeta(context.Background(), &m), chatReq())
	var e *Error
	if !errors.As(err, &e) || !e.Unusable || a.Load() != 1 || b.Load() != 0 || m.Attempts != 1 {
		t.Errorf("verify failure: %v, a %d b %d, %d attempts", err, a.Load(), b.Load(), m.Attempts)
	}
}

// badSigFetcher fetches a signature over text no response has.
type badSigFetcher struct{}

func (badSigFetcher) FetchSignature(context.Context, Provider, string) (proof.ChatSignature, error) {
	return proof.ChatSignature{Text: "not this response", Signature: "0x00"}, nil
}

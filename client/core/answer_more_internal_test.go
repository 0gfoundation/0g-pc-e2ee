package core

import (
	"context"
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

// When the filter refused a candidate and another was then attempted, the
// error is that attempt's alone: ErrCandidatesFiltered is joined only when no
// candidate got as far as a seal (H4). Here A is refused, and B's seal, or
// its POST, fails.
func TestCandidateFilterThenAnAttemptFails(t *testing.T) {
	notA := func(p Provider) bool { return p.Address != "0xa" }
	var a, b atomic.Int32
	pa := answering(t, "0xa", &a, status(http.StatusTeapot, "a", ``))
	unsealable := answering(t, "0xb", &b, status(http.StatusOK, "b", ``))
	unsealable.EncPubKey = crypto.PublicKey{1}
	unreachable := pa
	unreachable.URL, unreachable.Address = "http://127.0.0.1:1", "0xb"
	for name, pb := range map[string]Provider{"seal": unsealable, "POST": unreachable} {
		for _, stream := range []bool{false, true} {
			c := NewWithResolver(fixedResolver{listCandidates{pa, pb}})
			ctx := WithCandidateFilter(context.Background(), notA)
			var err error
			if stream {
				err = c.CompleteStream(ctx, chatReq(), func(wire.Response) error { return nil })
			} else {
				_, err = c.Complete(ctx, chatReq())
			}
			var e *Error
			if err == nil || errors.Is(err, ErrCandidatesFiltered) || !errors.As(err, &e) || a.Load() != 0 || b.Load() != 0 {
				t.Errorf("B's %s fails (stream %v): %v, want B's error alone", name, stream, err)
			}
			if name == "seal" && e != nil && (e.Stage != StageRequest || !strings.Contains(e.Err.Error(), "seal request")) {
				t.Errorf("B's seal fails (stream %v): %v, want the seal's error", stream, err)
			}
			if name == "POST" && e != nil && (e.Stage != StageUpstream || !strings.Contains(e.Err.Error(), "post to provider")) {
				t.Errorf("B's POST fails (stream %v): %v, want the POST's error", stream, err)
			}
		}
	}
}

// A tool row skips, before preparing it, a candidate the preview names under
// another tool, an empty name included (M2). With nothing else, the call is
// ErrNoToolProvider: no key fetched, nothing sent, and neither a materialize
// error nor ErrCandidatesFiltered.
func TestToolRowSkipsOtherToolsOnThePreview(t *testing.T) {
	ep := endpoint.WebSearch
	unprepared := &Error{Stage: StageUpstream, Err: errors.New("no key")}
	for _, filter := range []bool{false, true} {
		var fetched atomic.Int32
		c := NewWithResolver(fixedResolver{previewCands{
			listCands: listCands{items: []any{unprepared, unprepared}, calls: &fetched},
			previews:  []Provider{{Address: "0xf", Model: endpoint.WebFetch.Tool}, {Address: "0xe"}},
		}}, WithEndpoint(ep))
		ctx := context.Background()
		if filter {
			ctx = WithCandidateFilter(ctx, func(Provider) bool { return true })
		}
		_, err := c.Complete(ctx, toolRequest(ep.Tool))
		sealable := c.Sealable(ctx, toolRequest(ep.Tool))
		for name, err := range map[string]error{"Complete": err, "Sealable": sealable} {
			var e *Error
			if !errors.As(err, &e) || e.Err != ErrNoToolProvider || e.Status != http.StatusServiceUnavailable || errors.Is(err, ErrCandidatesFiltered) {
				t.Errorf("%s (filter %v): %#v, want ErrNoToolProvider alone", name, filter, err)
			}
		}
		if fetched.Load() != 0 {
			t.Errorf("filter %v: %d candidates prepared, want none", filter, fetched.Load())
		}
	}
	// Beside one of this tool, only that one is prepared and sent to.
	var fetched, hits atomic.Int32
	right := toolCandidate(t, ep.Tool, &hits, func(w http.ResponseWriter) { w.WriteHeader(http.StatusTeapot) })
	c := NewWithResolver(fixedResolver{previewCands{
		listCands: listCands{items: []any{unprepared, right}, calls: &fetched},
		previews:  []Provider{{Address: "0xe"}, {Address: right.Address, Model: ep.Tool}},
	}}, WithEndpoint(ep))
	_, err := c.Complete(context.Background(), toolRequest(ep.Tool))
	if fetched.Load() != 1 || hits.Load() != 1 || errors.Is(err, ErrNoToolProvider) {
		t.Errorf("one of this tool: %v, %d prepared, %d sent", err, fetched.Load(), hits.Load())
	}
}

// The filter refuses some candidates and the rest are other tools' (C39):
// nothing is left the filter did not take, so the call is
// ErrCandidatesFiltered alone, a 503, whether the skip and the refusal happen
// on the preview or on the prepared candidates.
func TestToolRowFilterAndOtherTools(t *testing.T) {
	ep := endpoint.WebSearch
	notA := func(p Provider) bool { return p.Address != "0xa" }
	var hits atomic.Int32
	this := toolCandidate(t, ep.Tool, &hits, func(w http.ResponseWriter) { w.WriteHeader(http.StatusTeapot) })
	this.Address = "0xa"
	other := toolCandidate(t, endpoint.WebFetch.Tool, &hits, func(w http.ResponseWriter) { w.WriteHeader(http.StatusTeapot) })
	for name, cands := range map[string]Candidates{
		"prepared": listCandidates{this, other},
		"preview": previewCands{listCands: listCands{items: []any{this, other}},
			previews: []Provider{{Address: this.Address, Model: ep.Tool}, {Address: other.Address, Model: other.Model}}},
	} {
		c := NewWithResolver(fixedResolver{cands}, WithEndpoint(ep))
		ctx := WithCandidateFilter(context.Background(), notA)
		_, err := c.Complete(ctx, toolRequest(ep.Tool))
		sealable := c.Sealable(ctx, toolRequest(ep.Tool))
		for call, err := range map[string]error{"Complete": err, "Sealable": sealable} {
			var e *Error
			if !errors.As(err, &e) || e.Err != ErrCandidatesFiltered || e.Status != http.StatusServiceUnavailable {
				t.Errorf("%s, %s: %#v, want ErrCandidatesFiltered alone", name, call, err)
			}
		}
	}
	if hits.Load() != 0 {
		t.Errorf("%d sent", hits.Load())
	}
}

// Nothing after a 200 goes to the next candidate under WithoutRetryAfterAnswer
// or on a tool row (M4). Complete: a 200 whose body drops mid-read.
func TestCompleteBodyDropsAfterAnswer(t *testing.T) {
	drop := func(w http.ResponseWriter) {
		w.Header().Set("X-Request-ID", "rid-a")
		w.Header().Set("Content-Length", "1000")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"partial`)
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	}
	for _, tc := range []struct {
		name     string
		ctx      context.Context
		ep       *endpoint.Endpoint
		fallback bool
	}{
		{"model row", context.Background(), nil, true},
		{"model row, WithoutRetryAfterAnswer", WithoutRetryAfterAnswer(context.Background()), nil, false},
		{"tool row", context.Background(), &endpoint.WebSearch, false},
	} {
		var first, second atomic.Int32
		model, req := "m", chatReq()
		var opts []Option
		if tc.ep != nil {
			model, req = tc.ep.Tool, toolRequest(tc.ep.Tool)
			opts = append(opts, WithEndpoint(*tc.ep))
		}
		c := NewWithResolver(fixedResolver{listCandidates{
			toolCandidate(t, model, &first, drop),
			toolCandidate(t, model, &second, func(w http.ResponseWriter) { w.WriteHeader(http.StatusTeapot) }),
		}}, opts...)
		var m ResponseMeta
		_, err := c.Complete(WithResponseMeta(tc.ctx, &m), req)
		if first.Load() != 1 || (second.Load() == 1) != tc.fallback {
			t.Errorf("%s: first %d, second %d, want fallback %v: %v", tc.name, first.Load(), second.Load(), tc.fallback, err)
		}
		if tc.fallback {
			continue
		}
		var e *Error
		if !errors.As(err, &e) || !e.Unusable || !strings.Contains(err.Error(), "read provider response") {
			t.Errorf("%s: %#v, want an Unusable read failure", tc.name, err)
		}
		if got := m.AnswerHeader.Get("X-Request-ID"); got != "rid-a" {
			t.Errorf("%s: AnswerHeader names %q", tc.name, got)
		}
	}
}

// A stream's 200 under WithoutRetryAfterAnswer, for the failures
// TestStreamAfterAnswer does not cover (M4): an idle stall before the first
// frame, [DONE] before the final frame, a first frame whose setup fails, and a
// frame the binder refuses. Without the option each falls back, as on main.
func TestStreamMoreAfterAnswer(t *testing.T) {
	stall := func(w http.ResponseWriter, _ crypto.PublicKey) {
		w.Header().Set("X-Request-ID", "a")
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		time.Sleep(300 * time.Millisecond)
	}
	doneFirst := func(w http.ResponseWriter, _ crypto.PublicKey) {
		w.Header().Set("X-Request-ID", "a")
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
	}
	badSetup := func(w http.ResponseWriter, _ crypto.PublicKey) {
		w.Header().Set("X-Request-ID", "a")
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `data: {"id":"c","_e2ee":{"v":1,"enc":"AAAA","ciphertext":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}`+"\n\n")
	}
	refuseBind := func(*proof.StreamBinder, map[string]json.RawMessage) error { return errors.New("will not bind") }
	for _, tc := range []struct {
		name   string
		answer answerFunc
		want   string // in the error
		setup  func(t *testing.T) []Option
	}{
		{"an idle stall", stall, "stream aborted", func(t *testing.T) []Option {
			old := streamIdleTimeout
			streamIdleTimeout = 50 * time.Millisecond
			t.Cleanup(func() { streamIdleTimeout = old })
			return nil
		}},
		{"[DONE] before the final frame", doneFirst, "reached [DONE] before the final frame", nil},
		{"a first frame whose setup fails", badSetup, "stream setup on frame 0", nil},
		{"a frame the binder refuses", streamFrames("a", 3, -1), "bind stream frame 0", func(t *testing.T) []Option {
			old := addStreamFrame
			addStreamFrame = refuseBind
			t.Cleanup(func() { addStreamFrame = old })
			return []Option{WithResponseVerification(badSigFetcher{}, func(string, []byte) (string, error) { return "", nil })}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var opts []Option
			if tc.setup != nil {
				opts = tc.setup(t)
			}
			for _, mode := range []struct {
				name     string
				ctx      context.Context
				fallback bool
			}{{"default", context.Background(), true}, {"WithoutRetryAfterAnswer", WithoutRetryAfterAnswer(context.Background()), false}} {
				var first, second atomic.Int32
				c := NewWithResolver(fixedResolver{listCandidates{
					answering(t, "0xa", &first, tc.answer),
					answering(t, "0xb", &second, status(http.StatusTeapot, "b", `{"error":{"message":"no"}}`)),
				}}, opts...)
				var m ResponseMeta
				frames := 0
				err := c.CompleteStream(WithResponseMeta(mode.ctx, &m), chatReq(), func(wire.Response) error { frames++; return nil })
				if first.Load() != 1 || (second.Load() == 1) != mode.fallback || frames != 0 {
					t.Errorf("%s: first %d, second %d, %d frames, want fallback %v: %v", mode.name, first.Load(), second.Load(), frames, mode.fallback, err)
				}
				if mode.fallback {
					continue
				}
				var e *Error
				if !errors.As(err, &e) || !e.Unusable || e.Header != nil || !strings.Contains(err.Error(), tc.want) {
					t.Errorf("%s: %#v, want Unusable %q with no Header", mode.name, err, tc.want)
				}
				if got := m.AnswerHeader.Get("X-Request-ID"); got != "a" || m.Provider != "0xa" {
					t.Errorf("%s: AnswerHeader names %q, Provider %q", mode.name, got, m.Provider)
				}
			}
		})
	}
}

// A stream whose every frame arrived but whose response does not verify after
// the last one, ended by EOF or by [DONE]: the frames were delivered, so it
// never falls back, with or without WithoutRetryAfterAnswer, and the error is
// Unusable (C4.3).
func TestStreamVerifyFailsAfterTheLastFrame(t *testing.T) {
	verify := WithResponseVerification(badSigFetcher{}, func(string, []byte) (string, error) { return "", nil })
	for _, tc := range []struct {
		name   string
		answer answerFunc
	}{
		{"[DONE]", streamFrames("a", 3, -1)},
		{"EOF", func(w http.ResponseWriter, eph crypto.PublicKey) { streamFrames("a", 3, -1)(noDone{w}, eph) }},
	} {
		for _, mode := range []struct {
			name string
			ctx  context.Context
		}{{"default", context.Background()}, {"WithoutRetryAfterAnswer", WithoutRetryAfterAnswer(context.Background())}} {
			var first, second atomic.Int32
			c := NewWithResolver(fixedResolver{listCandidates{
				answering(t, "0xa", &first, tc.answer),
				answering(t, "0xb", &second, streamFrames("b", 1, -1)),
			}}, verify)
			frames := 0
			err := c.CompleteStream(mode.ctx, chatReq(), func(wire.Response) error { frames++; return nil })
			if first.Load() != 1 || second.Load() != 0 || frames != 3 {
				t.Errorf("%s, %s: first %d, second %d, %d frames: %v", tc.name, mode.name, first.Load(), second.Load(), frames, err)
			}
			var e *Error
			if !errors.As(err, &e) || !e.Unusable || strings.Contains(err.Error(), "truncated") {
				t.Errorf("%s, %s: %#v, want an Unusable verification failure", tc.name, mode.name, err)
			}
		}
	}
}

// noDone passes a stream on without its [DONE], so it ends at EOF.
type noDone struct{ http.ResponseWriter }

func (d noDone) Write(b []byte) (int, error) {
	if string(b) == "data: [DONE]\n\n" {
		return len(b), nil
	}
	return d.ResponseWriter.Write(b)
}

// The error a stream walk keeps is not always the last attempt's (S16): A's
// 503 falls back, B cannot be prepared; the error is A's answer and so is
// AnswerHeader, though B came last.
func TestStreamKeepsAnEarlierAnswer(t *testing.T) {
	var a atomic.Int32
	c := NewWithResolver(fixedResolver{listCands{items: []any{
		answering(t, "0xa", &a, status(http.StatusServiceUnavailable, "rid-a", `{"error":{"message":"busy"}}`)),
		&Error{Stage: StageUpstream, Err: errors.New("no key for B")},
	}}})
	var m ResponseMeta
	err := c.CompleteStream(WithResponseMeta(context.Background(), &m), chatReq(), func(wire.Response) error { return nil })
	var e *Error
	if !errors.As(err, &e) || e.Status != http.StatusServiceUnavailable || a.Load() != 1 {
		t.Fatalf("err = %v, want A's 503", err)
	}
	if got := m.AnswerHeader.Get("X-Request-ID"); got != "rid-a" {
		t.Errorf("AnswerHeader names %q, want rid-a", got)
	}
	if m.Header != nil || m.Attempts != 1 || m.LastProvider != "0xa" {
		t.Errorf("meta = %+v", m)
	}
}

// A tool row sends its own tool's name in `tool`, set when the caller's body
// has none, and refuses a body naming another tool, or not naming one as a
// string, before anything is resolved or sent (M14).
func TestToolRowNamesItsTool(t *testing.T) {
	ep := endpoint.WebSearch
	var sent atomic.Value
	var hits atomic.Int32
	p := toolCandidate(t, ep.Tool, &hits, func(w http.ResponseWriter) { w.WriteHeader(http.StatusTeapot) })
	p.URL = startCapture(t, &sent)
	var fetched atomic.Int32
	c := NewWithResolver(fixedResolver{listCands{items: []any{p}, calls: &fetched}}, WithEndpoint(ep))

	_, _ = c.Complete(context.Background(), wire.Request{"input": json.RawMessage(`{"query":"q"}`)})
	env, _ := sent.Load().(wire.Request)
	if got, err := wire.ToolName(env); err != nil || got != ep.Tool {
		t.Errorf("sealed request's tool = %q (%v), want %q", got, err, ep.Tool)
	}
	if fetched.Load() != 1 {
		t.Fatalf("%d prepared", fetched.Load())
	}

	for name, tool := range map[string]string{"another tool": `"web-fetch"`, "empty": `""`, "not a string": `1`, "null": `null`} {
		req := wire.Request{"tool": json.RawMessage(tool), "input": json.RawMessage(`{"query":"q"}`)}
		fetched.Store(0)
		_, err := c.Complete(context.Background(), req)
		sealable := c.Sealable(context.Background(), req)
		for call, err := range map[string]error{"Complete": err, "Sealable": sealable} {
			var e *Error
			if !errors.As(err, &e) || e.Stage != StageRequest {
				t.Errorf("%s, %s: %v, want a request-stage refusal", name, call, err)
			}
		}
		if fetched.Load() != 0 {
			t.Errorf("%s: %d prepared before the refusal", name, fetched.Load())
		}
	}
	// A model row's body keeps whatever `tool` it has.
	var mhits atomic.Int32
	mp := answering(t, "0xa", &mhits, status(http.StatusTeapot, "a", ``))
	mp.URL = startCapture(t, &sent)
	c = NewWithResolver(fixedResolver{listCandidates{mp}})
	req := chatReq()
	req["tool"] = json.RawMessage(`"web-fetch"`)
	_, _ = c.Complete(context.Background(), req)
	if env, _ := sent.Load().(wire.Request); string(env["tool"]) != `"web-fetch"` {
		t.Errorf("model row: tool = %s", env["tool"])
	}
}

// startCapture is a server storing each sealed request it gets in into, and
// answering 418.
func startCapture(t *testing.T, into *atomic.Value) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var env wire.Request
		_ = json.NewDecoder(r.Body).Decode(&env)
		into.Store(env)
		w.WriteHeader(http.StatusTeapot)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// A ResponseMeta reused across calls shows only the latest call's: every field
// is cleared as Complete, CompleteStream and SubmitAsync start (M16), the
// refusals before anything is resolved included.
func TestResponseMetaResetEveryCall(t *testing.T) {
	stale := func() ResponseMeta {
		id := "old-identity"
		return ResponseMeta{Provider: "0xold", RouterProviderIdentity: &id, Header: http.Header{"Old": {"1"}}, ResKey: "old-key",
			Attempts: 7, AnswerHeader: http.Header{"Old": {"1"}}, Trace: json.RawMessage(`{}`), LastProvider: "0xold"}
	}
	var a atomic.Int32
	pa := answering(t, "0xa", &a, status(http.StatusTeapot, "rid-a", `{"error":{"message":"no"}}`))
	chat := NewWithResolver(fixedResolver{listCandidates{pa}})
	for name, call := range map[string]func(ctx context.Context) error{
		"Complete": func(ctx context.Context) error { _, err := chat.Complete(ctx, chatReq()); return err },
		"CompleteStream": func(ctx context.Context) error {
			return chat.CompleteStream(ctx, chatReq(), func(wire.Response) error { return nil })
		},
	} {
		m := stale()
		if err := call(WithResponseMeta(context.Background(), &m)); err == nil {
			t.Fatalf("%s: no error", name)
		}
		if m.Attempts != 1 || m.LastProvider != "0xa" || m.Provider != "" || m.RouterProviderIdentity != nil ||
			m.Header != nil || m.ResKey != "" || m.Trace != nil || m.AnswerHeader.Get("X-Request-ID") != "rid-a" || m.AnswerHeader.Get("Old") != "" {
			t.Errorf("%s: meta = %+v, want only this call's", name, m)
		}
	}
	// Refused before anything is resolved: everything is cleared.
	tool := NewWithResolver(fixedResolver{listCandidates{pa}}, WithEndpoint(endpoint.WebSearch))
	for name, call := range map[string]func(ctx context.Context) error{
		"SubmitAsync on a row that is not async": func(ctx context.Context) error { _, _, err := chat.SubmitAsync(ctx, chatReq()); return err },
		"CompleteStream on a tool row": func(ctx context.Context) error {
			return tool.CompleteStream(ctx, toolRequest(endpoint.WebSearch.Tool), func(wire.Response) error { return nil })
		},
	} {
		m := stale()
		if err := call(WithResponseMeta(context.Background(), &m)); err == nil {
			t.Fatalf("%s: no error", name)
		}
		if got := (ResponseMeta{}); m.Provider != got.Provider || m.RouterProviderIdentity != nil || m.Header != nil || m.ResKey != "" ||
			m.Attempts != 0 || m.AnswerHeader != nil || m.Trace != nil || m.LastProvider != "" {
			t.Errorf("%s: meta = %+v, want it cleared", name, m)
		}
	}
}

// Without a preview (the candidates are no CandidatePreviewer), a tool row
// skips a prepared candidate whose Model is not its tool, an empty one
// included, as it does on the preview: Complete and Sealable send nothing to
// it, and with only such candidates end in ErrNoToolProvider.
func TestToolRowSkipsAnEmptyModelWithoutAPreview(t *testing.T) {
	ep := endpoint.Tools[0]
	teapot := func(w http.ResponseWriter) { w.WriteHeader(http.StatusTeapot) }
	var empty, right atomic.Int32
	c := NewWithResolver(fixedResolver{listCandidates{
		toolCandidate(t, "", &empty, teapot),
		toolCandidate(t, ep.Tool, &right, teapot),
	}}, WithEndpoint(ep))
	if _, ok := Candidates(listCandidates{}).(CandidatePreviewer); ok {
		t.Fatal("listCandidates has a preview")
	}
	_, _ = c.Complete(context.Background(), toolRequest(ep.Tool))
	if empty.Load() != 0 || right.Load() != 1 {
		t.Errorf("Complete: the empty Model got %d, this tool's %d", empty.Load(), right.Load())
	}
	only := NewWithResolver(fixedResolver{listCandidates{toolCandidate(t, "", &empty, teapot)}}, WithEndpoint(ep))
	if _, err := only.Complete(context.Background(), toolRequest(ep.Tool)); !errors.Is(err, ErrNoToolProvider) || empty.Load() != 0 {
		t.Errorf("Complete, only an empty Model: %v, sent %d", err, empty.Load())
	}
	if err := only.Sealable(context.Background(), toolRequest(ep.Tool)); !errors.Is(err, ErrNoToolProvider) {
		t.Errorf("Sealable, only an empty Model: %v", err)
	}
	if err := c.Sealable(context.Background(), toolRequest(ep.Tool)); err != nil {
		t.Errorf("Sealable, with this tool's: %v", err)
	}
}

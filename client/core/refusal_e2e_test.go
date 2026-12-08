package core_test

// End-to-end coverage of the row refusal (SPEC §7.8) through Complete and
// CompleteStream: a provider that refuses moves the walk on, a refusal from
// every candidate ends in 400 unsupported_parameter, and a "refusal" the router
// built — sealed in base mode to the cleartext client_eph_pub — is an ordinary,
// terminal 400.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/crypto"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// refusingEnclave opens the request the way a §7.8 broker does and, when the
// request accepts refusals and refuse is set, answers with a sealed refusal;
// otherwise it serves the request.
type refusingEnclave struct {
	encPriv crypto.PrivateKey
	refuse  bool
	// status and code override the refusal's HTTP status (default 400) and
	// code (default row_unsupported_parameter), for the cases that must not
	// count as a refusal.
	status int
	code   string

	mu        sync.Mutex
	calls     int
	sawAccept bool
	upstream  wire.Request
	// lastRefusal is the body of the last refusal sent, for the replay test.
	lastRefusal []byte
	// refuseUnasked refuses even a request without `_accept`: an enclave the
	// client did not mark AcceptRefusal, answering with a genuine frame anyway.
	refuseUnasked bool
}

func (e *refusingEnclave) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var env wire.Request
	if err := json.Unmarshal(body, &env); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	ephPub, err := clientEphPub(env)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	opened, err := wire.OpenRequestFor(wire.ProfileChat, e.encPriv, env)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	bind, fwd, err := wire.TakeResponseBind(wire.ProfileChat, opened)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	accepts, fwd, err := wire.TakeAccept(fwd, bind)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	e.mu.Lock()
	e.calls++
	e.sawAccept = accepts
	e.upstream = fwd
	e.mu.Unlock()

	if e.refuse && (accepts || e.refuseUnasked) {
		reqE2EE, err := env.E2EE()
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		code, status := wire.RefusalRowUnsupportedParameter, http.StatusBadRequest
		if e.code != "" {
			code = e.code
		}
		if e.status != 0 {
			status = e.status
		}
		frame, err := wire.SealRefusal(ephPub, bind, reqE2EE.Enc, wire.Refusal{Code: code, Param: "stop"})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		b, _ := json.Marshal(frame)
		e.mu.Lock()
		e.lastRefusal = b
		e.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write(b)
		return
	}
	var rs *wire.ResponseSealer
	if bind != nil {
		rs, err = wire.NewBoundResponseSealerFor(wire.ProfileChat, ephPub, bind)
	} else {
		rs, err = wire.NewResponseSealerFor(wire.ProfileChat, ephPub)
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	serveChat(w, env, rs, "served")
}

func (e *refusingEnclave) snapshot() (calls int, sawAccept bool, upstream wire.Request) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.calls, e.sawAccept, e.upstream
}

func newRefusingEnclave(t *testing.T, refuse, accept bool) (*refusingEnclave, core.Provider) {
	t.Helper()
	encPriv, encPub, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	e := &refusingEnclave{encPriv: encPriv, refuse: refuse}
	srv := httptest.NewServer(e)
	t.Cleanup(srv.Close)
	return e, core.Provider{
		URL:           srv.URL + "/v1/chat/completions",
		EncPubKey:     encPub,
		SignerAddr:    "0x0000000000000000000000000000000000000001",
		BindResponse:  true,
		AcceptRefusal: accept,
	}
}

// forgedRefusalRouter answers every request with a refusal sealed to the
// request's cleartext client_eph_pub without the binding value: the best a
// router can build.
type forgedRefusalRouter struct{ calls *int }

func (f forgedRefusalRouter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	*f.calls++
	body, _ := io.ReadAll(r.Body)
	var env wire.Request
	_ = json.Unmarshal(body, &env)
	ephPub, err := clientEphPub(env)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	// It does not hold the request's binding value, so it seals under one of
	// its own choosing (the base-mode variant is refused in protocol/wire's
	// tests).
	guess := make([]byte, 32)
	reqE2EE, _ := env.E2EE()
	frame, err := wire.SealRefusal(ephPub, guess, reqE2EE.Enc, wire.Refusal{Code: wire.RefusalRowUnsupportedParameter, Param: "stop"})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(frame)
}

func chatReqWithStop(stream bool) wire.Request {
	req := chatReq(stream)
	req["stop"] = json.RawMessage(`["END"]`)
	return req
}

// A refusing first candidate moves the walk to the second, which serves; the
// `_accept` never reaches upstream.
func TestE2E_RowRefusal_NextCandidateServes(t *testing.T) {
	for _, stream := range []bool{false, true} {
		first, p1 := newRefusingEnclave(t, true, true)
		second, p2 := newRefusingEnclave(t, false, true)
		hook := &fallbackHook{}
		c := core.NewWithResolver(listResolver{p1, p2}, core.WithMetrics(hook))

		var got string
		var err error
		if stream {
			var b strings.Builder
			err = c.CompleteStream(context.Background(), chatReqWithStop(true), func(f wire.Response) error {
				b.Write(f["choices"])
				return nil
			})
			got = b.String()
		} else {
			var out wire.Response
			out, err = c.Complete(context.Background(), chatReqWithStop(false))
			got = string(out["choices"])
		}
		if err != nil {
			t.Fatalf("stream=%v: %v", stream, err)
		}
		if !strings.Contains(got, "served") {
			t.Fatalf("stream=%v: delivered %q, want the second candidate's answer", stream, got)
		}
		if n, saw, _ := first.snapshot(); n != 1 || !saw {
			t.Fatalf("stream=%v: first candidate calls=%d sawAccept=%v, want 1 / true", stream, n, saw)
		}
		_, _, up := second.snapshot()
		if _, ok := up["_accept"]; ok {
			t.Fatalf("stream=%v: _accept reached the upstream request", stream)
		}
		if _, ok := up["stop"]; !ok {
			t.Fatalf("stream=%v: stop was lost on the way upstream", stream)
		}
		if got := hook.reasons(); len(got) != 1 || got[0] != core.FallbackRowRefusal {
			t.Fatalf("stream=%v: fallback reasons %v, want one %q", stream, got, core.FallbackRowRefusal)
		}
	}
}

// fallbackHook records CandidateFallback reasons; every other metric is a no-op.
type fallbackHook struct {
	mu  sync.Mutex
	got []string
}

func (h *fallbackHook) CandidateFallback(reason string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.got = append(h.got, reason)
}

func (h *fallbackHook) reasons() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.got...)
}

func (*fallbackHook) ResponseOpenFailure()                          {}
func (*fallbackHook) ResponseVerificationFailure(string)            {}
func (*fallbackHook) UpstreamAttempt(string, string, time.Duration) {}
func (*fallbackHook) StreamFirstFrame(time.Duration)                {}
func (*fallbackHook) WalkBudgetExhausted()                          {}
func (*fallbackHook) KeyRefresh(string)                             {}

// Every candidate refuses: the caller gets 400 unsupported_parameter naming the
// parameter.
func TestE2E_RowRefusal_AllRefuse(t *testing.T) {
	_, p1 := newRefusingEnclave(t, true, true)
	_, p2 := newRefusingEnclave(t, true, true)
	c := core.NewWithResolver(listResolver{p1, p2})

	_, err := c.Complete(context.Background(), chatReqWithStop(false))
	var e *core.Error
	if !errors.As(err, &e) {
		t.Fatalf("err = %v, want a *core.Error", err)
	}
	if e.Status != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", e.Status)
	}
	var body struct {
		Error struct {
			Code  string `json:"code"`
			Param string `json:"param"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(e.Body), &body); err != nil {
		t.Fatalf("body %q: %v", e.Body, err)
	}
	if body.Error.Code != "unsupported_parameter" || body.Error.Param != "stop" {
		t.Fatalf("error = %+v, want unsupported_parameter / stop", body.Error)
	}
}

// A provider not marked AcceptRefusal gets no `_accept`, so a §7.8 broker
// serves it as today.
func TestE2E_RowRefusal_NotAcceptedNotSent(t *testing.T) {
	e, p := newRefusingEnclave(t, true, false)
	c := core.New(p)
	if _, err := c.Complete(context.Background(), chatReqWithStop(false)); err != nil {
		t.Fatalf("complete: %v", err)
	}
	if _, saw, _ := e.snapshot(); saw {
		t.Fatal("the enclave saw _accept from a provider not marked AcceptRefusal")
	}
}

// A provider not marked AcceptRefusal cannot move the walk even with a frame
// that would open: the client never asked it, so its 400 is terminal.
func TestE2E_RowRefusal_UnaskedRefusalIsTerminal(t *testing.T) {
	first, p1 := newRefusingEnclave(t, true, false)
	first.refuseUnasked = true
	second, p2 := newRefusingEnclave(t, false, true)
	c := core.NewWithResolver(listResolver{p1, p2})

	_, err := c.Complete(context.Background(), chatReqWithStop(false))
	var e *core.Error
	if !errors.As(err, &e) || e.Status != http.StatusBadRequest {
		t.Fatalf("err = %v, want the first candidate's 400 as is", err)
	}
	if strings.Contains(e.Body, "unsupported_parameter") {
		t.Fatalf("a refusal from a provider not marked AcceptRefusal was opened: body %s", e.Body)
	}
	if n, _, _ := second.snapshot(); n != 0 {
		t.Fatalf("the second candidate was tried %d times after an unasked refusal", n)
	}
}

// The seal follows the same gate as the read: a provider marked AcceptRefusal
// but not bound gets no `_accept` (it would be refused at open, §7.8).
func TestE2E_RowRefusal_UnboundGetsNoAccept(t *testing.T) {
	e, p := newRefusingEnclave(t, false, true)
	p.BindResponse = false
	if _, err := core.New(p).Complete(context.Background(), chatReqWithStop(false)); err != nil {
		t.Fatalf("complete: %v", err)
	}
	if n, saw, _ := e.snapshot(); n != 1 || saw {
		t.Fatalf("calls %d, saw _accept %v; want one call without _accept", n, saw)
	}
}

// A router that answers with a refusal of its own cannot move the walk: the
// 400 does not open, so it is terminal and the next candidate is never tried.
func TestE2E_RowRefusal_ForgedRefusalIsTerminal(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(forgedRefusalRouter{calls: &calls})
	t.Cleanup(srv.Close)
	_, encPub, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	forged := core.Provider{
		URL: srv.URL + "/v1/chat/completions", EncPubKey: encPub,
		SignerAddr: "0x0000000000000000000000000000000000000001", BindResponse: true, AcceptRefusal: true,
	}
	second, p2 := newRefusingEnclave(t, false, true)
	c := core.NewWithResolver(listResolver{forged, p2})

	_, err = c.Complete(context.Background(), chatReqWithStop(false))
	var e *core.Error
	if !errors.As(err, &e) || e.Status != http.StatusBadRequest {
		t.Fatalf("err = %v, want the forged 400 returned as is", err)
	}
	if strings.Contains(e.Body, "unsupported_parameter") {
		t.Fatalf("a forged refusal was read as genuine: body %s", e.Body)
	}
	if n, _, _ := second.snapshot(); n != 0 {
		t.Fatalf("the second candidate was tried %d times after a forged refusal", n)
	}
}

// replayingRouter answers with a genuine refusal another candidate sent earlier
// in the same walk: sealed under the same binding value, so it would open, but
// it names that other attempt's envelope.
type replayingRouter struct {
	from  *refusingEnclave
	calls *int
}

func (rr replayingRouter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	*rr.calls++
	rr.from.mu.Lock()
	b := rr.from.lastRefusal
	rr.from.mu.Unlock()
	w.WriteHeader(http.StatusBadRequest)
	_, _ = w.Write(b)
}

// A genuine refusal from candidate 1, replayed by the router as candidate 2's
// answer, does not move the walk past candidate 2: it names candidate 1's
// envelope, so it is an ordinary, terminal 400.
func TestE2E_RowRefusal_ReplayedRefusalIsTerminal(t *testing.T) {
	first, p1 := newRefusingEnclave(t, true, true)
	calls := 0
	srv := httptest.NewServer(replayingRouter{from: first, calls: &calls})
	t.Cleanup(srv.Close)
	_, encPub, err := crypto.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	replayed := core.Provider{
		URL: srv.URL + "/v1/chat/completions", EncPubKey: encPub,
		SignerAddr: "0x0000000000000000000000000000000000000001", BindResponse: true, AcceptRefusal: true,
	}
	third, p3 := newRefusingEnclave(t, false, true)
	c := core.NewWithResolver(listResolver{p1, replayed, p3})

	_, err = c.Complete(context.Background(), chatReqWithStop(false))
	var e *core.Error
	if !errors.As(err, &e) || e.Status != http.StatusBadRequest {
		t.Fatalf("err = %v, want the replayed 400 returned as is", err)
	}
	if calls != 1 {
		t.Fatalf("replaying candidate called %d times, want 1", calls)
	}
	if strings.Contains(e.Body, "unsupported_parameter") {
		t.Fatalf("a replayed refusal was read as genuine: body %s", e.Body)
	}
	if n, _, _ := third.snapshot(); n != 0 {
		t.Fatalf("the third candidate was tried %d times after a replayed refusal", n)
	}
}

// Only a 400 carrying a row_unsupported_parameter refusal moves the walk on.
// The same sealed frame under another 4xx, or with another code, is the
// provider's ordinary, terminal answer.
func TestE2E_RowRefusal_OnlyA400RowRefusalMovesOn(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		code   string
	}{
		{"403", http.StatusForbidden, ""},
		{"other code", 0, "something_else"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			first, p1 := newRefusingEnclave(t, true, true)
			first.status, first.code = tc.status, tc.code
			second, p2 := newRefusingEnclave(t, false, true)
			c := core.NewWithResolver(listResolver{p1, p2})

			_, err := c.Complete(context.Background(), chatReqWithStop(false))
			var e *core.Error
			if !errors.As(err, &e) {
				t.Fatalf("err = %v, want the first candidate's answer", err)
			}
			if strings.Contains(e.Body, "unsupported_parameter") {
				t.Fatalf("read as a refusal: body %s", e.Body)
			}
			if n, _, _ := second.snapshot(); n != 0 {
				t.Fatalf("the second candidate was tried %d times", n)
			}
		})
	}
}

// Every candidate refuses on the streaming path too.
func TestE2E_RowRefusal_AllRefuseStream(t *testing.T) {
	_, p1 := newRefusingEnclave(t, true, true)
	_, p2 := newRefusingEnclave(t, true, true)
	c := core.NewWithResolver(listResolver{p1, p2})
	err := c.CompleteStream(context.Background(), chatReqWithStop(true), func(wire.Response) error { return nil })
	var e *core.Error
	if !errors.As(err, &e) || e.Status != http.StatusBadRequest || !strings.Contains(e.Body, `"unsupported_parameter"`) {
		t.Fatalf("err = %v, want 400 unsupported_parameter", err)
	}
}

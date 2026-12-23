package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
)

// flushFailing is a caller's connection whose flush fails once a write
// carrying on was made, as net/http's FlushError does when the connection is
// gone: every write is taken (buffered), the flush that would send it fails.
type flushFailing struct {
	mu     sync.Mutex
	h      http.Header
	status int
	body   bytes.Buffer
	on     []byte
	broken bool
	fails  int
}

func (f *flushFailing) Header() http.Header { return f.h }

func (f *flushFailing) WriteHeader(code int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.status == 0 {
		f.status = code
	}
}

func (f *flushFailing) Write(b []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.status == 0 {
		f.status = http.StatusOK
	}
	if bytes.Contains(b, f.on) {
		f.broken = true
	}
	return f.body.Write(b)
}

func (f *flushFailing) Flush() { _ = f.FlushError() }

func (f *flushFailing) FlushError() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.broken {
		f.fails++
		return errors.New("write tcp: broken pipe")
	}
	return nil
}

// B1, E17 through the gateway's own handler chain (newHandler: the access
// log's statusRecorder among the wrappers): a streamed loop answer whose last
// write is taken but whose flush fails is the caller gone, not a completion.
// Before the wrappers had FlushError, http.ResponseController reached their
// Flush, which has no error, and the request counted as completed.
func TestHandlerToolLoopFailedLastFlushIsClientGone(t *testing.T) {
	h := loopGatewayHandler(t)
	in, _ := json.Marshal(map[string]string{"query": "q"})
	user, _ := json.Marshal("MOCKTOOL 1 web_search " + string(in))
	e17 := `tool_loop_results_total{failure="E17",format="chat",result="client_gone",round="2",stream="true"}`
	done := `tool_loop_results_total{failure="",format="chat",result="completed",round="2",stream="true"}`
	b17, bDone := gatewayMetric(t, e17), gatewayMetric(t, done)

	req := httptest.NewRequest(http.MethodPost, endpoint.Chat.Path, strings.NewReader(
		`{"model":"mock-model","stream":true,"messages":[{"role":"user","content":`+string(user)+`}],"tools":[{"type":"0g:web_search"}]}`))
	req.Header.Set("Authorization", "Bearer sk-user-key")
	req.Header.Set("Content-Type", "application/json")
	w := &flushFailing{h: http.Header{}, on: []byte("[DONE]")}
	h.ServeHTTP(w, req)

	w.mu.Lock()
	body, fails := w.body.String(), w.fails
	w.mu.Unlock()
	if !strings.Contains(body, "data: [DONE]") || fails == 0 {
		t.Fatalf("the last write was not made, or its flush not tried (%d failures): %s", fails, body)
	}
	if d17, dDone := gatewayMetric(t, e17)-b17, gatewayMetric(t, done)-bDone; d17 != 1 || dDone != 0 {
		t.Errorf("E17 +%v completed +%v, want +1 +0", d17, dDone)
	}
}

// flushOnly can be flushed, and has no FlushError.
type flushOnly struct {
	*httptest.ResponseRecorder
	flushes int
}

func (f *flushOnly) Flush() { f.flushes++ }

// B1: the auto path's wrappers pass a failed flush on through
// http.ResponseController, and otherwise flush as their Flush does: a held
// refusal is not flushed (no error), and a writer with no FlushError is
// flushed with no error.
func TestAutoWrappersFlushError(t *testing.T) {
	broken := func() *flushFailing { return &flushFailing{h: http.Header{}, broken: true} }

	c := &refusalCatcher{ResponseWriter: broken()}
	if err := http.NewResponseController(c).Flush(); err == nil || !c.decided {
		t.Errorf("refusalCatcher: flush error %v, decided %v", err, c.decided)
	}
	held := &refusalCatcher{ResponseWriter: broken(), catch: func(int) bool { return true }}
	held.WriteHeader(http.StatusTooManyRequests)
	if err := http.NewResponseController(held).Flush(); err != nil || !held.flushedHeld {
		t.Errorf("held refusalCatcher: flush error %v, flushedHeld %v", err, held.flushedHeld)
	}
	plain := &flushOnly{ResponseRecorder: httptest.NewRecorder()}
	if err := http.NewResponseController(&refusalCatcher{ResponseWriter: plain}).Flush(); err != nil || plain.flushes != 1 {
		t.Errorf("refusalCatcher over a Flusher: error %v, %d flushes", err, plain.flushes)
	}

	o := &autoOutcome{ResponseWriter: broken()}
	if err := http.NewResponseController(o).Flush(); err == nil || !o.wroteHeader {
		t.Errorf("autoOutcome: flush error %v, wroteHeader %v", err, o.wroteHeader)
	}
	plain = &flushOnly{ResponseRecorder: httptest.NewRecorder()}
	if err := http.NewResponseController(&autoOutcome{ResponseWriter: plain}).Flush(); err != nil || plain.flushes != 1 {
		t.Errorf("autoOutcome over a Flusher: error %v, %d flushes", err, plain.flushes)
	}
}

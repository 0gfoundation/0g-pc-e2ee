package openaiproxy

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

type errFlusher struct {
	*httptest.ResponseRecorder
	err error
}

func (e *errFlusher) FlushError() error { return e.err }

type countingFlusher struct {
	http.ResponseWriter
	flushes int
}

func (c *countingFlusher) Flush() { c.flushes++ }

type noFlusher struct{ http.ResponseWriter }

// B1: http.ResponseController reaches the wrapped writer's FlushError
// through the access log's recorder, its error included; and the recorder
// flushes as its Flush does: a writer with no FlushError is flushed (no
// error), one that cannot flush is not, and is no error, the status left as
// it was.
func TestStatusRecorderFlushError(t *testing.T) {
	broken := errors.New("broken pipe")
	s := &statusRecorder{ResponseWriter: &errFlusher{httptest.NewRecorder(), broken}, status: http.StatusOK}
	if err := http.NewResponseController(s).Flush(); !errors.Is(err, broken) || !s.wroteHeader {
		t.Errorf("error %v, wroteHeader %v", err, s.wroteHeader)
	}
	cf := &countingFlusher{ResponseWriter: httptest.NewRecorder()}
	s = &statusRecorder{ResponseWriter: cf, status: http.StatusOK}
	if err := http.NewResponseController(s).Flush(); err != nil || cf.flushes != 1 || !s.wroteHeader {
		t.Errorf("over a Flusher: error %v, %d flushes, wroteHeader %v", err, cf.flushes, s.wroteHeader)
	}
	s = &statusRecorder{ResponseWriter: noFlusher{httptest.NewRecorder()}, status: http.StatusOK}
	if err := http.NewResponseController(s).Flush(); err != nil || s.wroteHeader {
		t.Errorf("over a writer that cannot flush: error %v, wroteHeader %v", err, s.wroteHeader)
	}
}

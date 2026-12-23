package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
)

// fakeGateway answers /healthz 200 and every other request with answer.
func fakeGateway(t *testing.T, answer func(w http.ResponseWriter, r *http.Request)) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if r.URL.Path == "/healthz" {
			return
		}
		answer(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// jsonAnswer answers status with body as JSON.
func jsonAnswer(status int, body string) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
}

// scriptedStatus answers a request's X-0G-Mock-Status, as the fixture would,
// and 200 otherwise.
func scriptedStatus(w http.ResponseWriter, r *http.Request) {
	if s := r.Header.Get("X-0G-Mock-Status"); s == "429" {
		jsonAnswer(http.StatusTooManyRequests, `{"error":{"code":"mock_429"}}`)(w, r)
		return
	}
	jsonAnswer(http.StatusOK, `{"ok":true}`)(w, r)
}

// fakeMock answers /v1/mock/fired: every trace fired, or none did; it keeps
// the traces it was asked about.
func fakeMock(t *testing.T, fires bool) (string, *[]string) {
	t.Helper()
	var mu sync.Mutex
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked = append(asked, r.URL.Query().Get("trace"))
		mu.Unlock()
		fired := []string{}
		if fires {
			fired = append(fired, "status")
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"fired": fired})
	}))
	t.Cleanup(srv.Close)
	return srv.URL, &asked
}

// The command end to end, against fake gateways: what each kind of run exits
// with, and why.
func TestRun(t *testing.T) {
	ok := fakeGateway(t, scriptedStatus)
	other := fakeGateway(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == chatPath && !strings.Contains(r.Header.Get("X-0G-Mock-Status"), "4") {
			jsonAnswer(http.StatusOK, `{"ok":false}`)(w, r)
			return
		}
		scriptedStatus(w, r)
	})
	unauthorized := fakeGateway(t, jsonAnswer(http.StatusUnauthorized, `{"error":{"code":"invalid_api_key"}}`))
	forwards := fakeGateway(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v1/tools") {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, "404 page not found\n")
			return
		}
		scriptedStatus(w, r)
	})
	refuses := fakeGateway(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v1/tools") {
			jsonAnswer(http.StatusNotFound, `{"error":{"code":"not_found","message":"m"},"_0g":{"source":"gateway"}}`)(w, r)
			return
		}
		scriptedStatus(w, r)
	})
	echoes := fakeGateway(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-0G-Mock-Echo", r.Method+" "+r.URL.Path)
		scriptedStatus(w, r)
	})
	fires, asked := fakeMock(t, true)
	silent, _ := fakeMock(t, false)

	for _, tc := range []struct {
		name       string
		args       []string
		want       int
		wantOutput string
	}{
		{"alike", []string{"-gateway", "main=" + ok, "-gateway", "new=" + ok, "-no-scripted", "-run", "^chat/plain/"}, exitOK, "0 with unexplained differences"},
		{"a difference", []string{"-gateway", "main=" + ok, "-gateway", "new=" + other, "-no-scripted", "-run", "^chat/plain/buffered/default$"}, exitDiffers, "DIFFERS"},
		// Both sides answer every case alike, with an error: the probe stops
		// the run before it compares nothing.
		{"a wrong API key on both", []string{"-gateway", "main=" + unauthorized, "-gateway", "new=" + unauthorized, "-no-scripted"}, exitBroken, "401"},
		{"a script that fired", []string{"-gateway", "main=" + ok, "-gateway", "new=" + ok, "-mock", fires, "-run", "^error/429/chat/plain$"}, exitOK, "same"},
		{"a script that fired for no gateway", []string{"-gateway", "main=" + ok, "-gateway", "new=" + ok, "-mock", silent, "-run", "^error/429/chat/plain$"}, exitDiffers, "fired for no gateway"},
		{"scripted cases without -mock", []string{"-gateway", "main=" + ok, "-gateway", "new=" + ok}, exitUsage, "-mock"},
		{"an expected difference", []string{"-gateway", "main=" + forwards, "-gateway", "new=" + refuses, "-no-scripted", "-run", "^tools/run$"}, exitOK, "explained"},
		{"an expected difference missing", []string{"-gateway", "main=" + forwards, "-gateway", "new=" + forwards, "-no-scripted", "-run", "^tools/run$"}, exitDiffers, "expected difference is missing"},
		{"the expectation is not the baseline's", []string{"-gateway", "new=" + forwards, "-gateway", "main=" + refuses, "-no-scripted", "-run", "^tools/run$"}, exitDiffers, "DIFFERS"},
		// A forwarded case shows the fixture's echo on every side, or fails.
		{"forwarded", []string{"-gateway", "main=" + echoes, "-gateway", "new=" + echoes, "-mock", fires, "-run", "^tools/catalog$"}, exitOK, "same"},
		{"not forwarded", []string{"-gateway", "main=" + echoes, "-gateway", "new=" + ok, "-mock", fires, "-run", "^tools/catalog$"}, exitDiffers, "not forwarded as sent by new"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			got := run(tc.args, &stdout, &stderr, "")
			if got != tc.want || !strings.Contains(stdout.String()+stderr.String(), tc.wantOutput) {
				t.Errorf("exit %d, want %d with %q:\n%s%s", got, tc.want, tc.wantOutput, stdout.String(), stderr.String())
			}
		})
	}
	// The fixture is asked about each gateway's own trace.
	if len(*asked) != 2 || (*asked)[0] == (*asked)[1] || !strings.Contains((*asked)[0], "-main-") || !strings.Contains((*asked)[1], "-new-") {
		t.Errorf("traces asked: %v", *asked)
	}
}

// Only the connection ending counts as a drop, named without an address; a
// timeout, or any other error, does not.
func TestConnDropped(t *testing.T) {
	addr := &net.OpError{Op: "read", Net: "tcp", Source: &net.TCPAddr{Port: 54321}, Addr: &net.TCPAddr{Port: 18181}, Err: syscall.ECONNRESET}
	for _, tc := range []struct {
		err     error
		what    string
		dropped bool
	}{
		{&url.Error{Op: "Post", URL: "http://127.0.0.1:18181/v1/chat/completions", Err: io.EOF}, "EOF", true},
		{io.ErrUnexpectedEOF, "unexpected EOF", true},
		{&url.Error{Op: "Post", URL: "http://127.0.0.1:18181/x", Err: addr}, "connection reset", true},
		{&url.Error{Op: "Post", URL: "http://127.0.0.1:18181/x", Err: os.ErrDeadlineExceeded}, "", false},
		{context.DeadlineExceeded, "", false},
		// A timeout is a timeout, whatever it wraps.
		{&url.Error{Op: "Get", URL: "http://127.0.0.1:18181/x", Err: timeoutEOF{}}, "", false},
		{errors.New("something else"), "", false},
	} {
		what, dropped := connDropped(tc.err)
		if what != tc.what || dropped != tc.dropped || strings.Contains(what, "18181") {
			t.Errorf("%v: %q %v, want %q %v", tc.err, what, dropped, tc.what, tc.dropped)
		}
	}
}

// timeoutEOF is a timeout that wraps io.EOF.
type timeoutEOF struct{}

func (timeoutEOF) Error() string { return "timeout reading body" }
func (timeoutEOF) Timeout() bool { return true }
func (timeoutEOF) Unwrap() error { return io.EOF }

package openaiproxy

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// rawExchange sends head (request line and headers, without the blank line that
// ends them) plus the start of a body that never finishes, and returns the
// response the server writes, or fails if none arrives within five seconds.
func rawExchange(t *testing.T, h http.Handler, head, partialBody string) *http.Response {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	conn, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	fmt.Fprint(conn, head+"\r\n\r\n"+partialBody)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("no answer while the body was outstanding: %v", err)
	}
	resp.Body.Close()
	return resp
}

// TestRefuseUnread_DoesNotWaitForTheBody: every refusal made before the body is
// read is answered while the body is still arriving, and closes the connection.
// Without the close, net/http first reads the rest of the body (up to 256 KiB),
// and each of these would hang here until the read deadline.
func TestRefuseUnread_DoesNotWaitForTheBody(t *testing.T) {
	reached := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("the request reached the wrapped handler")
	})
	const post = "POST /v1/chat/completions HTTP/1.1\r\nHost: x\r\nContent-Type: application/json"
	cases := []struct {
		name   string
		h      http.Handler
		head   string
		body   string
		status int
	}{
		{"missing key", RequireInferenceCredential(reached),
			post + "\r\nContent-Length: 100", `{"`, http.StatusUnauthorized},
		{"management key", RequireInferenceCredential(reached),
			post + "\r\nAuthorization: Bearer mk-x\r\nContent-Length: 100", `{"`, http.StatusForbidden},
		{"cookie from a disallowed origin", AcceptCookieCredential([]string{"https://pc.0g.ai"}, RequireInferenceCredential(reached)),
			post + "\r\nCookie: " + cookieCredentialName + "=tok\r\nOrigin: https://evil.example\r\nContent-Length: 100", `{"`, http.StatusForbidden},
		// Length unknown: a chunked body whose first chunk never completes.
		{"missing key, chunked", RequireInferenceCredential(reached),
			post + "\r\nTransfer-Encoding: chunked", "64\r\n{\"", http.StatusUnauthorized},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := rawExchange(t, tc.h, tc.head, tc.body)
			if resp.StatusCode != tc.status {
				t.Errorf("status = %d, want %d", resp.StatusCode, tc.status)
			}
			if !resp.Close {
				t.Error("the refusal does not close the connection")
			}
		})
	}
}

// TestRefuseUnread_KeepsABodilessConnection: a request with no body has nothing
// for net/http to wait on, so its refusal keeps the connection open for reuse.
func TestRefuseUnread_KeepsABodilessConnection(t *testing.T) {
	h := RequireInferenceCredential(http.NotFoundHandler())
	resp := rawExchange(t, h, "GET /v1/async/jobs/x HTTP/1.1\r\nHost: x", "")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusUnauthorized)
	}
	if resp.Close {
		t.Error("a refusal of a request without a body closed the connection")
	}
}

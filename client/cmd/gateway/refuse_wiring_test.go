package main

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/openaiproxy"
)

// The gateway's own refusals of routes it does not serve come before the body
// is read, so they go out through openaiproxy.RefuseUnread: a caller trickling
// its body is answered at once and the connection closed, not held until the
// body arrives or the read times out. (The middleware refusals are pinned in
// openaiproxy, refuse_test.go.)
func TestGatewayRefusalsDoNotWaitForTheBody(t *testing.T) {
	router := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("the router was reached: %s %s", r.Method, r.URL.Path)
	}))
	defer router.Close()
	gw := httptest.NewServer(newHandler(map[string]*core.Client{}, mustURL(t, router.URL), testOrigins(), "", "",
		noInFlightCap, nil, nil, nil, discardLogger()))
	defer gw.Close()

	cases := []struct {
		name, path string
		status     int
	}{
		{"unserved sealed surface", endpoint.All[0].Path, http.StatusNotImplemented},
		{"the tools namespace", endpoint.ToolsPath + "/web-search", http.StatusNotFound},
		{"keyed job id off the poll route", openaiproxy.AsyncJobsPrefix + "job.key", http.StatusBadRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := net.Dial("tcp", strings.TrimPrefix(gw.URL, "http://"))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer sk-user-key\r\n"+
				"Content-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"", tc.path)
			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatalf("no answer while the body was outstanding: %v", err)
			}
			resp.Body.Close()
			if resp.StatusCode != tc.status {
				t.Errorf("status = %d, want %d", resp.StatusCode, tc.status)
			}
			if !resp.Close {
				t.Error("the refusal does not close the connection")
			}
		})
	}
}

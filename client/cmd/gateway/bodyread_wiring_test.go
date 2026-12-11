package main

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/route"
)

// traceTail is how many trace lines a failure prints: enough for several rounds of
// probe and trickle, few enough to read.
const traceTail = 60

// The bound's own mechanics are tested in openaiproxy (bodyread_test.go). This is
// the wiring, through the real handler chain: that the deadline reaches the
// connection past every writer wrapper in front of it, and that it frees the slot
// a trickled body was holding. Either regression would leave the openaiproxy tests
// green.
func TestGatewayBodyRead_FreesTheSlotATrickledBodyHolds(t *testing.T) {
	// trace records what happened, for the failure message: this test has failed on
	// CI with "never held the slot" after an earlier fix, and has not reproduced
	// locally, so a failure has to say which of probe, trickle and router went wrong.
	start := time.Now()
	var traceMu sync.Mutex
	var trace []string
	note := func(format string, args ...any) {
		traceMu.Lock()
		defer traceMu.Unlock()
		trace = append(trace, fmt.Sprintf("%6dms ", time.Since(start).Milliseconds())+fmt.Sprintf(format, args...))
	}
	routerMux := http.NewServeMux()
	routerMux.HandleFunc("POST /v1/routing/preview", func(w http.ResponseWriter, r *http.Request) {
		note("router: preview")
		http.Error(w, "no provider", http.StatusInternalServerError) // answer fast; never park
	})
	routerMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// Nothing else should reach the router; if the trickled request is passed
		// through, this is where it shows.
		note("router: unexpected %s %s (auth %q)", r.Method, r.URL.Path, r.Header.Get("Authorization"))
		http.NotFound(w, r)
	})
	router := httptest.NewServer(routerMux)
	defer router.Close()
	client := core.NewWithResolver(route.New(router.URL))
	gw := httptest.NewServer(newHandler(sealedClients(client, nil), mustURL(t, router.URL), testOrigins(), "", "",
		1, nil, nil, nil, discardLogger(), withEntryPolicy(entryPolicy{bodyReadTimeout: 2 * time.Second})))
	defer gw.Close()

	// Headers promising 100 bytes, then two of them, then nothing. The credential
	// is any string: the gate checks shape, which is what makes this free.
	trickle := func() (net.Conn, *bufio.Reader) {
		conn, err := net.Dial("tcp", strings.TrimPrefix(gw.URL, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprint(conn, "POST /v1/chat/completions HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer anything\r\n"+
			"Content-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"")
		note("trickle: sent (local %s)", conn.LocalAddr())
		return conn, bufio.NewReader(conn)
	}
	conn, br := trickle()
	defer func() { conn.Close() }()

	// While it trickles, it holds the only slot.
	//
	// Unless a probe got there first. A probe takes the slot too, for as long as the
	// router takes to refuse it — ~600ms on a CPU-starved CI runner — and a trickled
	// request arriving inside that is shed with a 503 and never holds anything; every
	// probe after it then passes and the loop ran out its deadline (CI, 2026-11-19).
	// So when a probe gets through, look for an answer already waiting on the trickled
	// connection: if there is one, that request is finished, and a fresh one is sent.
	// That 503 is only there to find because the shed closes the connection: before
	// it did, net/http read the unread body before writing the 503, so a shed trickle
	// was never answered at all, and the loop waited on it until the deadline (CI,
	// 2026-12-11; openaiproxy.LimitInFlight, "AND CLOSE").
	// The bound is 2s, not 300ms, for the same runner: a probe has to land inside it.
	deadline := time.Now().Add(15 * time.Second)
	for {
		probeStart := time.Now()
		got := post(t, gw, "Bearer sk-second")
		note("probe: %d in %dms", got, time.Since(probeStart).Milliseconds())
		if got == http.StatusServiceUnavailable {
			break
		}
		_ = conn.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
		_, peekErr := br.Peek(1)
		if peekErr == nil { // answered already: shed, or its bound ran out between probes
			_ = conn.SetReadDeadline(time.Now().Add(time.Second))
			if resp, err := http.ReadResponse(br, nil); err != nil {
				note("trickle: answered, unreadable: %v", err)
			} else {
				resp.Body.Close()
				note("trickle: answered %d (Retry-After %q)", resp.StatusCode, resp.Header.Get("Retry-After"))
			}
			conn.Close()
			conn, br = trickle()
		}
		_ = conn.SetReadDeadline(time.Time{})
		if time.Now().After(deadline) {
			traceMu.Lock()
			n, tail := len(trace), strings.Join(trace[max(0, len(trace)-traceTail):], "\n")
			traceMu.Unlock()
			t.Fatalf("the trickled request never held the slot; what happened (last %d of %d):\n%s",
				min(n, traceTail), n, tail)
		}
		time.Sleep(10 * time.Millisecond)
	}

	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("the trickled request got no answer: %v — the bound did not reach the connection", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestTimeout {
		t.Errorf("trickled request = %d, want 408", resp.StatusCode)
	}

	// And the slot is free again.
	if got := post(t, gw, "Bearer sk-third"); got == http.StatusServiceUnavailable {
		t.Errorf("after the 408 the cap still sheds (%d): the slot was not released", got)
	}
}

func TestEntryPolicyBodyRead(t *testing.T) {
	if got := (entryPolicy{}).bodyRead(); got != defaultBodyReadTimeout {
		t.Errorf("zero policy = %v, want the default %v", got, defaultBodyReadTimeout)
	}
	if got := (entryPolicy{bodyReadTimeout: -1}).bodyRead(); got > 0 {
		t.Errorf("a negative bodyReadTimeout resolves to %v, want disabled (<= 0)", got)
	}
	if got := (entryPolicy{bodyReadTimeout: 5 * time.Second}).bodyRead(); got != 5*time.Second {
		t.Errorf("bodyReadTimeout=5s resolves to %v", got)
	}
}

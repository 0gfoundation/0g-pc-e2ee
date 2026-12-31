package proxycli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/chain"
	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/metrics"
	"github.com/0gfoundation/0g-pc-e2ee/client/route"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// testLogger discards output; the shutdown tests assert on serve's return value
// and the listener state, not on log lines.
func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// serve returns nil once a shutdown signal triggers a graceful drain, and the
// listener is released so a redeploy can rebind the port.
func TestServeGracefulShutdownOnSignal(t *testing.T) {
	// Bind an ephemeral port ourselves so we know the address (ListenAndServe
	// with :0 hides the chosen port), then close it: serve rebinds the same
	// address, and after shutdown we confirm it is free again.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	srv := &http.Server{Addr: addr, Handler: http.NewServeMux()}
	sigCh := make(chan os.Signal, 1)
	done := make(chan error, 1)
	go func() { done <- serve(srv, testLogger(), sigCh) }()

	// Wait until serve has bound the port before signalling, so the drain path
	// (not the pre-bind shortcut) is what's exercised.
	waitListening(t, addr)

	sigCh <- syscall.SIGTERM
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve returned error on clean shutdown: %v", err)
		}
	case <-time.After(ShutdownTimeout + 2*time.Second):
		t.Fatal("serve did not return after shutdown signal")
	}

	// The port must be released: a graceful shutdown that leaked the listener
	// would block the redeploy this feature exists to support.
	reln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("port not released after shutdown: %v", err)
	}
	_ = reln.Close()
}

// serve returns the listen error (and does not block waiting for a signal) when
// the address is already bound.
func TestServeReturnsListenError(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("occupy port: %v", err)
	}
	defer ln.Close()

	srv := &http.Server{Addr: ln.Addr().String(), Handler: http.NewServeMux()}
	sigCh := make(chan os.Signal, 1) // never fires
	done := make(chan error, 1)
	go func() { done <- serve(srv, testLogger(), sigCh) }()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("serve returned nil for an occupied port; want a listen error")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("serve blocked instead of returning the listen error")
	}
}

// waitListening polls addr until a TCP connection succeeds or the deadline
// passes, so a test can synchronize on the server actually being up.
func waitListening(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("server did not start listening on %s", addr)
}

// envOr uses an env var only when it is present; a set-but-empty value is
// honored (not treated as unset), since "" is meaningful for the CSV fields.
func TestEnvOr(t *testing.T) {
	const key = "ZG_PROXYCLI_TEST_ENVOR"
	t.Setenv(key, "from-env")
	if got := envOr(key, "def"); got != "from-env" {
		t.Fatalf("set var: got %q, want %q", got, "from-env")
	}
	t.Setenv(key, "")
	if got := envOr(key, "def"); got != "" {
		t.Fatalf("empty var: got %q, want empty (honored, not defaulted)", got)
	}
	if got := envOr("ZG_PROXYCLI_TEST_UNSET", "def"); got != "def" {
		t.Fatalf("unset var: got %q, want %q", got, "def")
	}
}

// envBool falls back to def when unset and parses standard boolean forms when
// set. (The set-but-unparseable case is log.Fatal, so it is not exercised here.)
func TestEnvBool(t *testing.T) {
	const key = "ZG_PROXYCLI_TEST_ENVBOOL"
	if got := envBool("ZG_PROXYCLI_TEST_UNSET_BOOL", true); !got {
		t.Fatal("unset var: want fallback to def=true")
	}
	for _, tc := range []struct {
		val  string
		want bool
	}{{"true", true}, {"1", true}, {"false", false}, {"0", false}} {
		t.Setenv(key, tc.val)
		if got := envBool(key, !tc.want); got != tc.want {
			t.Fatalf("%s=%q: got %v, want %v", key, tc.val, got, tc.want)
		}
	}
}

// StartWarmer is a no-op that returns a safe-to-call stop when warming was not
// configured (the common case: -warm off leaves warmInterval zero and resolver
// nil), so the mains can wire it unconditionally.
func TestStartWarmerNoopWhenOff(t *testing.T) {
	stop := (&Built{}).StartWarmer(testLogger())
	if stop == nil {
		t.Fatal("StartWarmer returned a nil stop func")
	}
	stop() // must not panic or block
}

// TestBuildDirectMode: -provider-url selects direct-broker mode — Build wires a
// working client with no router (so no warmer), and -verify-responses is allowed
// without -attest (in direct mode the signer comes from the broker the operator
// pointed at, not an untrusted router). Exercises the direct branch via the real
// flag path; a valid combination never hits Build's os.Exit.
func TestBuildDirectMode(t *testing.T) {
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	f := RegisterFlags(fs, "ZG_TEST", ":0", route.DefaultRouterURL)
	if err := fs.Parse([]string{"-provider-url", "https://broker.example/v1", "-verify-responses"}); err != nil {
		t.Fatalf("parse: %v", err)
	}
	built := f.Build("test", testLogger())
	if built.Clients[endpoint.Chat.Path] == nil {
		t.Fatal("direct mode should build a chat client")
	}
	if len(built.Clients) != 1 {
		t.Errorf("direct mode must build chat ONLY (its broker paths are chat-shaped), got %d clients", len(built.Clients))
	}
	if built.router != nil {
		t.Error("direct mode should not build a router")
	}
	// No warmer in direct mode: StartWarmer must be a no-op that returns cleanly.
	built.StartWarmer(testLogger())()
	// And no provider-identity source: direct mode pins no on-chain provider address,
	// so there is nothing a record could be keyed by and nothing for the gateway to
	// mount a route over.
	if built.ProviderIdentities() != nil {
		t.Error("direct mode should expose no provider-identity source")
	}
	if built.NoneSealable() != nil {
		t.Error("direct mode has no router to tell which providers can be sealed to")
	}
}

// The provider-identity source exists exactly when a verdict could ever be
// produced: router mode with -attest. Without -attest nothing is verified, and a
// gateway that mounted the route anyway would serve a surface that can only 404 —
// which reads, to a panel, as "this provider is unknown" rather than "this
// deployment does not verify providers".
func TestBuildProviderIdentitiesRequiresAttest(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want bool
	}{
		{"router mode without -attest", nil, false},
		{"router mode with -attest", []string{"-attest"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs := flag.NewFlagSet("t", flag.ContinueOnError)
			f := RegisterFlags(fs, "ZG_TEST", ":0", route.DefaultRouterURL)
			if err := fs.Parse(tc.args); err != nil {
				t.Fatalf("parse: %v", err)
			}
			if got := f.Build("test", testLogger()).ProviderIdentities() != nil; got != tc.want {
				t.Errorf("ProviderIdentities() non-nil = %v, want %v", got, tc.want)
			}
		})
	}
}

// IdleTimeout's whole justification is a net/http behaviour that is easy to
// misread: ReadHeaderTimeout does NOT bound a connection sitting idle between
// requests, only IdleTimeout does. Both halves are asserted here, so if a future
// Go release changes either one the constant's doc comment stops being true and
// this test says so — rather than the comment quietly becoming folklore.
func TestIdleKeepAliveIsBoundedOnlyByIdleTimeout(t *testing.T) {
	// Short enough to keep the test fast, long enough that a loaded machine does
	// not close the connection for unrelated reasons.
	const short = 150 * time.Millisecond

	for _, tc := range []struct {
		name        string
		idleTimeout time.Duration
		wantClosed  bool
	}{
		{"IdleTimeout set closes the idle connection", short, true},
		{"ReadHeaderTimeout alone leaves it open", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			srv := &http.Server{
				Handler:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) }),
				ReadHeaderTimeout: short,
				IdleTimeout:       tc.idleTimeout,
			}
			go func() { _ = srv.Serve(ln) }()
			defer func() { _ = srv.Close() }()

			conn, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			defer func() { _ = conn.Close() }()

			// One complete request/response first: the state under test is IDLE
			// (between requests), which a never-used connection is not in.
			if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: test\r\n\r\n"); err != nil {
				t.Fatalf("write request: %v", err)
			}
			br := bufio.NewReader(conn)
			resp, err := http.ReadResponse(br, nil)
			if err != nil {
				t.Fatalf("read response: %v", err)
			}
			if _, err := io.Copy(io.Discard, resp.Body); err != nil {
				t.Fatalf("drain body: %v", err)
			}
			_ = resp.Body.Close()

			// Now send nothing and see whether the server hangs up. A server-side
			// close surfaces as EOF (or a reset); a connection still held open
			// surfaces as our own read deadline. Waiting several multiples of
			// `short` keeps a slow machine from flipping the verdict.
			if err := conn.SetReadDeadline(time.Now().Add(6 * short)); err != nil {
				t.Fatalf("set deadline: %v", err)
			}
			_, err = br.Peek(1)
			closed := err != nil && !errors.Is(err, os.ErrDeadlineExceeded)
			if closed != tc.wantClosed {
				t.Errorf("idle connection closed = %v (err %v), want closed = %v", closed, err, tc.wantClosed)
			}
		})
	}
}

// Direct-broker mode serves chat alone whatever the binary asked for: NewDirect
// derives the broker's paths as chat, so any other row would seal to a chat
// endpoint. A binary that asks for endpoint.All must therefore still end up with
// exactly one client, which is what pins the narrowing in servedSurfaces to
// something the direct path actually reads.
func TestBuildDirectModeServesChatOnly(t *testing.T) {
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	f := RegisterFlags(fs, "ZG_TEST", ":0", route.DefaultRouterURL)
	if err := fs.Parse([]string{"-provider-url", "https://broker.example/v1"}); err != nil {
		t.Fatalf("parse: %v", err)
	}
	built := f.Build("test", testLogger(), Serves(endpoint.All...))
	if len(built.Clients) != 1 || built.Clients[endpoint.Chat.Path] == nil {
		t.Errorf("direct mode must build the chat client and nothing else, got %d clients", len(built.Clients))
	}
}

// Composing Serves more than once must not warm a fleet twice or validate a
// profile twice: the served set is de-duplicated by Path before anything reads
// it. Only the clients map is observable from here (the warm list is internal
// to route), so that is what is asserted.
func TestBuildServesDeduplicates(t *testing.T) {
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	f := RegisterFlags(fs, "ZG_TEST", ":0", route.DefaultRouterURL)
	if err := fs.Parse(nil); err != nil {
		t.Fatalf("parse: %v", err)
	}
	built := f.Build("test", testLogger(), Serves(endpoint.All...), Serves(endpoint.Chat), Serves(endpoint.All...))
	if len(built.Clients) != len(endpoint.All) {
		t.Errorf("built %d clients from a triple-composed Serves, want %d", len(built.Clients), len(endpoint.All))
	}
	got := servedSurfaces([]endpoint.Endpoint{endpoint.Chat, endpoint.Image, endpoint.Chat}, false)
	if len(got) != 2 || got[0].Path != endpoint.Chat.Path || got[1].Path != endpoint.Image.Path {
		t.Errorf("servedSurfaces must de-duplicate preserving first-seen order, got %v", got)
	}
}

// A client is built per served row and only per served row: the gateway passes
// endpoint.All and gets one per surface, the sidecar passes nothing and gets
// chat alone. The same list picks the router's warm service types — warming a
// fleet the binary will never seal to buys nothing and takes on that
// enumeration's failure modes for free — but that list is not observable from
// outside route, so this asserts only the clients. What WithWarmServiceTypes then
// does with the list is covered in route (TestWarmer_OneFailingServiceType...).
func TestBuildClientsFollowWhatTheBinaryServes(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts []BuildOption
		want []endpoint.Endpoint
	}{
		{"sidecar-shaped: chat only", nil, []endpoint.Endpoint{endpoint.Chat}},
		{"gateway-shaped: every row", []BuildOption{Serves(endpoint.All...)}, endpoint.All},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs := flag.NewFlagSet("t", flag.ContinueOnError)
			f := RegisterFlags(fs, "ZG_TEST", ":0", route.DefaultRouterURL)
			if err := fs.Parse(nil); err != nil {
				t.Fatalf("parse: %v", err)
			}
			built := f.Build("test", testLogger(), tc.opts...)
			if len(built.Clients) != len(tc.want) {
				t.Errorf("built %d clients, want %d", len(built.Clients), len(tc.want))
			}
			for _, ep := range tc.want {
				if built.Clients[ep.Path] == nil {
					t.Errorf("no client for served surface %s", ep.Path)
				}
			}
		})
	}
}

// -provider-enforce gates on a record keyed by the router-supplied provider address, so
// every combination in which that address is not bound to the enclave — or in which no
// provider could pass — must refuse to start rather than run a gate that means nothing.
// Likewise -content-proof without what it is read from and noticed by.
// Build exits the process on a bad combination, so each runs in a child.
func TestBuildRefusesUnsafeCombinations(t *testing.T) {
	if args := os.Getenv("PROXYCLI_BUILD_ARGS"); args != "" {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		f := RegisterFlags(fs, "ZG_TEST", ":0", route.DefaultRouterURL)
		if err := fs.Parse(strings.Fields(args)); err != nil {
			os.Exit(2)
		}
		f.Build("test", slog.New(slog.NewTextHandler(os.Stderr, nil)))
		os.Exit(0)
	}
	for _, tc := range []struct {
		args, says string
	}{
		{"-provider-enforce", "requires -attest"},
		{"-attest -provider-enforce", "requires -onchain-enforce"},
		{"-attest -onchain -provider-enforce", "requires -onchain-enforce"},
		{"-attest -onchain -onchain-enforce -runtime-releases=false -provider-enforce", "requires -runtime-releases"},
		{"-provider-url https://broker.example/v1 -attest -provider-enforce", "direct-broker mode"},
		{"-attest -onchain -onchain-enforce -provider-enforce", "requires -provider-registry"},
		{"-attest -onchain -onchain-enforce -provider-registry example.com -provider-enforce",
			"requires -provider-registry"}, // a domain pinned to no environment
		{"-provider-registry staging", "requires -attest"},
		{"-attest -provider-registry galileo", "neither an environment"},
		{"-attest -onchain -onchain-enforce -provider-registry staging -provider-enforce", ""}, // starts
		{"-attest -onchain -onchain-enforce -provider-registry router-api-staging.0g.ai -provider-enforce", ""},
		{"-attest -provider-registry example.com", ""}, // observe-only: warns, starts without the check
		// Content proofs: the warmer says who makes them, and the signature fetch
		// notices a missing one.
		{"-attest -onchain -verify-responses -content-proof", "requires -warm and -verify-responses"},
		{"-attest -onchain -warm -verify-responses=false -content-proof", "requires -warm and -verify-responses"},
		{"-attest -onchain -warm -verify-responses -content-proof", ""},
	} {
		t.Run(tc.args, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestBuildRefusesUnsafeCombinations$")
			cmd.Env = append(os.Environ(), "PROXYCLI_BUILD_ARGS="+tc.args)
			out, err := cmd.CombinedOutput()
			code := 0
			if ee, ok := err.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}
			switch {
			case tc.says == "" && code != 0:
				t.Fatalf("a safe combination did not start (exit %d):\n%s", code, out)
			case tc.says != "" && (code != 1 || !strings.Contains(string(out), tc.says)):
				t.Fatalf("exit %d, want 1 saying %q:\n%s", code, tc.says, out)
			}
		})
	}
}

// The on-chain root is either a named network — both values from one pair — or the
// mainnet defaults with either value overridden, never a mix of the two: a network
// with one half replaced is a root nobody named.
func TestChainRoot(t *testing.T) {
	mainnet, _ := chain.LookupNetwork(chain.NetworkMainnet)
	testnet, _ := chain.LookupNetwork(chain.NetworkTestnet)
	for _, tc := range []struct {
		name string
		args []string
		env  map[string]string
		want chain.Network
		err  string
	}{
		{name: "default is mainnet", want: mainnet},
		{name: "named", args: []string{"-network", "testnet"}, want: testnet},
		{name: "named by env", env: map[string]string{"ZG_TEST_NETWORK": "testnet"}, want: testnet},
		{name: "flag wins over env", args: []string{"-network", "mainnet"},
			env: map[string]string{"ZG_TEST_NETWORK": "testnet"}, want: mainnet},
		{name: "unknown", args: []string{"-network", "galileo"}, err: `unknown network "galileo"`},
		{name: "network and rpc", args: []string{"-network", "testnet", "-chain-rpc-url", "http://node:8545"},
			err: "do not also set"},
		{name: "network and contract by env", args: []string{"-network", "testnet"},
			env: map[string]string{"ZG_TEST_SERVING_CONTRACT": testnet.ServingContract}, err: "do not also set"},
		{name: "own node", args: []string{"-chain-rpc-url", "http://node:8545"},
			want: chain.Network{RPCURL: "http://node:8545", ServingContract: mainnet.ServingContract}},
		{name: "own contract", args: []string{"-serving-contract", testnet.ServingContract},
			want: chain.Network{RPCURL: mainnet.RPCURL, ServingContract: testnet.ServingContract}},
		{name: "empty env is unset", env: map[string]string{"ZG_TEST_CHAIN_RPC_URL": ""}, want: mainnet},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, k := range []string{"ZG_TEST_NETWORK", "ZG_TEST_CHAIN_RPC_URL", "ZG_TEST_SERVING_CONTRACT"} {
				if v, ok := tc.env[k]; ok {
					t.Setenv(k, v)
				} else {
					t.Setenv(k, "")
					os.Unsetenv(k)
				}
			}
			fs := flag.NewFlagSet("t", flag.ContinueOnError)
			f := RegisterFlags(fs, "ZG_TEST", ":0", route.DefaultRouterURL)
			if err := fs.Parse(tc.args); err != nil {
				t.Fatal(err)
			}
			got, err := f.chainRoot()
			switch {
			case tc.err != "":
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("err = %v, want one saying %q", err, tc.err)
				}
			case err != nil:
				t.Fatal(err)
			case got != tc.want:
				t.Fatalf("root = %+v, want %+v", got, tc.want)
			}
		})
	}
}

// envInt reads an empty value as unset, unlike envOr: no integer is spelled "",
// and KEY=${KEY:-} in the compose delivers exactly that when the deployment sets
// nothing (ZG_GATEWAY_MAX_INFLIGHT), which must keep the derived default rather
// than kill the process. The set-but-unparseable case stays log.Fatal.
func TestEnvIntEmptyIsUnset(t *testing.T) {
	const key = "ZG_PROXYCLI_TEST_ENVINT"
	for _, v := range []string{"", "  "} {
		t.Setenv(key, v)
		if got := envInt(key, 409); got != 409 {
			t.Errorf("%q: got %d, want the default 409", v, got)
		}
	}
	t.Setenv(key, "800")
	if got := envInt(key, 409); got != 800 {
		t.Errorf("set: got %d, want 800", got)
	}
}

func TestTeeDiscoveryRequiresTrust(t *testing.T) {
	t.Setenv("ZG_TEST_TEETLS", "false")
	f := RegisterFlags(flag.NewFlagSet("t", flag.ContinueOnError), "ZG_TEST", ":0", route.DefaultRouterURL)
	if *f.teeDiscovery {
		t.Fatal("unexpected default TeeTLS discovery")
	}
	const args = "-teetls -attest -warm -onchain -onchain-enforce -provider-registry staging -runtime-releases"
	for _, tc := range []struct {
		name, args string
		ok         bool
	}{
		{"enforced", args + " -verify-responses -provider-enforce", true},
		{"no registry gate", args + " -verify-responses", false},
		{"no signatures", args + " -provider-enforce -verify-responses=false", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestBuildRefusesUnsafeCombinations$")
			cmd.Env = append(os.Environ(), "PROXYCLI_BUILD_ARGS="+tc.args)
			out, err := cmd.CombinedOutput()
			if (err == nil) != tc.ok || err != nil && !strings.Contains(string(out), "-teetls requires") {
				t.Fatalf("%v %s", err, out)
			}
		})
	}
}

// The cleartext check judges from the warmer's records against a registry. Under
// -provider-enforce it is a gate, so there it may not be left out in silence.
func TestCleartextProviders(t *testing.T) {
	const base = "-attest -onchain -onchain-enforce -provider-registry staging"
	for _, tc := range []struct {
		args string
		on   bool
		says string
	}{
		{base + " -warm", true, ""},
		{base + " -warm -provider-enforce", true, ""},
		{base, false, ""},
		{"-attest -onchain -warm", false, ""},
		{base + " -provider-enforce", false, "requires -warm"},
	} {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		f := RegisterFlags(fs, "ZG_TEST", ":0", route.DefaultRouterURL)
		if err := fs.Parse(strings.Fields(tc.args)); err != nil {
			t.Fatal(err)
		}
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		got, err := f.Build("test", logger).CleartextProviders(logger)
		if (got != nil) != tc.on {
			t.Errorf("%s: on = %v, want %v", tc.args, got != nil, tc.on)
		}
		if (err != nil) != (tc.says != "") || err != nil && !strings.Contains(err.Error(), tc.says) {
			t.Errorf("%s: err = %v, want %q", tc.args, err, tc.says)
		}
	}
}

// ServesTools builds a client for each tool named, under that tool's row, and
// none for a tool not named (design v3 K2); without it, or in direct-broker
// mode, there are none. The surfaces' clients are what they are without it.
func TestBuildToolClients(t *testing.T) {
	// A router that answers no preview and lists no provider, recording what
	// each was asked: the preview's model names the row a client is for, and
	// the catalog queries are what the warmer warms.
	var mu sync.Mutex
	var previews, listings []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/v1/routing/preview"):
			var body struct {
				Model       string `json:"model"`
				ServiceType string `json:"service_type"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			previews = append(previews, body.ServiceType+"/"+body.Model)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/v1/providers"):
			listings = append(listings, r.URL.RawQuery)
			_, _ = w.Write([]byte(`{"object":"list","data":[]}`))
			return
		}
		http.Error(w, "no", http.StatusBadRequest)
	}))
	t.Cleanup(srv.Close)
	for _, tc := range []struct {
		name   string
		args   []string
		tools  []string
		want   []string
		verify bool
		// more is a second ServesTools call after the first.
		more []string
	}{
		{"not asked", nil, nil, nil, false, nil},
		{"none named", nil, []string{}, nil, false, nil},
		{"a second call with none", nil, []string{"web-search"}, []string{"web-search"}, false, []string{}},
		{"a second call with names", nil, []string{"web-search"}, []string{"web-fetch"}, false, []string{"web-fetch"}},
		{"one", []string{"-verify-responses", "-attest"}, []string{"web-search"}, []string{"web-search"}, true, nil},
		{"two of three", []string{"-attest"}, []string{"web-fetch", "file-parse"}, []string{"web-fetch", "file-parse"}, false, nil},
		{"all", nil, []string{"web-search", "web-fetch", "file-parse"}, []string{"web-search", "web-fetch", "file-parse"}, false, nil},
		{"an unknown name", nil, []string{"web_search"}, nil, false, nil},
		{"direct-broker mode", []string{"-provider-url", "https://broker.example/v1"}, []string{"web-search"}, nil, false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs := flag.NewFlagSet("t", flag.ContinueOnError)
			f := RegisterFlags(fs, "ZG_TEST", ":0", route.DefaultRouterURL)
			if err := fs.Parse(append([]string{"-router-url", srv.URL}, tc.args...)); err != nil {
				t.Fatalf("parse: %v", err)
			}
			if f.VerifiesResponses() != tc.verify {
				t.Errorf("VerifiesResponses = %v", f.VerifiesResponses())
			}
			opts := []BuildOption{Serves(endpoint.All...)}
			if tc.tools != nil {
				opts = append(opts, ServesTools(tc.tools...))
			}
			if tc.more != nil {
				opts = append(opts, ServesTools(tc.more...))
			}
			built := f.Build("test", testLogger(), opts...)
			if len(built.ToolClients) != len(tc.want) {
				t.Fatalf("tool clients %v, want %v", built.ToolClients, tc.want)
			}
			for _, name := range tc.want {
				c := built.ToolClients[name]
				if c == nil {
					t.Errorf("no %s client", name)
					continue
				}
				// The client is that tool's row: its preview names the tool.
				mu.Lock()
				previews = nil
				mu.Unlock()
				req := wire.Request{"tool": json.RawMessage(strconv.Quote(name)), "input": json.RawMessage(`{}`)}
				_ = c.Sealable(context.Background(), req)
				mu.Lock()
				got := previews
				mu.Unlock()
				if len(got) == 0 || got[0] != "tool/"+name {
					t.Errorf("%s client previews %v, want tool/%s", name, got, name)
				}
			}
			if tc.name != "direct-broker mode" && len(built.Clients) != len(endpoint.All) {
				t.Errorf("%d surface clients", len(built.Clients))
			}
			// The warmer (on under -attest) lists the enabled tools' providers,
			// one canonical_id each, and no other tool's nor the whole type.
			if built.router == nil || !slices.Contains(tc.args, "-attest") {
				return
			}
			mu.Lock()
			listings = nil
			mu.Unlock()
			built.router.WarmOnce(context.Background(), noEndpoints{})
			mu.Lock()
			var tools []string
			for _, q := range listings {
				v, _ := url.ParseQuery(q)
				if v.Get("service_type") == "tool" {
					tools = append(tools, v.Get("canonical_id"))
				}
			}
			mu.Unlock()
			if !slices.Equal(tools, tc.want) {
				t.Errorf("warmer listed tool canonical_ids %q, want %q", tools, tc.want)
			}
		})
	}
}

// noEndpoints resolves no provider.
type noEndpoints struct{}

func (noEndpoints) ServiceInfo(context.Context, string) (chain.ServiceInfo, error) {
	return chain.ServiceInfo{}, errors.New("none")
}

func (noEndpoints) Services(context.Context) ([]chain.Service, error) { return nil, nil }

// What the gateway's tool loop asks of a build (design v3 K19): router mode
// exactly when there is a router (not with -provider-url), quotes verified
// exactly with -attest.
func TestBuildRouterModeAndQuotes(t *testing.T) {
	for _, tc := range []struct {
		name           string
		args           []string
		router, quotes bool
	}{
		{"router mode", nil, true, false},
		{"router mode with -attest", []string{"-attest"}, true, true},
		{"direct-broker mode", []string{"-provider-url", "https://broker.example/v1", "-verify-responses"}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs := flag.NewFlagSet("t", flag.ContinueOnError)
			f := RegisterFlags(fs, "ZG_TEST", ":0", route.DefaultRouterURL)
			if err := fs.Parse(tc.args); err != nil {
				t.Fatalf("parse: %v", err)
			}
			built := f.Build("test", testLogger())
			if built.RouterMode() != tc.router || built.VerifiesQuotes() != tc.quotes {
				t.Errorf("RouterMode %v VerifiesQuotes %v, want %v %v", built.RouterMode(), built.VerifiesQuotes(), tc.router, tc.quotes)
			}
		})
	}
}

// -teetool sends tool requests to the tool lines, listed whole by service type. What it
// needs and does not have turns off the lines only: the process starts, says why, and a
// tool request finds no provider rather than one on chain.
func TestToolLinesFlag(t *testing.T) {
	const good = "-teetool -attest -verify-responses -provider-registry staging"
	var mu sync.Mutex
	var listings []string
	var brokerAsked atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/providers" {
			mu.Lock()
			listings = append(listings, r.URL.RawQuery)
			mu.Unlock()
			io.WriteString(w, `{"object":"list","data":[]}`)
			return
		}
		if r.URL.Path == "/v1/quote" {
			brokerAsked.Add(1) // the broker is this server too, so a request sent to it shows
		}
		fmt.Fprintf(w, `{"object":"routing.preview","service_type":"tool","providers":[{"address":"0x3000000000000000000000000000000000000003","canonical_id":"web-search","endpoint":%q}]}`, "http://"+r.Host)
	}))
	defer srv.Close()
	for _, tc := range []struct {
		name, args string
		noTools    bool
		lines      bool
		asked, log string
	}{
		{name: "on, without -teetls and -provider-enforce", args: good, lines: true, asked: "service_type=tool", log: "tool lines enabled"},
		{name: "off", args: strings.TrimPrefix(good, "-teetool "), asked: "service_type=tool&canonical_id=web-search"},
		{name: "no quotes", args: "-teetool -verify-responses=false", log: "requires=-attest"},
		{name: "no signatures", args: "-teetool -attest -verify-responses=false -provider-registry staging", log: "requires=-verify-responses"},
		{name: "no registry", args: "-teetool -attest -verify-responses", log: "-provider-registry naming"},
		{name: "on, with mainnet's registry", args: "-teetool -attest -verify-responses -provider-registry mainnet", lines: true, asked: "service_type=tool", log: "tool lines enabled"},
		{name: "direct-broker mode", args: "-teetool -provider-url https://broker.example/v1", log: "requires=\"router mode"},
		{name: "no tool on", args: good, noTools: true, log: "no tool is on"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs strings.Builder
			fs := flag.NewFlagSet("t", flag.ContinueOnError)
			f := RegisterFlags(fs, "ZG_TEST", ":0", route.DefaultRouterURL)
			if err := fs.Parse(append([]string{"-router-url", srv.URL}, strings.Fields(tc.args)...)); err != nil {
				t.Fatal(err)
			}
			opts := []BuildOption{Serves(endpoint.All...)}
			if !tc.noTools {
				opts = append(opts, ServesTools("web-search"))
			}
			metrics.WarmerReadyToolLines(7)
			built := f.Build("test", slog.New(slog.NewTextHandler(&logs, nil)), opts...)
			if built.toolLines != tc.lines || !strings.Contains(logs.String(), tc.log) {
				t.Fatalf("tool lines %v, log:\n%s", built.toolLines, logs.String())
			}
			if strings.Contains(tc.log, "requires") || strings.Contains(tc.log, "-provider-registry") {
				w := httptest.NewRecorder()
				metrics.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
				if !strings.Contains(w.Body.String(), "zg_gateway_warmer_ready_tool_lines 0") {
					t.Error("no gauge at 0 for the alert")
				}
			}
			if c := built.ToolClients["web-search"]; c != nil && slices.Contains(strings.Fields(tc.args), "-attest") {
				brokerAsked.Store(0)
				_ = c.Sealable(t.Context(), wire.Request{"tool": json.RawMessage(`"web-search"`)})
				if on := strings.Contains(tc.args, "-teetool"); (brokerAsked.Load() == 0) != on {
					t.Errorf("a broker on chain was asked for its quote %d times", brokerAsked.Load())
				}
			}
			if tc.lines {
				// The clients' signature fetcher has the lines: it gets as far as the request.
				ctx, cancel := context.WithCancel(t.Context())
				cancel()
				_, err := built.signatures.FetchSignature(ctx, core.Provider{ToolLine: true, Address: "0x000000029ca703412a4823a3892cfaa63b20f9c9",
					Endpoint:   "https://1111111111111111111111111111111111111111-3080.dstack-pha-usw8.phala.network",
					SignerAddr: "0x3000000000000000000000000000000000000003"}, "abc")
				if !errors.Is(err, context.Canceled) {
					t.Errorf("signature of a tool line: %v", err)
				}
				if c, err := built.CleartextProviders(testLogger()); c == nil || err != nil {
					t.Errorf("requests that are not sealed are not kept off the tool lines: %v", err)
				}
			}
			if built.router == nil {
				return
			}
			mu.Lock()
			listings = nil
			mu.Unlock()
			built.router.WarmOnce(t.Context(), noEndpoints{})
			mu.Lock()
			defer mu.Unlock()
			var asked string
			for _, q := range listings {
				if strings.Contains(q, "service_type=tool") {
					asked += q
				}
			}
			if v, _ := url.ParseQuery(asked); tc.asked != "" && v.Encode() != func() string { w, _ := url.ParseQuery(tc.asked); return w.Encode() }() || tc.asked == "" && asked != "" {
				t.Errorf("warmer listed %q, want %q", asked, tc.asked)
			}
		})
	}
	t.Setenv("ZG_TEST_TEETOOL", "true")
	if f := RegisterFlags(flag.NewFlagSet("t", flag.ContinueOnError), "ZG_TEST", ":0", route.DefaultRouterURL); !*f.toolLines {
		t.Error("ZG_TEST_TEETOOL is not read")
	}
}

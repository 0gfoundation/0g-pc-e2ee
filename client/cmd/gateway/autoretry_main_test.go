package main

import (
	"flag"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
)

// mainArgsEnv makes TestGatewayMainProcess run main with these arguments.
const mainArgsEnv = "ZG_TEST_GATEWAY_MAIN_ARGS"

// TestGatewayMainProcess is not a test: it is the process startGatewayMain
// starts, this test binary running the gateway's own main.
func TestGatewayMainProcess(t *testing.T) {
	args := os.Getenv(mainArgsEnv)
	if args == "" {
		t.Skip("only run by startGatewayMain")
	}
	os.Args = append([]string{"gateway"}, strings.Fields(args)...)
	flag.CommandLine = flag.NewFlagSet("gateway", flag.ExitOnError)
	main()
}

// startGatewayMain runs the gateway as a process, flags parsed and wired by
// main, and returns its URL once it answers.
func startGatewayMain(t *testing.T, routerURL string, env, args []string) string {
	t.Helper()
	url, _ := startGatewayMainLog(t, routerURL, env, args)
	return url
}

// startGatewayMainLog is startGatewayMain, and what the process has written
// so far, its log lines among it.
func startGatewayMainLog(t *testing.T, routerURL string, env, args []string) (string, func() string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	args = append([]string{"-listen", addr, "-router-url", routerURL, "-seal-models", sealedModel}, args...)
	cmd := exec.Command(os.Args[0], "-test.run=^TestGatewayMainProcess$")
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(k, "ZG_") || strings.HasSuffix(strings.ToLower(k), "_proxy") {
			continue
		}
		cmd.Env = append(cmd.Env, kv)
	}
	cmd.Env = append(append(cmd.Env, env...), mainArgsEnv+"="+strings.Join(args, " "))
	out := &lockedBuilder{}
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-exited
	})
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); {
		select {
		case <-exited:
			t.Fatalf("gateway exited:\n%s", out.String())
		case <-time.After(50 * time.Millisecond):
		}
		if resp, err := http.Get("http://" + addr + "/healthz"); err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return "http://" + addr, out.String
			}
		}
	}
	t.Fatal("gateway did not answer /healthz in 30s")
	return "", nil
}

// lockedBuilder is a strings.Builder a process writes to while a test reads.
type lockedBuilder struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedBuilder) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuilder) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// composeAutoRetryDefault is the ZG_GATEWAY_AUTO_RETRY entry a compose file gives
// the gateway when the deployment sets no value.
func composeAutoRetryDefault(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^ +- "ZG_GATEWAY_AUTO_RETRY=\$\{ZG_GATEWAY_AUTO_RETRY:-([^}]*)\}"$`).FindSubmatch(b)
	if m == nil {
		t.Fatalf("%s does not pass ZG_GATEWAY_AUTO_RETRY on", path)
	}
	return "ZG_GATEWAY_AUTO_RETRY=" + string(m[1])
}

// The Phala deployments list the variable whatever its value: the keys are
// measured into the app-compose, so a missing one would make turning the retry
// on a change of the compose hash.
func TestAutoRetryKeyIsListedOnPhala(t *testing.T) {
	for _, target := range []string{"staging", "mainnet"} {
		b, err := os.ReadFile("../../../deploy/phala/env/" + target + ".env")
		if err != nil {
			t.Fatal(err)
		}
		if !regexp.MustCompile(`(?m)^CVM_ENV_ZG_GATEWAY_AUTO_RETRY=(true|false)$`).Match(b) {
			t.Errorf("%s.env does not set CVM_ENV_ZG_GATEWAY_AUTO_RETRY to true or false", target)
		}
	}
}

// The gateway as deployed, started by its own main: with nothing set the retry
// is off — a refusal comes back as it was, sent once, with no retry preview —
// and the flag or its environment variable turns it on.
func TestAutoRetryFlagDefault(t *testing.T) {
	phala := composeAutoRetryDefault(t, composePath)
	tapp := composeAutoRetryDefault(t, "../../../deploy/tapp/docker-compose.yml")
	for _, tc := range []struct {
		name      string
		env, args []string
		retried   bool
	}{
		{"nothing set", nil, nil, false},
		{"env false", []string{"ZG_GATEWAY_AUTO_RETRY=false"}, nil, false},
		{"env true", []string{"ZG_GATEWAY_AUTO_RETRY=true"}, nil, true},
		{"flag", nil, []string{"-auto-retry"}, true},
		{"phala compose, nothing set", []string{phala}, nil, false},
		{"tapp compose, nothing set", []string{tapp}, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rr := &retryRouter{first: clearModel, retry: clearToo, answers: map[string]answer{
				clearModel: {status: http.StatusBadRequest, body: refusedTooLong},
			}}
			gw := startGatewayMain(t, rr.server(t).URL, tc.env, tc.args)
			resp, body := postRetry(t, gw, endpoint.Chat.Path, retryBody, nil)
			rr.mu.Lock()
			sends, previews := len(rr.sent), rr.retries
			rr.mu.Unlock()
			if tc.retried {
				if resp.StatusCode != http.StatusOK || sends != 2 || previews != 1 {
					t.Errorf("status %d, %d sends, %d retry previews; want the retry's answer", resp.StatusCode, sends, previews)
				}
				return
			}
			if resp.StatusCode != http.StatusBadRequest || body != refusedTooLong || sends != 1 || previews != 0 {
				t.Errorf("status %d body %s, %d sends, %d retry previews; want the refusal, sent once", resp.StatusCode, body, sends, previews)
			}
		})
	}
}

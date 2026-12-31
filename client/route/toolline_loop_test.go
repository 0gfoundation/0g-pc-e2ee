package route

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/dcap"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/openaiproxy"
	"github.com/0gfoundation/0g-pc-e2ee/client/registry"
	"github.com/0gfoundation/0g-pc-e2ee/client/sig"
	"github.com/0gfoundation/0g-pc-e2ee/client/toolloop"
)

// freeAddr is a local address nothing listens on.
func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// startProgram runs bin until the test ends, and returns once addr answers.
func startProgram(t *testing.T, addr, bin string, env []string, args ...string) *lockedBuffer {
	t.Helper()
	var out lockedBuffer
	cmd := exec.Command(bin, args...)
	cmd.Env, cmd.Stdout, cmd.Stderr = env, &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	stopped := false
	stop := func() {
		if !stopped {
			stopped = true
			_ = cmd.Process.Kill()
			<-exited
		}
	}
	t.Cleanup(stop)
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			return &out
		}
		select {
		case <-exited:
			t.Fatalf("%s exited:\n%s", bin, out.String())
		default:
		}
	}
	stop()
	t.Fatalf("%s did not listen:\n%s", bin, out.String())
	return nil
}

func goBuild(t *testing.T, dir, pkg string, args ...string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "program")
	build := exec.Command("go", append(append([]string{"build", "-o", bin}, args...), pkg)...)
	build.Dir = dir
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build %s: %v\n%s", pkg, err, out)
	}
	return bin
}

// searchLoop has the model of cmd/mockupstream search once, through the gateway's tool
// loop, with one route.Router for the model and the tool, as the gateway has.
func searchLoop(t *testing.T, f *toolRouter, lines *TeeLines, logs io.Writer) (int, map[string]any) {
	t.Helper()
	_, post := loopGateway(t, f, lines, logs)
	w := post(searchRequest)
	var m map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	return w.Code, m
}

// searchRequest is a chat request whose model searches once, then answers with the results
// it was given (cmd/mockupstream, MOCKTOOL).
var searchRequest = func() string {
	in, _ := json.Marshal(map[string]string{"query": testToolSecret})
	say, _ := json.Marshal("MOCKTOOL 1 web_search " + string(in))
	return `{"model":"mock-model","messages":[{"role":"user","content":` + string(say) + `}],"tools":[{"type":"0g:web_search"}]}`
}()

// loopGateway is searchLoop's gateway: its route.Router, and a chat request to it.
func loopGateway(t *testing.T, f *toolRouter, lines *TeeLines, logs io.Writer) (*Router, func(body string) *httptest.ResponseRecorder) {
	t.Helper()
	addr := freeAddr(t)
	startProgram(t, addr, goBuild(t, "../cmd/mockupstream", "."), os.Environ(),
		"-listen", addr, "-ttft", "1ms", "-chunk-interval", "0", "-chunks", "3", "-advertise", "http://"+addr)
	f.next = httputil.NewSingleHostReverseProxy(&url.URL{Scheme: "http", Host: addr})
	router := httptest.NewServer(f)
	t.Cleanup(router.Close)

	log := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	lines.logger = log
	r := New(router.URL, WithToolLines(lines), WithProviderRecords(toolRecords(map[uint8]registry.Verdict{registry.KindProviderToolCompose: prApproved}), log),
		WithProviderOSRecords(&fakeOSRecords{answer: prApproved}, log))
	client := func(ep endpoint.Endpoint) *core.Client {
		return core.NewWithResolver(r, core.WithEndpoint(ep),
			core.WithResponseVerification(NewSignatureFetcher(http.DefaultClient).WithToolLines(lines), sig.Recover))
	}
	mux := http.NewServeMux()
	openaiproxy.Register(mux, endpoint.Chat, client(endpoint.Chat), openaiproxy.WithToolLoop(&openaiproxy.ToolLoop{
		On: map[string]bool{toolloop.NameWebSearch: true}, Tools: map[string]*core.Client{endpoint.WebSearch.Tool: client(endpoint.WebSearch)}, MaxInFlight: 1}))
	return r, func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, endpoint.Chat.Path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer sk-user-key")
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		return w
	}
}

func checkSearchLoop(t *testing.T, f *toolRouter, code int, answer map[string]any, logs string) {
	t.Helper()
	trace, _ := answer["x_0g_trace"].(map[string]any)
	billing, _ := trace["billing"].(map[string]any)
	if code != http.StatusOK || len(f.runs) != 1 || billing["total_cost"] != "3000" || billing["web_search_cost"] != "1000" { // two rounds and a search, 1000 each
		t.Fatalf("%d, %d tool runs, answer %v\n%s", code, len(f.runs), answer, logs)
	}
	for _, private := range []string{testToolSecret, "found-by-the-tool"} {
		if strings.Contains(logs, private) {
			t.Errorf("the log has %q:\n%s", private, logs)
		}
	}
}

// One round of the tool loop, from the user's request to the answer, over a tool line.
func TestToolLoopOverToolLine(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs cmd/mockupstream")
	}
	m := newToolMachine(t, 0x11, true)
	plain, tls := httptest.NewServer(m), httptest.NewTLSServer(m)
	defer plain.Close()
	defer tls.Close()
	f := &toolRouter{t: t, machine: plain.URL, rows: []map[string]any{toolRow(testToolLine, testTeeOrigin)},
		candidates: []map[string]any{toolCandidate(testToolLine, testTeeOrigin)}}
	var logs lockedBuffer
	code, answer := searchLoop(t, f, toolLinesAt(tls), &logs)
	checkSearchLoop(t, f, code, answer, logs.String())
}

// The switch on before there is a tool line to use, as in staging until the Router serves
// tools: the model is told there is no provider and answers, in JSON or a stream, a request
// without tools is served as ever, and readiness knows of nothing.
func TestToolLoopWithoutToolLines(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs cmd/mockupstream")
	}
	answer := func(status int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			io.WriteString(w, body)
		}
	}
	// What the Router's preview says of a service type it does not serve.
	refused := answer(http.StatusBadRequest, `{"error":{"code":"invalid_value","message":"service_type must be one of: chatbot, text-to-image, image-editing, speech-to-text, embedding, decisions"}}`)
	failed := answer(http.StatusBadGateway, `{"error":{"message":"upstream"}}`)
	for name, tc := range map[string]struct {
		catalog, preview http.HandlerFunc
		log              string
	}{
		"the router serves no tools":   {answer(http.StatusOK, `{"object":"list","data":[]}`), refused, "no tool line is usable"},
		"nor their catalog":            {answer(http.StatusNotFound, `{"error":{"code":"not_found"}}`), refused, "tool line catalog unavailable"},
		"both fail":                    {failed, failed, "tool line catalog unavailable"},
		"the tool is on a broker only": {log: "no tool line is usable"},
	} {
		t.Run(name, func(t *testing.T) {
			f := &toolRouter{t: t, rows: []map[string]any{toolRow(testToolBroker, "https://broker.example")},
				candidates: []map[string]any{toolCandidate(testToolBroker, "https://broker.example")}, catalog: tc.catalog, preview: tc.preview}
			var logs lockedBuffer
			r, post := loopGateway(t, f, NewToolLines(dcap.Config{}, nil), &logs)
			r.warmToolLines(t.Context())
			if !strings.Contains(logs.String(), tc.log) {
				t.Errorf("no warning %q in the log:\n%s", tc.log, logs.String())
			}
			if chain, tee := r.ReadinessStates(); chain != (WarmState{}) || tee != nil {
				t.Errorf("readiness: chain %+v, TeeTLS %+v", chain, tee)
			}
			for _, stream := range []string{"", `,"stream":true`} {
				w := post(strings.TrimSuffix(searchRequest, "}") + stream + "}")
				if body := w.Body.String(); w.Code != http.StatusOK || !strings.Contains(body, "Error: no provider of this") || strings.Contains(body, "web_search_cost") {
					t.Errorf("search%s: %d %s\n%s", stream, w.Code, body, logs.String())
				}
			}
			if w := post(`{"model":"mock-model","messages":[{"role":"user","content":"hi"}]}`); w.Code != http.StatusOK {
				t.Errorf("without tools: %d %s", w.Code, w.Body)
			}
			if f.previews == 0 || len(f.runs) != 0 {
				t.Errorf("%d tool previews, %d tool calls sent", f.previews, len(f.runs))
			}
			if strings.Contains(logs.String(), testToolSecret) {
				t.Errorf("the log has the query:\n%s", logs.String())
			}
		})
	}
}

// The same with the real tool-shell, built from the source at ZG_TOOL_SHELL_DIR (a
// checkout of 0g-tool-server), whose constants for the dstack socket and the two addresses
// are replaced in the build alone. The dstack agent and tool-server are stand-ins, and
// nothing verifies the quote's Intel signature, which there is none of.
func TestToolLoopWithRealToolShell(t *testing.T) {
	dir := os.Getenv("ZG_TOOL_SHELL_DIR")
	if dir == "" {
		t.Skip("ZG_TOOL_SHELL_DIR is not set")
	}
	const appID = "00112233445566778899aabbccddeeff00112233"
	origin := "https://" + appID + "-3080.dstack-pha-usw8.phala.network"
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/tools/run" {
			return // healthy
		}
		var call struct {
			Tool  string
			Input struct{ Query string }
		}
		if json.NewDecoder(r.Body).Decode(&call) != nil || call.Tool != "web-search" || call.Input.Query != testToolSecret {
			t.Errorf("tool-server was asked %+v", call)
		}
		io.WriteString(w, `{"tool":"web-search","usage":{"units":1},"output":{"sent_query":"s","redactions":[],"results":[{"title":"t","url":"https://example.com/1","content":"found-by-the-tool"}]}}`)
	}))
	defer backend.Close()

	socket := dstackAgent(t, appID)
	addr := freeAddr(t)
	src := filepath.Join(dir, "cmd", "shell", "main.go")
	main, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	for old, repl := range map[string]string{`":3080"`: addr, `"http://tool-server:8080"`: backend.URL, `"/var/run/dstack.sock"`: socket} {
		if bytes.Count(main, []byte(old)) != 1 {
			t.Fatalf("%s has not exactly one %s", src, old)
		}
		quoted, _ := json.Marshal(repl)
		main = bytes.Replace(main, []byte(old), quoted, 1)
	}
	tmp := t.TempDir()
	changed, overlay := filepath.Join(tmp, "main.go"), filepath.Join(tmp, "overlay.json")
	replace, _ := json.Marshal(map[string]any{"Replace": map[string]string{src: changed}})
	if err := os.WriteFile(changed, main, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(overlay, replace, 0o600); err != nil {
		t.Fatal(err)
	}
	token := strings.Repeat("s", 32)
	shellLog := startProgram(t, addr, goBuild(t, dir, "./cmd/shell", "-overlay", overlay),
		append(os.Environ(), "TOOL_TOKEN_STAGING="+token, "TOOL_TOKEN_MAINNET="+strings.Repeat("m", 32)))
	target := &url.URL{Scheme: "http", Host: addr}
	tls := httptest.NewTLSServer(httputil.NewSingleHostReverseProxy(target))
	defer tls.Close()

	f := &toolRouter{t: t, machine: target.String(), token: token, rows: []map[string]any{toolRow(testToolLine, origin)},
		candidates: []map[string]any{toolCandidate(testToolLine, origin)}}
	var logs lockedBuffer
	code, answer := searchLoop(t, f, toolLinesAt(tls), &logs)
	checkSearchLoop(t, f, code, answer, logs.String()+"\ntool-shell:\n"+shellLog.String())
}

// dstackAgent is the guest agent tool-shell asks for its key and quote, as
// 0g-tool-server's internal/tee/teetest has it. It returns the agent's socket.
func dstackAgent(t *testing.T, appID string) string {
	t.Helper()
	const compose = `{"docker_compose_file":"services: {}","runner":"docker-compose"}`
	const kmsRoot = "3059301306072a8648ce3d020106082a8648ce3d03010703420004e8e325a477b0bf22800dc927a46c68638938d283fe73d1f9028eeac7028193f3470122193875f598b7addc503e534712ab437b4120776bbac32ddf8897f844ee"
	quote := func(reportData string) any {
		hash := sha256.Sum256([]byte(compose))
		id, _ := hex.DecodeString(appID)
		var events []map[string]any
		var reg [48]byte
		for _, e := range []struct {
			name    string
			payload []byte
		}{{"system-preparing", nil}, {"app-id", id}, {"compose-hash", hash[:]}, {"key-provider", []byte(`{"name":"kms","id":"` + kmsRoot + `"}`)}, {"system-ready", nil}} {
			const runtime = 0x08000001
			data := append(binary.LittleEndian.AppendUint32(nil, runtime), ":"+e.name+":"...)
			digest := sha512.Sum384(append(data, e.payload...))
			reg = sha512.Sum384(append(reg[:], digest[:]...))
			events = append(events, map[string]any{"imr": 3, "event_type": runtime, "digest": "", "event": e.name, "event_payload": hex.EncodeToString(e.payload)})
		}
		log, _ := json.Marshal(events)
		raw := make([]byte, 700) // offsets as in protocol/attest/tdxquote.go
		raw[232] = 1
		copy(raw[233:], hash[:])
		copy(raw[520:], reg[:])
		data, _ := hex.DecodeString(reportData)
		copy(raw[568:632], data)
		return map[string]string{"quote": hex.EncodeToString(raw), "event_log": string(log), "report_data": reportData, "vm_config": `{"vcpu":1}`}
	}
	dir, err := os.MkdirTemp("", "dstack") // t.TempDir can be too long for a socket
	if err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]string
		_ = json.NewDecoder(r.Body).Decode(&req)
		switch strings.TrimPrefix(r.URL.Path, "/") {
		case "GetKey":
			json.NewEncoder(w).Encode(map[string]any{"key": strings.Repeat("11", 32), "signature_chain": []string{}})
		case "GetQuote":
			json.NewEncoder(w).Encode(quote(req["report_data"]))
		case "Info":
			tcb, _ := json.Marshal(map[string]string{"app_compose": compose})
			json.NewEncoder(w).Encode(map[string]any{"app_id": appID, "tcb_info": string(tcb)})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Shutdown(context.Background()); os.RemoveAll(dir) })
	return socket
}

// lockedBuffer is a buffer several goroutines may log to.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

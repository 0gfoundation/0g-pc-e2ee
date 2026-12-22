package logpush

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// receiver is a stand-in for ops/gwlog: it records every batch it is sent and
// answers with the next status in statuses (200 once they run out).
type receiver struct {
	mu       sync.Mutex
	statuses []int
	posts    int
	batches  []batch
	auth     []string
	block    chan struct{} // non-nil: hold every request until closed
}

type batch struct {
	Source  map[string]string `json:"source"`
	Entries []json.RawMessage `json:"entries"`
	raw     []byte
}

func (rc *receiver) serve(t *testing.T) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if rc.block != nil {
			select {
			case <-rc.block:
			case <-r.Context().Done():
				return
			}
		}
		raw, _ := io.ReadAll(r.Body)
		rc.mu.Lock()
		defer rc.mu.Unlock()
		rc.posts++
		rc.auth = append(rc.auth, r.Header.Get("Authorization"))
		status := http.StatusOK
		if len(rc.statuses) > 0 {
			status, rc.statuses = rc.statuses[0], rc.statuses[1:]
		}
		if status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		var b batch
		if err := json.Unmarshal(raw, &b); err != nil {
			t.Errorf("batch is not JSON: %v\n%s", err, raw)
		}
		b.raw = raw
		rc.batches = append(rc.batches, b)
		_, _ = io.WriteString(w, `{"accepted":1,"dropped":0}`)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func (rc *receiver) entries() []map[string]json.RawMessage {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	var out []map[string]json.RawMessage
	for _, b := range rc.batches {
		for _, e := range b.Entries {
			var m map[string]json.RawMessage
			_ = json.Unmarshal(e, &m)
			out = append(out, m)
		}
	}
	return out
}

func (rc *receiver) count() (posts, batches int) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return rc.posts, len(rc.batches)
}

func newPusher(t *testing.T, url string, mod func(*Config)) *Pusher {
	t.Helper()
	cfg := Config{
		URL: url + "/v1/logs", Token: "tok-123",
		Source:        func() map[string]string { return map[string]string{"app_id": "a1", "instance_id": "i1", "release": ""} },
		FlushInterval: 20 * time.Millisecond,
		BackoffMin:    5 * time.Millisecond,
		BackoffMax:    10 * time.Millisecond,
	}
	if mod != nil {
		mod(&cfg)
	}
	p, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func closeNow(p *Pusher) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	p.Close(ctx)
}

// A record logged through Handler reaches stdout's handler unchanged and the
// receiver as an entry: time in UTC, level, msg, and the attributes byte for
// byte under attrs — With and WithGroup included, an integer past 2^53 exact,
// and an attribute named "msg" kept apart from the message.
func TestRecordReachesReceiver(t *testing.T) {
	rc := &receiver{}
	p := newPusher(t, rc.serve(t).URL, nil)
	var out bytes.Buffer
	logger := slog.New(p.Handler(slog.NewTextHandler(&out, nil))).With("instance_id", "i1")
	logger.WithGroup("g").Info("request", "status", 200, "big", int64(9007199254740993), "msg", "attr-msg")
	closeNow(p)

	if !strings.Contains(out.String(), "msg=request") {
		t.Errorf("stdout handler did not get the record: %q", out.String())
	}
	es := rc.entries()
	if len(es) != 1 {
		t.Fatalf("receiver got %d entries, want 1", len(es))
	}
	e := es[0]
	if string(e["level"]) != `"INFO"` || string(e["msg"]) != `"request"` {
		t.Errorf("level/msg = %s/%s", e["level"], e["msg"])
	}
	var ts string
	_ = json.Unmarshal(e["time"], &ts)
	if tm, err := time.Parse(time.RFC3339Nano, ts); err != nil || !strings.HasSuffix(ts, "Z") || time.Since(tm) > time.Minute {
		t.Errorf("time = %q, want a recent UTC RFC 3339 time", ts)
	}
	want := `{"instance_id":"i1","g":{"status":200,"big":9007199254740993,"msg":"attr-msg"}}`
	if string(e["attrs"]) != want {
		t.Errorf("attrs = %s\nwant    %s", e["attrs"], want)
	}
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if got := rc.batches[0].Source; got["app_id"] != "a1" || got["instance_id"] != "i1" {
		t.Errorf("source = %v", got)
	}
	if _, ok := rc.batches[0].Source["release"]; ok {
		t.Errorf("an empty label must be left out: %v", rc.batches[0].Source)
	}
	if rc.auth[0] != "Bearer tok-123" {
		t.Errorf("Authorization = %q", rc.auth[0])
	}
}

// What the wrapped handler would not print is not pushed either.
func TestEnabledFollowsNext(t *testing.T) {
	rc := &receiver{}
	p := newPusher(t, rc.serve(t).URL, nil)
	logger := slog.New(p.Handler(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelInfo})))
	logger.Debug("hidden")
	logger.Warn("shown")
	closeNow(p)
	es := rc.entries()
	if len(es) != 1 || string(es[0]["msg"]) != `"shown"` {
		t.Fatalf("entries = %v, want only the WARN", es)
	}
}

// A batch's entries never pass FlushBytes: the pusher sends what it has and
// starts the next.
func TestBatchesStayWithinFlushBytes(t *testing.T) {
	rc := &receiver{}
	const limit = 2000
	p := newPusher(t, rc.serve(t).URL, func(c *Config) { c.FlushBytes = limit; c.FlushInterval = time.Hour })
	logger := slog.New(p.Handler(slog.NewTextHandler(io.Discard, nil)))
	for i := 0; i < 50; i++ {
		logger.Info("request", "pad", strings.Repeat("x", 100), "i", i)
	}
	closeNow(p)
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if len(rc.batches) < 2 {
		t.Fatalf("got %d batches, want several", len(rc.batches))
	}
	total := 0
	for _, b := range rc.batches {
		size := 0
		for _, e := range b.Entries {
			size += len(e)
		}
		if size > limit {
			t.Errorf("a batch carried %d bytes of entries, over %d", size, limit)
		}
		total += len(b.Entries)
	}
	if total != 50 {
		t.Errorf("delivered %d entries, want 50", total)
	}
}

// 503, 429 and 408 are retried; the batch arrives once.
func TestRetryableStatusesAreRetried(t *testing.T) {
	rc := &receiver{statuses: []int{503, 429, 408}}
	p := newPusher(t, rc.serve(t).URL, nil)
	slog.New(p.Handler(slog.NewTextHandler(io.Discard, nil))).Info("once")
	closeNow(p)
	posts, batches := rc.count()
	if posts != 4 || batches != 1 {
		t.Fatalf("posts/batches = %d/%d, want 4/1", posts, batches)
	}
}

// 400, 401 and 413 are not retried: the batch is dropped, and a 401 is reported
// at ERROR on the diagnostic logger.
func TestPermanentStatusesAreNotRetried(t *testing.T) {
	for _, status := range []int{400, 401, 413} {
		rc := &receiver{statuses: []int{status}}
		var diag bytes.Buffer
		p := newPusher(t, rc.serve(t).URL, func(c *Config) {
			c.Diag = slog.New(slog.NewTextHandler(&diag, nil))
		})
		slog.New(p.Handler(slog.NewTextHandler(io.Discard, nil))).Info("once")
		closeNow(p)
		if posts, batches := rc.count(); posts != 1 || batches != 0 {
			t.Errorf("%d: posts/batches = %d/%d, want 1/0", status, posts, batches)
		}
		if !strings.Contains(diag.String(), "level=ERROR") {
			t.Errorf("%d: not reported at ERROR: %q", status, diag.String())
		}
		if strings.Contains(diag.String(), "tok-123") {
			t.Errorf("%d: the diagnostic carries the token: %q", status, diag.String())
		}
	}
}

// A receiver that hangs does not hang the logger: past QueueBytes, records are
// dropped, and logging returns at once.
func TestFullQueueDropsWithoutBlocking(t *testing.T) {
	rc := &receiver{block: make(chan struct{})}
	srv := rc.serve(t)
	p := newPusher(t, srv.URL, func(c *Config) { c.QueueBytes = 1000; c.FlushInterval = time.Millisecond })
	logger := slog.New(p.Handler(slog.NewTextHandler(io.Discard, nil)))
	start := time.Now()
	for i := 0; i < 1000; i++ {
		logger.Info("request", "i", i)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("1000 records took %v with the receiver hung", d)
	}
	p.mu.Lock()
	queued := p.queued
	p.mu.Unlock()
	if queued > 1000 {
		t.Errorf("queue holds %d bytes, over QueueBytes", queued)
	}
	// Close with a deadline: the hung post is abandoned, not waited on forever.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	p.Close(ctx)
	close(rc.block)
}

// An entry over MaxEntryBytes is dropped here, as the receiver would drop it.
func TestOversizedEntryDropped(t *testing.T) {
	rc := &receiver{}
	p := newPusher(t, rc.serve(t).URL, nil)
	logger := slog.New(p.Handler(slog.NewTextHandler(io.Discard, nil)))
	logger.Info("big", "pad", strings.Repeat("x", DefaultMaxEntryBytes))
	logger.Info("small")
	closeNow(p)
	es := rc.entries()
	if len(es) != 1 || string(es[0]["msg"]) != `"small"` {
		t.Fatalf("entries = %v, want only the small one", es)
	}
}

// Close sends what is queued before returning, without waiting for the interval.
func TestCloseFlushes(t *testing.T) {
	rc := &receiver{}
	p := newPusher(t, rc.serve(t).URL, func(c *Config) { c.FlushInterval = time.Hour })
	slog.New(p.Handler(slog.NewTextHandler(io.Discard, nil))).Info("last words")
	closeNow(p)
	if es := rc.entries(); len(es) != 1 {
		t.Fatalf("got %d entries, want the queued one", len(es))
	}
}

func TestNewRefusesBadConfig(t *testing.T) {
	for _, c := range []Config{
		{URL: "https://example.com/v1/logs"},                 // no token
		{URL: "http://example.com/v1/logs", Token: "t"},      // http off loopback
		{URL: "ftp://example.com/v1/logs", Token: "t"},       // scheme
		{URL: "/v1/logs", Token: "t"},                        // not absolute
		{URL: "https://example.com:bad/v1/logs", Token: "t"}, // unparsable
	} {
		if p, err := New(c); err == nil {
			closeNow(p)
			t.Errorf("New(%+v) accepted", c)
		}
	}
	for _, u := range []string{"https://example.com/v1/logs", "http://127.0.0.1:1/v1/logs", "http://localhost:1/v1/logs"} {
		p, err := New(Config{URL: u, Token: "t"})
		if err != nil {
			t.Errorf("New(%q): %v", u, err)
			continue
		}
		closeNow(p)
	}
}

func TestToEntry(t *testing.T) {
	cases := []struct{ in, want string }{
		{`{"time":"2026-12-17T00:00:00Z","level":"INFO","msg":"m","a":1}`,
			`{"time":"2026-12-17T00:00:00Z","level":"INFO","msg":"m","attrs":{"a":1}}`},
		{`{"time":"t","level":"WARN","msg":"m"}`, `{"time":"t","level":"WARN","msg":"m","attrs":{}}`},
		{`{"level":"INFO","msg":"no time","a":"b"}`, `{"level":"INFO","msg":"no time","attrs":{"a":"b"}}`},
		{`{"time":"t","level":"INFO","msg":"m","msg":"dup"}`, `{"time":"t","level":"INFO","msg":"m","attrs":{"msg":"dup"}}`},
	}
	for _, c := range cases {
		got, ok := toEntry([]byte(c.in + "\n"))
		if !ok || string(got) != c.want {
			t.Errorf("toEntry(%s) = %s, %v\nwant %s", c.in, got, ok, c.want)
		}
		if !json.Valid(got) {
			t.Errorf("toEntry(%s) is not JSON", c.in)
		}
	}
	for _, bad := range []string{``, `[]`, `{"msg":"m","level":"INFO"}`, `{"time":"t"}`} {
		if got, ok := toEntry([]byte(bad)); ok {
			t.Errorf("toEntry(%q) = %s, want refusal", bad, got)
		}
	}
}

// syncBuffer is a bytes.Buffer safe to write from the pusher's goroutine while the
// test reads it.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// The receiver's URL is kept as a secret in deployment (its logs are readable
// by everyone with console access, and could become public again), so neither
// New's errors nor the pusher's diagnostics may name it.
func TestReceiverURLIsNeverLogged(t *testing.T) {
	const host = "gwlog-secret.example"
	for _, u := range []string{"http://" + host + "/v1/logs", "ftp://" + host + "/v1/logs", "https://" + host + ":bad/v1/logs"} {
		p, err := New(Config{URL: u, Token: "t"})
		if err == nil {
			closeNow(p)
			t.Fatalf("New(%q) accepted", u)
		}
		if strings.Contains(err.Error(), host) {
			t.Errorf("New(%q) error names the receiver: %v", u, err)
		}
	}

	// A receiver that refuses connections: the transport's error quotes the
	// address it dialled.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	var diag syncBuffer
	p, err := New(Config{
		URL: "http://" + addr + "/v1/logs", Token: "t",
		Diag:          slog.New(slog.NewTextHandler(&diag, nil)),
		FlushInterval: time.Millisecond, // send at once
		BackoffMin:    time.Millisecond, BackoffMax: time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	slog.New(p.Handler(slog.NewTextHandler(io.Discard, nil))).Info("x")
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(diag.String(), "retrying") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	closeNow(p)
	out := diag.String()
	if !strings.Contains(out, "retrying") {
		t.Fatalf("no retry reported; diag:\n%s", out)
	}
	if strings.Contains(out, addr) || strings.Contains(out, "127.0.0.1") {
		t.Errorf("diag names the receiver:\n%s", out)
	}
}

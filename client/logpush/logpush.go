// Package logpush copies the gateway's log records to the operator's log
// receiver (0g-router ops/gwlog), in batches, over HTTPS with a bearer token.
//
// Why it exists: the gateway runs in a Phala CVM, and the platform keeps no log
// outside it — the console shows what the containers print and nothing older than
// the container's own log file. Records are needed for longer than that (an
// incident reported days later), so a copy is pushed out to a store with
// retention. The organization's GCP forbids service-account keys, so the copy goes
// to a small receiver that holds no key either: it authenticates the gateway by a
// bearer token and writes each record to its own stdout, which Cloud Run ships to a
// log bucket.
//
// What is pushed is exactly what the process logs to stdout, no more: the handler
// returned by Pusher.Handler tees each record to the original handler and to the
// push queue. The redaction discipline of the access log (openaiproxy.LogRequests)
// therefore covers the copy too; nothing here adds a field.
//
// Logging must never slow or fail a request. Records are queued without blocking;
// when the queue is full (the receiver unreachable for long enough) new records
// are dropped and counted, never waited on. The pusher's own problems are written
// to a separate logger (Config.Diag) that must not feed back into the queue.
//
// The receiver's contract, which the constants below follow:
//
//	POST <url>   Authorization: Bearer <token>
//	{"source": {"app_id", "app_name", "instance_id", "release"},
//	 "entries": [{"time", "level", "msg", "attrs": {...}}, ...]}
//
// a batch's entries at most 1 MiB, flushed at 1 MiB or after 2 s; network errors,
// 5xx, 408 and 429 retried with backoff; 400, 401 and 413 not retried (the same
// batch would be refused again), 401 reported loudly. An entry over 8 KiB is
// dropped by the receiver, so it is dropped here instead and counted.
package logpush

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"sync"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/metrics"
)

// Defaults, from the receiver's contract (see the package comment).
const (
	DefaultFlushBytes    = 1 << 20
	DefaultFlushInterval = 2 * time.Second
	DefaultMaxEntryBytes = 8 << 10
	// DefaultQueueBytes bounds what is held while the receiver is unreachable:
	// 32 batches. At the gateway's rate of one access-log line per request that is
	// minutes to hours of records, which is the outage worth riding out; past it,
	// records are dropped and counted rather than growing the heap.
	DefaultQueueBytes = 32 << 20
	DefaultBackoffMin = time.Second
	DefaultBackoffMax = time.Minute
	defaultTimeout    = 15 * time.Second
)

// Batch outcomes (metrics.LogPushBatch) and drop reasons
// (metrics.LogPushDropped).
const (
	OutcomeOK           = "ok"
	OutcomeRetry        = "retry"
	OutcomeRejected     = "rejected"
	OutcomeUnauthorized = "unauthorized"

	DropQueueFull    = "queue_full"
	DropTooLarge     = "too_large"
	DropRejected     = "rejected"
	DropUnauthorized = "unauthorized"
	DropShutdown     = "shutdown"
	DropReceiver     = "receiver"
)

// Config configures a Pusher.
type Config struct {
	// URL is the receiver's endpoint, including the path (…/v1/logs). https, or
	// http to a loopback address (tests).
	URL string
	// Token is the bearer token. Never logged.
	Token string
	// Source returns the batch's source labels; called once per batch, so a label
	// learnt later (the release, once the identity lookup settles) is picked up.
	// Empty values are left out. Nil sends no source.
	Source func() map[string]string
	// Diag receives the pusher's own problems. It must not write into this
	// pusher (pass a logger over the handler Handler wraps, not over Handler's
	// result), or a failing push would feed itself. Nil discards them.
	Diag *slog.Logger
	// Client posts the batches. Nil uses a client with a 15 s timeout.
	Client *http.Client

	FlushBytes    int
	FlushInterval time.Duration
	MaxEntryBytes int
	QueueBytes    int
	BackoffMin    time.Duration
	BackoffMax    time.Duration
}

// Pusher queues log records and posts them to the receiver in batches. Start it
// with New, wrap a handler with Handler, and stop it with Close.
type Pusher struct {
	cfg  Config
	diag *slog.Logger

	mu      sync.Mutex
	queue   [][]byte
	queued  int
	closing bool
	wake    chan struct{} // capacity 1: "there is something to look at"

	stop context.CancelFunc // ends the loop's waits and posts: Close's deadline
	ctx  context.Context
	done chan struct{}

	diagMu   sync.Mutex
	diagLast map[string]time.Time
}

// New validates cfg and starts the pusher's loop.
func New(cfg Config) (*Pusher, error) {
	if cfg.Token == "" {
		return nil, errors.New("logpush: empty token")
	}
	if err := checkURL(cfg.URL); err != nil {
		return nil, err
	}
	if cfg.FlushBytes <= 0 {
		cfg.FlushBytes = DefaultFlushBytes
	}
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = DefaultFlushInterval
	}
	if cfg.MaxEntryBytes <= 0 {
		cfg.MaxEntryBytes = DefaultMaxEntryBytes
	}
	if cfg.MaxEntryBytes > cfg.FlushBytes {
		cfg.MaxEntryBytes = cfg.FlushBytes
	}
	if cfg.QueueBytes <= 0 {
		cfg.QueueBytes = DefaultQueueBytes
	}
	if cfg.BackoffMin <= 0 {
		cfg.BackoffMin = DefaultBackoffMin
	}
	if cfg.BackoffMax < cfg.BackoffMin {
		cfg.BackoffMax = max(DefaultBackoffMax, cfg.BackoffMin)
	}
	if cfg.Client == nil {
		cfg.Client = &http.Client{Timeout: defaultTimeout}
	}
	diag := cfg.Diag
	if diag == nil {
		diag = slog.New(slog.DiscardHandler)
	}
	ctx, stop := context.WithCancel(context.Background())
	p := &Pusher{
		cfg: cfg, diag: diag,
		wake: make(chan struct{}, 1),
		ctx:  ctx, stop: stop, done: make(chan struct{}),
		diagLast: map[string]time.Time{},
	}
	go p.loop()
	return p, nil
}

// checkURL accepts an https URL with a host, or http to a loopback address. Its
// errors do not quote the URL: a deployment keeps it secret (it is a GitHub secret
// there), and this error is logged where everyone with console access reads it.
func checkURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return errors.New("logpush: the receiver URL is not an absolute URL")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if ip := net.ParseIP(u.Hostname()); (ip != nil && ip.IsLoopback()) || u.Hostname() == "localhost" {
			return nil
		}
		return errors.New("logpush: the receiver URL is http to a remote host; it must be https, or the token would cross the network in the clear")
	default:
		return errors.New("logpush: the receiver URL's scheme must be https")
	}
}

// Close stops taking records once everything queued so far has been sent, or
// when ctx ends, whichever is first; what is still unsent then is dropped and
// counted. Safe to call once.
func (p *Pusher) Close(ctx context.Context) {
	p.mu.Lock()
	p.closing = true
	p.mu.Unlock()
	p.signal()
	select {
	case <-p.done:
	case <-ctx.Done():
		p.stop()
		<-p.done
	}
	p.stop()
}

// enqueue adds one encoded entry, without blocking.
func (p *Pusher) enqueue(entry []byte) {
	if len(entry) > p.cfg.MaxEntryBytes {
		metrics.LogPushDropped(DropTooLarge, 1)
		return
	}
	p.mu.Lock()
	if p.ctx.Err() != nil {
		// Close has returned (or its deadline passed): nothing will send it.
		p.mu.Unlock()
		metrics.LogPushDropped(DropShutdown, 1)
		return
	}
	if p.queued+len(entry) > p.cfg.QueueBytes {
		p.mu.Unlock()
		metrics.LogPushDropped(DropQueueFull, 1)
		return
	}
	p.queue = append(p.queue, entry)
	p.queued += len(entry)
	p.mu.Unlock()
	p.signal()
}

func (p *Pusher) signal() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// take moves queued entries into batch while they fit in FlushBytes. full
// reports that the next entry did not fit; closing that Close was called; empty
// that the queue is now empty.
func (p *Pusher) take(batch [][]byte, size int) (_ [][]byte, _ int, full, closing, empty bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for n < len(p.queue) && size+len(p.queue[n]) <= p.cfg.FlushBytes {
		size += len(p.queue[n])
		p.queued -= len(p.queue[n])
		batch = append(batch, p.queue[n])
		n++
	}
	full = n < len(p.queue)
	clear(p.queue[:n])
	p.queue = p.queue[n:]
	if len(p.queue) == 0 {
		p.queue = nil
	}
	return batch, size, full, p.closing, len(p.queue) == 0
}

// loop collects batches and sends them, one at a time, until Close.
func (p *Pusher) loop() {
	defer close(p.done)
	var (
		batch   [][]byte
		size    int
		started time.Time
		timer   = time.NewTimer(time.Hour)
	)
	timer.Stop()
	for {
		var full, closing, empty bool
		batch, size, full, closing, empty = p.take(batch, size)
		if len(batch) > 0 && started.IsZero() {
			started = time.Now()
			timer.Reset(p.cfg.FlushInterval)
		}
		due := len(batch) > 0 && (full || closing || time.Since(started) >= p.cfg.FlushInterval)
		if due {
			timer.Stop()
			p.send(batch)
			batch, size, started = nil, 0, time.Time{}
			continue
		}
		if closing && empty {
			return
		}
		select {
		case <-p.wake:
		case <-timer.C:
		case <-p.ctx.Done():
			p.dropRest(batch)
			return
		}
	}
}

// dropRest counts what Close's deadline left unsent: the batch in hand and the
// queue.
func (p *Pusher) dropRest(batch [][]byte) {
	p.mu.Lock()
	n := len(batch) + len(p.queue)
	p.queue, p.queued = nil, 0
	p.mu.Unlock()
	if n > 0 {
		metrics.LogPushDropped(DropShutdown, n)
	}
}

// send posts one batch until it is accepted, refused for good, or Close's
// deadline passes.
func (p *Pusher) send(batch [][]byte) {
	body := p.body(batch)
	backoff := p.cfg.BackoffMin
	for {
		status, dropped, err := p.post(body)
		switch {
		case err == nil && status/100 == 2:
			metrics.LogPushBatch(OutcomeOK)
			if dropped > 0 {
				metrics.LogPushDropped(DropReceiver, dropped)
				p.report("receiver", slog.LevelWarn, "log push: the receiver dropped records (over 8 KiB, or not JSON objects)", "dropped", dropped)
			}
			return
		case err == nil && status == http.StatusUnauthorized:
			metrics.LogPushBatch(OutcomeUnauthorized)
			metrics.LogPushDropped(DropUnauthorized, len(batch))
			p.report("unauthorized", slog.LevelError,
				"log push refused: 401 from the receiver; ZG_LOG_PUSH_TOKEN is wrong or was rotated away. Records are not being kept",
				"dropped", len(batch))
			return
		case err == nil && !retryable(status):
			metrics.LogPushBatch(OutcomeRejected)
			metrics.LogPushDropped(DropRejected, len(batch))
			p.report(fmt.Sprintf("rejected-%d", status), slog.LevelError, "log push refused: the receiver rejected a batch; it is dropped, not retried",
				"status", status, "dropped", len(batch))
			return
		}
		metrics.LogPushBatch(OutcomeRetry)
		if err != nil {
			p.report("retry", slog.LevelWarn, "log push failed; retrying", "err", describe(err), "retry_in", backoff.String())
		} else {
			p.report("retry", slog.LevelWarn, "log push failed; retrying", "status", status, "retry_in", backoff.String())
		}
		// Jitter, so replicas that lost the receiver together do not return in step.
		wait := backoff/2 + rand.N(backoff/2+1)
		select {
		case <-time.After(wait):
		case <-p.ctx.Done():
			metrics.LogPushDropped(DropShutdown, len(batch))
			return
		}
		backoff = min(backoff*2, p.cfg.BackoffMax)
	}
}

// retryable: 408, 429 and 5xx may succeed later; any other non-2xx will not.
func retryable(status int) bool {
	return status == http.StatusRequestTimeout || status == http.StatusTooManyRequests || status >= 500
}

// body assembles {"source": …, "entries": [ … ]}.
func (p *Pusher) body(batch [][]byte) []byte {
	var b bytes.Buffer
	b.WriteString(`{"source":`)
	src := map[string]string{}
	if p.cfg.Source != nil {
		for k, v := range p.cfg.Source() {
			if v != "" {
				src[k] = v
			}
		}
	}
	enc, _ := json.Marshal(src) // a map of strings always encodes
	b.Write(enc)
	b.WriteString(`,"entries":[`)
	for i, e := range batch {
		if i > 0 {
			b.WriteByte(',')
		}
		b.Write(e)
	}
	b.WriteString("]}")
	return b.Bytes()
}

// post sends body once and returns the status and, on a 2xx, how many entries
// the receiver says it dropped.
func (p *Pusher) post(body []byte) (status, dropped int, err error) {
	req, err := http.NewRequestWithContext(p.ctx, http.MethodPost, p.cfg.URL, bytes.NewReader(body))
	if err != nil {
		return 0, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+p.cfg.Token)
	req.Header.Set("User-Agent", "0g-pc-gateway-logpush")
	resp, err := p.cfg.Client.Do(req)
	if err != nil {
		return 0, 0, err
	}
	defer resp.Body.Close()
	var ack struct {
		Dropped int `json:"dropped"`
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	if resp.StatusCode/100 == 2 {
		_ = json.Unmarshal(raw, &ack)
	}
	return resp.StatusCode, max(ack.Dropped, 0), nil
}

// describe names what went wrong with a post without naming where it went: the
// transport's own messages quote the URL, the host it looked up, or the address
// it dialled, and the receiver's address is a deployment secret (see checkURL).
func describe(err error) string {
	var (
		dns      *net.DNSError
		hostname x509.HostnameError
		verify   *tls.CertificateVerificationError
		op       *net.OpError
		nerr     net.Error
	)
	switch {
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.As(err, &dns):
		if dns.IsNotFound {
			return "dns: no such host"
		}
		if dns.IsTimeout {
			return "dns: timeout"
		}
		return "dns: lookup failed"
	case errors.As(err, &hostname):
		return "tls: the certificate names another host"
	case errors.As(err, &verify):
		return "tls: certificate not trusted"
	case errors.As(err, &nerr) && nerr.Timeout():
		return "timeout"
	case errors.As(err, &op):
		// Op is "dial", "read", "write", …; Addr/Source, which Error() prints, are
		// left out. The cause is a syscall error such as "connect: connection
		// refused", which names no address.
		var sys *os.SyscallError
		if errors.As(op.Err, &sys) {
			return op.Op + ": " + sys.Error()
		}
		return op.Op + " failed"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "connection closed by the receiver"
	default:
		return fmt.Sprintf("transport error (%T)", errors.Unwrap(err))
	}
}

// diagEvery bounds how often one kind of problem is written to Diag: a receiver
// that is down would otherwise produce a line per retry, and a wrong token one
// every two seconds, into the very console the operator reads.
const diagEvery = time.Minute

func (p *Pusher) report(kind string, level slog.Level, msg string, args ...any) {
	p.diagMu.Lock()
	last, seen := p.diagLast[kind]
	now := time.Now()
	if seen && now.Sub(last) < diagEvery {
		p.diagMu.Unlock()
		return
	}
	p.diagLast[kind] = now
	p.diagMu.Unlock()
	p.diag.Log(context.Background(), level, msg, args...)
}

// Handler returns a handler that passes every record to next and queues a copy
// for the receiver. Enabled follows next, so the copy holds exactly what next
// prints.
func (p *Pusher) Handler(next slog.Handler) slog.Handler {
	return &teeHandler{next: next, enc: slog.NewJSONHandler(entryWriter{p}, &slog.HandlerOptions{
		Level:       slog.LevelDebug, // next decides; see Enabled
		ReplaceAttr: utcTime,
	})}
}

func utcTime(groups []string, a slog.Attr) slog.Attr {
	if len(groups) == 0 && a.Key == slog.TimeKey && a.Value.Kind() == slog.KindTime {
		return slog.Time(a.Key, a.Value.Time().UTC())
	}
	return a
}

type teeHandler struct {
	next slog.Handler
	enc  slog.Handler // a JSON handler writing to entryWriter
}

func (h *teeHandler) Enabled(ctx context.Context, l slog.Level) bool { return h.next.Enabled(ctx, l) }

func (h *teeHandler) Handle(ctx context.Context, r slog.Record) error {
	err := h.next.Handle(ctx, r)
	_ = h.enc.Handle(ctx, r) // entryWriter never fails; a drop is counted there
	return err
}

func (h *teeHandler) WithAttrs(as []slog.Attr) slog.Handler {
	return &teeHandler{next: h.next.WithAttrs(as), enc: h.enc.WithAttrs(as)}
}

func (h *teeHandler) WithGroup(name string) slog.Handler {
	return &teeHandler{next: h.next.WithGroup(name), enc: h.enc.WithGroup(name)}
}

// entryWriter receives one JSON line per record from the JSON handler — it writes
// each record with a single Write — and queues it as an entry.
type entryWriter struct{ p *Pusher }

func (w entryWriter) Write(line []byte) (int, error) {
	if e, ok := toEntry(line); ok {
		w.p.enqueue(e)
	}
	return len(line), nil
}

// toEntry reshapes a JSON handler line, {"time":…,"level":…,"msg":…,<attrs>},
// into {"time":…,"level":…,"msg":…,"attrs":{<attrs>}}, byte for byte: the
// attributes are carried as written, never decoded, so a number keeps its exact
// digits and an attribute that happens to be named "msg" cannot overwrite the
// message. The built-in keys come first in a JSON handler's line, in that order
// (time is absent only for a zero time), which is what lets the rest be cut out
// whole.
func toEntry(line []byte) ([]byte, bool) {
	line = bytes.TrimRight(line, "\n")
	dec := json.NewDecoder(bytes.NewReader(line))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, false
	}
	next := func() (string, json.RawMessage, bool) {
		if !dec.More() {
			return "", nil, false
		}
		k, err := dec.Token()
		if err != nil {
			return "", nil, false
		}
		key, ok := k.(string)
		var v json.RawMessage
		if !ok || dec.Decode(&v) != nil {
			return "", nil, false
		}
		return key, v, true
	}
	var tm, lvl, msg json.RawMessage
	key, v, ok := next()
	if ok && key == slog.TimeKey {
		tm = v
		key, v, ok = next()
	}
	if !ok || key != slog.LevelKey {
		return nil, false
	}
	lvl = v
	if key, v, ok = next(); !ok || key != slog.MessageKey {
		return nil, false
	}
	msg = v
	rest := bytes.TrimSpace(line[dec.InputOffset():])
	var attrs []byte
	switch {
	case bytes.Equal(rest, []byte("}")):
		attrs = []byte("{}")
	case len(rest) > 1 && rest[0] == ',':
		attrs = append([]byte("{"), rest[1:]...)
	default:
		return nil, false
	}
	var b bytes.Buffer
	b.WriteByte('{')
	if tm != nil {
		b.WriteString(`"time":`)
		b.Write(tm)
		b.WriteByte(',')
	}
	b.WriteString(`"level":`)
	b.Write(lvl)
	b.WriteString(`,"msg":`)
	b.Write(msg)
	b.WriteString(`,"attrs":`)
	b.Write(attrs)
	b.WriteByte('}')
	return b.Bytes(), true
}

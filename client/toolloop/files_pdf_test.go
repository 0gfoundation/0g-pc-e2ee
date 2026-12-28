package toolloop

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// pdf is a file that file-parse would be asked to read: only its first bytes
// decide that, and the tool is faked here.
func pdf(s string) string { return base64.StdEncoding.EncodeToString([]byte("%PDF-1.7\n" + s)) }

// parser answers file-parse calls with the text of the PDF it was given, or with
// the Calls queued in fail, one per call (a zero one: as usual).
type parser struct {
	mu      sync.Mutex
	gate    chan struct{} // when set, each call waits for it
	pending int           // calls that reached gate
	calls   int
	inputs  []map[string]any
	fail    []Call
	output  func(file []byte) string // the output object; default: the file's text
}

func (f *parser) call(ctx context.Context, in map[string]any) (json.RawMessage, Call, error) {
	if f.gate != nil {
		f.mu.Lock()
		f.pending++
		f.mu.Unlock()
		select {
		case <-f.gate:
		case <-ctx.Done():
			return nil, Call{State: ST9, Sent: true}, ctx.Err()
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.inputs = append(f.inputs, in)
	if len(f.fail) > 0 {
		c := f.fail[0]
		f.fail = f.fail[1:]
		if c.State != "" {
			return nil, c, fmt.Errorf("answered %s", c.State)
		}
	}
	ok := Call{Sent: true, Answered: true, State: SF6, Status: 200}
	file := in["file_data"].([]byte)
	if f.output != nil {
		return json.RawMessage(f.output(file)), ok, nil
	}
	text, _ := json.Marshal(strings.TrimPrefix(string(file), "%PDF-1.7\n"))
	return json.RawMessage(`{"text":` + string(text) + `,"pages":1,"truncated":false}`), ok, nil
}

type ctxCaller struct{}

// process runs a request with p reading its files, and returns the request round
// 1 was sent: the one the files were read into.
func process(ctx context.Context, p *Files, req wire.Request, call FileCall) (wire.Request, *Result, error) {
	var sent wire.Request
	caller, ok := ctx.Value(ctxCaller{}).(string)
	if !ok {
		caller = "Bearer key"
	}
	l := &Loop{Files: p, File: call, Caller: caller,
		Tool: func(context.Context, int, string, map[string]any) (json.RawMessage, Call, error) {
			return nil, Call{State: ST2}, errors.New("no tool")
		},
		Model: func(_ context.Context, _ int, _ bool, rq wire.Request) (map[string]any, Call, error) {
			sent = rq
			return map[string]any{"choices": []any{}}, Call{State: SM4, Sent: true, Answered: true}, nil
		}}
	res, err := l.Run(ctx, req)
	return sent, res, err
}

// newTest returns a Files that does not wait, and records its waits.
func newTest(ttl time.Duration, size int64) (*Files, *[]time.Duration) {
	var waits []time.Duration
	p := NewFiles(ttl, size)
	p.sleep = func(ctx context.Context, d time.Duration) error {
		waits = append(waits, d)
		return ctx.Err()
	}
	return p, &waits
}

// A PDF is parsed under a fixed name (its own may be personal), and only once
// every file was checked: a parse is charged.
func TestPDFIsParsed(t *testing.T) {
	f := &parser{}
	p, _ := newTest(time.Hour, 256<<20)
	file := func(name, data string) string {
		return `{"type":"file","file":{"filename":"` + name + `","file_data":"` + data + `"}}`
	}
	got, _, err := process(context.Background(), p, request(t, userParts(file("n.txt", b64("notes")), file("r.pdf", pdf("page one")))), f.call)
	if err != nil {
		t.Fatal(err)
	}
	if f.calls != 1 || f.inputs[0]["filename"] != "file.pdf" || len(f.inputs[0]) != 2 {
		t.Errorf("%d calls, inputs %v", f.calls, f.inputs)
	}
	for _, want := range []string{`[File: n.txt]\nnotes\n[End of file: n.txt]`, `[File: r.pdf]\npage one\n[End of file: r.pdf]`} {
		if !strings.Contains(string(got["messages"]), want) {
			t.Errorf("no %s in %s", want, got["messages"])
		}
	}
	large := func(n int) string {
		return base64.StdEncoding.EncodeToString(append([]byte("%PDF"), make([]byte, n-4)...))
	}
	f = &parser{output: func([]byte) string { return `{"text":"read"}` }}
	if _, _, err := process(context.Background(), p, request(t, userParts(file("a.pdf", large(7<<20)))), f.call); err != nil || f.calls != 1 {
		t.Errorf("a PDF of 7 MiB: %v, %d calls", err, f.calls)
	}
	for _, bad := range []string{file("b.pdf", large(7<<20+1)), file("b.bin", b64("a\x00b")), file("b.txt", "%")} {
		f = &parser{}
		_, _, err := process(context.Background(), p, request(t, userParts(file("a.pdf", pdf("fine")), bad)), f.call)
		var e *FileRefusal
		if !errors.As(err, &e) || !strings.Contains(e.Message, "file 2") || f.calls != 0 {
			t.Errorf("%.80s: %v, %d calls", bad, err, f.calls)
		}
	}
}

func pdfRequest(t *testing.T, names ...string) wire.Request {
	parts := make([]string, len(names))
	for i, n := range names {
		parts[i] = `{"type":"file","file":{"filename":"` + n + `","file_data":"` + pdf("text of "+n) + `"}}`
	}
	return request(t, `{"model":"m","messages":[{"role":"user","content":[`+strings.Join(parts, ",")+`]}]}`)
}

// listed is how many of calls the router answered.
func listed(calls []Call) (n int) {
	for _, c := range calls {
		if c.Listed() {
			n++
		}
	}
	return n
}

// How a PDF that is not parsed ends the request (design v3 §1.4): the state, the
// attempts, and what is recorded: the last attempt only.
func TestParseFailures(t *testing.T) {
	sent := func(s State, status int) Call { return Call{State: s, Sent: true, Answered: true, Status: status} }
	busy, full := sent(SF4, 429), Call{State: SF3}
	backoff := []time.Duration{time.Second, 2 * time.Second}
	for _, c := range []struct {
		name   string
		fail   []Call
		state  State
		calls  int
		waits  []time.Duration
		listed int
		charge Charge
	}{
		{"always busy", []Call{busy, busy, busy}, SF4, 3, backoff, 1, ChargeNone},
		{"the gateway's slots full", []Call{full, full, full}, SF3, 3, backoff, 0, ChargeNone},
		{"busy, then full", []Call{busy, busy, full}, SF3, 3, backoff, 0, ChargeNone},
		{"busy, then failed", []Call{busy, sent(SF9c, 500)}, SF9c, 2, backoff[:1], 1, ChargeMaybe},
		{"refused by the router", []Call{sent(SF9b, 402)}, SF9b, 1, nil, 1, ChargeNone},
		{"unusable", []Call{sent(SF7, 200)}, SF7, 1, nil, 1, ChargeCharged},
		{"no provider", []Call{{State: SF9a}}, SF9a, 1, nil, 0, ChargeNone},
		{"no answer in time", []Call{{State: SF8, Sent: true}}, SF8, 1, nil, 0, ChargeMaybe},
		{"not sent in time", []Call{{State: SF8a}}, SF8a, 1, nil, 0, ChargeNone},
		{"dropped", []Call{{State: SF10, Sent: true}}, SF10, 1, nil, 0, ChargeMaybe},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &parser{fail: c.fail}
			p, waits := newTest(time.Hour, 256<<20)
			sent, res, err := process(context.Background(), p, pdfRequest(t, "b.pdf"), f.call)
			var e *FileFailure
			if !errors.As(err, &e) || e.State != c.state || e.Call == nil || e.Call.State != c.state || sent != nil {
				t.Fatalf("error = %#v, want %s and no model round", err, c.state)
			}
			if strings.Contains(err.Error(), "b.pdf") {
				t.Errorf("the error names the file: %v", err)
			}
			if f.calls != c.calls || !slices.Equal(*waits, c.waits) {
				t.Errorf("calls = %d, waits %v; want %d, %v", f.calls, *waits, c.calls, c.waits)
			}
			if len(res.Calls) != 1 || listed(res.Calls) != c.listed || ChargeOf(res.Calls) != c.charge || res.Rounds != 0 {
				t.Errorf("record %+v, listed %d, charge %d", res.Calls, listed(res.Calls), ChargeOf(res.Calls))
			}
		})
	}

	for _, code := range []string{CodeFileParseFailed, CodeUnsupportedFileType} {
		t.Run(code, func(t *testing.T) {
			f := &parser{fail: []Call{{State: SF5, Sent: true, Answered: true, Status: 400, Code: code}}}
			p, _ := newTest(time.Hour, 256<<20)
			_, _, err := process(context.Background(), p, pdfRequest(t, "b.pdf"), f.call)
			var e *FileFailure
			if !errors.As(err, &e) || e.State != SF5 || e.Code != code || e.File != `file 1 ("b.pdf")` {
				t.Errorf("error = %#v", err)
			}
		})
	}
	t.Run("busy, then parsed", func(t *testing.T) {
		f := &parser{fail: []Call{busy, full}}
		p, waits := newTest(time.Hour, 256<<20)
		got, res, err := process(context.Background(), p, pdfRequest(t, "b.pdf"), f.call)
		if err != nil || f.calls != 3 || len(*waits) != 2 || !strings.Contains(string(got["messages"]), "text of b.pdf") {
			t.Fatalf("%v, %d calls, waits %v", err, f.calls, *waits)
		}
		if kinds(res.Calls) != "file-parse/0/SF6 model/1/SM4" {
			t.Errorf("record %s", kinds(res.Calls))
		}
	})
	t.Run("caller left while waiting", func(t *testing.T) {
		f := &parser{fail: []Call{busy}}
		p, _ := newTest(time.Hour, 256<<20)
		ctx, cancel := context.WithCancel(context.Background())
		p.sleep = func(ctx context.Context, _ time.Duration) error { cancel(); return ctx.Err() }
		_, res, err := process(ctx, p, pdfRequest(t, "b.pdf"), f.call)
		var e *ToolFailure
		if !errors.As(err, &e) || e.State != ST9 || !errors.Is(err, context.Canceled) || f.calls != 1 || listed(res.Calls) != 1 ||
			ChargeOf(res.Calls) != ChargeNone {
			t.Errorf("%v after %d calls, record %+v", err, f.calls, res.Calls)
		}
	})
	for _, out := range []string{`"text"`, `{}`, `{"text":null}`, `{"text":7}`} {
		t.Run("output "+out, func(t *testing.T) {
			f := &parser{output: func([]byte) string { return out }}
			p, _ := newTest(time.Hour, 256<<20)
			_, res, err := process(context.Background(), p, pdfRequest(t, "b.pdf"), f.call)
			var e *FileFailure
			if !errors.As(err, &e) || e.State != SF7 || ChargeOf(res.Calls) != ChargeCharged {
				t.Errorf("error = %#v, record %+v", err, res.Calls)
			}
		})
	}
	t.Run("stops at the first failure", func(t *testing.T) {
		f := &parser{fail: []Call{{}, {State: SF5, Sent: true, Answered: true, Status: 400, Code: CodeFileParseFailed}}}
		p, _ := newTest(time.Hour, 256<<20)
		_, res, err := process(context.Background(), p, pdfRequest(t, "a.pdf", "b.pdf", "c.pdf"), f.call)
		var e *FileFailure
		if !errors.As(err, &e) || !strings.Contains(e.File, "b.pdf") || f.calls != 2 || kinds(res.Calls) != "file-parse/0/SF6 file-parse/0/SF5" {
			t.Errorf("%v, calls = %d, %s", err, f.calls, kinds(res.Calls))
		}
	})
	t.Run("one PDF at a time, its own deadline each", func(t *testing.T) {
		p, _ := newTest(0, 0)
		var contexts, ended int
		l := &Loop{Files: p, Tool: (&fakeTools{}).call,
			FileContext: func(ctx context.Context) (context.Context, context.CancelFunc) {
				contexts++
				return ctx, func() { ended++ }
			},
			File: func(ctx context.Context, in map[string]any) (json.RawMessage, Call, error) {
				if contexts != ended+1 {
					t.Errorf("%d contexts, %d ended", contexts, ended)
				}
				return (&parser{}).call(ctx, in)
			},
			Model: (&fakeModel{answers: []string{chatAnswer}}).round}
		if _, err := l.Run(context.Background(), pdfRequest(t, "a.pdf", "b.pdf")); err != nil || contexts != 2 || ended != 2 {
			t.Errorf("%v, %d contexts, %d ended", err, contexts, ended)
		}
	})
}

// A `truncated` that is no boolean does not cost the caller the text it paid for.
func TestOddTruncated(t *testing.T) {
	p, _ := newTest(0, 0)
	f := &parser{output: func([]byte) string { return `{"text":"kept","truncated":"true"}` }}
	got, _, err := process(context.Background(), p, pdfRequest(t, "a.pdf"), f.call)
	if err != nil || !strings.Contains(fmt.Sprint(messages(t, got)), "kept") || strings.Contains(fmt.Sprint(messages(t, got)), "truncated") {
		t.Errorf("%v, %v", err, got)
	}
}

func TestTextLimits(t *testing.T) {
	long := strings.Repeat("é", maxTextBytes) // two bytes each
	f := &parser{output: func(file []byte) string {
		if bytes.Contains(file, []byte("long")) {
			b, _ := json.Marshal(long)
			return `{"text":` + string(b) + `,"pages":1,"truncated":false}`
		}
		return `{"text":"first pages","pages":250,"truncated":true}`
	}}
	p, _ := newTest(0, 0)
	req := request(t, `{"model":"m","messages":[{"role":"user","content":[
		{"type":"file","file":{"filename":"long.pdf","file_data":"`+pdf("long")+`"}},
		{"type":"file","file":{"filename":"big.pdf","file_data":"`+pdf("big")+`"}}]}]}`)
	got, _, err := process(context.Background(), p, req, f.call)
	if err != nil {
		t.Fatal(err)
	}
	content := messages(t, got)[0]["content"].([]any)
	first := content[0].(map[string]any)["text"].(string)
	body := strings.TrimSuffix(strings.TrimPrefix(first, "[File: long.pdf]\n"), "\n[End of file: long.pdf]")
	kept, note, _ := strings.Cut(body, "\n[... truncated")
	if len(kept) != maxTextBytes || note == "" {
		t.Errorf("kept %d bytes, note %q", len(kept), note)
	}
	if second := content[1].(map[string]any)["text"].(string); !strings.Contains(second, "first pages\n[... truncated") {
		t.Errorf("a file that file-parse cut is not marked: %q", second)
	}
}

func TestCache(t *testing.T) {
	t.Run("a PDF seen again is not parsed again", func(t *testing.T) {
		f := &parser{}
		p, _ := newTest(time.Hour, 256<<20)
		first, _, err := process(context.Background(), p, pdfRequest(t, "a.pdf"), f.call)
		if err != nil {
			t.Fatal(err)
		}
		// The same bytes under another name: the key is the content.
		second, _, err := process(context.Background(), p, request(t, strings.Replace(
			`{"model":"m","messages":[{"role":"user","content":[{"type":"file","file":{"filename":"a.pdf","file_data":"`+pdf("text of a.pdf")+`"}}]}]}`,
			`"a.pdf"`, `"other.pdf"`, 1)), f.call)
		if err != nil || f.calls != 1 {
			t.Fatalf("%v, %d calls", err, f.calls)
		}
		if !strings.Contains(string(first["messages"]), "text of a.pdf") || !strings.Contains(string(second["messages"]), `[File: other.pdf]\ntext of a.pdf`) {
			t.Errorf("first %s\nsecond %s", first["messages"], second["messages"])
		}
	})
	t.Run("each caller has its own", func(t *testing.T) {
		f := &parser{}
		p, _ := newTest(time.Hour, 256<<20)
		alice := context.WithValue(context.Background(), ctxCaller{}, "Bearer key-a")
		bob := context.WithValue(context.Background(), ctxCaller{}, "Bearer key-b")
		for i, c := range []struct {
			ctx   context.Context
			calls int
		}{{alice, 1}, {bob, 2}, {alice, 2}, {bob, 2}, {context.Background(), 3}, {context.Background(), 3}} {
			if _, _, err := process(c.ctx, p, pdfRequest(t, "a.pdf"), f.call); err != nil || f.calls != c.calls {
				t.Fatalf("request %d: %v, %d calls, want %d", i, err, f.calls, c.calls)
			}
		}
	})
	t.Run("off", func(t *testing.T) {
		for _, cfg := range []struct {
			ttl  time.Duration
			size int64
		}{{}, {ttl: time.Hour}, {size: 1 << 20}} {
			f := &parser{}
			p, _ := newTest(cfg.ttl, cfg.size)
			for range 2 {
				if _, _, err := process(context.Background(), p, pdfRequest(t, "a.pdf"), f.call); err != nil {
					t.Fatal(err)
				}
			}
			if f.calls != 2 {
				t.Errorf("%+v: %d calls, want 2", cfg, f.calls)
			}
		}
	})
	t.Run("failures are not kept", func(t *testing.T) {
		f := &parser{fail: []Call{Call{State: SF5, Sent: true, Answered: true, Status: 400, Code: CodeFileParseFailed}}}
		p, _ := newTest(time.Hour, 256<<20)
		_, _, _ = process(context.Background(), p, pdfRequest(t, "a.pdf"), f.call)
		if _, _, err := process(context.Background(), p, pdfRequest(t, "a.pdf"), f.call); err != nil || f.calls != 2 {
			t.Errorf("%v, %d calls", err, f.calls)
		}
	})
}

func TestFileCache(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	key := func(s string) [sha256.Size]byte { return sha256.Sum256([]byte(s)) }
	t.Run("expires", func(t *testing.T) {
		c := newFileCache(time.Hour, 1<<20, func() time.Time { return now })
		c.put(key("a"), "A")
		now = now.Add(time.Hour - time.Second)
		if text, ok := c.get(key("a")); !ok || text != "A" {
			t.Error("gone before its time")
		}
		now = now.Add(time.Second)
		if _, ok := c.get(key("a")); ok {
			t.Error("kept past its time")
		}
		if c.size != 0 || len(c.entries) != 0 || c.order.Len() != 0 {
			t.Errorf("size %d, %d entries", c.size, len(c.entries))
		}
	})
	t.Run("expired entries are dropped without being asked for", func(t *testing.T) {
		// On the real clock: nothing asks the cache for anything.
		c := newFileCache(200*time.Millisecond, 1<<20, time.Now)
		c.put(key("old"), "O")
		time.Sleep(100 * time.Millisecond)
		c.put(key("new"), "N")
		size := func() (int64, bool) {
			c.mu.Lock()
			defer c.mu.Unlock()
			return c.size, c.expiry != nil
		}
		if n, _ := size(); n == 0 {
			t.Error("dropped before its time")
		}
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			n, armed := size()
			if n == 0 && !armed {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("expired entries stayed: size %d, timer %v", n, armed)
			}
		}
		// And again after the cache was empty.
		c.put(key("again"), "A")
		if _, armed := size(); !armed {
			t.Error("no timer for an entry put later")
		}
	})
	t.Run("least recently used goes first", func(t *testing.T) {
		c := newFileCache(time.Hour, 3*(10+entryOverhead), func() time.Time { return now })
		for _, k := range []string{"a", "b", "c"} {
			c.put(key(k), strings.Repeat(k, 10))
		}
		c.get(key("a"))
		c.put(key("d"), strings.Repeat("d", 10))
		if _, ok := c.entries[key("b")]; ok {
			t.Error("b, the least recently used, was kept")
		}
		for _, k := range []string{"a", "c", "d"} {
			if _, ok := c.get(key(k)); !ok {
				t.Errorf("%s was dropped", k)
			}
		}
		if c.size != 3*(10+entryOverhead) {
			t.Errorf("size %d", c.size)
		}
	})
	t.Run("too large to keep", func(t *testing.T) {
		c := newFileCache(time.Hour, 200, func() time.Time { return now })
		c.put(key("b"), "B")
		c.put(key("a"), strings.Repeat("a", 200))
		if _, ok := c.entries[key("a")]; ok || c.size != 1+entryOverhead {
			t.Errorf("size %d: kept an entry over the limit, or dropped others for it", c.size)
		}
		if _, ok := c.get(key("b")); !ok {
			t.Error("an entry was dropped for one that could never fit")
		}
	})
	t.Run("stored again", func(t *testing.T) {
		c := newFileCache(time.Hour, 1<<20, func() time.Time { return now })
		c.put(key("a"), "A")
		c.put(key("a"), "AA")
		if text, _ := c.get(key("a")); text != "AA" || c.size != 2+entryOverhead || c.order.Len() != 1 {
			t.Errorf("text %q, size %d, %d in order", text, c.size, c.order.Len())
		}
	})
}

// samePDF is a request carrying the same PDF under the given name.
func samePDF(t *testing.T, name string) wire.Request {
	return request(t, `{"model":"m","messages":[{"role":"user","content":[{"type":"file","file":{"filename":"`+name+`","file_data":"`+pdf("text of a.pdf")+`"}}]}]}`)
}

// concurrent starts a request carrying the same PDF under each name, and
// returns once one is calling file-parse (held at f.gate) and the others are
// waiting for it. Each request's error comes on the channel of its name; a
// request that succeeds without the text gets an error too.
func concurrent(t *testing.T, p *Files, f *parser, names ...string) map[string]chan error {
	t.Helper()
	waiting := make(chan struct{}, 4*len(names))
	p.waiting = func() { waiting <- struct{}{} }
	errs := map[string]chan error{}
	for _, name := range names {
		errs[name] = make(chan error, 1)
		go func() {
			got, _, err := process(context.Background(), p, samePDF(t, name), f.call)
			if err == nil && !strings.Contains(string(got["messages"]), "text of a.pdf") {
				err = fmt.Errorf("messages %s", got["messages"])
			}
			errs[name] <- err
		}()
	}
	for range len(names) - 1 {
		select {
		case <-waiting:
		case <-time.After(5 * time.Second):
			t.Fatal("the requests did not get to wait for one another")
		}
	}
	return errs
}

func TestParsedOnce(t *testing.T) {
	t.Run("another caller's parse is not waited for", func(t *testing.T) {
		f := &parser{gate: make(chan struct{})}
		p, _ := newTest(time.Hour, 256<<20)
		waited := make(chan struct{}, 2)
		p.waiting = func() { waited <- struct{}{} }
		errs := make(chan error, 2)
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel) // on a failure, the calls held at the gate end
		for _, cred := range []string{"Bearer key-a", "Bearer key-b"} {
			go func() {
				_, _, err := process(context.WithValue(ctx, ctxCaller{}, cred), p, samePDF(t, "a.pdf"), f.call)
				errs <- err
			}()
		}
		deadline := time.After(5 * time.Second)
		for {
			f.mu.Lock()
			n := f.pending
			f.mu.Unlock()
			if n == 2 {
				break
			}
			select {
			case <-waited:
				t.Fatal("one caller waited for the other's parse")
			case <-deadline:
				t.Fatalf("%d calls at file-parse, want 2", n)
			case <-time.After(time.Millisecond):
			}
		}
		close(f.gate)
		for range 2 {
			if err := <-errs; err != nil {
				t.Error(err)
			}
		}
		if f.calls != 2 {
			t.Errorf("%d calls, want 2", f.calls)
		}
	})
	t.Run("a PDF being parsed is waited for, not parsed again", func(t *testing.T) {
		f := &parser{gate: make(chan struct{})}
		p, _ := newTest(time.Hour, 256<<20)
		errs := concurrent(t, p, f, "a.pdf", "b.pdf", "c.pdf", "d.pdf")
		close(f.gate)
		for _, c := range errs {
			if err := <-c; err != nil {
				t.Error(err)
			}
		}
		if f.calls != 1 {
			t.Errorf("%d calls, want 1", f.calls)
		}
	})
	t.Run("twice in one request", func(t *testing.T) {
		f := &parser{}
		p, _ := newTest(time.Hour, 256<<20)
		if _, _, err := process(context.Background(), p, pdfRequest(t, "a.pdf", "a.pdf"), f.call); err != nil || f.calls != 1 {
			t.Errorf("%v, %d calls", err, f.calls)
		}
	})
	for _, code := range []string{"file_parse_failed", "unsupported_file_type"} {
		t.Run("a file file-parse refused is refused to the waiters too: "+code, func(t *testing.T) {
			f := &parser{gate: make(chan struct{}), fail: []Call{Call{State: SF5, Sent: true, Answered: true, Status: 400, Code: code}}}
			p, _ := newTest(time.Hour, 256<<20)
			errs := concurrent(t, p, f, "one.pdf", "two.pdf", "three.pdf")
			close(f.gate)
			for name, c := range errs {
				var e *FileFailure
				if err := <-c; !errors.As(err, &e) || e.State != SF5 || e.Code != code || !strings.Contains(e.File, `"`+name+`"`) {
					t.Errorf("%s: error = %#v; want it refused under its own name", name, err)
				}
			}
			if f.calls != 1 {
				t.Errorf("%d calls, want 1", f.calls)
			}
		})
	}
	t.Run("a passing failure with a file's code is not shared", func(t *testing.T) {
		f := &parser{gate: make(chan struct{}), fail: []Call{Call{State: SF9b, Sent: true, Answered: true, Status: 502}}}
		p, _ := newTest(time.Hour, 256<<20)
		errs := concurrent(t, p, f, "a.pdf", "b.pdf")
		close(f.gate)
		failed := 0
		for _, c := range errs {
			if <-c != nil {
				failed++
			}
		}
		if failed != 1 || f.calls != 2 {
			t.Errorf("%d failed, %d calls; want 1 and 2", failed, f.calls)
		}
	})
	for _, busy := range []Call{{State: SF4, Sent: true, Answered: true, Status: 429}, {State: SF3}} {
		t.Run("a parser that stays busy is the waiters' too, not one more wait each: "+string(busy.State), func(t *testing.T) {
			f := &parser{gate: make(chan struct{}), fail: []Call{busy, busy, busy}}
			p, _ := newTest(time.Hour, 256<<20)
			errs := concurrent(t, p, f, "a.pdf", "b.pdf", "c.pdf")
			close(f.gate)
			waited := 0
			var parse []error
			for name, c := range errs {
				var e *FileFailure
				if err := <-c; !errors.As(err, &e) || e.State != busy.State || e.Err == nil || !strings.Contains(e.File, name) {
					t.Errorf("%s: %v", name, err)
				} else if parse = append(parse, e.Err); e.Call == nil {
					waited++
				}
			}
			if f.calls != 3 || waited != 2 {
				t.Errorf("%d calls, %d waited; want 3 and 2", f.calls, waited)
			}
			// The parse's own error, whose Retry-After holds for all.
			if len(parse) != 3 || parse[0] != parse[1] || parse[1] != parse[2] {
				t.Errorf("errors %v", parse)
			}
		})
	}
	t.Run("the end of the request that parses is its own: the waiter tries itself", func(t *testing.T) {
		f := &parser{gate: make(chan struct{})}
		p, _ := newTest(time.Hour, 256<<20)
		waiting := make(chan struct{}, 4)
		p.waiting = func() { waiting <- struct{}{} }
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		first, second := make(chan error, 1), make(chan error, 1)
		inCall := make(chan struct{})
		go func() {
			_, _, err := process(ctx, p, samePDF(t, "a.pdf"), func(ctx context.Context, _ map[string]any) (json.RawMessage, Call, error) {
				close(inCall)
				<-ctx.Done()
				return nil, Call{State: ST9, Sent: true}, ctx.Err()
			})
			first <- err
		}()
		<-inCall
		go func() {
			_, _, err := process(context.Background(), p, samePDF(t, "b.pdf"), f.call)
			second <- err
		}()
		select {
		case <-waiting:
		case <-time.After(5 * time.Second):
			t.Fatal("the second request did not wait")
		}
		close(f.gate)
		cancel()
		if err := <-first; !errors.Is(err, context.Canceled) {
			t.Errorf("the one that left: %v", err)
		}
		select {
		case err := <-second:
			if err != nil || f.calls != 1 {
				t.Errorf("the waiter: %v after %d calls; want its own parse", err, f.calls)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the waiter never ended")
		}
	})
	// An answer that was charged and cannot be used (SF7) too: each may pay.
	for _, own := range []Call{{State: SF9c, Sent: true, Answered: true, Status: 500}, {State: SF7, Sent: true, Answered: true, Status: 200}, {State: SF10, Sent: true}} {
		t.Run("a fault is not passed on, the waiter tries itself: "+string(own.State), func(t *testing.T) {
			f := &parser{gate: make(chan struct{}), fail: []Call{own}}
			p, _ := newTest(time.Hour, 256<<20)
			errs := concurrent(t, p, f, "a.pdf", "b.pdf")
			close(f.gate)
			failed := 0
			for _, c := range errs {
				if <-c != nil {
					failed++
				}
			}
			if failed != 1 || f.calls != 2 {
				t.Errorf("%d failed, %d calls; want 1 and 2", failed, f.calls)
			}
		})
	}
	for _, late := range []Call{{State: SF8, Sent: true}, {State: SF8a}} {
		t.Run("a parse not answered in time is the waiters' too: "+string(late.State), func(t *testing.T) {
			f := &parser{gate: make(chan struct{}), fail: []Call{late, late, late}}
			p, _ := newTest(time.Hour, 256<<20)
			errs := concurrent(t, p, f, "a.pdf", "b.pdf", "c.pdf")
			close(f.gate)
			for name, c := range errs {
				var e *FileFailure
				if err := <-c; !errors.As(err, &e) || e.State != late.State || !strings.Contains(e.File, name) {
					t.Errorf("%s: %v", name, err)
				}
			}
			if f.calls != 1 {
				t.Errorf("%d calls", f.calls)
			}
		})
	}
	t.Run("a panic in the call ends the parse", func(t *testing.T) {
		p, _ := newTest(time.Hour, 256<<20)
		_, res, err := process(context.Background(), p, pdfRequest(t, "a.pdf"), func(context.Context, map[string]any) (json.RawMessage, Call, error) {
			panic("a bug in the call")
		})
		var in *Internal
		if !errors.As(err, &in) || in.Stack == nil || kinds(res.Calls) != "file-parse/0/SF10" {
			t.Errorf("%#v, %s", err, kinds(res.Calls))
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		f := &parser{}
		if _, _, err := process(ctx, p, pdfRequest(t, "a.pdf"), f.call); err != nil || f.calls != 1 {
			t.Errorf("after a panic: %v, %d calls", err, f.calls)
		}
	})
	t.Run("a panic while others wait: they try themselves", func(t *testing.T) {
		gate, inCall := make(chan struct{}), make(chan struct{})
		var mu sync.Mutex
		calls := 0
		call := func(ctx context.Context, input map[string]any) (json.RawMessage, Call, error) {
			mu.Lock()
			calls++
			first := calls == 1
			mu.Unlock()
			if first {
				close(inCall)
				<-gate
				panic("a bug in the call")
			}
			return (&parser{}).call(ctx, input)
		}
		p, _ := newTest(time.Hour, 256<<20)
		waiting := make(chan struct{}, 4)
		p.waiting = func() { waiting <- struct{}{} }
		go func() {
			defer func() { _ = recover() }()
			_, _, _ = process(context.Background(), p, samePDF(t, "a.pdf"), call)
		}()
		<-inCall // the first request holds the parse; only then the second
		errc := make(chan error, 1)
		go func() {
			_, _, err := process(context.Background(), p, samePDF(t, "b.pdf"), call)
			errc <- err
		}()
		select {
		case <-waiting:
		case <-time.After(5 * time.Second):
			t.Fatal("the second request did not wait")
		}
		close(gate)
		select {
		case err := <-errc:
			mu.Lock()
			n := calls
			mu.Unlock()
			if err != nil || n != 2 {
				t.Errorf("waiter: %v after %d calls; want its own parse", err, n)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the waiter never ended")
		}
	})
	t.Run("a waiter gets the text the cache could not keep", func(t *testing.T) {
		f := &parser{gate: make(chan struct{})}
		p, _ := newTest(time.Hour, 64)
		errs := concurrent(t, p, f, "a.pdf", "b.pdf", "c.pdf")
		close(f.gate)
		for _, c := range errs {
			if err := <-c; err != nil {
				t.Error(err)
			}
		}
		if f.calls != 1 {
			t.Errorf("%d calls, want 1", f.calls)
		}
	})
	t.Run("a waiting caller may leave", func(t *testing.T) {
		f := &parser{gate: make(chan struct{})}
		defer close(f.gate)
		p, _ := newTest(time.Hour, 256<<20)
		waiting := make(chan struct{}, 1)
		p.waiting = func() { waiting <- struct{}{} }
		// The first holds the parse before the second, whose context ends, asks.
		started := make(chan struct{})
		go process(context.Background(), p, pdfRequest(t, "a.pdf"), func(ctx context.Context, in map[string]any) (json.RawMessage, Call, error) { //nolint:errcheck
			close(started)
			return f.call(ctx, in)
		})
		<-started
		ctx, cancel := context.WithCancel(context.Background())
		errc := make(chan error, 1)
		go func() {
			_, _, err := process(ctx, p, pdfRequest(t, "a.pdf"), f.call)
			errc <- err
		}()
		select {
		case <-waiting:
		case <-time.After(5 * time.Second):
			t.Fatal("the second request did not wait for the first")
		}
		cancel()
		select {
		case err := <-errc:
			if s := (*Stopped)(nil); !errors.As(err, &s) || !errors.Is(err, context.Canceled) {
				t.Errorf("error = %v; want the caller's own", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("a caller whose context ended is still waiting")
		}
	})
	t.Run("a hit gives the same text as the parse", func(t *testing.T) {
		f := &parser{output: func([]byte) string { return `{"text":"x\u0001y","pages":250,"truncated":true}` }}
		p, _ := newTest(time.Hour, 256<<20)
		first, _, _ := process(context.Background(), p, pdfRequest(t, "a.pdf"), f.call)
		second, _, err := process(context.Background(), p, pdfRequest(t, "a.pdf"), f.call)
		if err != nil || f.calls != 1 || string(first["messages"]) != string(second["messages"]) || !strings.Contains(string(second["messages"]), `xy\n[... truncated`) {
			t.Errorf("%v, %d calls\n%s\n%s", err, f.calls, first["messages"], second["messages"])
		}
	})
}

// TestStoredBeforeWaking checks that the text is in the cache by the time the
// flight ends: a request that comes in then would otherwise parse, and pay
// for, the file again.
func TestStoredBeforeWaking(t *testing.T) {
	c := newFileCache(time.Hour, 1<<20, time.Now)
	key := sha256.Sum256([]byte("a"))
	_, _, _, done := c.claim(key)
	_, _, wait, _ := c.claim(key)
	hold := make(chan struct{})
	c.storing = func() { <-hold }
	go done("A", nil)
	select {
	case <-wait.done:
		if _, ok, _, _ := c.claim(key); !ok {
			t.Error("a waiter woke before the text was stored")
		}
	case <-time.After(100 * time.Millisecond):
	}
	close(hold)
	<-wait.done
}

func TestClaim(t *testing.T) {
	c := newFileCache(time.Hour, 1<<20, time.Now)
	key := sha256.Sum256([]byte("a"))
	_, _, _, done := c.claim(key)
	_, _, wait, done2 := c.claim(key)
	if done == nil || wait == nil || done2 != nil {
		t.Fatal("the second claim did not get the first's flight")
	}
	done("A", nil)
	<-wait.done
	// A waiter that wakes finds the text already there.
	if text, ok, _, _ := c.claim(key); !ok || text != "A" || wait.err != nil {
		t.Errorf("after the flight: %q, %t, %v", text, ok, wait.err)
	}
	if len(c.pending) != 0 {
		t.Error("the flight is still pending")
	}
}

// L2: every parse is counted once, as what came of it; an answer that cannot
// be used, as refused too.
func TestParsesAreCounted(t *testing.T) {
	answered := func(s State, status int) Call { return Call{State: s, Sent: true, Answered: true, Status: status} }
	busy, full := answered(SF4, 429), Call{State: SF3}
	for _, tc := range []struct {
		name    string
		f       *parser
		outcome string
		refused string
	}{
		{"parsed", &parser{}, OutcomeSuccess, ""},
		{"busy, then parsed", &parser{fail: []Call{busy}}, OutcomeSuccess, ""},
		{"busy", &parser{fail: []Call{busy, busy, busy}}, OutcomeBusy, ""},
		{"slots full", &parser{fail: []Call{full, full, full}}, OutcomeBusy, ""},
		{"refused", &parser{fail: []Call{answered(SF5, 400)}}, OutcomeToolError, ""},
		{"no provider", &parser{fail: []Call{{State: SF9a}}}, OutcomeToolError, ""},
		{"router's refusal", &parser{fail: []Call{answered(SF9b, 402)}}, OutcomeToolError, ""},
		{"router's fault", &parser{fail: []Call{answered(SF9c, 500)}}, OutcomeToolError, ""},
		{"dropped", &parser{fail: []Call{{State: SF10, Sent: true}}}, OutcomeFailed, ""},
		{"not a parse", &parser{output: func([]byte) string { return `{}` }}, OutcomeFailed, RefusalInvalidOutput},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, _ := newTest(time.Hour, 1<<20)
			var seen []string
			refusals := ""
			l := &Loop{Files: p, File: tc.f.call,
				Observe: func(kind, outcome string, round int) {
					if kind == ToolFileParse {
						seen = append(seen, fmt.Sprintf("%s/%d", outcome, round))
					}
				},
				Refused: func(tool, reason string) { refusals += tool + "/" + reason },
				Tool: func(context.Context, int, string, map[string]any) (json.RawMessage, Call, error) {
					return nil, Call{State: ST2}, errors.New("no tool")
				},
				Model: fakeAnswer,
			}
			_, _ = l.Run(context.Background(), pdfRequest(t, "a.pdf"))
			want := ""
			if tc.refused != "" {
				want = ToolFileParse + "/" + tc.refused
			}
			if len(seen) != 1 || seen[0] != tc.outcome+"/0" || refusals != want {
				t.Errorf("counted %q, refused %q; want %s, %q", seen, refusals, tc.outcome, want)
			}
		})
	}
}

// So is one whose request ends while it waits to try a busy parser again.
func TestParseCutShortIsCounted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p, _ := newTest(time.Hour, 1<<20)
	p.sleep = func(context.Context, time.Duration) error { cancel(); return ctx.Err() }
	var seen []string
	l := &Loop{Files: p, File: (&parser{fail: []Call{{State: SF4, Sent: true, Answered: true, Status: 429}}}).call, Model: fakeAnswer,
		Observe: func(kind, outcome string, round int) {
			seen = append(seen, fmt.Sprintf("%s/%s/%d", kind, outcome, round))
		},
		Tool: func(context.Context, int, string, map[string]any) (json.RawMessage, Call, error) {
			return nil, Call{State: ST2}, errors.New("no tool")
		}}
	if _, err := l.Run(ctx, pdfRequest(t, "a.pdf")); err == nil || len(seen) != 1 || seen[0] != ToolFileParse+"/"+OutcomeBusy+"/0" {
		t.Errorf("%v, counted %q", err, seen)
	}
}

// Either setting at 0 turns the cache off; an entry as large as it is kept.
func TestCacheBounds(t *testing.T) {
	if NewFiles(0, 1).cache != nil || NewFiles(time.Hour, 0).cache != nil || NewFiles(time.Hour, 1).cache == nil {
		t.Error("the cache is on with a setting at 0, or off with both set")
	}
	c := newFileCache(time.Hour, 1+entryOverhead, time.Now)
	c.put([32]byte{1}, "A")
	if _, ok := c.get([32]byte{1}); !ok {
		t.Error("an entry as large as the cache was not kept")
	}
	// The timer drops what is past its time, and only that.
	now := time.Now()
	c = newFileCache(time.Hour, 1<<20, func() time.Time { return now })
	c.put([32]byte{1}, "old")
	now = now.Add(40 * time.Minute)
	c.put([32]byte{2}, "new")
	now = now.Add(20 * time.Minute)
	c.sweep()
	if _, ok := c.get([32]byte{2}); !ok || len(c.entries) != 1 || c.expiry == nil {
		t.Errorf("after the first's time: %d entries, the second kept %v, a timer %v", len(c.entries), ok, c.expiry != nil)
	}
}

func fakeAnswer(context.Context, int, bool, wire.Request) (map[string]any, Call, error) {
	return map[string]any{"choices": []any{}}, Call{State: SM4, Sent: true, Answered: true}, nil
}

// S11: with no credential to keep a text for, nothing is kept or shared; and the
// zero Files waits on its own.
func TestFilesWithoutACaller(t *testing.T) {
	f := &parser{}
	p, _ := newTest(time.Hour, 256<<20)
	ctx := context.WithValue(context.Background(), ctxCaller{}, "")
	for range 2 {
		if _, _, err := process(ctx, p, pdfRequest(t, "a.pdf"), f.call); err != nil {
			t.Fatal(err)
		}
	}
	if f.calls != 2 {
		t.Errorf("%d parses, want 2", f.calls)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := (&Files{}).pause(ctx, time.Hour); err == nil {
		t.Error("the zero Files does not wait")
	}
}

package openaiproxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/toolloop"
)

// deadlineRecorder counts the write deadlines set before each write.
type deadlineRecorder struct {
	*httptest.ResponseRecorder
	set, writes int
	fail        int // the write that fails (0: none)
}

func (d *deadlineRecorder) SetWriteDeadline(time.Time) error { d.set++; return nil }
func (d *deadlineRecorder) Write(b []byte) (int, error) {
	d.writes++
	if d.set != d.writes || len(b) > writeChunk {
		return 0, errors.New("a write without a deadline of its own, or too large")
	}
	if d.writes == d.fail {
		return 0, errors.New("gone")
	}
	return d.ResponseRecorder.Write(b)
}

// P2a: each part of an answer has its own write deadline, so the size of an
// answer does not decide whether a caller that keeps reading gets it whole; a
// write that fails ends it there.
func TestWriteInChunks(t *testing.T) {
	for size, writes := range map[int]int{0: 1, 1: 1, writeChunk: 1, writeChunk + 1: 2, 3 * writeChunk: 3} {
		b := bytes.Repeat([]byte("0123456789"), size/10+1)[:size]
		w := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
		if err := writeInChunks(w, b); err != nil || w.writes != writes || !bytes.Equal(w.Body.Bytes(), b) {
			t.Errorf("%d bytes: %v, %d writes, want %d", size, err, w.writes, writes)
		}
	}
	w := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder(), fail: 2}
	if err := writeInChunks(w, make([]byte, 5*writeChunk)); err == nil || w.writes != 2 {
		t.Errorf("err %v after %d writes, want the second's", err, w.writes)
	}
	s := newLoopWriter(&deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}, httptest.NewRecorder(), nil)
	if err := s.writeLocked(string(make([]byte, 2*writeChunk+1))); err != nil {
		t.Errorf("a stream's large write: %v", err)
	}
}

// L4: every failed tool call is logged, but not a usable one (ST5) nor one a
// sibling's failure cancelled (S14), nor a model round; a page that could not be read is, though its call is ST5.
func TestNoteToolFailuresLogsOnlyFailures(t *testing.T) {
	l := &requestLog{}
	ctx := context.WithValue(context.Background(), requestLogKey{}, l)
	noteToolFailures(ctx, []toolloop.Call{
		{Kind: toolloop.KindModel, Round: 1, State: toolloop.SM6},
		{Kind: toolloop.ToolWebSearch, Round: 1, State: toolloop.ST5, Status: 200},
		{Kind: toolloop.ToolWebSearch, Round: 1, State: toolloop.STSibling},
		{Kind: toolloop.ToolFileParse, State: toolloop.SF6, Status: 200},
		{Kind: toolloop.ToolWebSearch, Round: 2, State: toolloop.ST4, Status: 500},
		{Kind: toolloop.ToolWebFetch, Round: 2, State: toolloop.ST5, Status: 200},
		{Kind: toolloop.ToolWebFetch, Round: 3, State: toolloop.ST5, Status: 200, PageUnread: true},
	})
	if len(l.toolFailures) != 2 || l.toolFailures[0]["state"] != "ST4" || l.toolFailures[0]["round"] != 2 || l.toolFailures[0]["page_unread"] != nil ||
		l.toolFailures[1]["round"] != 3 || l.toolFailures[1]["page_unread"] != true {
		t.Errorf("logged %v, want the ST4 call and the page not read", l.toolFailures)
	}
}

// P1a: a caller is its API key, however the header spells it, and is kept only
// while it has a request in progress.
func TestCallerSlots(t *testing.T) {
	key := func(header, value string) string {
		r := httptest.NewRequest("POST", "/", nil)
		if header != "" {
			r.Header.Set(header, value)
		}
		return callerKey(r)
	}
	want := key("Authorization", "Bearer sk-a")
	for _, v := range []string{"bearer sk-a", "BEARER sk-a", "Bearer  sk-a", "Bearer sk-a "} {
		if got := key("Authorization", v); got != want {
			t.Errorf("%q is another caller than Bearer sk-a", v)
		}
	}
	if key("x-api-key", "sk-a") != want {
		t.Error("x-api-key sk-a is another caller than Bearer sk-a")
	}
	if key("Authorization", "Bearer sk-b") == want || key("Authorization", "Basic x") == key("", "") {
		t.Error("two callers taken as one")
	}

	s := &callerSlots{max: 2, held: map[[sha256.Size]byte]int{}}
	r1, ok1 := s.take("a")
	r2, ok2 := s.take("a")
	_, ok3 := s.take("a")
	rb, okb := s.take("b")
	if !ok1 || !ok2 || ok3 || !okb {
		t.Fatalf("take: %v %v %v, another caller %v; want two of one caller, and the other's", ok1, ok2, ok3, okb)
	}
	r1()
	if r3, ok := s.take("a"); !ok {
		t.Error("a slot given back is not free")
	} else {
		r3()
	}
	r2()
	rb()
	if len(s.held) != 0 {
		t.Errorf("%d callers kept with nothing in progress", len(s.held))
	}
}

// K6: a refusal names the tools that are not on, the same way each time.
func TestToolsOffAreSorted(t *testing.T) {
	l := &loopConfig{on: map[string]bool{"b": true}}
	for range 20 {
		if got := strings.Join(l.off(map[string]bool{"d": true, "b": true, "c": true, "a": true}), " "); got != "a c d" {
			t.Fatalf("off %q", got)
		}
	}
}

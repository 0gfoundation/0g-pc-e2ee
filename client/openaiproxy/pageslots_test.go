package openaiproxy

import (
	"context"
	"errors"
	"testing"
	"time"
)

// A page past a cap waits its turn: first come, first served, but one whose
// caller is at its own cap holds up no other caller's.
func TestPageSlots(t *testing.T) {
	s := newPageSlots(3, 2)
	take := func(caller string) chan func() {
		c := make(chan func(), 1)
		s.mu.Lock()
		n := len(s.waiting) + s.inUse
		s.mu.Unlock()
		go func() {
			if release, err := s.take(context.Background(), caller); err == nil {
				c <- release
			}
		}()
		for { // until it holds or waits
			s.mu.Lock()
			now := len(s.waiting) + s.inUse
			s.mu.Unlock()
			if now > n {
				return c
			}
			time.Sleep(time.Millisecond)
		}
	}
	held := func(c chan func()) bool {
		select {
		case r := <-c:
			c <- r
			return true
		case <-time.After(50 * time.Millisecond):
			return false
		}
	}
	a1, a2, a3, b1, c1, b2 := take("a"), take("a"), take("a"), take("b"), take("c"), take("b")
	if !held(a1) || !held(a2) || held(a3) || !held(b1) || held(c1) || held(b2) {
		t.Fatal("the first three were not a, a and b")
	}
	(<-b1)()
	if !held(c1) || held(a3) || held(b2) {
		t.Fatal("b's slot did not go to c")
	}
	(<-a1)()
	if !held(b2) || held(a3) {
		t.Fatal("a's slot did not go to b, which had none")
	}
	(<-a2)()
	if !held(a3) {
		t.Fatal("a still waits")
	}
	for _, c := range []chan func(){a3, c1, b2} {
		(<-c)()
	}
	if s.inUse != 0 || len(s.held) != 0 || len(s.waiting) != 0 {
		t.Errorf("left: %d in use, %d callers, %d waiting", s.inUse, len(s.held), len(s.waiting))
	}

	// One that gives up leaves the line, with why.
	s = newPageSlots(1, 1)
	release, _ := s.take(context.Background(), "a")
	why := errors.New("why")
	ctx, cancel := context.WithTimeoutCause(context.Background(), 20*time.Millisecond, why)
	defer cancel()
	if _, err := s.take(ctx, "b"); !errors.Is(err, why) || len(s.waiting) != 0 {
		t.Errorf("%v, %d waiting", err, len(s.waiting))
	}
	release()

	// 0: no cap but each caller's.
	s = newPageSlots(0, ocrPerCaller)
	for range ocrPerCaller {
		for _, caller := range []string{"a", "b", "c", "d", "e", "f"} {
			if _, err := s.take(context.Background(), caller); err != nil {
				t.Fatal(err)
			}
		}
	}
	ctx, cancel = context.WithTimeoutCause(context.Background(), 20*time.Millisecond, why)
	defer cancel()
	if _, err := s.take(ctx, "a"); !errors.Is(err, why) {
		t.Errorf("past a caller's cap: %v", err)
	}
}

// A slot given to a page as it gives up is given back.
func TestPageSlotsGivenUpAsTheyCome(t *testing.T) {
	s := newPageSlots(1, 1)
	for range 5000 {
		release, err := s.take(context.Background(), "a")
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			if r, err := s.take(ctx, "b"); err == nil {
				r()
			}
		}()
		go cancel()
		release()
		<-done
		if s.inUse != 0 || len(s.waiting) != 0 {
			t.Fatalf("%d in use, %d waiting", s.inUse, len(s.waiting))
		}
	}
}

// Callers with many pages waiting share the slots with one that comes later.
func TestPageSlotsShared(t *testing.T) {
	s := newPageSlots(6, 10)
	order := make(chan string, 100)
	next := make(chan struct{})
	enter := func(caller string, pages int) {
		for range pages {
			s.mu.Lock()
			n := len(s.waiting) + s.inUse
			s.mu.Unlock()
			go func() {
				release, err := s.take(context.Background(), caller)
				if err != nil {
					return
				}
				order <- caller
				<-next
				release()
			}()
			for { // until it holds or waits
				s.mu.Lock()
				now := len(s.waiting) + s.inUse
				s.mu.Unlock()
				if now > n {
					break
				}
				time.Sleep(time.Millisecond)
			}
		}
	}
	enter("a", 20)
	enter("b", 20)
	enter("c", 2)
	for range 6 {
		<-order // a's
	}
	for i := range 3 {
		next <- struct{}{}
		if got, want := <-order, []string{"b", "c", "b"}[i]; got != want && !(i == 2 && got == "c") {
			t.Errorf("slot %d went to %s, want %s", i+1, got, want)
		}
	}
	close(next)
	for range 42 - 9 {
		<-order
	}
}

// A turn that comes with the end of the time is not taken, and goes back.
func TestPageSlotsTooLate(t *testing.T) {
	s := newPageSlots(1, 1)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for range 50 {
		if _, err := s.take(ctx, "a"); err == nil || s.inUse != 0 || len(s.waiting) != 0 {
			t.Fatalf("%v, %d in use, %d waiting", err, s.inUse, len(s.waiting))
		}
	}
}

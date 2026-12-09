package route

// judge.go is the background judge both provider checks that need the network share:
// the runtime release check (runtimerelease.go), which asks a build's provenance of
// Sigstore, and the provider record check (providerrecord.go), which asks the registry.
// Both are asked about values a provider chooses — the digest its runtime record names,
// the compose its quote binds — so both answer off the request path, from verdicts held
// here, and bound the work a provider can cause.

import (
	"context"
	"sync"
	"time"
)

// judge holds a verdict per key and fetches missing or due ones in the background, at
// most cap(slots) at a time and at most max held. Safe for concurrent use.
type judge[K comparable, V any] struct {
	// ask fetches one verdict. It runs on its own goroutine, holding a slot.
	ask func(K) V
	// recheck is how long v is reported before it is asked for again; never, when ok is
	// false.
	recheck func(v V) (d time.Duration, ok bool)
	// keep says which verdicts survive at the bound: the others go first.
	keep func(v V) bool
	max  int
	// failed, when set, says a verdict is a failure to answer rather than an answer. A
	// failure does not replace an answer held for less than grace: the answer stays, and
	// is asked for again at the next opportunity. Past grace, the failure is reported.
	failed func(v V) bool
	grace  time.Duration

	now   func() time.Time
	slots chan struct{}

	mu sync.Mutex
	m  map[K]*judged[V]
}

type judged[V any] struct {
	verdict V
	have    bool          // verdict holds an answer
	at      time.Time     // when it was answered
	running bool          // a check is in flight
	done    chan struct{} // closed when the check in flight completes
}

func newJudge[K comparable, V any](ask func(K) V, recheck func(V) (time.Duration, bool), keep func(V) bool,
	checks, max int) *judge[K, V] {
	return &judge[K, V]{ask: ask, recheck: recheck, keep: keep, max: max, now: time.Now,
		slots: make(chan struct{}, checks), m: map[K]*judged[V]{}}
}

// held returns the verdict held for k, if any. With start, a key that has none, or whose
// verdict is due to be asked for again, is sent for one in the background; what is
// returned is still what is held now. A read (start false) never starts a check.
func (j *judge[K, V]) held(k K, start bool) (V, bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	e := j.m[k]
	due := e == nil || !e.have
	if !due {
		if d, ok := j.recheck(e.verdict); ok && j.now().Sub(e.at) >= d {
			due = true
		}
	}
	if start && due && (e == nil || !e.running) {
		if e == nil {
			if !j.makeRoomLocked() {
				var zero V
				return zero, false
			}
			e = &judged[V]{}
			j.m[k] = e
		}
		select {
		case j.slots <- struct{}{}:
			e.running, e.done = true, make(chan struct{})
			go j.check(k, e)
		default:
		}
	}
	if e == nil || !e.have {
		var zero V
		return zero, false
	}
	return e.verdict, true
}

func (j *judge[K, V]) check(k K, e *judged[V]) {
	defer func() { <-j.slots }()
	v := j.ask(k)
	j.mu.Lock()
	defer j.mu.Unlock()
	now := j.now()
	if j.failed != nil && j.failed(v) && e.have && !j.failed(e.verdict) && now.Sub(e.at) < j.grace {
		e.running = false // keep the answer and its age: it is due again at once
	} else {
		e.verdict, e.have, e.at, e.running = v, true, now, false
	}
	close(e.done)
}

// wait returns once a verdict is held for k — starting a check if none is in flight,
// waiting for a slot if all are taken — or when ctx ends. It is what enforcement waits
// on (enforce.go): observing never waits, but refusing a provider for a check that merely
// has not finished yet would refuse every one the first time it is seen.
func (j *judge[K, V]) wait(ctx context.Context, k K) {
	for {
		j.held(k, true)
		j.mu.Lock()
		e := j.m[k]
		var done chan struct{}
		switch {
		case e != nil && e.have:
			j.mu.Unlock()
			return
		case e != nil && e.running:
			done = e.done
		}
		j.mu.Unlock()
		if done == nil {
			// No slot, or no room: ask again shortly.
			t := time.NewTimer(judgeWaitRetry)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-done:
		}
	}
}

// judgeWaitRetry is how often wait asks again for a check it could not start.
const judgeWaitRetry = 50 * time.Millisecond

// makeRoomLocked frees room for a new key at the bound, dropping verdicts keep does not
// hold on to and that are not being checked. It reports whether there is room.
func (j *judge[K, V]) makeRoomLocked() bool {
	if len(j.m) < j.max {
		return true
	}
	for k, e := range j.m {
		if !e.running && (!e.have || !j.keep(e.verdict)) {
			delete(j.m, k)
		}
	}
	return len(j.m) < j.max
}

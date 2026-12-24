package core

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/protocol/crypto"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/proof"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// heldSigFetcher holds a signature fetch until its context ends. started, if
// set, is sent a value as a fetch starts when it has room for one: the send
// never blocks, so a fetch is never held up by a test not reading it.
type heldSigFetcher struct{ started chan<- struct{} }

func (f heldSigFetcher) FetchSignature(ctx context.Context, _ Provider, _ string) (proof.ChatSignature, error) {
	if f.started != nil {
		select {
		case f.started <- struct{}{}:
		default:
		}
	}
	<-ctx.Done()
	return proof.ChatSignature{}, ctx.Err()
}

// Error.Unfinished (design v3 T2), streamed: a stream whose every frame came
// but whose §8 signature fetch the caller's deadline cut is no complete
// answer, ended by [DONE] or by EOF; it is Unusable too, as before, and is
// never tried on another provider.
func TestStreamVerifyCutIsUnfinished(t *testing.T) {
	// The caller's context ends once the signature fetch has started, not at
	// a fixed time: a fixed deadline could cut the frames still being read on
	// a loaded machine, which is no verify cut (Error.Unfinished).
	started := make(chan struct{}, 1)
	verify := WithResponseVerification(heldSigFetcher{started: started}, func(string, []byte) (string, error) { return "", nil })
	for _, tc := range []struct {
		name   string
		answer answerFunc
	}{
		{"[DONE]", streamFrames("a", 3, -1)},
		{"EOF", func(w http.ResponseWriter, eph crypto.PublicKey) { streamFrames("a", 3, -1)(noDone{w}, eph) }},
	} {
		answer := tc.answer
		tc.answer = func(w http.ResponseWriter, eph crypto.PublicKey) {
			w.Header().Set(headerResKey, "k") // where the signature is fetched from
			answer(w, eph)
		}
		var first, second atomic.Int32
		c := NewWithResolver(fixedResolver{listCandidates{
			answering(t, "0xa", &first, tc.answer),
			answering(t, "0xb", &second, streamFrames("b", 1, -1)),
		}}, verify)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		cut := make(chan struct{})
		go func() {
			defer close(cut)
			select {
			case <-started:
				cancel()
			case <-ctx.Done():
			}
		}()
		err := c.CompleteStream(ctx, chatReq(), func(wire.Response) error { return nil })
		cancel()
		<-cut
		var e *Error
		if !errors.As(err, &e) || !e.Unfinished || !e.Unusable || second.Load() != 0 {
			t.Errorf("%s: %v, %d to the second, want an Unfinished, Unusable answer of the first", tc.name, err, second.Load())
		}
	}
}

// A stream the caller's context cuts while its frames are still being read is
// Unfinished too, and not Unusable, before its first frame or after it: a 200
// came, whose header (the router's request id) is kept.
func TestStreamFramesCutIsUnfinished(t *testing.T) {
	for _, frames := range []int{0, 1} {
		got200 := make(chan struct{})
		release := make(chan struct{})
		defer close(release)
		var hits atomic.Int32
		c := NewWithResolver(fixedResolver{listCandidates{answering(t, "0xa", &hits, func(w http.ResponseWriter, eph crypto.PublicKey) {
			if frames > 0 {
				streamFrames("a", frames, -1)(noDone{w}, eph)
			} else {
				w.Header().Set("Content-Type", "text/event-stream")
				w.Header().Set("X-Request-Id", "a")
				w.WriteHeader(http.StatusOK)
			}
			w.(http.Flusher).Flush()
			close(got200)
			<-release
		})}})
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			<-got200
			time.Sleep(100 * time.Millisecond) // the 200 reaches the client
			cancel()
		}()
		meta := &ResponseMeta{}
		err := c.CompleteStream(WithResponseMeta(ctx, meta), chatReq(), func(wire.Response) error { return nil })
		var e *Error
		if !errors.As(err, &e) || !e.Unfinished || e.Unusable {
			t.Errorf("%d frames: %#v, want Unfinished alone", frames, err)
		}
		if meta.AnswerHeader.Get("X-Request-Id") != "a" {
			t.Errorf("%d frames: answer header %v", frames, meta.AnswerHeader)
		}
	}
}

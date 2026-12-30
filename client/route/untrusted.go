package route

// untrusted.go is the line between parsing what a provider wrote and this process
// staying up.
//
// Since the sealing path judges what a provider runs now (runtimerelease.go), the
// gateway and the sidecar parse the event log in its quote reply, which the provider
// controls. It is parsed inside the quote singleflight, which re-panics on its caller's
// goroutine, so a panic in the parser would take down a process that serves every other
// provider too — and, with the quote never cached, again on the next miss. This guard is
// the boundary that does not depend on the parser guarding itself: whatever it does with
// the input, a panic here becomes a check that did not run on that one provider, logged
// with its stack so it can be fixed.
//
// What the provider's CVM booted is judged by its compose hash alone (providerrecord.go),
// so its manifest is never parsed to decide anything.

import (
	"errors"
	"fmt"
	"runtime/debug"

	"github.com/0gfoundation/0g-pc-e2ee/client/evidence"
)

// errReaderFailed marks a provider's input this process failed to read: never a finding
// against the provider, always unavailable.
var errReaderFailed = errors.New("this process failed while reading it")

// readRuntimeState is the parser, as a variable only so a test can make it fail the way
// no input is known to.
var readRuntimeState = evidence.ReadRuntimeState

// readRuntime is evidence.ReadRuntimeState behind the boundary.
func (r *Router) readRuntime(reply []byte, rtmr3 [evidence.RTMRLen]byte, quoteURL string) (st evidence.RuntimeState,
	err error) {
	defer r.recoverReader("event log", quoteURL, &err)
	return readRuntimeState(reply, rtmr3)
}

// The supply line app-id reader replays the same provider-controlled event log.
// Keep the panic boundary inside the shared quote verification goroutine.
var loggedAppID = evidence.LoggedAppID

func (r *Router) readAppID(reply []byte, rtmr3 [evidence.RTMRLen]byte, endpoint string) (id string, err error) {
	defer r.recoverReader("supply line app-id", endpoint, &err)
	return loggedAppID(reply, rtmr3)
}

// recoverReader turns a panic in a reader into errReaderFailed, logging it with its stack.
// Deferred directly, so recover sees the reader's panic.
func (r *Router) recoverReader(what, quoteURL string, err *error) {
	p := recover()
	if p == nil {
		return
	}
	*err = fmt.Errorf("the provider's %s was not read: %w (%v)", what, errReaderFailed, p)
	r.logger.Error("a reader of provider input panicked; the check did not run for this provider (a bug to fix, not a "+
		"finding)", "what", what, "quote_url", quoteURL, "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
}

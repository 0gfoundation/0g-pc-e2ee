package toolloop

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime/debug"
	"slices"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// ModelRound sends one model round, sealed (and pinned after the first), and
// returns its answer decoded (UseNumber), with the round's Call. The caller of
// this package decides the Call's State from what core reported (design v3
// S1). The Call's State alone says whether the round gave an answer the loop
// can use (SM4): a non-nil err carries the cause when there is one, but a
// round may end in another state with err nil (a stream that ended without
// its usage chunk is SM7 so), and Run takes any State but SM4 as the round
// failed, err or not.
//
// final marks the round told to answer (design v3 F0): its answer ends the
// loop whatever it holds.
type ModelRound func(ctx context.Context, round int, final bool, req wire.Request) (resp map[string]any, c Call, err error)

// ToolCall runs one call of tool through the router with input, and returns
// the tool's `output` with the call's Call: State ST5 with a usable output,
// or another state of design v3 §1.3 with output nil. The output's shape is
// checked here, not by the ToolCall (ST7).
type ToolCall func(ctx context.Context, round int, tool string, input map[string]any) (output json.RawMessage, c Call, err error)

// Loop is the tool loop of one request. Model and Tool are required.
type Loop struct {
	// Format is the request's API shape; any value but FormatAnthropic,
	// the zero one included, is served as chat.
	Format Format
	// StreamRounds: every model round is sent streamed (a streaming chat
	// caller, design v3 4.1); else every round is buffered (F8, F10).
	StreamRounds bool
	Model        ModelRound
	Tool         ToolCall
	// Progress, when set, is told of each tool call as it starts, by function
	// name ("web_search"): what a streaming caller sees as a comment. Never the
	// query or the link.
	Progress func(function string)
	// Observe, when set, counts one tool call by tool name, outcome and round:
	// fixed labels only (design v3 L2).
	Observe func(tool, outcome string, round int)
	// Refused, when set, counts one tool 2xx this package refuses for its
	// output, by tool and reason (design v3 L2): invalid_output, for an output
	// not shaped as the tool's (ST7) or past its bounds (F13). A 2xx the Tool
	// itself refuses (wrong_tool, unusable, and an output not an object) is
	// the Tool's to count.
	Refused func(tool, reason string)
	// CallContext, when set, gives a tool call its own context under ctx
	// (design v3 T1: its deadline), and how to cancel it. Unset, a call runs
	// under its round's context.
	CallContext func(ctx context.Context) (context.Context, context.CancelFunc)
	// Files, when set, reads the files in the request's `messages` into text
	// before round 1 (design v3 S10); unset, they are sent on as they are. A
	// request with a file under a top-level `input` must not come here
	// (HasFiles). It needs File, one file-parse call. FileContext is CallContext
	// for one such call, and Caller the credential whose texts Files may reuse
	// (S11): with none, nothing is kept or shared.
	Files       *Files
	File        FileCall
	FileContext func(ctx context.Context) (context.Context, context.CancelFunc)
	Caller      string
	// OCR, when set, has the scanned pages of PDFs read, one call a page, and
	// OCRContext is CallContext for all of a request's together. Unset, a PDF
	// with nothing but scans is refused by file-parse.
	OCR        OCRCall
	OCRContext func(ctx context.Context) (context.Context, context.CancelFunc)
	// clock is what the datetime tool tells the time by: time.Now when nil.
	clock func() time.Time
}

// Outcomes of a tool call, for metrics (design v3 L2): a fixed set, the same
// strings as the metrics package's.
const (
	OutcomeSuccess   = "success"
	OutcomeToolError = "tool_error"
	OutcomeBusy      = "busy"
	OutcomeFailed    = "failed"
	// OutcomeLinkRefused is a web_fetch call the gateway did not send for its
	// link: one it may not fetch, or the caller's domain filters refuse.
	OutcomeLinkRefused = "link_refused"
	// OutcomePageUnread is a web_fetch call answered with a fetch_error: the
	// tool works, but not this page, or no page at all.
	OutcomePageUnread = "page_unread"
)

// Reasons a tool's 2xx was refused (design v3 L2).
const (
	RefusalWrongTool     = "wrong_tool"
	RefusalInvalidOutput = "invalid_output"
	RefusalUnusable      = "unusable"
)

// Result is a loop run's record: what it answered, and every call it made.
type Result struct {
	// Response is the last round's answer, the loop's calls removed (design
	// v3 4.1.2 step 1, F9, F10). Nil when the loop failed.
	Response map[string]any
	// Calls are every call sent or tried, in the order they were sent (design
	// v3 S9): Summary makes x_0g_trace of them.
	Calls []Call
	// Annotations are the citations of this request's web_search results
	// (design v3 F13): nil when there were none.
	Annotations []any
	// Rounds is how many model rounds were begun.
	Rounds int
}

// RoundFailure is a model round that did not answer usably: the request ends
// with it (design v3 §1.2, §2.2).
type RoundFailure struct {
	Round int
	State State
	Err   error
}

func (e *RoundFailure) Error() string {
	return fmt.Sprintf("model round %d (%s): %v", e.Round, e.State, e.Err)
}
func (e *RoundFailure) Unwrap() error { return e.Err }

// ToolFailure is a tool call that ended the request (design v3 ST6, ST7,
// ST9): its 2xx could not be used or was not shaped as the tool's, or the
// request's time ran out, or the caller left, while it was in flight.
type ToolFailure struct {
	Round int
	Tool  string
	State State
	Err   error
	// Call is the record of the call that ended the request: of two calls of
	// one round in the same state, the one that ended it (design v3 E20, L4).
	Call Call
}

func (e *ToolFailure) Error() string {
	return fmt.Sprintf("%s call in round %d (%s): %v", e.Tool, e.Round, e.State, e.Err)
}
func (e *ToolFailure) Unwrap() error { return e.Err }

// Stopped is the loop's context ending between calls: the caller of Run tells
// which (the request's deadline, the caller gone) by the context's cause.
type Stopped struct {
	Round int
	Err   error
}

func (e *Stopped) Error() string { return fmt.Sprintf("stopped before round %d: %v", e.Round, e.Err) }
func (e *Stopped) Unwrap() error { return e.Err }

// Internal is the gateway's own failure (a tool call that panicked, a
// conversation that does not encode): design v3 E18.
type Internal struct {
	Round int
	Err   error
	// Stack is where it panicked, for a panic: for the log, never the
	// caller.
	Stack []byte
}

func (e *Internal) Error() string { return fmt.Sprintf("round %d: %v", e.Round, e.Err) }
func (e *Internal) Unwrap() error { return e.Err }

// errSiblingEnded is the cause of a tool call's context cancelled because
// another call of its round ended the request (design v3 S14).
var errSiblingEnded = errors.New("another call of this round ended the request")

// SiblingEnded reports whether ctx was cancelled for a call of its round
// ending the request (design v3 S14, T2).
func SiblingEnded(ctx context.Context) bool { return errors.Is(context.Cause(ctx), errSiblingEnded) }

// state is one request's loop.
type state struct {
	l    *Loop
	spec spec
	conv *conversation

	mu    sync.Mutex
	calls []seqCall
	// seq numbers the calls in the order they were sent, which is the order
	// Result.Calls has them in: a round's calls run at once and finish in any
	// order (under mu).
	seq   int
	cites []any
	seen  map[string]bool // cited URLs, as given (design v3 F13)

	searchLeft, fetchLeft int
	round                 int

	// messages are the caller's own, as they came: where a link the model wants
	// fetched is looked for (userLinks).
	messages json.RawMessage
	// allowed are links that may be fetched, normalized: this request's search
	// results, and the user's that were asked for so far (design v3 K15).
	allowed map[string]bool
	// pages are the pages fetched, by normalized link: each once a request
	// (design v3 S8).
	pages map[string]result
	// notUsers are links looked for in the user's text and not found, so that a
	// model asking again does not have a large request read again.
	notUsers map[string]bool
}

type seqCall struct {
	seq int
	Call
}

func (st *state) next() int {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.seq++
	return st.seq
}

func (st *state) record(seq int, c Call) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.calls = append(st.calls, seqCall{seq, c})
}

// callList is the calls in send order.
func (st *state) callList() []Call {
	st.mu.Lock()
	defer st.mu.Unlock()
	sorted := slices.Clone(st.calls)
	slices.SortStableFunc(sorted, func(a, b seqCall) int { return a.seq - b.seq })
	out := make([]Call, len(sorted))
	for i, c := range sorted {
		out[i] = c.Call
	}
	return out
}

// Run serves req through the loop (contract v2 §5.3): model rounds until one
// answers without calling a loop tool, at most MaxToolRounds that call one and
// then one told to answer (design v3 F0).
//
// The Result is never nil: with an error it holds the calls made before it
// failed, for the error's x_0g_trace (contract v2 §5.8). The error is a
// *Refusal, *FileRefusal or *FileFailure (before any round), a *RoundFailure, a
// *ToolFailure, a *Stopped or an *Internal.
func (l *Loop) Run(ctx context.Context, req wire.Request) (res *Result, err error) {
	st := &state{l: l, seen: map[string]bool{}, allowed: map[string]bool{}, pages: map[string]result{}, notUsers: map[string]bool{}, messages: req["messages"]}
	res = &Result{}
	defer func() {
		// A panic of a call made on this goroutine (Model, the framing it
		// does) ends the request as one in a tool goroutine does (design v3
		// E18), its calls kept.
		if p := recover(); p != nil {
			err = &Internal{Round: st.round, Err: fmt.Errorf("panicked: %v", p), Stack: debug.Stack()}
		}
		res.Calls = st.callList()
		res.Annotations = st.cites
		res.Rounds = st.round
		if err != nil {
			res.Response = nil
		}
	}()

	if l.Model == nil || l.Tool == nil || (l.Files != nil && l.File == nil) {
		// A Loop without its calls runs nothing (design v3 K21).
		return res, &Internal{Err: errors.New("the tool loop has no model or tool call")}
	}
	conv, err := newConversation(req)
	if err != nil {
		return res, &Internal{Err: fmt.Errorf("read request: %w", err)}
	}
	if st.spec, err = conv.extractTools(); err != nil {
		return res, err
	}
	st.conv = conv
	if st.spec.search != nil {
		st.searchLeft = st.spec.search.maxUses
	}
	if st.spec.fetch != nil {
		st.fetchLeft = st.spec.fetch.maxUses
	}
	conv.addFunctionTools(l.Format, st.spec)
	if l.Files != nil {
		if err := st.readFiles(ctx); err != nil {
			return res, err
		}
	}

	for round := 1; ; round++ {
		if err := ctx.Err(); err != nil {
			return res, &Stopped{Round: round, Err: err}
		}
		st.round = round
		final := round > MaxToolRounds
		if final {
			conv.prepareFinal(l.Format)
		}
		answer, err := st.modelRound(ctx, round, final)
		if err != nil {
			return res, err
		}
		calls, assistant := parseRound(l.Format, st.spec, answer)
		if final || len(calls) == 0 {
			dropLoopCalls(l.Format, st.spec, answer)
			res.Response = answer
			return res, nil
		}
		results, err := st.runCalls(ctx, round, calls)
		if err != nil {
			return res, err
		}
		if err := conv.appendRound(l.Format, assistant, calls, results); err != nil {
			return res, &Internal{Round: round, Err: fmt.Errorf("encode round: %w", err)}
		}
	}
}

// modelRound sends the conversation as one round and records its call.
func (st *state) modelRound(ctx context.Context, round int, final bool) (map[string]any, error) {
	req, err := st.conv.round(st.l.StreamRounds)
	if err != nil {
		return nil, &Internal{Round: round, Err: fmt.Errorf("encode round: %w", err)}
	}
	seq := st.next()
	recorded := false
	defer func() {
		if !recorded {
			// Model panicked (Run recovers it, E18): the round may have
			// been sent, and is kept as one that may have been charged,
			// not answered (S2, S4).
			st.record(seq, Call{Kind: KindModel, Round: round, State: SM6})
		}
	}()
	resp, c, err := st.l.Model(ctx, round, final, req)
	c.Kind, c.Round = KindModel, round
	st.record(seq, c)
	recorded = true
	if err != nil || c.State != SM4 {
		if err == nil {
			err = fmt.Errorf("model round ended in %s", c.State)
		}
		return nil, &RoundFailure{Round: round, State: c.State, Err: err}
	}
	if resp == nil {
		return nil, &RoundFailure{Round: round, State: c.State, Err: errors.New("no answer")}
	}
	return resp, nil
}

// maxQueryChars bounds a web_search query, in Unicode code points after
// trimming (design v3 K14a, D3: as tool-server counts it). A longer one is the
// model's error result, never sent.
const maxQueryChars = 400

// maxConcurrentCalls bounds the tool calls of one round in flight at once
// (design v3 S7, P4).
const maxConcurrentCalls = 4

// The model's error results (design v3 K14): fixed sentences, never an
// upstream's words.
const (
	resultNoQuery      = "Error: no query given."
	resultQueryTooLong = "Error: the query is longer than 400 characters; search with a shorter one."
	resultSearchLimit  = "Error: the search limit for this request is reached; answer with what you have."
	resultNoProvider   = "Error: no provider of this tool is available right now; answer with what you have."
	resultBusy         = "Error: the search tool is busy right now; answer with what you have."
	resultToolError    = "Error: the search could not be run right now."
	resultNotInTime    = "Error: the tool did not answer in time."
	resultNoResults    = "No results."

	resultNoURL          = "Error: no url given."
	resultLinkNotAllowed = "Error: this link cannot be fetched. Only links the user gave in this conversation, or links in this request's web_search results, can be fetched, and a link must be written out with http:// or https://."
	resultFetchLimit     = "Error: the fetch limit for this request is reached; answer with what you have."
	resultFetchBusy      = "Error: the fetch tool is busy right now; answer with what you have."
	resultFetchError     = "Error: the page could not be fetched right now."
	resultPageUnread     = "Error: this page cannot be read."
	resultPageAbove      = "This page was already fetched for this request; its text is in the first web_fetch result for this link, above."
)

// job is one tool call to make, and the calls of the round it answers: two for
// the same page are one job (design v3 S8).
type job struct {
	idx []int
	run func(context.Context) (result, error)
}

func (st *state) now() time.Time {
	if st.l.clock != nil {
		return st.l.clock()
	}
	return time.Now()
}

// plan settles a round's calls in call order (design v3 S7): those the gateway
// does not send are answered in results (ST1; every datetime call), and the
// rest are the jobs.
func (st *state) plan(ctx context.Context, round int, calls []call, results []result) []job {
	var jobs []job
	refuse := func(i int, why string) { results[i] = result{text: why, isErr: true} }

	// The user's links this round asks for, found in one read of the messages.
	want := map[string]bool{}
	for _, c := range calls {
		if c.name != webFetchFunction {
			continue
		}
		if st.spec.fetch.checkURL(c.arg) != "" {
			continue // refused below, wherever it came from: neither looked for nor kept
		}
		if link := normalizeURL(c.arg); !st.allowed[link] && !st.notUsers[link] {
			want[link] = true
		}
	}
	found := userLinks(ctx, st.messages, want)
	for link := range want {
		if found[link] {
			st.allowed[link] = true
		} else if ctx.Err() == nil { // else not all was read
			st.notUsers[link] = true
		}
	}

	fetching := map[string]int{} // link → index into jobs
	for i, c := range calls {
		if c.name == datetimeFunction {
			// Answered here, however often it is asked for: nothing goes out.
			results[i] = st.spec.datetime.now(st.now())
			if st.l.Observe != nil {
				st.l.Observe(ToolDatetime, OutcomeSuccess, round)
			}
			continue
		}
		if c.name == webFetchFunction {
			if c.arg == "" {
				refuse(i, resultNoURL)
				continue
			}
			if why := st.spec.fetch.checkURL(c.arg); why != "" {
				st.observeRefusedLink(round)
				refuse(i, "Error: "+why+".")
				continue
			}
			link := normalizeURL(c.arg)
			if !st.allowed[link] {
				if ctx.Err() == nil { // else it may be the user's, not looked for to the end
					st.observeRefusedLink(round)
				}
				refuse(i, resultLinkNotAllowed)
				continue
			}
			if p, ok := st.pages[link]; ok {
				results[i] = p.again()
				continue
			}
			if j, ok := fetching[link]; ok {
				jobs[j].idx = append(jobs[j].idx, i)
				continue
			}
			if st.fetchLeft <= 0 {
				refuse(i, resultFetchLimit)
				continue
			}
			st.fetchLeft--
			fetching[link] = len(jobs)
			seq := st.next()
			// The link as checked is what is sent: a fragment is not part of
			// what was allowed, and could carry the conversation out.
			jobs = append(jobs, job{idx: []int{i}, run: func(ctx context.Context) (result, error) { return st.fetch(ctx, round, seq, link) }})
			continue
		}
		switch {
		case c.arg == "":
			refuse(i, resultNoQuery)
		case utf8.RuneCountInString(c.arg) > maxQueryChars:
			// Not sent: a query is the model's own text, and a long one can
			// carry the conversation out (contract v2 §5.3, design v3 K14a).
			refuse(i, resultQueryTooLong)
		case st.searchLeft <= 0:
			refuse(i, resultSearchLimit)
		default:
			st.searchLeft--
			seq := st.next()
			jobs = append(jobs, job{idx: []int{i}, run: func(ctx context.Context) (result, error) { return st.search(ctx, round, seq, c.arg) }})
		}
	}
	return jobs
}

// runCalls answers one round's calls, in call order. Budgets, the query check
// and the links are settled first, in order, so which calls go out does not
// depend on timing (design v3 S7); those that do go out together, at most
// maxConcurrentCalls at once. A call's failure is that call's result for the
// model, except one that ends the request (ST6, ST7, ST9): then the round's
// other calls still running are cancelled (S14), and the request ends with the
// first such failure (E20).
func (st *state) runCalls(ctx context.Context, round int, calls []call) ([]result, error) {
	results := make([]result, len(calls))
	jobs := st.plan(ctx, round, calls, results)
	if len(jobs) == 0 {
		return results, nil
	}

	roundCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	var (
		endMu sync.Mutex
		ended error // the first failure that ends the request (E20)
	)
	end := func(err error) {
		endMu.Lock()
		defer endMu.Unlock()
		if ended == nil {
			ended = err
			cancel(errSiblingEnded)
		}
	}
	sem := make(chan struct{}, maxConcurrentCalls)
	var wg sync.WaitGroup
	for _, j := range jobs {
		// A call still waiting for its turn when another has ended the
		// request is not made, nor announced (S14, F6).
		select {
		case sem <- struct{}{}:
		case <-roundCtx.Done():
		}
		if roundCtx.Err() != nil {
			continue // its slot, if it got one, is never given back: none is needed
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			// A panic here is outside the handler's recover: it would take the
			// process down (design v3 S14, E18).
			defer func() {
				if p := recover(); p != nil {
					end(&Internal{Round: round, Err: fmt.Errorf("tool call panicked: %v", p), Stack: debug.Stack()})
				}
			}()
			r, err := j.run(roundCtx)
			if err != nil {
				end(err)
				return
			}
			results[j.idx[0]] = r // the first in call order: "above" the others
			for _, i := range j.idx[1:] {
				results[i] = r.again()
			}
		}()
	}
	wg.Wait()
	if ended != nil {
		return nil, ended
	}
	// Cited in call order, not as the calls came back: the citations do not
	// depend on timing (S7). Their links may be fetched from the next round on:
	// the model has not seen them before.
	for _, r := range results {
		st.cite(r.cites)
	}
	return results, nil
}

// search runs one web-search call and makes the model's result of it. Its
// results' links become citations (design v3 F13).
func (st *state) search(ctx context.Context, round, seq int, q string) (result, error) {
	var parsed *searchOutput
	c, err := st.tool(ctx, round, seq, ToolWebSearch, webSearchFunction, map[string]any{"query": q}, func(out json.RawMessage, c *Call) (State, string) {
		p, state, why := parseSearchOutput(out)
		if state == ST5 {
			parsed = p
		}
		return state, why
	})
	if err != nil {
		return result{}, err
	}
	if c.State != ST5 {
		return failedCall(c, resultBusy, resultToolError), nil
	}
	return result{text: parsed.text(), cites: parsed.Results}, nil
}

// fetch runs one web-fetch call for link, as normalizeURL gives it, and makes
// the model's result of it. A page answered for, a fetch_error included, is not
// fetched again in this request, nor is a link the tool refused as
// input (Call.InputRefused); a call that failed otherwise may be made again
// (design v3 S8).
func (st *state) fetch(ctx context.Context, round, seq int, link string) (result, error) {
	var page result
	c, err := st.tool(ctx, round, seq, ToolWebFetch, webFetchFunction, map[string]any{"url": link, "max_chars": st.spec.fetch.maxChars}, func(out json.RawMessage, c *Call) (State, string) {
		p, why := parseFetchOutput(out, link)
		if why != "" {
			return ST7, why
		}
		page, c.PageUnread = p, p.isErr
		return ST5, ""
	})
	if err != nil {
		return result{}, err
	}
	switch {
	case c.State == ST3 && c.InputRefused:
		page = result{text: resultPageUnread, isErr: true}
	case c.State != ST5:
		return failedCall(c, resultFetchBusy, resultFetchError), nil
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	st.pages[link] = page
	return page, nil
}

// failedCall is the model's result of a call that failed and does not end the
// request (design v3 K14): ST2, ST3, ST4, ST8, ST8a.
func failedCall(c Call, busy, failed string) result {
	text := failed
	switch {
	case c.State == ST2:
		text = resultNoProvider
	case c.State == ST3 && c.Status == 429:
		text = busy
	case c.State == ST8, c.State == ST8a:
		text = resultNotInTime
	}
	return result{text: text, isErr: true}
}

// tool makes one call of a tool, announced as function, and records it. read
// is given a usable answer's output (ST5), and says the state the call ends in:
// ST5, or why the output is not the tool's (design v3 ST7, F13) and the state
// that makes it. The error is a *ToolFailure when the call ends the request
// (ST6, ST7, ST9, S14), else nil, whatever the Call's State.
func (st *state) tool(ctx context.Context, round, seq int, tool, function string, input map[string]any,
	read func(out json.RawMessage, c *Call) (State, string)) (Call, error) {
	if st.l.Progress != nil {
		st.l.Progress(function)
	}
	callCtx, cancel := ctx, context.CancelFunc(func() {})
	if st.l.CallContext != nil {
		callCtx, cancel = st.l.CallContext(ctx)
	}
	defer cancel()
	recorded := false
	defer func() {
		if !recorded {
			// Tool panicked (runCalls recovers it, E18): the call may have
			// been sent, and is kept as one that may have been charged,
			// not answered (S2, S4).
			st.record(seq, Call{Kind: tool, Round: round, State: ST8})
		}
	}()
	out, c, err := st.l.Tool(callCtx, round, tool, input)
	c.Kind, c.Round = tool, round
	if c.State == ST5 {
		if state, why := read(out, &c); state != ST5 {
			// Verified, charged, and not shaped as the tool's (design v3 ST7,
			// D4, E15) or past its bounds (F13: ST6, E14): the request ends.
			// The charge is the state's (S2).
			c.State = state
			err = fmt.Errorf("%s output: %s", tool, why)
			st.refused(tool, RefusalInvalidOutput)
		}
	}
	st.record(seq, c)
	recorded = true
	st.observe(round, c)
	switch c.State {
	case ST5, ST2, ST3, ST4, ST8, ST8a:
		return c, nil
	}
	// ST6, ST7, ST9, S14
	if err == nil {
		err = fmt.Errorf("%s call ended in %s", tool, c.State)
	}
	return c, &ToolFailure{Round: round, Tool: tool, State: c.State, Err: err, Call: c}
}

func (st *state) observe(round int, c Call) {
	if st.l.Observe == nil {
		return
	}
	outcome := OutcomeFailed
	switch c.State {
	case ST5:
		outcome = OutcomeSuccess
		if c.PageUnread {
			outcome = OutcomePageUnread
		}
	case SF6, SM4: // SM4: a scanned page read; a model round is not counted here
		outcome = OutcomeSuccess
	case SF3, SF4:
		outcome = OutcomeBusy
	case ST3, SM3, SM1: // SM1 has a status when the router refused the preview
		outcome = OutcomeToolError
		if c.Status == 429 {
			outcome = OutcomeBusy
		}
	case ST2, ST4, SF5, SF9a, SF9b, SF9c, SM3a:
		outcome = OutcomeToolError
	case STSibling:
		return // not a call's own outcome (S14)
	}
	st.l.Observe(c.Kind, outcome, round)
}

// observeRefusedLink counts a web_fetch call not sent for its link.
func (st *state) observeRefusedLink(round int) {
	if st.l.Observe != nil {
		st.l.Observe(ToolWebFetch, OutcomeLinkRefused, round)
	}
}

func (st *state) refused(tool, reason string) {
	if st.l.Refused != nil {
		st.l.Refused(tool, reason)
	}
}

// cite lets a search's results be fetched (design v3 K15), and adds them to the
// request's citations: by URL as given (not normalized), each the first time it
// is seen, in that order (design v3 F13, as the router dedupes upstream of
// search.BuildAnnotations).
func (st *state) cite(results []searchResult) {
	st.mu.Lock()
	defer st.mu.Unlock()
	for _, r := range results {
		if r.URL == "" || st.seen[r.URL] {
			continue
		}
		if link := normalizeURL(r.URL); link != "" {
			st.allowed[link] = true
		}
		st.seen[r.URL] = true
		c := map[string]any{"url": r.URL, "title": r.Title}
		if r.Content != "" {
			c["content"] = r.Content
		}
		st.cites = append(st.cites, map[string]any{"type": "url_citation", "url_citation": c})
	}
}

package openaiproxy

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/metrics"
	"github.com/0gfoundation/0g-pc-e2ee/client/toolloop"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// A 3xx answer, which the router does not send. A model round's is SM3, an
// answer that was no charge, listed. A tool call's is ST8, the state of a
// call that got no answer (maybe charged; the model is told the tool did not
// answer in time), though, answered, it is listed. Pinned as they are: design
// v3 §9 (M10) looked at it and keeps it.
func TestClassifyRedirect(t *testing.T) {
	bg := context.Background()
	redirect := &core.Error{Status: http.StatusFound, Answer: true, Body: `{"error":{"message":"moved"}}`}
	if c := classifyRound(bg, bg, redirect, true, &core.ResponseMeta{}, false, false); c.State != toolloop.SM3 || !c.Answered || c.Status != http.StatusFound {
		t.Errorf("round: %+v", c)
	}
	req := wire.Request{"tool": json.RawMessage(`"web-search"`), "input": json.RawMessage(`{"query":"q"}`)}
	if _, c, _ := classifyTool(bg, bg, bg, toolloop.ToolWebSearch, req, nil, redirect, true, &core.ResponseMeta{}); c.State != toolloop.ST8 || !c.Answered || !c.Listed() || c.Status != http.StatusFound {
		t.Errorf("tool: %+v", c)
	}
}

// ST3, not ST4: a 4xx is the router's refusal, charged nothing, whether or not
// its body carries a code (only a 5xx without one may follow a charge, X21).
func TestClassifyToolUncoded4xx(t *testing.T) {
	bg := context.Background()
	req := wire.Request{"tool": json.RawMessage(`"web-search"`), "input": json.RawMessage(`{"query":"q"}`)}
	for _, body := range []string{``, `{"message":"x"}`, `{"error":{"message":"x"}}`, `{"error":{"code":"billing_error"}}`} {
		err := &core.Error{Status: http.StatusBadRequest, Answer: true, Body: body}
		if _, c, _ := classifyTool(bg, bg, bg, toolloop.ToolWebSearch, req, nil, err, true, &core.ResponseMeta{}); c.State != toolloop.ST3 {
			t.Errorf("400 %q: %s", body, c.State)
		}
	}
}

// siblingEndedCtx is a tool call's context as the loop leaves it when
// another call of its round ended the request (S14).
func siblingEndedCtx(t *testing.T) context.Context {
	t.Helper()
	round := `{"choices":[{"index":0,"finish_reason":"tool_calls","message":{"role":"assistant","content":null,"tool_calls":[` +
		`{"id":"a","type":"function","function":{"name":"web_search","arguments":"{\"query\":\"bad\"}"}},` +
		`{"id":"b","type":"function","function":{"name":"web_search","arguments":"{\"query\":\"held\"}"}}]}}]}`
	held := make(chan context.Context, 1)
	started := make(chan struct{})
	l := &toolloop.Loop{Format: toolloop.FormatChat,
		Model: func(context.Context, int, bool, wire.Request) (map[string]any, toolloop.Call, error) {
			resp, err := toolloop.Decode([]byte(round))
			return resp, toolloop.Call{State: toolloop.SM4, Sent: true, Answered: true}, err
		},
		Tool: func(ctx context.Context, _ int, _ string, in map[string]any) (json.RawMessage, toolloop.Call, error) {
			if in["query"] == "bad" {
				// Once the other is in flight: a call not yet started when
				// the request ends is never made.
				<-started
				return nil, toolloop.Call{State: toolloop.ST6, Sent: true, Answered: true}, errors.New("bad")
			}
			close(started)
			<-ctx.Done()
			held <- ctx
			return nil, toolloop.Call{State: toolloop.STSibling, Sent: true}, ctx.Err()
		}}
	var req wire.Request
	_ = json.Unmarshal([]byte(`{"model":"m","messages":[],"tools":[{"type":"0g:web_search","max_uses":5}]}`), &req)
	if _, err := l.Run(context.Background(), req); err == nil {
		t.Fatal("the loop did not fail")
	}
	ctx := <-held
	if !toolloop.SiblingEnded(ctx) {
		t.Fatal("not a sibling's end")
	}
	return ctx
}

// S14, T2: a tool's 200 whose body was still being read when another call of
// its round ended the request is the sibling's end (STSibling), not a call
// that ran out of time (ST8); with the caller gone it is ST9.
func TestClassifyToolUnfinishedBySibling(t *testing.T) {
	bg := context.Background()
	sib := siblingEndedCtx(t)
	req := wire.Request{"tool": json.RawMessage(`"web-search"`), "input": json.RawMessage(`{"query":"q"}`)}
	cut := &core.Error{Unfinished: true}
	if _, c, _ := classifyTool(bg, bg, sib, toolloop.ToolWebSearch, req, nil, cut, true, &core.ResponseMeta{}); c.State != toolloop.STSibling || !c.Answered {
		t.Errorf("cut by a sibling: %+v", c)
	}
	gone, cancel := context.WithCancel(bg)
	cancel()
	if _, c, _ := classifyTool(gone, bg, sib, toolloop.ToolWebSearch, req, nil, cut, true, &core.ResponseMeta{}); c.State != toolloop.ST9 {
		t.Errorf("caller gone: %+v", c)
	}
	// With no answer, as before: the sibling's end.
	if _, c, _ := classifyTool(bg, bg, sib, toolloop.ToolWebSearch, req, nil, errors.New("canceled"), true, &core.ResponseMeta{}); c.State != toolloop.STSibling {
		t.Errorf("no answer: %+v", c)
	}
}

// failedChargedTotal is the sum of every tool_loop_failed_charged_total
// series.
func failedChargedTotal(t *testing.T) float64 {
	t.Helper()
	rec := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	sum := 0.0
	for _, line := range strings.Split(rec.Body.String(), "\n") {
		if name, value, ok := strings.Cut(line, " "); ok && strings.Contains(name, "tool_loop_failed_charged_total{") {
			v, _ := strconv.ParseFloat(value, 64)
			sum += v
		}
	}
	return sum
}

// L7: a failed request none of whose calls was or may have been charged is
// not counted as failed and charged; one with such a call is, once.
func TestFailedChargedOnlyWhenSomethingMayBeCharged(t *testing.T) {
	before := failedChargedTotal(t)
	(&loopRun{format: metrics.ToolFormatChat, result: metrics.ToolLoopFailedResult, failure: "E10", round: 1,
		calls: []toolloop.Call{{Kind: toolloop.KindModel, Round: 1, State: toolloop.SM3, Sent: true, Answered: true, Status: 400}}}).count()
	(&loopRun{format: metrics.ToolFormatChat, result: metrics.ToolLoopFailedResult, failure: "E9a", round: 1,
		calls: []toolloop.Call{{Kind: toolloop.KindModel, Round: 1, State: toolloop.SM1}}}).count()
	if got := failedChargedTotal(t) - before; got != 0 {
		t.Errorf("uncharged failures counted %v times", got)
	}
	(&loopRun{format: metrics.ToolFormatChat, result: metrics.ToolLoopFailedResult, failure: "E12", round: 1,
		calls: []toolloop.Call{{Kind: toolloop.KindModel, Round: 1, State: toolloop.SM6, Sent: true}}}).count()
	if got := failedChargedTotal(t) - before; got != 1 {
		t.Errorf("a maybe-charged failure counted %v times", got)
	}
}

// E13, L4: a round the loop's deadline cut ends the request as a timeout
// that names that round; a round the caller cut (SM9) is E17; SM5 and SM7
// are both E11, the round's answer named.
func TestClassifyFailureKeepsTheRound(t *testing.T) {
	calls := []toolloop.Call{
		{Kind: toolloop.KindModel, Round: 1, State: toolloop.SM4, Sent: true, Answered: true, RequestID: "r1"},
		{Kind: toolloop.ToolWebSearch, Round: 1, State: toolloop.ST5, Sent: true, Answered: true, RequestID: "t1"},
		{Kind: toolloop.KindModel, Round: 2, State: toolloop.SM8, Sent: true, Answered: true, Status: 200, RequestID: "r2"},
	}
	lf := classifyFailure(&toolloop.RoundFailure{Round: 2, State: toolloop.SM8}, nil, calls)
	if lf.code != "E13" || lf.status != http.StatusGatewayTimeout || lf.round != 2 || lf.call == nil || lf.call.RequestID != "r2" {
		t.Errorf("SM8: %+v", lf)
	}
	calls[2].State = toolloop.SM9
	if lf := classifyFailure(&toolloop.RoundFailure{Round: 2, State: toolloop.SM9}, nil, calls); lf.code != "E17" || lf.call == nil || lf.call.RequestID != "r2" {
		t.Errorf("SM9: %+v", lf)
	}
	for _, st := range []toolloop.State{toolloop.SM5, toolloop.SM7} {
		calls[2].State, calls[2].AnswerID = st, "h2"
		lf := classifyFailure(&toolloop.RoundFailure{Round: 2, State: st}, nil, calls)
		if lf.code != "E11" || lf.status != http.StatusBadGateway || !lf.noRetry || lf.requestID != "h2" {
			t.Errorf("%s: %+v", st, lf)
		}
	}
}

// L4: the access log of a completed request names its last model round.
func TestLastOfIsTheLast(t *testing.T) {
	calls := []toolloop.Call{
		{Kind: toolloop.KindModel, Round: 1, RequestID: "r1"},
		{Kind: toolloop.ToolWebSearch, Round: 1, RequestID: "t1"},
		{Kind: toolloop.KindModel, Round: 2, RequestID: "r2"},
		{Kind: toolloop.ToolWebSearch, Round: 2, RequestID: "t2"},
	}
	if c := lastOf(calls, toolloop.KindModel); c == nil || c.RequestID != "r2" {
		t.Errorf("model: %+v", c)
	}
	if c := lastOf(calls, toolloop.ToolWebSearch); c == nil || c.RequestID != "t2" {
		t.Errorf("tool: %+v", c)
	}
	if c := lastOf(calls[1:2], toolloop.KindModel); c != nil {
		t.Errorf("none: %+v", c)
	}
}

// failingWriter takes the head and refuses the body, as a caller gone does.
type failingWriter struct{ *httptest.ResponseRecorder }

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

// E17, not E18: a buffered answer that cannot be written is a caller gone;
// the completed request is not counted as completed, and its last round is
// what the log names.
func TestBufferedAnswerWriteFailureIsClientGone(t *testing.T) {
	r, rl := withRequestLog(httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil))
	resp, _ := toolloop.Decode([]byte(`{"id":"x","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"done"}}]}`))
	res := &toolloop.Result{Response: resp, Rounds: 2, Calls: []toolloop.Call{
		{Kind: toolloop.KindModel, Round: 1, State: toolloop.SM4, Sent: true, Answered: true, Status: 200, RequestID: "r1"},
		{Kind: toolloop.KindModel, Round: 2, State: toolloop.SM4, Sent: true, Answered: true, Status: 200, RequestID: "r2"},
	}}
	lr := &loopRun{result: metrics.ToolLoopCompleted}
	// As serveLoop records it before the answer is written: logged once.
	noteLoopOutcome(r.Context(), lastOf(res.Calls, toolloop.KindModel), res.Calls)
	writeLoopAnswer(r.Context(), failingWriter{httptest.NewRecorder()}, toolloop.FormatChat, nil, nil, res, lr)
	if lr.result != metrics.ToolLoopClientGone || lr.failure != "E17" {
		t.Errorf("%+v", lr)
	}
	if rl.routerRequestID != "r2" || strings.Join(rl.toolRequestIDs, ",") != "r1,r2" {
		t.Errorf("log: %q %v", rl.routerRequestID, rl.toolRequestIDs)
	}
}

// SF4 for a request that waited for another's parse: that call's Retry-After
// holds, and nothing else of its answer is this request's; its own call's is.
func TestSharedBusyParseHeaders(t *testing.T) {
	err := &core.Error{Status: 429, Answer: true, Header: http.Header{"Retry-After": {"7"}, "X-Request-Id": {"other"}}}
	lf := classifyFileFailure(&toolloop.FileFailure{State: toolloop.SF4, Err: err})
	if len(lf.header) != 1 || lf.header.Get("Retry-After") != "7" || lf.coreErr != nil || lf.status != 429 {
		t.Errorf("waited: %+v", lf)
	}
	lf = classifyFileFailure(&toolloop.FileFailure{State: toolloop.SF4, Err: err, Call: &toolloop.Call{}})
	if lf.header.Get("X-Request-Id") != "other" || lf.header.Get("Retry-After") != "7" || lf.coreErr == nil {
		t.Errorf("its own: %+v", lf)
	}
}

// The same for a scanned page that another request asked for: its refusal is
// passed on, and is not logged as this request's.
func TestSharedRefusedPageHeaders(t *testing.T) {
	err := &core.Error{Status: 429, Answer: true, Header: http.Header{"Retry-After": {"7"}, "X-Request-Id": {"other"}}}
	lf := classifyFileFailure(&toolloop.FileFailure{State: toolloop.ScanRefused, Err: err})
	if len(lf.header) != 1 || lf.header.Get("Retry-After") != "7" || lf.coreErr != nil || lf.sharedErr == nil || lf.status != 429 {
		t.Errorf("waited: %+v", lf)
	}
	lf = classifyFileFailure(&toolloop.FileFailure{State: toolloop.ScanRefused, Err: err, Call: &toolloop.Call{}})
	if lf.header.Get("X-Request-Id") != "other" || lf.coreErr == nil || lf.sharedErr != nil {
		t.Errorf("its own: %+v", lf)
	}
}

// A page given up on costs nothing more, and still says not to send the
// request again by itself.
func TestUnreadPagesNoRetry(t *testing.T) {
	for state, status := range map[toolloop.State]int{toolloop.ScanUnusable: 502, toolloop.ScanUnavailable: 503} {
		if lf := classifyFileFailure(&toolloop.FileFailure{State: state, Err: errors.New("x")}); lf.status != status || !lf.noRetry {
			t.Errorf("%s: %+v", state, lf)
		}
	}
}

// E8h or E8g: what the preview of file-parse answered decides whether the
// router's word is passed on. E12: an answer that is no error's is a 502.
func TestFileFailureStatus(t *testing.T) {
	for status, passed := range map[int]bool{400: true, 401: true, 402: true, 403: true, 429: true, 499: true, 501: true, 302: false, 404: false, 500: false, 503: false} {
		err := &core.Error{Status: status, Answer: true, Header: http.Header{"Retry-After": {"7"}}, Body: `{"error":{"message":"m"}}`}
		lf := classifyFileFailure(&toolloop.FileFailure{State: toolloop.SF9a, Err: err, Call: &toolloop.Call{}})
		if passed && (lf.code != "E8h" || lf.status != status || lf.env != nil || lf.header.Get("Retry-After") != "7" || lf.noRetry != (status == 501)) {
			t.Errorf("%d: %+v", status, lf)
		}
		if !passed && (lf.code != "E8g" || lf.status != 503 || lf.header != nil || lf.noRetry) {
			t.Errorf("%d: %+v", status, lf)
		}
	}
	if lf := classifyFileFailure(&toolloop.FileFailure{State: toolloop.SF9a, Err: &core.Error{Status: 403}}); lf.code != "E8g" {
		t.Errorf("core's own error: %+v", lf)
	}
	for status, noRetry := range map[int]bool{402: false, 408: true, 429: false, 500: false} {
		err := &core.Error{Status: status, Answer: true, Body: `{"error":{"message":"m"}}`}
		if lf := classifyFileFailure(&toolloop.FileFailure{State: toolloop.SF9b, Err: err, Call: &toolloop.Call{}}); lf.code != "E8h" || lf.status != status || lf.noRetry != noRetry {
			t.Errorf("SF9b, %d: %+v", status, lf)
		}
	}
	for status, want := range map[int]int{0: 502, 204: 502, 206: 502, 304: 502, 504: 504} {
		err := &core.Error{Stage: core.StageUpstream, Status: status}
		if lf := classifyFileFailure(&toolloop.FileFailure{State: toolloop.SF10, Err: err, Call: &toolloop.Call{}}); lf.code != "E12" || lf.status != want {
			t.Errorf("SF10, %d: %+v", status, lf)
		}
		if lf := classifyLoopFailure(context.Background(), &toolloop.RoundFailure{State: toolloop.SM6, Round: 1, Err: err}, err, nil); lf.code != "E12" || lf.status != want {
			t.Errorf("SM6, %d: %+v", status, lf)
		}
	}
}

// L3, L3f: a tool call and a parse have 60 seconds, and all the
// scanned pages of a request.
func TestToolCallLimits(t *testing.T) {
	if toolCallLimit.get() != 60*time.Second || fileParseLimit.get() != 60*time.Second || ocrLimit.get() != 60*time.Second {
		t.Errorf("%v, %v, %v", toolCallLimit.get(), fileParseLimit.get(), ocrLimit.get())
	}
}

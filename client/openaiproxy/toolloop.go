package openaiproxy

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/metrics"
	"github.com/0gfoundation/0g-pc-e2ee/client/toolloop"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// The gateway's tool loop (contract v2 §5, design v3) on the chat and
// messages surfaces: a sealed request that lists a 0g tool
// (toolloop.ListedTools), or attaches a file where file_parse is on, is served
// by model rounds and tool calls the gateway makes itself, each (but datetime's,
// which it answers) a sealed, verified request through the router. What is sent
// and what the answers mean is client/toolloop; this is its HTTP side: which
// requests are the loop's, each call's state from what core reported (design v3
// S1), the time limits (§3), the loop's slots (§7), and the one writer of a
// loop's error (E20).
//
// Only the sealed path gets here. A request this gateway forwards in the clear
// (a model it does not seal, the caller's own "off") never reaches the loop,
// and the router runs its tools as it always has.

// ToolLoop configures WithToolLoop. It must not be copied, nor changed, once
// used: its first use (WithToolLoop, Reason) reads it once for good.
//
// It checks what it can see for itself: every tool on is one this build runs,
// with a client of that tool's row that verifies responses (but datetime, which
// the gateway runs itself), a model client that verifies them on each surface,
// and caps that are not negative (design v3 K2, K21). A tool that fails
// its own check is refused alone: requests that do not need it are served.
// What it cannot see (quotes verified, a router to reach) is its caller's to
// say, in Unavailable (K19).
type ToolLoop struct {
	// On are the tools -seal-models turned on, by name (toolloop.NameWebSearch,
	// "web_search"): a name mapped to false is not on. None on: WithToolLoop
	// changes nothing (design v3 K6a).
	On map[string]bool
	// Tools are the clients of the tool rows, by tool row name
	// (endpoint.WebSearch.Tool, "web-search", not On's "web_search"). Every
	// tool on but datetime needs one that verifies responses (design v3 K2,
	// K21); checked here, not trusted. A key that is no tool row this build
	// runs makes the loop unavailable, so a mixed-up key is said at startup
	// (Reason). file_ocr has no row: under toolloop.ToolFileOCR it needs a client
	// of the chat surface, which its calls are requests on.
	Tools map[string]*core.Client
	// MaxInFlight caps the loop requests served at once (design v3 P1); 0 is
	// no cap of its own. A negative one makes the loop unavailable.
	MaxInFlight int
	// MaxPerCaller caps the loop requests one caller (one credential) has served
	// at once, so that no caller takes every slot; 0 is no such cap. A negative
	// one makes the loop unavailable.
	MaxPerCaller int
	// MaxPDFInFlight caps the file-parse calls in flight at once (design v3
	// P3); 0 is no cap. A negative one makes the loop unavailable.
	MaxPDFInFlight int
	// MaxPDFPerCaller caps the file-parse calls one caller (one credential) has
	// in flight at once, so that none takes every one of MaxPDFInFlight; 0 is no
	// such cap. A negative one makes the loop unavailable.
	MaxPDFPerCaller int
	// MaxOCRInFlight caps the scanned pages read at once, over all requests, each
	// a request to a model; 0 is no cap. A negative one makes the loop
	// unavailable. One caller has at most ocrPerCaller at once.
	MaxOCRInFlight int
	// FileCacheTTL and FileCacheBytes are how long a parsed PDF's text is kept
	// for its caller, and how much text in all; either at 0 or below, none is
	// (toolloop.NewFiles).
	FileCacheTTL   time.Duration
	FileCacheBytes int64
	// Unavailable, when set, is why the loop cannot run on this gateway
	// (design v3 K19): a request the loop would serve is refused with 501,
	// but not a preferred caller's (admitLoop).
	Unavailable string

	once  sync.Once
	built *loopConfig
}

// WithToolLoop serves the tool loop on the chat and messages surfaces. Every
// surface given the same cfg shares one loop and its slots. A nil cfg, or one
// with no tool on, changes nothing.
func WithToolLoop(cfg *ToolLoop) Option {
	return func(o *options) {
		if cfg != nil {
			o.loop = cfg.config()
		}
	}
}

// loopTools maps a tool's -seal-models name to its tool row. The tools this
// build runs: one turned on that is not here cannot run. "" is a tool with no
// row, which the gateway runs itself; file_ocr's is not one, but a request to a
// chat model (toolloop.ToolFileOCR).
var loopTools = map[string]string{
	toolloop.NameWebSearch: toolloop.ToolWebSearch,
	toolloop.NameWebFetch:  toolloop.ToolWebFetch,
	toolloop.NameFileParse: toolloop.ToolFileParse,
	toolloop.NameFileOCR:   toolloop.ToolFileOCR,
	toolloop.NameDatetime:  "",
}

// loopRows are the values of loopTools: the keys a ToolLoop's Tools may have.
var loopRows = map[string]bool{toolloop.ToolWebSearch: true, toolloop.ToolWebFetch: true, toolloop.ToolFileParse: true, toolloop.ToolFileOCR: true}

func (cfg *ToolLoop) config() *loopConfig {
	cfg.once.Do(func() {
		// A copy of the names on: the caller's map is not held.
		on := map[string]bool{}
		for name, v := range cfg.On {
			if v {
				on[name] = true
			}
		}
		if len(on) == 0 {
			return
		}
		l := &loopConfig{on: on, tools: map[string]*core.Client{}, broken: map[string]string{}, unavailable: cfg.Unavailable}
		names := make([]string, 0, len(on))
		for name := range on {
			names = append(names, name)
		}
		slices.Sort(names)
		rows := make([]string, 0, len(cfg.Tools))
		for row := range cfg.Tools {
			rows = append(rows, row)
		}
		slices.Sort(rows)
		for _, row := range rows {
			if !loopRows[row] {
				l.unavailable = cmpOr(l.unavailable, fmt.Sprintf("Tools has a client for %q, which is no tool row of this build (tool rows are named as %q, %q)",
					row, toolloop.ToolWebSearch, toolloop.ToolFileParse))
			}
		}
		for _, name := range names {
			tool, ok := loopTools[name]
			c := cfg.Tools[tool]
			switch {
			case !ok:
				l.broken[name] = "the tool " + name + " is not implemented by this build"
			case tool == "":
			case c == nil:
				l.broken[name] = "no client for the tool " + name
			case !c.VerifiesResponses():
				l.broken[name] = "the client of the tool " + name + " does not verify responses"
			case tool == toolloop.ToolFileOCR:
				if c.Endpoint().Path != endpoint.Chat.Path {
					l.broken[name] = "the client of the tool " + name + " is not the chat surface's"
				} else {
					l.tools[tool] = c
				}
			case c.Endpoint().Tool != tool:
				l.broken[name] = "the client of the tool " + name + " is not that tool's row"
			default:
				l.tools[tool] = c
			}
		}
		if len(l.broken) == len(on) {
			l.unavailable = cmpOr(l.unavailable, l.why(on))
		}
		switch {
		case cfg.MaxInFlight < 0:
			l.unavailable = cmpOr(l.unavailable, fmt.Sprintf("a negative cap of loop requests (%d)", cfg.MaxInFlight))
		case cfg.MaxInFlight > 0:
			l.slots = make(chan struct{}, cfg.MaxInFlight)
		}
		switch {
		case cfg.MaxPerCaller < 0:
			l.unavailable = cmpOr(l.unavailable, fmt.Sprintf("a negative cap of loop requests per caller (%d)", cfg.MaxPerCaller))
		case cfg.MaxPerCaller > 0:
			l.callers = &callerSlots{max: cfg.MaxPerCaller, held: map[[sha256.Size]byte]int{}}
		}
		switch {
		case cfg.MaxPDFInFlight < 0:
			l.unavailable = cmpOr(l.unavailable, fmt.Sprintf("a negative cap of file-parse calls (%d)", cfg.MaxPDFInFlight))
		case cfg.MaxPDFInFlight > 0:
			l.pdfSlots = make(chan struct{}, cfg.MaxPDFInFlight)
		}
		switch {
		case cfg.MaxPDFPerCaller < 0:
			l.unavailable = cmpOr(l.unavailable, fmt.Sprintf("a negative cap of file-parse calls per caller (%d)", cfg.MaxPDFPerCaller))
		case cfg.MaxPDFPerCaller > 0:
			l.pdfCallers = &callerSlots{max: cfg.MaxPDFPerCaller, held: map[[sha256.Size]byte]int{}}
		}
		switch {
		case cfg.MaxOCRInFlight < 0:
			l.unavailable = cmpOr(l.unavailable, fmt.Sprintf("a negative cap of scanned pages read at once (%d)", cfg.MaxOCRInFlight))
		default:
			l.ocrSlots = newPageSlots(cfg.MaxOCRInFlight, ocrPerCaller)
		}
		if on[toolloop.NameFileOCR] && !on[toolloop.NameFileParse] {
			l.broken[toolloop.NameFileOCR] = "file_ocr reads pages of what file_parse parses, which is not on"
		}
		if on[toolloop.NameFileParse] {
			l.files = toolloop.NewFiles(cfg.FileCacheTTL, cfg.FileCacheBytes)
		}
		// The cap reported is the one requests meet: none where the loop
		// cannot run (design v3 L7).
		if l.unavailable == "" && l.slots != nil {
			metrics.SetToolLoopLimit(cfg.MaxInFlight)
		} else {
			metrics.SetToolLoopLimit(0)
		}
		cfg.built = l
	})
	return cfg.built
}

// Reason is why the loop cannot run on this gateway, or not every tool that is
// on, "" when all can or when no tool is on: Unavailable when that was given,
// else what the ToolLoop found itself (design v3 K19: for the startup log). A
// surface whose own model client does not verify responses is refused for that
// besides.
func (cfg *ToolLoop) Reason() string {
	if cfg == nil {
		return ""
	}
	if l := cfg.config(); l != nil {
		return l.why(l.on)
	}
	return ""
}

// Runs reports whether some tool that is on can run: with a Reason, that only
// the tools it names cannot.
func (cfg *ToolLoop) Runs() bool {
	if cfg == nil {
		return false
	}
	l := cfg.config()
	return l != nil && l.unavailable == ""
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

type loopConfig struct {
	on      map[string]bool
	tools   map[string]*core.Client
	slots   chan struct{} // nil: no cap of its own
	callers *callerSlots  // nil: no cap per caller
	// files reads requests' files; nil: file_parse is not on (K7).
	files      *toolloop.Files
	pdfSlots   chan struct{} // nil: no cap
	pdfCallers *callerSlots  // nil: no cap per caller
	ocrSlots   *pageSlots    // the scanned pages being read
	// unavailable: why the loop cannot run here; "" when it can.
	unavailable string
	// broken: why a tool that is on cannot run, by name, though the loop can.
	broken map[string]string
}

// why is why the loop cannot serve a request that lists these tools, "" when
// it can.
func (l *loopConfig) why(listed map[string]bool) string {
	if l.unavailable != "" {
		return l.unavailable
	}
	var reasons []string
	for name := range listed {
		if r := l.broken[name]; r != "" {
			reasons = append(reasons, r)
		}
	}
	slices.Sort(reasons)
	return strings.Join(reasons, "; ")
}

// forSurface is l as a surface whose client is c has it: a model client that
// does not verify responses cannot run the loop (design v3 K21).
func (l *loopConfig) forSurface(c *core.Client) *loopConfig {
	if l == nil || l.unavailable != "" || c.VerifiesResponses() {
		return l
	}
	cp := *l
	cp.unavailable = "the model client does not verify responses"
	return &cp
}

// callerSlots counts what each caller has in progress: loop requests, or the
// PDFs of them being parsed. A caller is its credential, kept only as a hash and
// only while it has one. It is for fairness between callers, not a quota: an
// account with several keys is several callers.
type callerSlots struct {
	max  int
	mu   sync.Mutex
	held map[[sha256.Size]byte]int
}

// ocrPerCaller is the most scanned pages of one caller read at once: as many as
// one request may have.
const ocrPerCaller = 10

// pageSlots bounds the scanned pages read at once, in all and per caller (known
// as callerSlots knows it). Unlike a request or a PDF, a page past either waits
// its turn: a free slot goes to the caller that has the fewest, and of its pages, or
// of callers with as many, to the first that came. So callers with many pages
// share the slots with one that has a few, however long theirs have waited.
type pageSlots struct {
	max, perCaller int // max 0: no cap in all
	mu             sync.Mutex
	inUse          int
	held           map[[sha256.Size]byte]int
	waiting        []*pageWaiter
}

type pageWaiter struct {
	caller [sha256.Size]byte
	turn   chan struct{} // closed when it has its slot
}

func newPageSlots(max, perCaller int) *pageSlots {
	return &pageSlots{max: max, perCaller: perCaller, held: map[[sha256.Size]byte]int{}}
}

// take waits for a slot for the caller key names, until ctx ends. release gives
// it back, and is called once.
func (s *pageSlots) take(ctx context.Context, key string) (release func(), err error) {
	w := &pageWaiter{caller: sha256.Sum256([]byte(key)), turn: make(chan struct{})}
	s.mu.Lock()
	s.waiting = append(s.waiting, w)
	s.grantLocked()
	s.mu.Unlock()
	release = func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.inUse--
		if s.held[w.caller]--; s.held[w.caller] == 0 {
			delete(s.held, w.caller)
		}
		s.grantLocked()
	}
	select {
	case <-w.turn:
		if ctx.Err() == nil {
			return release, nil
		}
	case <-ctx.Done():
	}
	s.mu.Lock()
	i := slices.Index(s.waiting, w)
	if i >= 0 {
		s.waiting = slices.Delete(s.waiting, i, i+1)
	}
	s.mu.Unlock()
	if i < 0 { // its turn came meanwhile
		release()
	}
	return nil, context.Cause(ctx)
}

// grantLocked gives the free slots to those waiting.
func (s *pageSlots) grantLocked() {
	for s.max <= 0 || s.inUse < s.max {
		next := -1
		for i, w := range s.waiting {
			if n := s.held[w.caller]; n < s.perCaller && (next < 0 || n < s.held[s.waiting[next].caller]) {
				next = i
			}
		}
		if next < 0 {
			return
		}
		w := s.waiting[next]
		s.waiting = slices.Delete(s.waiting, next, next+1)
		s.inUse++
		s.held[w.caller]++
		close(w.turn)
	}
}

// callerKey is what callerSlots knows r's caller by: its API key, however the
// header spells the scheme and the space around it, or the credential as sent
// when that is no bearer key (the router refuses it).
func callerKey(r *http.Request) string {
	return cmpOr(bearerToken(r), credential(r))
}

// take takes one of the slots of the caller key names, and returns what gives it
// back; false when the caller has max already.
func (s *callerSlots) take(key string) (release func(), ok bool) {
	k := sha256.Sum256([]byte(key))
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.held[k] >= s.max {
		return nil, false
	}
	s.held[k]++
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.held[k]--; s.held[k] == 0 {
			delete(s.held, k)
		}
	}, true
}

// loopFormat is the loop's format of a surface, and whether it has one.
func loopFormat(ep endpoint.Endpoint) (toolloop.Format, bool) {
	switch ep.Path {
	case endpoint.Chat.Path:
		return toolloop.FormatChat, true
	case endpoint.Anthropic.Path:
		return toolloop.FormatAnthropic, true
	}
	return "", false
}

// metricFormat is a format's metric label.
func metricFormat(f toolloop.Format) string {
	if f == toolloop.FormatAnthropic {
		return metrics.ToolFormatMessages
	}
	return metrics.ToolFormatChat
}

// Error codes of the loop's own answers (design v3 §2.2).
const (
	codeToolsNotEnabled       = "tools_not_enabled"
	codeInvalidN              = "invalid_n"
	codeToolLoopBusy          = "tool_loop_busy"
	codeToolLoopCallerLimit   = "tool_loop_caller_limit"
	codeToolLoopTimeout       = "tool_loop_timeout"
	codeInvalidSealedResponse = "invalid_sealed_response"
	codeProviderError         = "provider_error" // as the router names it
	codePinnedProvider        = "pinned_provider_unavailable"
	codeNoAvailableProvider   = "no_available_provider"
	codeToolBusy              = "tool_busy"
	codeOCRUnavailable        = "ocr_unavailable"
)

// headerShouldRetry: "false" tells an OpenAI-style SDK, which retries a 5xx by
// default, not to send the request again: what failed may have been charged.
const headerShouldRetry = "X-Should-Retry"

// codedEnvelope is the body of the gateway's own loop errors (design v3 E2):
// {"error": {"message", "type", "code"}}, no _0g.
func codedEnvelope(typ, code, msg string) map[string]any {
	e := map[string]any{"message": msg, "type": typ}
	if code != "" {
		e["code"] = code
	}
	return map[string]any{"error": e}
}

// admitLoop decides, for a sealed chat or messages request, whether the loop
// serves it (design v3 6.2): it lists a 0g tool, or attaches a file where
// file_parse is on. One listing a tool that is not on is refused before its
// files are looked at (K6). With file_parse off, a request with a file is left
// to the sealed path, whatever it lists (K7). A request it refuses is answered
// here, and counted (L7), and then handled reports true. files is readsFiles of
// the request: found once, as the messages may be large, and the same after
// PreSeal, which takes no file out of them.
//
// One this gateway's configuration keeps it from serving (a tool not on, or a
// loop or a tool that cannot run) is a 501, but not to a caller that sent
// preferred: that one may yet go out in the clear, where the router may run a
// tool of its own, so it goes on as with no tool on. That is sealed as sent when
// a provider can be sealed to, and else in the clear (transitFallback).
func (l *loopConfig) admitLoop(w http.ResponseWriter, r *http.Request, f toolloop.Format, req wire.Request, stream bool) (in, files, handled bool) {
	listed := toolloop.ListedTools(req["tools"])
	if off := l.off(listed); len(off) > 0 { // K6: before any file is looked for
		if callerTransit(r) == core.TransitPreferred {
			return false, false, false
		}
		refuseOff(w, r, f, off, stream)
		return false, false, true
	}
	files = l.readsFiles(req)
	if len(listed) == 0 && !files {
		return false, false, false
	}
	needs := needs(listed, files)
	why := l.why(needs)
	if why != "" && callerTransit(r) == core.TransitPreferred {
		return false, files, false
	}
	switch {
	case l.files == nil && HasFilePart(req), l.unavailable == "" && l.files != nil && toolloop.HasFiles(req["input"]):
		// K7: with file_parse off, a file part is served as without the loop;
		// so is one the loop cannot read sealed (fileInInput).
		return false, files, false
	case why != "":
		l.refuseUnavailable(w, r, f, needs, stream)
		return false, files, true
	case !nIsOne(req["n"]):
		why := "0g tools are used"
		if len(listed) == 0 {
			why = "a file is attached"
		}
		metrics.ToolLoopResult(metrics.ToolLoopRejected, "E8i", 0, stream, metricFormat(f))
		noteNotRetriable(r.Context())
		writeErrorObject(w, http.StatusBadRequest, codedEnvelope("invalid_request_error", codeInvalidN,
			"n must be 1 when "+why))
		return false, files, true
	}
	if l.refuseTools(w, r, f, req, stream) {
		return false, files, true
	}
	return true, files, false
}

// readsFiles reports whether the loop is to read files req attaches: file_parse
// is on and there is one, found as the router and the loop find it (K8, the
// lenient reading).
func (l *loopConfig) readsFiles(req wire.Request) bool {
	return l.files != nil && toolloop.HasFiles(req["messages"])
}

// needs is the tools a request needs to be able to run: those listed, and
// file_parse for the files it attaches.
func needs(listed map[string]bool, files bool) map[string]bool {
	if files {
		listed = maps.Clone(listed)
		if listed == nil {
			listed = map[string]bool{}
		}
		listed[toolloop.NameFileParse] = true
	}
	return listed
}

// fileInInput reports whether req has a file under a top-level `input`, with
// file_parse on and able to run. The router reads files there, but on
// these endpoints `input` is not sealed, and the loop reads only `messages`: the
// file would reach the router in the clear. Such a request is not the loop's, and
// is refused (refuseInputFile) where WithSealedFilePartRefusal is given, as the
// gateway gives it, but for a caller's preferred: that one goes on as on main,
// and the file reaches the router in the clear. A file_parse that cannot run
// changes nothing for a request that would not be the loop's (K3).
func (l *loopConfig) fileInInput(req wire.Request) bool {
	return l != nil && l.files != nil && l.unavailable == "" && l.broken[toolloop.NameFileParse] == "" && toolloop.HasFiles(req["input"])
}

// off is the tools of listed that are not on, sorted.
func (l *loopConfig) off(listed map[string]bool) []string {
	var off []string
	for name := range listed {
		if !l.on[name] {
			off = append(off, name)
		}
	}
	slices.Sort(off)
	return off
}

// refuseOff answers, and counts as rejected (E8), a request listing the tools
// off, which are not on (design v3 K6). A configuration answer: sending the
// request again changes nothing.
func refuseOff(w http.ResponseWriter, r *http.Request, f toolloop.Format, off []string, stream bool) {
	metrics.ToolLoopResult(metrics.ToolLoopRejected, "E8", 0, stream, metricFormat(f))
	w.Header().Set(headerShouldRetry, "false")
	noteNotRetriable(r.Context())
	writeErrorObject(w, http.StatusNotImplemented, codedEnvelope("gateway_error", codeToolsNotEnabled,
		"0G server tools not enabled on this gateway for encrypted requests: "+strings.Join(off, ", ")))
}

// refuseUnavailable answers, and counts as misconfigured (E8), a request whose
// tools (needs) are on but cannot run here (design v3 K3, K19). When the loop
// itself can, it names those of them that cannot; why is the log's alone.
func (l *loopConfig) refuseUnavailable(w http.ResponseWriter, r *http.Request, f toolloop.Format, listed map[string]bool, stream bool) {
	msg := "0G server tools cannot run on this gateway for encrypted requests"
	if l.unavailable == "" {
		var names []string
		for name := range listed {
			if l.broken[name] != "" {
				names = append(names, name)
			}
		}
		slices.Sort(names)
		msg = "0G server tools that cannot run on this gateway for encrypted requests: " + strings.Join(names, ", ")
	}
	metrics.ToolLoopResult(metrics.ToolLoopMisconfigured, "E8", 0, stream, metricFormat(f))
	w.Header().Set(headerShouldRetry, "false")
	noteNotRetriable(r.Context())
	writeErrorObject(w, http.StatusNotImplemented, codedEnvelope("gateway_error", codeToolsNotEnabled, msg))
}

// admitAdded decides again, for a request admitLoop let in, once its surface's
// PreSeal has added to its tools (a messages tool_addition), as for the
// caller's own: a tool that is not on, or cannot run, is a 501 (K6, K3), but
// leaves the loop for a caller that sent preferred, and a name conflict is
// refused (E8a). Before a slot is taken or any file read.
func (l *loopConfig) admitAdded(w http.ResponseWriter, r *http.Request, f toolloop.Format, req wire.Request, stream bool) (in, handled bool) {
	listed := toolloop.ListedTools(req["tools"])
	off, why := l.off(listed), l.why(listed)
	switch {
	case len(off) == 0 && why == "":
	case callerTransit(r) == core.TransitPreferred:
		return false, false
	case len(off) > 0:
		refuseOff(w, r, f, off, stream)
		return false, true
	default:
		l.refuseUnavailable(w, r, f, listed, stream)
		return false, true
	}
	if l.refuseTools(w, r, f, req, stream) {
		return false, true
	}
	return true, false
}

// refuseTools answers, and counts as rejected (E8a), a request whose tools the
// loop refuses before any round (toolloop.Check), and reports whether it did.
func (l *loopConfig) refuseTools(w http.ResponseWriter, r *http.Request, f toolloop.Format, req wire.Request, stream bool) bool {
	err := toolloop.Check(req)
	if err == nil {
		return false
	}
	status, typ, code, msg := http.StatusBadRequest, "invalid_request_error", "", "the request's tools could not be read"
	var ref *toolloop.Refusal
	if errors.As(err, &ref) {
		status, typ, code, msg = ref.Status, ref.Type, ref.Code, ref.Message
	}
	metrics.ToolLoopResult(metrics.ToolLoopRejected, "E8a", 0, stream, metricFormat(f))
	noteNotRetriable(r.Context())
	writeErrorObject(w, status, codedEnvelope(typ, code, msg))
	return true
}

// nIsOne reports whether a request's `n` lets it run the loop (design v3
// K14b): absent, null, or the number 1.
func nIsOne(raw json.RawMessage) bool {
	if len(raw) == 0 || string(raw) == "null" {
		return true
	}
	var n float64
	return json.Unmarshal(raw, &n) == nil && n == 1
}

// knob is a duration of the loop's that a test may set (SetLoopLimitsForTest
// and the like), read and set atomically.
type knob struct{ d atomic.Int64 }

func newKnob(d time.Duration) *knob {
	k := &knob{}
	k.d.Store(int64(d))
	return k
}

func (k *knob) get() time.Duration { return time.Duration(k.d.Load()) }

// set sets the knob to d and returns what puts it back.
func (k *knob) set(d time.Duration) (restore func()) {
	old := k.d.Swap(int64(d))
	return func() { k.d.Store(old) }
}

// The loop's time limits (design v3 §3).
var (
	// loopLimitBuffered is L1 for a non-streaming loop request: the time one
	// buffered request may take (T6).
	loopLimitBuffered = newKnob(core.BufferedTimeout())
	// loopLimitStream is L1 for a streaming one, as the router bounds a
	// stream (stream_max_duration_seconds); a messages caller's too, though
	// its rounds are buffered (T5).
	loopLimitStream = newKnob(3540 * time.Second)
	// toolCallLimit bounds one tool call, from its preview to its answer (L3).
	toolCallLimit = newKnob(60 * time.Second)
	// fileParseLimit bounds one file-parse attempt likewise (L3f): not the
	// waits between two (T7).
	fileParseLimit = newKnob(60 * time.Second)
	// ocrLimit bounds the reading of all scanned pages of one request, the wait
	// for a slot included.
	ocrLimit = newKnob(60 * time.Second)
	// loopPingInterval: a committed stream gets a ping when nothing else was
	// written for this long (F6).
	loopPingInterval = newKnob(10 * time.Second)
	// loopWriteTimeout bounds each write to the caller (P2a): one that has
	// not gone out by then is a caller gone, and frees the loop's slot.
	loopWriteTimeout = newKnob(30 * time.Second)
)

// The causes of the loop's deadlines (design v3 T1): which one ran out is read
// from the context, never guessed from an error (T2).
var (
	errLoopDeadline      = errors.New("the request with tools or files took longer than the gateway allows")
	errToolCallDeadline  = errors.New("the tool did not answer in time")
	errFileParseDeadline = errors.New("the PDF was not parsed in time")
	errOCRDeadline       = errors.New("the scanned pages were not read in time")
	// errCallerStalled: a write to the caller failed or did not go out in
	// loopWriteTimeout (P2a); the caller is taken as gone (SM9, E17).
	errCallerStalled = errors.New("the caller does not take the response")
)

// routerShapedError reports whether a non-2xx body is one the router wrote
// (design v3 1.1): JSON with an `error` object.
func routerShapedError(body string) bool {
	var e struct {
		Error json.RawMessage `json:"error"`
	}
	return json.Unmarshal([]byte(body), &e) == nil && len(e.Error) > 0 && e.Error[0] == '{'
}

// errorCode is a router error body's error.code, when it is a string.
func errorCode(body string) string {
	var e struct {
		Error struct {
			Code any `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal([]byte(body), &e)
	s, _ := e.Error.Code.(string)
	return s
}

// headerRequestID is the router's X-Request-ID on a call's answer, whether
// core took it (Header) or refused it (AnswerHeader).
func headerRequestID(meta *core.ResponseMeta) string {
	if id := answerRequestID(meta); id != "" {
		return id
	}
	if meta == nil || meta.Header == nil {
		return ""
	}
	return toolloop.SafeRequestID(meta.Header.Get(routerRequestIDHeader))
}

// answerRequestID is the router's request id on a call's answer.
func answerRequestID(meta *core.ResponseMeta) string {
	if meta == nil || meta.AnswerHeader == nil {
		return ""
	}
	return toolloop.SafeRequestID(meta.AnswerHeader.Get(routerRequestIDHeader))
}

// classifyRound is a model round's state (design v3 §1.2, S1, T2): from the
// caller's context, the loop's deadline, whether it was sent (its notify), and
// what core answered. usageSeen: the round streamed, and its usage chunk came.
//
// An answer core read whole decides (T2): an error status with its body, or a
// 200 core could not use. The caller gone and the loop's deadline decide only
// a round with no such answer.
func classifyRound(callerCtx, runCtx context.Context, err error, sent bool, meta *core.ResponseMeta, streamed, usageSeen bool) toolloop.Call {
	c := toolloop.Call{Sent: sent, RequestID: answerRequestID(meta)}
	c.SetTrace(meta.Trace)
	if err == nil {
		c.State, c.Answered, c.Status = toolloop.SM4, true, http.StatusOK
		if streamed && !usageSeen {
			// A stream that ended without its usage chunk: it may have been
			// charged, and cannot be accounted for (SM7).
			c.State = toolloop.SM7
		}
		return c
	}
	var ce *core.Error
	errors.As(err, &ce)
	c.Answered = sent && ce != nil && (ce.Answer || ce.Unusable || ce.Unfinished)
	if c.Answered {
		c.Status = answerStatus(ce)
	}
	switch {
	case c.Answered && ce.Unfinished:
		// A 200 cut before it was read or verified whole is no answer to
		// judge (T2): the deadline that cut it decides, the round answered.
		switch {
		case callerCtx.Err() != nil:
			c.State = toolloop.SM9
		case errors.Is(context.Cause(runCtx), errLoopDeadline):
			c.State = toolloop.SM8
		default:
			c.State = toolloop.SM6
		}
	case c.Answered && ce.Unusable:
		c.State = toolloop.SM7
		if usageSeen {
			c.State = toolloop.SM5
		}
	case c.Answered && ce.Status >= 300:
		c.State = toolloop.SM3
		if !streamed && ce.Status >= 500 && !routerShapedError(ce.Body) {
			c.State = toolloop.SM3a
		}
	case callerCtx.Err() != nil:
		c.State = toolloop.SM9
	case errors.Is(context.Cause(runCtx), errLoopDeadline):
		c.State = toolloop.SM8
	case !sent:
		c.State = toolloop.SM1
	default:
		c.State = toolloop.SM6
	}
	return c
}

// answerStatus is the HTTP status of an answered call's answer: an unusable
// or unfinished one was a 2xx (core.Error.Unusable, Unfinished), which core
// does not record as a status.
func answerStatus(ce *core.Error) int {
	if (ce.Unusable || ce.Unfinished) && ce.Status == 0 {
		return http.StatusOK
	}
	return ce.Status
}

// maxToolUnits is the most units one call of a tool may report (contract §6).
// A page is file-parse's unit.
var maxToolUnits = map[string]int64{toolloop.ToolWebSearch: 1, toolloop.ToolWebFetch: 1, toolloop.ToolFileParse: 200}

// classifyTool is a tool call's state (design v3 §1.3, S1, T2), and its
// output when it is usable (ST5). It checks a 2xx is the tool's own answer
// (wire.MatchToolResponse) with an output object and units in range (ST6);
// the output's shape is the loop's to check (ST7). As for a model round (T2),
// an answer core read whole decides before the caller gone, the request's
// deadline, a sibling's end or the call's own deadline.
func classifyTool(callerCtx, runCtx, callCtx context.Context, tool string, req wire.Request, resp wire.Response, err error,
	sent bool, meta *core.ResponseMeta) (json.RawMessage, toolloop.Call, error) {
	c := toolloop.Call{Sent: sent, RequestID: answerRequestID(meta)}
	if err == nil {
		c.Answered, c.Status = true, http.StatusOK
		c.SetTrace(resp["x_0g_trace"])
		if err := wire.MatchToolResponse(req, resp); err != nil {
			c.State = toolloop.ST6
			metrics.ToolResponseRefusal(tool, metrics.ToolRefusalWrongTool)
			return nil, c, fmt.Errorf("the answer is not the tool's: %w", err)
		}
		var output map[string]json.RawMessage
		var usage struct {
			Units json.RawMessage `json:"units"`
		}
		ok := json.Unmarshal(resp["output"], &output) == nil && output != nil &&
			json.Unmarshal(resp["usage"], &usage) == nil
		if ok {
			// The raw text: a string holding a number ("1"), or null, is
			// not an integer and does not parse (contract §6).
			n, nerr := json.Number(usage.Units).Int64()
			ok = nerr == nil && n >= 0 && n <= maxToolUnits[tool]
		}
		if !ok {
			c.State = toolloop.ST6
			metrics.ToolResponseRefusal(tool, metrics.ToolRefusalInvalidOutput)
			return nil, c, errors.New("the answer has no output object, or its units are out of range")
		}
		c.State = toolloop.ST5
		return resp["output"], c, nil
	}
	var ce *core.Error
	errors.As(err, &ce)
	c.Answered = sent && ce != nil && (ce.Answer || ce.Unusable || ce.Unfinished)
	if c.Answered {
		c.Status = answerStatus(ce)
		c.InputRefused = c.Status == http.StatusBadRequest && errorCode(ce.Body) == "invalid_tool_input"
	}
	switch {
	case c.Answered && ce.Unfinished:
		// A 200 whose body or §8 signature the call's time, or the request's,
		// cut (T2): no complete answer, so ST8, answered (S3: a 200 came, and
		// the router charges a tool before it), and the model is told. The
		// caller gone and a sibling's end are as for any call in flight.
		switch {
		case callerCtx.Err() != nil:
			c.State = toolloop.ST9
		case toolloop.SiblingEnded(callCtx):
			c.State = toolloop.STSibling
		default:
			c.State = toolloop.ST8
		}
	case c.Answered && ce.Unusable:
		c.State = toolloop.ST6
		if errors.Is(err, core.ErrToolResponseMembers) {
			c.State = toolloop.ST7 // L5a
			metrics.ToolResponseRefusal(tool, metrics.ToolRefusalInvalidOutput)
		} else {
			metrics.ToolResponseRefusal(tool, metrics.ToolRefusalUnusable)
		}
	case c.Answered && ce.Status >= 400:
		c.State = toolloop.ST3
		if code := errorCode(ce.Body); ce.Status >= 500 && (code == "" || code == "billing_error") {
			c.State = toolloop.ST4 // may come after the charge (X21)
		}
	case callerCtx.Err() != nil, errors.Is(context.Cause(runCtx), errLoopDeadline):
		c.State = toolloop.ST9
	case toolloop.SiblingEnded(callCtx):
		c.State = toolloop.STSibling
	case errors.Is(context.Cause(callCtx), errToolCallDeadline), errors.Is(context.Cause(callCtx), errFileParseDeadline):
		c.State = toolloop.ST8a
		if sent {
			c.State = toolloop.ST8
		}
	case !sent:
		// No provider of the tool could be sealed to (ErrNoToolProvider, an
		// empty or failed preview, core's 503): nothing went out.
		c.State = toolloop.ST2
	default:
		c.State = toolloop.ST8
	}
	return nil, c, err
}

// fileParseState is a file-parse call's Call in the states of design v3 §1.4,
// from what classifyTool made of it (§1.3) and, for one cut short, from why.
func fileParseState(callCtx context.Context, c toolloop.Call, err error) toolloop.Call {
	var code string
	if ce := (*core.Error)(nil); errors.As(err, &ce) {
		code = errorCode(ce.Body)
	}
	switch c.State {
	case toolloop.ST5:
		c.State = toolloop.SF6
	case toolloop.ST6, toolloop.ST7:
		c.State = toolloop.SF7
	case toolloop.ST2:
		c.State = toolloop.SF9a
	case toolloop.ST3:
		switch {
		case c.Status == http.StatusTooManyRequests && code == codeToolBusy:
			c.State = toolloop.SF4
		case c.Status == http.StatusBadRequest && (code == toolloop.CodeFileParseFailed || code == toolloop.CodeUnsupportedFileType):
			c.State, c.Code = toolloop.SF5, code
		default:
			c.State = toolloop.SF9b
		}
	case toolloop.ST4:
		c.State = toolloop.SF9c
	case toolloop.ST8a:
		c.State = toolloop.SF8a
	case toolloop.ST8:
		c.State = toolloop.SF10
		switch cause := context.Cause(callCtx); {
		case errors.Is(cause, errFileParseDeadline):
			c.State = toolloop.SF8
		case errors.Is(cause, errLoopDeadline):
			c.State = toolloop.ST9 // a 200 cut while it was read (T2): E13
		}
	}
	return c // ST9: the request's own end
}

// precheckFiles asks, before a slot is taken and any file is read, whether round
// 1 can be sealed and pinned (design v3 E3a): a PDF is otherwise sealed, parsed
// and charged for a request that then cannot be sent. It reports whether to go
// on; when not, the request was answered, in the clear when fallback allows it,
// and counted.
func (l *loopConfig) precheckFiles(ctx context.Context, w http.ResponseWriter, r *http.Request, f toolloop.Format, c *core.Client,
	req wire.Request, stream bool, o options, fallback func(error) bool) bool {
	rctx := core.WithCandidateFilter(ctx, hasAddress)
	if fallback != nil {
		rctx = core.WithPlaintextPermitted(rctx)
	}
	err := c.Sealable(rctx, req)
	if err == nil {
		return true
	}
	lr := &loopRun{stream: stream, format: metricFormat(f), result: metrics.ToolLoopFailedResult}
	defer lr.count()
	defer func() { noteLoopFailure(r.Context(), lr.failure) }()
	noteNotRetriable(r.Context())
	lf := classifyLoopFailure(ctx, &toolloop.RoundFailure{State: toolloop.SM1, Err: err}, err, nil)
	lr.failure = lf.code
	switch {
	case lf.clientGone:
		lr.result = metrics.ToolLoopClientGone
		noteClientGone(ctx)
		return false
	case lf.code == "E9a" && fallback != nil && errors.Is(err, core.ErrNoEncryptedProvider):
		// Set before the hand-over: what that path does, a panic included, is
		// its own.
		lr.result, lr.failure = metrics.ToolLoopPlaintext, "E3a"
		if fallback(err) {
			return false
		}
		lr.result, lr.failure = metrics.ToolLoopFailedResult, lf.code
	}
	noteUnsentStatus(ctx, err)
	writeLoopFailure(w, r, o, f, nil, false, lf, nil)
	return false
}

// toolHeaders is h without what a tool call must not carry: the caller's
// provider directives are about its model (a tool row has no identity, and
// one would make the router refuse it), and a tool call is sealed whatever the
// caller's encrypted-transit says.
func toolHeaders(h http.Header) http.Header {
	out := h.Clone()
	for k := range out {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "x-0g-provider-") || lk == strings.ToLower(HeaderEncryptedTransit) {
			delete(out, k)
		}
	}
	return out
}

// toolContext is ctx for a call of the loop's own (a tool, a scanned page), not
// about the caller's model.
func toolContext(ctx context.Context) context.Context {
	if h := toolHeaders(core.ForwardedHeadersFrom(ctx)); len(h) > 0 {
		ctx = core.WithForwardedHeaders(ctx, h)
	} else {
		ctx = core.WithoutForwardedHeaders(ctx)
	}
	return core.WithCandidateFilter(ctx, nil)
}

// headerProviderAddress and headerProviderIdentity are the router's
// provider pin, both halves (design v3 S6).
const (
	headerProviderAddress  = "X-0G-Provider-Address"
	headerProviderIdentity = "X-0G-Provider-Identity"
)

// roundPin is the provider round 1 was served by: its address and the
// router's provider_identity (nil: the router named none).
type roundPin struct {
	address  string
	identity *string
}

// matches reports whether p is the pinned provider: the address in any case,
// the identity exactly (S6).
func (p roundPin) matches(c core.Provider) bool {
	if !strings.EqualFold(c.Address, p.address) {
		return false
	}
	if p.identity == nil || c.RouterProviderIdentity == nil {
		return p.identity == nil && c.RouterProviderIdentity == nil
	}
	return *p.identity == *c.RouterProviderIdentity
}

// headers is h with the pin: the router's preview is asked for this provider
// only. With no identity named, the caller's X-0G-Provider-Identity, if any,
// stays: round 1 was asked and sent with it (core leaves a forwarded identity
// it does not know alone), so the rounds after it are asked the same way.
func (p roundPin) headers(h http.Header) http.Header {
	out := h.Clone()
	if out == nil {
		out = http.Header{}
	}
	out.Set(headerProviderAddress, p.address)
	if p.identity != nil {
		out.Set(headerProviderIdentity, *p.identity)
	}
	return out
}

// hasAddress is round 1's candidate filter (design v3 S5): a provider with no
// address could not be pinned for the rounds after it.
func hasAddress(p core.Provider) bool { return p.Address != "" }

// loopWriter is a streaming loop request's response: committed once, then
// written by one writer at a time, with a ping whenever nothing else was
// written for loopPingInterval (F6). Each write is given loopWriteTimeout
// (P2a); one that fails, or does not go out in time, tells gone.
type loopWriter struct {
	w  http.ResponseWriter
	fl http.Flusher
	// gone is told once a write to the caller failed: the loop ends as for a
	// caller gone (SM9, E17), and gives back its slot.
	gone func()

	mu        sync.Mutex
	committed bool
	failed    bool // a write to the caller failed
	parsed    bool // a PDF was parsed: said as the stream is committed (F6)
	last      time.Time
	done      chan struct{}
	stopOnce  sync.Once
	wg        sync.WaitGroup
}

// writeFailed reports whether a write to the caller has failed.
func (s *loopWriter) writeFailed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.failed
}

func newLoopWriter(w http.ResponseWriter, fl http.Flusher, gone func()) *loopWriter {
	return &loopWriter{w: w, fl: fl, gone: gone, done: make(chan struct{})}
}

// extendWriteDeadline gives the next write to w loopWriteTimeout (P2a). A
// writer that cannot take a deadline is written to as it is.
func extendWriteDeadline(w http.ResponseWriter) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(loopWriteTimeout.get()))
}

// writeChunk is how much of an answer one loopWriteTimeout covers.
const writeChunk = 64 << 10

// writeInChunks writes b to w, each writeChunk of it given loopWriteTimeout
// (P2a): a caller that reads at least that much in that time gets the whole
// answer, however large, and one that stops is still found out.
func writeInChunks(w http.ResponseWriter, b []byte) error {
	for first := true; first || len(b) > 0; first = false {
		n := min(len(b), writeChunk)
		extendWriteDeadline(w)
		if _, err := w.Write(b[:n]); err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}

// commit sends the 200 once (E1), with X-Should-Retry: false (E5: what fails
// after it is answered in frames, and taken as maybe charged). ping writes a
// first byte at once, for a front proxy holding the head back until one.
func (s *loopWriter) commit(ping bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.commitLocked(ping)
}

func (s *loopWriter) commitLocked(ping bool) {
	if s.committed {
		return
	}
	s.committed = true
	h := s.w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache")
	h.Set("X-Accel-Buffering", "no")
	h.Set(headerShouldRetry, "false")
	extendWriteDeadline(s.w)
	s.w.WriteHeader(http.StatusOK)
	if ping {
		_ = s.writeLocked(": ping\n\n")
	} else {
		s.flushLocked()
		s.last = time.Now()
	}
	if s.parsed {
		_ = s.writeLocked(": 0g file_parse\n\n")
	}
	select {
	case <-s.done:
		return // stopped: the end follows at once
	default:
	}
	s.wg.Add(1)
	go s.pings()
}

func (s *loopWriter) pings() {
	defer s.wg.Done()
	interval := loopPingInterval.get()
	t := time.NewTimer(interval)
	defer t.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-t.C:
		}
		// Due loopPingInterval after the last write, whatever it was.
		s.mu.Lock()
		wait := interval - time.Since(s.last)
		if wait <= 0 {
			_ = s.writeLocked(": ping\n\n")
			wait = interval
		}
		s.mu.Unlock()
		t.Reset(wait)
	}
}

// writeLocked writes text and flushes it, a chunk at a time within
// loopWriteTimeout (P2a, writeInChunks). A write that fails is the caller gone:
// nothing more is written.
func (s *loopWriter) writeLocked(text string) error {
	if s.failed {
		return errCallerStalled
	}
	err := writeInChunks(s.w, []byte(text))
	if err != nil {
		s.failLocked()
	} else {
		err = s.flushLocked()
	}
	s.last = time.Now()
	return err
}

// flushLocked flushes what was written, noting a failure as writeLocked does.
func (s *loopWriter) flushLocked() error {
	err := http.NewResponseController(s.w).Flush()
	if errors.Is(err, http.ErrNotSupported) {
		s.fl.Flush()
		err = nil
	}
	if err != nil {
		s.failLocked()
	}
	return err
}

// failLocked notes the caller gone, once.
func (s *loopWriter) failLocked() {
	if s.failed {
		return
	}
	s.failed = true
	if s.gone != nil {
		s.gone()
	}
}

// data writes one SSE event (name "" for chat's unnamed ones), committing
// first when it has not been.
func (s *loopWriter) data(name string, payload []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.commitLocked(false)
	var b strings.Builder
	if name != "" {
		fmt.Fprintf(&b, "event: %s\n", name)
	}
	fmt.Fprintf(&b, "data: %s\n\n", payload)
	return s.writeLocked(b.String())
}

// raw writes bytes already framed as SSE.
func (s *loopWriter) raw(b []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.commitLocked(false)
	return s.writeLocked(string(b))
}

// progress announces a tool call by its function name only (F6), once the
// stream is committed.
func (s *loopWriter) progress(function string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.committed {
		_ = s.writeLocked(": 0g " + function + "\n\n")
	}
}

// fileParsed has the commit say that a PDF was parsed (F6): files are read
// before it, when nothing can be written.
func (s *loopWriter) fileParsed() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.parsed = true
}

func (s *loopWriter) isCommitted() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.committed
}

// stop ends the pings for good. The caller writes next.
func (s *loopWriter) stop() {
	s.stopOnce.Do(func() { close(s.done) })
	s.wg.Wait()
}

// loopRun is one loop request's outcome, counted once as it leaves
// serveLoop (design v3 L7).
type loopRun struct {
	stream  bool
	format  string
	result  string
	failure string
	round   int
	calls   []toolloop.Call
}

func (lr *loopRun) count() {
	metrics.ToolLoopResult(lr.result, lr.failure, lr.round, lr.stream, lr.format)
	if lr.result == metrics.ToolLoopCompleted || lr.result == metrics.ToolLoopPlaintext {
		return
	}
	ch := toolloop.ChargeOf(lr.calls)
	if ch == toolloop.ChargeNone {
		return
	}
	metrics.ToolLoopFailedCharged(chargeLabel(ch), lr.failure, lr.stream, lr.format)
	for _, c := range lr.calls {
		cc := c.Charge()
		if cc == toolloop.ChargeNone {
			continue
		}
		switch {
		case c.Billed:
			cost, err := strconv.ParseFloat(c.TotalCost, 64)
			if err != nil {
				cost = -1 // counted as unknown
			}
			metrics.ToolLoopFailedCall(c.Kind, chargeLabel(cc), c.Currency, cost)
		case c.Free():
			metrics.ToolLoopFailedFreeCall(c.Kind, chargeLabel(cc))
		default:
			metrics.ToolLoopFailedCall(c.Kind, chargeLabel(cc), "", 0)
		}
	}
}

func chargeLabel(c toolloop.Charge) string {
	if c == toolloop.ChargeCharged {
		return metrics.ToolChargeCharged
	}
	return metrics.ToolChargeMaybe
}

// serveLoop serves one sealed request through the tool loop. ctx carries the
// caller's credential and forwarded headers, and nothing else of the sealed
// path: each call sets its own options on a context of its own (design v3
// C8). files: the loop reads the files of req (admitLoop). fallback is the
// caller's preferred, or nil.
//
// An answer of the loop carries neither X-Provider, ZG-Res-Key nor the router
// headers a single round passes on (contract v2 §5.9, E6): after several calls
// they describe one of them, not the body returned.
func serveLoop(ctx context.Context, w http.ResponseWriter, r *http.Request, f toolloop.Format, c *core.Client,
	req wire.Request, files, stream bool, o options, fallback func(error) bool) {
	lr := &loopRun{stream: stream, format: metricFormat(f), result: metrics.ToolLoopFailedResult}
	defer lr.count()
	// L4: how the request ended (its E code) is on its access-log line too,
	// whether it was answered with a status or in a frame.
	defer func() { noteLoopFailure(r.Context(), lr.failure) }()
	lp := o.loop
	// E22: whatever it ends in, a loop request is not the auto retry's to
	// send again; nor is one that went to the clear (E3b) afterwards.
	noteNotRetriable(r.Context())

	// P1: a slot, before anything is read or sent (a request with a file has
	// had its preview: precheckFiles); given back as soon as
	// loop.Run returns (E21), and on every other exit, a panic included.
	// The caller's own cap comes first: a caller at it is told so (429, its own
	// doing), whether or not the gateway is full (503).
	callerRelease := func() {}
	if lp.callers != nil {
		var ok bool
		if callerRelease, ok = lp.callers.take(callerKey(r)); !ok {
			lr.result, lr.failure = metrics.ToolLoopShedResult, "E8j"
			markShed(r.Context())
			w.Header().Set("Retry-After", strconv.Itoa(retryAfterSeconds()))
			writeErrorObject(w, http.StatusTooManyRequests, codedEnvelope("rate_limit_error", codeToolLoopCallerLimit,
				"too many of your requests with tools or files are in progress; retry when one has finished"))
			return
		}
	}
	if lp.slots != nil {
		select {
		case lp.slots <- struct{}{}:
		default:
			callerRelease()
			lr.result, lr.failure = metrics.ToolLoopShedResult, "E8c"
			markShed(r.Context()) // the limiter working: logged so (shed=true)
			w.Header().Set("Retry-After", strconv.Itoa(retryAfterSeconds()))
			writeErrorObject(w, http.StatusServiceUnavailable, codedEnvelope("gateway_error", codeToolLoopBusy,
				"too many requests with tools or files are in progress on this gateway; retry shortly"))
			return
		}
	}
	// The in-flight gauge counts the slots taken (L7): it goes down with the
	// slot, once, before the slot is free for another request to count, so
	// it never reads above the limit.
	metrics.ToolLoopStarted()
	var releaseOnce sync.Once
	release := func() {
		releaseOnce.Do(func() {
			metrics.ToolLoopFinished()
			if lp.slots != nil {
				<-lp.slots
			}
			callerRelease()
		})
	}
	defer release()

	// callerCtx ends when the caller goes away, or stops taking the response
	// (P2a: a write that failed or did not go out in time). Every call and the
	// loop's deadline are under it.
	callerCtx, leave := context.WithCancelCause(ctx)
	defer leave(nil)
	ctx = callerCtx

	var out *loopWriter
	if stream {
		fl, ok := w.(http.Flusher)
		if !ok {
			lr.failure = "E19"
			writeErrorObject(w, http.StatusInternalServerError, codedEnvelope("gateway_error", "", "streaming not supported by server"))
			return
		}
		out = newLoopWriter(w, fl, func() { leave(errCallerStalled) })
		defer out.stop() // also on a panic: the pings must not outlive the handler
	}
	// head: whether a buffered answer's head went out (a stream's is
	// out.isCommitted()).
	var head *headWatch
	if out == nil {
		head = &headWatch{ResponseWriter: w}
		w = head
	}
	// E18: a panic of the loop's own is a 500 with x_0g_trace, or an error
	// frame once committed; the slot and the pings are given back by
	// the defers above. Once a buffered answer's head went out nothing more
	// is written: an error body after it would be appended to the answer.
	// The panic is logged, with its stack, either way.
	var calls []toolloop.Call
	// handedOff: the request went to the clear (E3b); what that path does,
	// a panic included, is its own.
	var handedOff bool
	defer func() {
		p := recover()
		if p == nil {
			return
		}
		if handedOff {
			lr.result, lr.failure = metrics.ToolLoopPlaintext, "E3b"
		}
		if err, ok := p.(error); handedOff || (ok && errors.Is(err, http.ErrAbortHandler)) {
			// The connection is to be aborted, not answered (net/http).
			panic(p)
		}
		notePanic(r.Context(), fmt.Sprint(p), debug.Stack())
		lr.result, lr.failure, lr.calls = metrics.ToolLoopFailedResult, "E18", calls
		noteLoopOutcome(ctx, nil, calls) // L4
		if out != nil {
			out.stop()
		}
		if head != nil && head.sent() {
			return
		}
		writeLoopFailure(w, nil, options{}, f, out, out != nil && out.isCommitted(),
			loopFailure{code: "E18", status: http.StatusInternalServerError,
				env: codedEnvelope("gateway_error", "", "the request could not be completed")}, calls)
	}()

	limit := loopLimitBuffered.get()
	if stream {
		limit = loopLimitStream.get()
	}
	runCtx, cancel := context.WithTimeoutCause(ctx, limit, errLoopDeadline)
	defer cancel()

	chatStream := stream && f == toolloop.FormatChat
	var cs *toolloop.ChatStream
	// emitFailed: a write of the chat stream to the caller failed (the caller
	// gone, P2a), as against a frame the loop could not take (F4).
	var emitFailed atomic.Bool
	if chatStream {
		cs = &toolloop.ChatStream{IncludeUsage: includeUsage(req), Emit: func(b []byte) error {
			err := out.data("", b)
			if err != nil {
				emitFailed.Store(true)
			}
			return err
		}}
	}
	var (
		pin      *roundPin
		roundErr error // the last model round's error, for an answer that passes it on
	)
	runTool := func(ctx context.Context, tool string, input map[string]any) (json.RawMessage, toolloop.Call, error) {
		tc := lp.tools[tool]
		if tc == nil {
			return nil, toolloop.Call{State: toolloop.ST2}, fmt.Errorf("no client for the tool %q", tool)
		}
		in, err := json.Marshal(input)
		if err != nil {
			return nil, toolloop.Call{State: toolloop.ST2}, err
		}
		name, _ := json.Marshal(tool)
		treq := wire.Request{"tool": name, "input": in}
		meta := &core.ResponseMeta{}
		var sent atomic.Bool
		tctx := core.WithAttemptNotify(core.WithResponseMeta(toolContext(ctx), meta), func(core.Provider) { sent.Store(true) })
		resp, err := tc.Complete(tctx, treq)
		output, call, err := classifyTool(callerCtx, runCtx, ctx, tool, treq, resp, err, sent.Load(), meta)
		call.AnswerID = headerRequestID(meta)
		return output, call, err
	}
	loop := &toolloop.Loop{
		Format:       f,
		StreamRounds: chatStream,
		Observe:      metrics.ToolLoopCall,
		Refused:      metrics.ToolResponseRefusal,
		CallContext: func(ctx context.Context) (context.Context, context.CancelFunc) {
			return context.WithTimeoutCause(ctx, toolCallLimit.get(), errToolCallDeadline)
		},
		Model: func(ctx context.Context, round int, final bool, rq wire.Request) (map[string]any, toolloop.Call, error) {
			rctx := ctx
			if pin == nil {
				rctx = core.WithCandidateFilter(rctx, hasAddress)
				if fallback != nil {
					// Round 1 only: once anything was sent sealed, the
					// request is sealed or fails (E4).
					rctx = core.WithPlaintextPermitted(rctx)
				}
			} else {
				p := *pin
				rctx = core.WithForwardedHeaders(rctx, p.headers(core.ForwardedHeadersFrom(ctx)))
				rctx = core.WithCandidateFilter(rctx, p.matches)
			}
			meta := &core.ResponseMeta{}
			noteMeta(ctx, meta)
			var sent atomic.Bool
			// A round's 200 is held whole, so it is bounded (L5): a stream's
			// by ChatStream, a buffered one's as core reads it.
			rctx = core.WithResponseMeta(core.WithResponseLimit(core.WithoutRetryAfterAnswer(rctx), toolloop.MaxRoundBytes), meta)
			rctx = core.WithAttemptNotify(rctx, func(core.Provider) {
				sent.Store(true)
				if out != nil && !chatStream {
					out.commit(true) // messages: committed as round 1 is sent (E1, D8)
				}
			})
			var (
				resp      map[string]any
				err       error
				decodeErr error // the verified answer does not decode (M6), or is an error
				usageSeen bool
				framed    bool // a frame of the round's 200 came
				// frameErr: the round's frames ended it, not a write to the
				// caller: one the loop cannot take (F4, L5).
				frameErr error
			)
			if chatStream {
				cs.BeginRound()
				emitFailed.Store(false)
				err = c.CompleteStream(rctx, rq, func(fr wire.Response) error {
					framed = true
					// E1: committed as round 1's first frame comes, whether
					// or not it has anything for the caller (a tool call's
					// fragment has not).
					out.commit(false)
					b, err := json.Marshal(fr)
					if err == nil {
						err = cs.Frame(b)
					}
					if err != nil && !emitFailed.Load() {
						frameErr = fmt.Errorf("%w: %w", toolloop.ErrRoundRefused, err)
						return frameErr
					}
					return err
				})
				usageSeen = cs.UsageSeen()
				if err == nil {
					resp = cs.EndRound()
				}
			} else {
				var wr wire.Response
				if wr, err = c.Complete(rctx, rq); err == nil {
					var b []byte
					if b, decodeErr = json.Marshal(wr); decodeErr == nil {
						if resp, decodeErr = toolloop.Decode(b); decodeErr == nil {
							decodeErr = toolloop.CheckRound(f, resp)
						}
					}
					if decodeErr == nil && out != nil && toolloop.IsProviderError(resp) {
						// Framed as a stream it would be an empty answer. A
						// caller who asked for no stream gets it as it is.
						decodeErr = toolloop.ErrProviderError
					}
				}
			}
			// The state is core's answer alone; a verified answer that does
			// not decode as an object, that has more tool calls than a round may
			// (L5), or that is an error to be framed as a stream, is unusable
			// for the loop (SM7), and is
			// named, its request_id kept, as any answer is.
			call := classifyRound(callerCtx, runCtx, err, sent.Load(), meta, chatStream, usageSeen)
			call.AnswerID = headerRequestID(meta)
			call.SetProvider(meta.Provider, meta.RouterProviderIdentity, meta.Trace)
			if decodeErr != nil && call.State == toolloop.SM4 {
				call.State = toolloop.SM7
				err = decodeErr
			}
			if framed && !call.Answered {
				// The round's 200 came, and its frames: answered, though the
				// frame handler ended it (S3).
				call.Answered, call.Status = true, http.StatusOK
			}
			if frameErr != nil && call.State != toolloop.SM9 && call.State != toolloop.SM8 {
				// A frame the loop cannot take, or past what it holds of a
				// round (L5, F4): a 200 it cannot use, charged once its usage
				// chunk came. What the frame was is not the caller's to read.
				call.State = toolloop.SM7
				if usageSeen {
					call.State = toolloop.SM5
				}
				err = frameErr
			}
			if call.State == toolloop.SM4 && pin == nil {
				pin = &roundPin{address: meta.Provider, identity: meta.RouterProviderIdentity}
			}
			roundErr = err
			return resp, call, err
		},
		Tool: func(ctx context.Context, _ int, tool string, input map[string]any) (json.RawMessage, toolloop.Call, error) {
			return runTool(ctx, tool, input)
		},
	}
	if files {
		loop.Files, loop.Caller = lp.files, callerKey(r)
		loop.FileContext = func(ctx context.Context) (context.Context, context.CancelFunc) {
			return context.WithTimeoutCause(ctx, fileParseLimit.get(), errFileParseDeadline)
		}
		loop.File = func(ctx context.Context, input map[string]any) (json.RawMessage, toolloop.Call, error) {
			// Past either cap the call is busy (SF3), and tried again as one
			// file-parse is busy for; neither slot is held in between.
			if lp.pdfCallers != nil {
				release, ok := lp.pdfCallers.take(callerKey(r))
				if !ok {
					return nil, toolloop.Call{State: toolloop.SF3}, errors.New("the gateway is parsing as many PDFs of this caller as it may")
				}
				defer release()
			}
			if lp.pdfSlots != nil {
				select {
				case lp.pdfSlots <- struct{}{}:
					defer func() { <-lp.pdfSlots }()
				default:
					return nil, toolloop.Call{State: toolloop.SF3}, errors.New("the gateway is parsing as many PDFs as it may")
				}
			}
			output, call, err := runTool(ctx, toolloop.ToolFileParse, input)
			call = fileParseState(ctx, call, err)
			if call.State == toolloop.SF6 && out != nil {
				out.fileParsed()
			}
			return output, call, err
		}
	}
	if ocr := lp.tools[toolloop.ToolFileOCR]; files && ocr != nil {
		loop.OCRContext = func(ctx context.Context) (context.Context, context.CancelFunc) {
			return context.WithTimeoutCause(ctx, ocrLimit.get(), errOCRDeadline)
		}
		// One scanned page: sealed or not sent, whatever the caller permits, and
		// not sent again once it may have been charged for.
		loop.OCR = func(ctx context.Context, page func() wire.Request) (wire.Response, toolloop.Call, error) {
			release, err := lp.ocrSlots.take(ctx, callerKey(r))
			switch {
			case err == nil:
			case callerCtx.Err() != nil:
				return nil, toolloop.Call{State: toolloop.SM9}, err
			case runCtx.Err() != nil:
				return nil, toolloop.Call{State: toolloop.SM8}, err
			default:
				return nil, toolloop.Call{State: toolloop.SF3}, err
			}
			defer release()
			meta := &core.ResponseMeta{}
			var sent atomic.Bool
			octx := core.WithResponseLimit(core.WithoutRetryAfterAnswer(toolContext(ctx)), toolloop.MaxOCRAnswerBytes)
			octx = core.WithAttemptNotify(core.WithResponseMeta(octx, meta), func(core.Provider) { sent.Store(true) })
			resp, err := ocr.Complete(octx, page())
			call := classifyRound(callerCtx, runCtx, err, sent.Load(), meta, false, false)
			call.AnswerID = headerRequestID(meta)
			if call.State == toolloop.SM6 && call.Answered {
				call.State = toolloop.SM7 // a 200 the time for the pages cut
			}
			if ce := (*core.Error)(nil); call.State == toolloop.SM1 && previewRefused(err) && errors.As(err, &ce) {
				call.Status = ce.Status
			}
			return resp, call, err
		}
	}
	if out != nil {
		loop.Progress = out.progress
	}
	res, err := loop.Run(runCtx, req)
	calls = res.Calls
	noteToolFailures(r.Context(), res.Calls)
	if in := (*toolloop.Internal)(nil); errors.As(err, &in) && in.Stack != nil {
		// A panic Run recovered (E18): logged as one here would be.
		notePanic(r.Context(), in.Err.Error(), in.Stack)
	}
	release()
	if out != nil {
		out.stop()
	}
	lr.calls, lr.round = res.Calls, res.Rounds
	committed := out != nil && out.isCommitted()

	if err == nil {
		lr.result, lr.failure = metrics.ToolLoopCompleted, ""
		noteLoopOutcome(ctx, lastOf(res.Calls, toolloop.KindModel), res.Calls)
		writeLoopAnswer(callerCtx, w, f, out, cs, res, lr)
		if lr.result == metrics.ToolLoopCompleted {
			// Counted once the answer went out: one that could not be
			// written is no completion (8.1).
			recordCompletion(ctx, nil)
		}
		return
	}

	lf := classifyLoopFailure(callerCtx, err, roundErr, res.Calls)
	lr.failure, lr.round = lf.code, lf.round
	if lf.code == "E9a" && fallback != nil && lf.round == 1 && !committed && !anySent(res.Calls) &&
		errors.Is(roundErr, core.ErrNoEncryptedProvider) {
		// E3b: nothing could be sealed, nothing was sent, and the caller
		// permits plaintext: the request goes out in the clear as sent, and
		// the router runs its tools. The slot is already free (P2).
		handedOff = true
		if fallback(roundErr) {
			lr.result, lr.failure = metrics.ToolLoopPlaintext, "E3b"
			return
		}
		handedOff = false // it did not take the request: still the loop's
	}
	if lf.clientGone {
		lr.result = metrics.ToolLoopClientGone
		// E17: nothing is written; the ids of what may have been charged
		// are logged all the same (L4).
		noteLoopOutcome(ctx, lf.call, res.Calls)
		noteClientGone(ctx)
		return
	}
	if lf.code == "E8a" || lf.code == "E8d" {
		lr.result = metrics.ToolLoopRejected
	}
	// The completions metric counts a loop request that completed (8.1); a
	// failed one is counted by the loop's own (L7).
	noteLoopOutcome(ctx, lf.call, res.Calls)
	noteUnsentStatus(ctx, lf.coreErr)
	noteNotRetriable(r.Context())
	writeLoopFailure(w, r, o, f, out, committed, lf, res.Calls)
}

// headWatch notes whether a buffered loop answer's head went out: a
// WriteHeader of a final status, or a Write, that returned; or, for one that
// panicked part way, what the access log's recorder below it saw go through
// (statusRecorder.wroteHeader), when it is there.
type headWatch struct {
	http.ResponseWriter
	wrote atomic.Bool
}

func (h *headWatch) WriteHeader(code int) {
	h.ResponseWriter.WriteHeader(code)
	if code >= 200 {
		h.wrote.Store(true)
	}
}

func (h *headWatch) Write(b []byte) (int, error) {
	n, err := h.ResponseWriter.Write(b)
	h.wrote.Store(true)
	return n, err
}

func (h *headWatch) sent() bool {
	if h.wrote.Load() {
		return true
	}
	for w := h.ResponseWriter; w != nil; {
		if rec, ok := w.(*statusRecorder); ok {
			return rec.wroteHeader
		}
		u, ok := w.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			return false
		}
		w = u.Unwrap()
	}
	return false
}

// Unwrap is for http.ResponseController (the write deadline, P2a) and the
// access log's record (logFromWriter).
func (h *headWatch) Unwrap() http.ResponseWriter { return h.ResponseWriter }

// includeUsage reports whether a chat caller asked for the usage chunk.
func includeUsage(req wire.Request) bool {
	var so struct {
		IncludeUsage bool `json:"include_usage"`
	}
	return json.Unmarshal(req["stream_options"], &so) == nil && so.IncludeUsage
}

// anySent reports whether anything of the request went out sealed.
func anySent(calls []toolloop.Call) bool {
	for _, c := range calls {
		if c.Sent || c.SentBefore {
			return true
		}
	}
	return false
}

// lastOf is the last call of kind, or nil.
func lastOf(calls []toolloop.Call, kind string) *toolloop.Call {
	for i := len(calls) - 1; i >= 0; i-- {
		if calls[i].Kind == kind {
			return &calls[i]
		}
	}
	return nil
}

// writeLoopAnswer writes a completed loop's answer (design v3 §4).
func writeLoopAnswer(ctx context.Context, w http.ResponseWriter, f toolloop.Format, out *loopWriter, cs *toolloop.ChatStream, res *toolloop.Result, lr *loopRun) {
	var err error
	switch {
	case out == nil:
		var b []byte
		if b, err = json.Marshal(toolloop.Answer(f, res.Response, res.Calls, res.Annotations)); err == nil {
			w.Header().Set("Content-Type", "application/json")
			if werr := writeInChunks(w, b); werr != nil { // P2a
				lr.result, lr.failure = metrics.ToolLoopClientGone, "E17"
				// Charged, and the caller did not get it: the calls' ids are
				// logged, as for any request that failed so (L4).
				noteLoopOutcome(ctx, lastOf(res.Calls, toolloop.KindModel), res.Calls)
			}
			return
		}
	case cs != nil:
		err = cs.Close(res.Response, res.Calls, res.Annotations)
	default:
		var b []byte
		if b, err = toolloop.MessagesStream(res.Response, res.Calls, res.Annotations); err == nil {
			err = out.raw(b)
		}
	}
	if err == nil {
		return
	}
	if ctx.Err() != nil || (out != nil && out.writeFailed()) {
		// The caller is gone, or its connection is: E17, nothing more is
		// written; the calls' ids are logged (L4).
		lr.result, lr.failure = metrics.ToolLoopClientGone, "E17"
		noteLoopOutcome(ctx, lastOf(res.Calls, toolloop.KindModel), res.Calls)
		return
	}
	lr.result, lr.failure = metrics.ToolLoopFailedResult, "E18"
	noteLoopOutcome(ctx, nil, res.Calls) // L4
	writeLoopFailure(w, nil, options{}, f, out, out != nil && out.isCommitted(),
		loopFailure{code: "E18", status: http.StatusInternalServerError, env: codedEnvelope("gateway_error", "", "encode response")}, res.Calls)
}

// loopFailure is how a loop request that did not complete is answered: a row
// of design v3 §2.2.
type loopFailure struct {
	code       string // the E code
	round      int
	status     int
	env        map[string]any // the body before the stream is committed
	header     http.Header    // the failing answer's passthrough headers (E6)
	requestID  string         // set alone where the row names only X-Request-ID
	noRetry    bool           // E5's own: whatever S2 says
	sharedErr  error          // passed on as coreErr is, but another request's: not logged as this one's
	clientGone bool
	coreErr    error
	// tooLarge: a round was past the loop's bounds (toolloop.ErrRoundTooLarge,
	// or core.ErrResponseTooLarge for a buffered one's size), which the
	// caller's answer does not tell from one that did not verify.
	tooLarge bool
	call     *toolloop.Call // the call the request ended with (L4)
}

// classifyLoopFailure maps a failed loop to its row of §2.2 (E20: one place).
// A caller gone is E17 whatever the failure (T2: nothing is written), the
// call it ended with kept for the log (L4).
func classifyLoopFailure(callerCtx context.Context, err, roundErr error, calls []toolloop.Call) loopFailure {
	lf := classifyFailure(err, roundErr, calls)
	if callerCtx.Err() != nil {
		return loopFailure{code: "E17", round: lf.round, clientGone: true, call: lf.call}
	}
	return lf
}

// classifyFailure is the row of a failure for a caller still there.
func classifyFailure(err, roundErr error, calls []toolloop.Call) loopFailure {
	timeout := loopFailure{code: "E13", status: http.StatusGatewayTimeout,
		env: codedEnvelope("gateway_error", codeToolLoopTimeout, "the request with tools or files took longer than the gateway allows; calls it made may have been charged")}
	var (
		rf *toolloop.RoundFailure
		tf *toolloop.ToolFailure
		sp *toolloop.Stopped
		in *toolloop.Internal
		rr *toolloop.Refusal
		fr *toolloop.FileRefusal
		ff *toolloop.FileFailure
	)
	switch {
	case errors.As(err, &rf):
		lf := loopFailure{round: rf.Round, coreErr: roundErr}
		for i := range calls {
			if calls[i].Kind == toolloop.KindModel && calls[i].Round == rf.Round {
				lf.call = &calls[i]
			}
		}
		switch rf.State {
		case toolloop.SM9:
			// Only with the caller gone, which classifyLoopFailure answers.
			lf.code = "E17"
		case toolloop.SM8:
			timeout.round, timeout.call = rf.Round, lf.call
			return timeout
		case toolloop.SM1:
			switch {
			case rf.Round > 1:
				lf.code, lf.status = "E9", http.StatusServiceUnavailable
				lf.env = codedEnvelope("gateway_error", codePinnedProvider,
					"a later round could not be sent to the first round's provider; the request was not completed")
			case errors.Is(roundErr, core.ErrCandidatesFiltered):
				lf.code, lf.status = "E9b", http.StatusServiceUnavailable
				lf.env = codedEnvelope("gateway_error", codeNoAvailableProvider, "no provider of this model can serve a request with tools or files")
			case anySent(calls):
				// E9a after a PDF went out sealed: not the caller's to have
				// sent again in the clear (E4).
				lf.code, lf.status = "E9a", http.StatusServiceUnavailable
				lf.env = codedEnvelope("gateway_error", codeNoEncryptedProvider,
					"no provider of this model can be sealed to right now; part of this request was already sent sealed, so it was not sent unencrypted")
			default:
				// E9a with nothing sent sealed: as the sealed path answers the
				// same error.
				lf.code, lf.status, lf.header = "E9a", statusFor(roundErr), upstreamHeader(roundErr)
			}
		case toolloop.SM3, toolloop.SM3a:
			lf.code, lf.status, lf.header = "E10", statusFor(roundErr), upstreamHeader(roundErr)
		case toolloop.SM5, toolloop.SM7:
			lf.code, lf.status, lf.noRetry = "E11", http.StatusBadGateway, true
			lf.env = codedEnvelope("api_error", codeInvalidSealedResponse, "a model response could not be read, opened or verified")
			if errors.Is(roundErr, toolloop.ErrProviderError) {
				lf.env = codedEnvelope("api_error", codeProviderError, "the model's provider reported an error; the answer is not complete")
			}
			lf.tooLarge = errors.Is(rf.Err, toolloop.ErrRoundTooLarge) || errors.Is(roundErr, core.ErrResponseTooLarge)
			if lf.call != nil {
				lf.requestID = lf.call.AnswerID
			}
		case toolloop.SM6:
			lf.code, lf.status = "E12", errorStatus(roundErr)
		default:
			lf.code, lf.status = "E18", http.StatusInternalServerError
			lf.env = codedEnvelope("gateway_error", "", "the request could not be completed")
		}
		return lf
	case errors.As(err, &tf):
		decisive := tf.Call
		lf := loopFailure{round: tf.Round, call: &decisive}
		switch tf.State {
		case toolloop.ST6, toolloop.ST7:
			lf.code = "E14"
			if tf.State == toolloop.ST7 {
				lf.code = "E15"
			}
			lf.status, lf.noRetry = http.StatusBadGateway, true
			lf.env = codedEnvelope("api_error", codeInvalidSealedResponse, "a tool response could not be read, opened or verified")
			if lf.call != nil {
				lf.requestID = lf.call.AnswerID
			}
			return lf
		}
		// ST9: the request's time ran out (the caller gone is above).
		timeout.round, timeout.call = tf.Round, lf.call
		return timeout
	case errors.As(err, &sp):
		timeout.round = sp.Round
		return timeout
	case errors.As(err, &fr):
		return loopFailure{code: "E8d", status: fr.Status, env: codedEnvelope(fr.Type, fr.Code, fr.Message)}
	case errors.As(err, &ff):
		return classifyFileFailure(ff)
	case errors.As(err, &rr):
		return loopFailure{code: "E8a", status: rr.Status, env: codedEnvelope(rr.Type, rr.Code, rr.Message)}
	case errors.As(err, &in):
		return loopFailure{code: "E18", round: in.Round, status: http.StatusInternalServerError,
			env: codedEnvelope("gateway_error", "", "the request could not be completed")}
	}
	return loopFailure{code: "E18", status: http.StatusInternalServerError,
		env: codedEnvelope("gateway_error", "", "the request could not be completed")}
}

// classifyFileFailure is the row of a PDF that could not be parsed: E8d to E8h,
// E8k, E12, E14, all before round 1 (design v3 §1.4). The file is named only where
// the answer is about the file itself.
func classifyFileFailure(ff *toolloop.FileFailure) loopFailure {
	lf := loopFailure{call: ff.Call}
	if ff.Call != nil {
		lf.coreErr = ff.Err // not another request's: its status is not this one's to log
	}
	switch ff.State {
	case toolloop.SF3, toolloop.SF4:
		lf.code, lf.status = "E8e", http.StatusTooManyRequests
		lf.env = codedEnvelope("rate_limit_error", codeToolBusy, "the PDF parser is busy; retry shortly")
		lf.header = upstreamHeader(ff.Err)
		switch {
		case ff.State == toolloop.SF3:
			lf.header = http.Header{"Retry-After": {strconv.Itoa(retryAfterSeconds())}}
		case ff.Call == nil && lf.header != nil:
			// Another request's call: its request id and the rest are not
			// this one's to give.
			lf.header = http.Header{"Retry-After": lf.header.Values("Retry-After")}
		}
	case toolloop.SF5:
		msg := ff.File + ": only PDF and UTF-8 text files are supported"
		if ff.Code == toolloop.CodeFileParseFailed {
			msg = ff.File + " could not be read: the PDF is damaged, encrypted, too large or too complex to read in time, or has no extractable text (a scanned or image-only PDF?); text recognition (OCR) is not supported"
			if ff.OCR {
				msg = ff.File + " could not be read: the PDF is damaged, encrypted, too large or too complex to read in time, or no text could be read on its pages"
			}
		}
		lf.code, lf.status, lf.header = "E8d", http.StatusBadRequest, upstreamHeader(ff.Err)
		lf.env = codedEnvelope("invalid_request_error", ff.Code, msg)
	case toolloop.SF7:
		lf.code, lf.status, lf.noRetry = "E14", http.StatusBadGateway, true
		lf.env = codedEnvelope("api_error", codeInvalidSealedResponse, "a tool response could not be read, opened or verified")
		if ff.Call != nil {
			lf.requestID = ff.Call.AnswerID
		}
	case toolloop.ScanUnusable:
		lf.code, lf.status, lf.noRetry = "E14", http.StatusBadGateway, true
		lf.env = codedEnvelope("api_error", codeInvalidSealedResponse, "the model's answer for a scanned page could not be opened, verified or used")
		if ff.Call != nil {
			lf.requestID = ff.Call.AnswerID
		}
	case toolloop.ScanRefused:
		// The router's own word on this caller, as for E8h below.
		lf.code, lf.status, lf.header = "E8h", statusFor(ff.Err), upstreamHeader(ff.Err)
		if ff.Call == nil {
			// Another request's call, as for SF4 above.
			lf.sharedErr = ff.Err
			lf.header = http.Header{"Retry-After": lf.header.Values("Retry-After")}
		}
	case toolloop.ScanUnavailable:
		// Not to be sent again by an SDK: the PDF was parsed, or its pages failed
		// too often to be tried again yet.
		lf.code, lf.status, lf.noRetry = "E8k", http.StatusServiceUnavailable, true
		lf.env = codedEnvelope("gateway_error", codeOCRUnavailable, ff.File+" has only scanned pages, and they could not be read right now")
	case toolloop.SF8, toolloop.SF8a:
		lf.code, lf.status = "E8f", http.StatusGatewayTimeout
		lf.env = codedEnvelope("gateway_error", codeToolLoopTimeout, "a PDF was not parsed in time")
	case toolloop.SF9a:
		if previewRefused(ff.Err) {
			// The router's own word on this caller or this gateway, not that
			// no parser is there: passed on, as its answer to the call is. A
			// 501 is a 5xx an SDK would send again, and stays one.
			lf.code, lf.status, lf.header = "E8h", statusFor(ff.Err), upstreamHeader(ff.Err)
			lf.noRetry = lf.status == http.StatusNotImplemented
			break
		}
		lf.code, lf.status = "E8g", http.StatusServiceUnavailable
		lf.env = codedEnvelope("gateway_error", codeNoAvailableProvider, "no PDF parser is available right now")
	case toolloop.SF9b, toolloop.SF9c:
		lf.code, lf.status, lf.header = "E8h", statusFor(ff.Err), upstreamHeader(ff.Err)
		// The router gave the PDF up as too slow to arrive (contract §10), and an
		// SDK would send all of it again.
		lf.noRetry = lf.status == http.StatusRequestTimeout
	case toolloop.SF10:
		// The sealed path's status and type, without core's words: they have the
		// address the call was made to (E7).
		lf.code, lf.status = "E12", errorStatus(ff.Err)
		lf.env = map[string]any{"error": map[string]any{"message": "the PDF parser did not answer", "type": "upstream_error"},
			"_0g": map[string]any{"source": "upstream"}}
	default:
		lf.code, lf.status = "E18", http.StatusInternalServerError
		lf.env = codedEnvelope("gateway_error", "", "the request could not be completed")
	}
	return lf
}

// previewRefused reports whether err is the router refusing the route preview of
// a tool for good (a 4xx or 501: the key, the balance, the caller's rules, a rate
// limit), rather than having no provider to offer (a 404 among them, a 5xx, or no
// answer).
func previewRefused(err error) bool {
	var e *core.Error
	if !errors.As(err, &e) || !e.Answer {
		return false
	}
	return (e.Status >= 400 && e.Status < 500 && e.Status != http.StatusNotFound) || e.Status == http.StatusNotImplemented
}

// errorStatus is statusFor(err) where that is an error's status, else 502: the
// answer to a call may be a 204 or a redirect, which is no status for a failure.
func errorStatus(err error) int {
	if s := statusFor(err); s >= 400 {
		return s
	}
	return http.StatusBadGateway
}

// writeLoopFailure is the one writer of a loop's error (design v3 E20):
// before the stream is committed a status and a body, after it an error frame
// in the router's shape, without [DONE] (E2). The body carries the request's
// x_0g_trace (toolloop.Summary) and says X-Should-Retry: false whenever a call
// may have been charged (S2, E5). The frame has no x_0g_trace, for now: the web
// UI skips the rest of a frame that has one, so the error in it would go
// unseen and a cut-off answer pass for a whole one.
func writeLoopFailure(w http.ResponseWriter, r *http.Request, o options, f toolloop.Format, out *loopWriter, committed bool,
	lf loopFailure, calls []toolloop.Call) {
	if lf.tooLarge {
		noteRoundTooLarge(r.Context())
	}
	env := lf.env
	if env == nil {
		// A router or core error passed on as the sealed path passes it on.
		err := lf.coreErr
		if err == nil {
			err = lf.sharedErr
		}
		env = o.errorEnvelope(r, err)
	}
	if committed {
		frame := map[string]any{"error": errorObject(env)}
		name := ""
		if f == toolloop.FormatAnthropic {
			name, frame["type"] = "error", "error"
		}
		b, _ := json.Marshal(frame)
		noteErrorBody(w, env) // L4: the code it ended with, as before commit
		_ = out.data(name, b)
		return
	}
	setPassthrough(w, lf.header)
	if lf.requestID != "" {
		// As setPassthrough passes it on (E6): beside the gateway's own.
		w.Header().Add(routerRequestIDHeader, lf.requestID)
	}
	if lf.noRetry || toolloop.ChargeOf(calls) != toolloop.ChargeNone {
		w.Header().Set(headerShouldRetry, "false")
	}
	if trace := toolloop.Summary(calls); trace != nil {
		env[toolloop.FieldTrace] = trace
	}
	extendWriteDeadline(w) // P2a
	writeErrorObject(w, lf.status, env)
}

// errorObject is an error body's `error` cut to message, type and code, as a
// stream's error frame carries it (E2).
func errorObject(env map[string]any) map[string]any {
	e, _ := env["error"].(map[string]any)
	out := map[string]any{}
	for _, k := range []string{"message", "type", "code"} {
		if v, ok := e[k]; ok {
			out[k] = v
		}
	}
	return out
}

// SetLoopLimitsForTest sets the loop's own deadlines (L1): buffered for a
// non-streaming request, stream for a streaming one. It returns what puts them
// back. For tests outside this package only.
func SetLoopLimitsForTest(buffered, stream time.Duration) (restore func()) {
	rb, rs := loopLimitBuffered.set(buffered), loopLimitStream.set(stream)
	return func() { rb(); rs() }
}

// SetPingIntervalForTest sets how long a committed stream may go without a
// write before it is pinged, and returns what puts it back. For tests outside
// this package only; a stream already committed keeps the interval it had.
// A d that is not positive panics: the pings would never wait.
func SetPingIntervalForTest(d time.Duration) (restore func()) {
	if d <= 0 {
		panic(fmt.Sprintf("openaiproxy: ping interval %v is not positive", d))
	}
	return loopPingInterval.set(d)
}

// SetToolCallLimitForTest sets one tool call's deadline to d, and returns
// what puts it back. For tests outside this package only.
func SetToolCallLimitForTest(d time.Duration) (restore func()) { return toolCallLimit.set(d) }

// SetFileParseLimitForTest sets one file-parse attempt's deadline to d, and
// returns what puts it back. For tests outside this package only.
func SetFileParseLimitForTest(d time.Duration) (restore func()) { return fileParseLimit.set(d) }

// SetOCRLimitForTest sets the time a request's scanned pages have to be read, and
// returns what puts it back. For tests outside this package only.
func SetOCRLimitForTest(d time.Duration) (restore func()) { return ocrLimit.set(d) }

// SetWriteTimeoutForTest sets how long a write to the caller may take (P2a),
// and returns what puts it back. For tests outside this package only.
func SetWriteTimeoutForTest(d time.Duration) (restore func()) { return loopWriteTimeout.set(d) }

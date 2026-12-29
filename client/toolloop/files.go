package toolloop

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// The files a request attaches, read into text before round 1 (contract v2
// §5.5, design v3 §1.4). The rules follow the router's own reading of file
// parts for a cleartext request (router pkg/inference file_parts.go), so that a
// file reads much the same whether the request is sealed or not: the same part
// types, the same number of files and length of text, and the same form of it in
// their place. What differs, mainly: a file is always read into text, also for a
// model that takes files itself; the PDF parser (file-parse, in the TEE tool
// server, instead of the router's pdftotext) and its 7 MiB; every file is
// checked before any is parsed; a link is refused whichever field has it; the
// refusals' codes (E8d has two) and the note on a cut text; a file's name and
// context lose their control characters, as its text does; and files under a
// top-level `input`, which are not read (HasFiles).
//
// Like the rest of the conversation (conversation), what the caller wrote is
// read one message and one part at a time and never decoded whole.

const (
	// maxFiles is the most file parts a request may carry.
	maxFiles = 20
	// maxTextBytes is the most text kept per file.
	maxTextBytes = 200_000
	// maxPDFBytes is the largest PDF file-parse reads (contract §9); it would
	// refuse a larger one as invalid input, which names no file.
	maxPDFBytes = 7 << 20
)

// MaxFileText is about the most the cache holds of one PDF: its text, cut, with
// the note that says so. A cache smaller than that keeps only the shorter ones.
const MaxFileText = maxTextBytes + 1024

// busyBackoff is the wait before each retry of a file-parse call that found it
// busy (design v3 SF3, SF4): two retries, then the request is refused.
var busyBackoff = []time.Duration{time.Second, 2 * time.Second}

// Codes of a refused file (contract v2 §5.8, design v3 E8d).
const (
	CodeFileParseFailed     = "file_parse_failed"
	CodeUnsupportedFileType = "unsupported_file_type"
)

// filePartReplacement is, per file part type, the type of the text part that
// replaces it in the same API.
var filePartReplacement = map[string]string{
	"file":       "text",       // OpenAI chat
	"input_file": "input_text", // Responses
	"document":   "text",       // Anthropic
}

// Files reads requests' files. It keeps the text of the PDFs it had parsed, for
// each caller apart (cacheKey): a chat client sends the whole conversation each
// turn, and a PDF found there again is then neither parsed nor charged again.
// The cache is in memory only, and neither its keys nor its texts are logged
// (design v3 S11). One Files serves every request of a gateway.
type Files struct {
	cache *fileCache // nil: no cache
	sleep func(context.Context, time.Duration) error
	// waiting, when set, is called as a request starts waiting for another's
	// parse of the same PDF (tests).
	waiting func()
}

// pause waits d, or until ctx ends: then with its error.
func (f *Files) pause(ctx context.Context, d time.Duration) error {
	if f.sleep == nil { // the zero Files
		return sleep(ctx, d)
	}
	return f.sleep(ctx, d)
}

// NewFiles returns a Files that keeps a parsed PDF's text for ttl, and at most
// maxBytes of text in all. Either at 0 or below turns the cache off: every PDF
// is then parsed, and charged, each time it is sent.
func NewFiles(ttl time.Duration, maxBytes int64) *Files {
	f := &Files{sleep: sleep}
	if ttl > 0 && maxBytes > 0 {
		f.cache = newFileCache(ttl, maxBytes, time.Now)
	}
	return f
}

// FileCall runs one file-parse call through the router with input, and returns
// the tool's `output` with the call's Call: State SF6 with a usable output, or
// another state of design v3 §1.4 with output nil. A Call in SF5 has the
// refusal's Code. The output's shape is checked here, not by the FileCall.
type FileCall func(ctx context.Context, input map[string]any) (output json.RawMessage, c Call, err error)

// FileRefusal refuses the request for its files (one of them, or their number),
// before any is parsed (design v3 S12, E8d).
type FileRefusal struct{ Refusal }

// FileFailure is a PDF that could not be parsed, which ends the request before
// round 1 (design v3 §1.4).
type FileFailure struct {
	State State
	// Code is the tool's error.code, for SF5.
	Code string
	// File names the file for the caller (fileLabel). It is the caller's own
	// text: for the answer, never a log.
	File string
	Err  error
	// OCR: this gateway reads scanned pages, so having only those is not why
	// the file could not be read.
	OCR bool
	// Call is the record of the call that ended the request; nil when that was
	// another request's call for the same file, which this one waited for, or no
	// one call's.
	Call *Call
}

func (e *FileFailure) Error() string { return fmt.Sprintf("file-parse (%s): %v", e.State, e.Err) }
func (e *FileFailure) Unwrap() error { return e.Err }

// errParseAborted is a parse that ended without a result: a panic in the call.
var errParseAborted = errors.New("file-parse: the parse was abandoned")

// attachment is one file part of the request, read.
type attachment struct {
	typ     string // the part's type
	name    string // for the model: filePartName
	label   string // for the caller: fileLabel
	context string // what an Anthropic caller told the model about the document
	// cacheControl is a prompt-caching breakpoint the caller set on a
	// document.
	cacheControl json.RawMessage
	pdf          []byte // a PDF still to be parsed; nil for a text file
	text         string
}

// readFiles replaces the conversation's file parts by their text. Every file is
// read and checked before any is parsed (design v3 S12): a parse is charged, and
// a request refused for a later file should not have paid for an earlier one.
func (st *state) readFiles(ctx context.Context) error {
	files, err := st.conv.attachments()
	if err != nil || len(files) == 0 {
		return err
	}
	if st.l.OCR != nil {
		if err := st.readPDFs(ctx, files); err != nil {
			return err
		}
	}
	for i := range files {
		if files[i].pdf == nil {
			continue
		}
		text, err := st.parsePDF(ctx, &files[i], noOCR)
		if err != nil {
			return err
		}
		files[i].text, files[i].pdf = text, nil
	}
	if err := st.conv.replaceFiles(files); err != nil {
		return &Internal{Err: fmt.Errorf("encode files: %w", err)}
	}
	return nil
}

// errFound stops eachFilePart at the first file part.
var errFound = errors.New("found")

// HasFiles reports whether a message list has a file part, as Run finds them: an
// entry that is no object is passed over (openaiproxy.HasFilePart reads such a
// list as one without files).
// It reads one message and one part at a time, for it is asked before the
// request has a loop slot.
//
// Run reads the files of `messages` alone, and its caller must not give it a
// request with one under another member: `messages` is sealed, a top-level
// `input` is not, and the file, or its text, would reach the router in the
// clear.
func HasFiles(list json.RawMessage) bool {
	_, _, err := eachFilePart(list, false, func(string, map[string]json.RawMessage) (json.RawMessage, error) {
		return nil, errFound
	})
	return err != nil
}

// attachments reads the conversation's file parts, in order. The error is a
// *FileRefusal.
func (c *conversation) attachments() ([]attachment, error) {
	var (
		files []attachment
		n     int
		bad   error
	)
	_, _, _ = eachFilePart(c.members["messages"], false, func(typ string, part map[string]json.RawMessage) (json.RawMessage, error) {
		n++
		if bad != nil || n > maxFiles {
			return nil, nil // refused already: only counted
		}
		a, err := readAttachment(typ, part, n)
		if err != nil {
			bad = err
			return nil, nil
		}
		files = append(files, a)
		return nil, nil
	})
	if n > maxFiles {
		return nil, fileRefusal(CodeFileParseFailed, fmt.Sprintf("the request has %d files; at most %d are allowed per request", n, maxFiles))
	}
	return files, bad
}

// replaceFiles puts each file's text in the place of its part. files are what
// attachments read, in its order.
func (c *conversation) replaceFiles(files []attachment) error {
	next := 0
	out, changed, err := eachFilePart(c.members["messages"], true, func(string, map[string]json.RawMessage) (json.RawMessage, error) {
		a := &files[next]
		next++
		return a.part()
	})
	if err == nil && changed {
		c.members["messages"] = out
	}
	return err
}

// eachFilePart calls fn with every file part of a message list, in order: those
// of each message's content, those of an Anthropic tool_result in it, and those
// of a Responses tool output item, as the router and HasFilePart find them. A
// document nested inside any other block is a server tool's output and is left
// as it is, and so is a message or part that is not an object (design v3 K8, the
// lenient reading).
//
// With build, it returns the list with each part replaced by what fn returned
// for it. A message with no file part stays the bytes it came in; one with a file
// is encoded again, its values the same. The error is fn's or an encoding's.
func eachFilePart(list json.RawMessage, build bool, fn func(typ string, part map[string]json.RawMessage) (json.RawMessage, error)) (out json.RawMessage, changed bool, err error) {
	var parts func(raw json.RawMessage, inMessage bool) (json.RawMessage, bool, error)
	parts = func(raw json.RawMessage, inMessage bool) (json.RawMessage, bool, error) {
		return mapEntries(raw, build, func(raw json.RawMessage) (json.RawMessage, bool, error) {
			var part map[string]json.RawMessage
			var typ string
			if json.Unmarshal(raw, &part) != nil || json.Unmarshal(part["type"], &typ) != nil {
				return nil, false, nil
			}
			if filePartReplacement[typ] != "" {
				r, err := fn(typ, part)
				return r, true, err
			}
			if typ != "tool_result" || !inMessage {
				return nil, false, nil
			}
			inner, changed, err := parts(part["content"], false)
			return withMember(part, "content", inner, changed && build, err)
		})
	}
	return mapEntries(list, build, func(raw json.RawMessage) (json.RawMessage, bool, error) {
		var item map[string]json.RawMessage
		if json.Unmarshal(raw, &item) != nil {
			return nil, false, nil
		}
		content, changed, err := parts(item["content"], true)
		if err != nil {
			return nil, false, err
		}
		if changed && build {
			item["content"] = content
		}
		var typ string
		_ = json.Unmarshal(item["type"], &typ)
		if typ == "function_call_output" || typ == "custom_tool_call_output" {
			output, outChanged, err := parts(item["output"], false)
			if err != nil {
				return nil, false, err
			}
			if outChanged && build {
				item["output"] = output
			}
			changed = changed || outChanged
		}
		if !changed || !build {
			return nil, changed, nil
		}
		b, err := encodePlain(item)
		return b, true, err
	})
}

// withMember is obj, encoded, with key set to v when changed.
func withMember(obj map[string]json.RawMessage, key string, v json.RawMessage, changed bool, err error) (json.RawMessage, bool, error) {
	if err != nil || !changed {
		return nil, false, err
	}
	obj[key] = v
	b, err := encodePlain(obj)
	return b, true, err
}

// mapEntries calls fn with each object in a JSON list, up to the first fn fails
// on, and with build returns the list with every one fn changed in the place of
// the one it was given. A raw that is not a list is left as it is.
func mapEntries(raw json.RawMessage, build bool, fn func(json.RawMessage) (json.RawMessage, bool, error)) (out json.RawMessage, changed bool, err error) {
	if build {
		out = append(make(json.RawMessage, 0, len(raw)), '[')
	}
	eachEntryUntil(raw, func(e json.RawMessage) bool {
		var (
			r  json.RawMessage
			ch bool
		)
		if e[0] == '{' { // no other entry is a message or a part
			r, ch, err = fn(e)
		}
		if err != nil || !build {
			changed = changed || ch
			return err == nil
		}
		if !ch {
			r = e
		}
		changed = changed || ch
		if len(out) > 1 {
			out = append(out, ',')
		}
		out = append(out, r...)
		return true
	})
	if err != nil || !changed || !build {
		return nil, changed, err
	}
	return append(out, ']'), true, nil
}

// readAttachment reads the n'th file part (from 1): its name, and its text, or
// its bytes when it is a PDF. Its format is told from its bytes: neither the
// declared MIME type nor the name is trusted.
func readAttachment(typ string, part map[string]json.RawMessage, n int) (attachment, error) {
	a := attachment{typ: typ, name: filePartName(typ, part)}
	a.label = "file " + strconv.Itoa(n)
	if a.name == "" {
		a.name = a.label
	} else {
		a.label += " (" + strconv.Quote(a.name) + ")"
	}
	if typ == "document" {
		a.context = dropControls(stringOf(part["context"]))
		a.cacheControl = part["cache_control"]
	}
	data, err := filePartData(typ, part, a.label)
	if err != nil {
		return attachment{}, err
	}
	switch {
	case bytes.HasPrefix(data, []byte("%PDF")):
		if len(data) > maxPDFBytes {
			return attachment{}, fileRefusal(CodeFileParseFailed, fmt.Sprintf("%s could not be read: the PDF is larger than %d MiB", a.label, maxPDFBytes>>20))
		}
		a.pdf = data
	case utf8.Valid(data) && bytes.IndexByte(data, 0) < 0:
		a.text = limitText(string(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))), false)
	default:
		return attachment{}, fileRefusal(CodeUnsupportedFileType, a.label+": only PDF and UTF-8 text files are supported")
	}
	return a, nil
}

// filePartName is the name the caller gave the file, cleaned for the one-line
// header the model sees, or "".
func filePartName(typ string, part map[string]json.RawMessage) string {
	var name string
	switch typ {
	case "file":
		name = stringOf(objectOf(part["file"])["filename"])
	case "input_file":
		name = stringOf(part["filename"])
	case "document":
		name = stringOf(part["title"])
	}
	name = strings.Join(strings.Fields(dropControls(truncateUTF8(name, 1024))), " ")
	if utf8.RuneCountInString(name) > 200 {
		name = string([]rune(name)[:200])
	}
	return name
}

// filePartData returns a part's inline file bytes, or the 400 refusing it. Only
// inline base64 is read: the gateway downloads nothing for the caller.
func filePartData(typ string, part map[string]json.RawMessage, label string) ([]byte, error) {
	var raw json.RawMessage
	unsupported := func(what string) error {
		return fileRefusal(CodeUnsupportedFileType, fmt.Sprintf("%s: %s is not supported; send the file inline as base64 data", label, what))
	}
	switch typ {
	case "file":
		f := objectOf(part["file"])
		switch {
		case fieldSet(f["file_data"]):
			raw = f["file_data"]
		case fieldSet(f["file_id"]):
			return nil, unsupported("file_id")
		case fieldSet(f["file_url"]):
			return nil, unsupported("file_url")
		}
	case "input_file":
		switch {
		case fieldSet(part["file_data"]):
			raw = part["file_data"]
		case fieldSet(part["file_id"]):
			return nil, unsupported("file_id")
		case fieldSet(part["file_url"]):
			return nil, unsupported("file_url")
		}
	case "document":
		src := objectOf(part["source"])
		if st := stringOf(src["type"]); st != "base64" {
			switch st {
			case "":
				st = "a missing source type"
			case "url", "file", "text", "content":
				st = "source type " + strconv.Quote(st)
			default: // the caller's words, which an error does not repeat (E7)
				st = "this source type"
			}
			return nil, unsupported(st)
		}
		raw = src["data"]
	}
	s := stringOf(raw)
	if strings.TrimSpace(s) == "" {
		return nil, fileRefusal(CodeFileParseFailed, label+" has no file data; send the file inline as base64")
	}
	if linkStart(strings.TrimSpace(s)) == 0 {
		return nil, unsupported("a link")
	}
	data, err := decodeFileData(s)
	if err != nil {
		return nil, fileRefusal(CodeFileParseFailed, label+" could not be read: "+err.Error())
	}
	return data, nil
}

// objectOf is a JSON object's members, nil when raw is none.
func objectOf(raw json.RawMessage) map[string]json.RawMessage {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	return m
}

// stringOf is a JSON string's value, "" when raw is none.
func stringOf(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return ""
	}
	return s
}

// fieldSet reports whether a member is there with a value other than null or "".
func fieldSet(raw json.RawMessage) bool {
	s := string(bytes.TrimSpace(raw))
	return s != "" && s != "null" && s != `""`
}

// fileRefusal is a 400 about one of the request's files.
func fileRefusal(code, msg string) *FileRefusal {
	return &FileRefusal{Refusal{Status: http.StatusBadRequest, Type: "invalid_request_error", Code: code, Message: msg}}
}

// decodeFileData decodes a base64 data: URI or bare base64.
func decodeFileData(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if len(s) >= 5 && strings.EqualFold(s[:5], "data:") {
		header, payload, ok := strings.Cut(s, ",")
		if !ok {
			return nil, errors.New("malformed data: URI")
		}
		// One parameter at a time: the header is the caller's, and may be
		// megabytes of ";".
		_, params, more := strings.Cut(header, ";")
		found := false
		for more && !found {
			var p string
			p, params, more = strings.Cut(params, ";")
			found = strings.EqualFold(strings.TrimSpace(p), "base64")
		}
		if !found {
			return nil, errors.New("the data: URI must be base64-encoded")
		}
		s = payload
	}
	s = strings.Map(func(r rune) rune {
		if r == ' ' || r == '\n' || r == '\r' || r == '\t' {
			return -1
		}
		return r
	}, s)
	if s == "" {
		return nil, errors.New("the file is empty")
	}
	if data, err := base64.StdEncoding.DecodeString(s); err == nil {
		return data, nil
	}
	if data, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return data, nil
	}
	return nil, errors.New("file data is not valid base64")
}

// noOCR, as ocrPages, is a parse for a gateway that does not read scanned pages:
// file-parse is not told of them.
const noOCR = -1

// parsePDF returns a PDF's text, from the cache (design v3 SF1) or from
// file-parse; with ocrPages, how many scanned pages the gateway can still read
// for the request, a parsedPDF encoded instead. With the cache on, a PDF the same caller already has being parsed
// (for another request) is waited for rather than parsed, and charged, a second
// time.
func (st *state) parsePDF(ctx context.Context, a *attachment, ocrPages int) (string, error) {
	files := st.l.Files
	if files.cache == nil || st.l.Caller == "" { // no credential to keep it for
		return st.callParse(ctx, a, ocrPages)
	}
	key := parsedKey(st.l.Caller, sha256.Sum256(a.pdf), ocrPages)
	for {
		text, ok, wait, done := files.cache.claim(key)
		if ok {
			return text, nil
		}
		if done != nil {
			return st.parseOnce(ctx, a, ocrPages, done)
		}
		// Another call holds it: wait for it. What file-parse said about the
		// file holds for this one too, and so do its not answering in time and
		// its staying busy: one after another, the waiters would each wait out
		// the same limit. Any other failure (a fault, its caller gone) is that
		// call's own, and this one tries.
		if files.waiting != nil {
			files.waiting()
		}
		select {
		case <-wait.done:
		case <-ctx.Done():
			return "", &Stopped{Err: context.Cause(ctx)}
		}
		if wait.err == nil {
			return wait.text, nil
		}
		if ff := (*FileFailure)(nil); errors.As(wait.err, &ff) {
			switch ff.State {
			case SF3, SF4:
				// With its error, whose Retry-After holds here too.
				return "", &FileFailure{State: ff.State, File: a.label, OCR: ff.OCR, Err: ff.Err}
			case SF5, SF8, SF8a:
				return "", &FileFailure{State: ff.State, Code: ff.Code, File: a.label, OCR: ff.OCR, Err: errors.New("the same file failed for another request")}
			}
		}
	}
}

// cacheKey is what a PDF's text is kept and waited for under: the caller's
// credential and the PDF's content, each hashed. Callers do not share entries,
// so a hit (no charge, a quick answer) tells nobody what another caller has
// read.
func cacheKey(caller string, data []byte) [sha256.Size]byte {
	return cacheKeyOf(caller, sha256.Sum256(data))
}

// parsedKey is cacheKey for a PDF parsed with ocrPages: which of its pages are
// pictures depends on it.
func parsedKey(caller string, content [sha256.Size]byte, ocrPages int) [sha256.Size]byte {
	if ocrPages == noOCR {
		return cacheKeyOf(caller, content)
	}
	return cacheKeyOf(caller, content, byte(ocrPages))
}

// cacheKeyOf is cacheKey for a PDF whose SHA-256 is content; what is kept of it
// other than its text has a use of its own.
func cacheKeyOf(caller string, content [sha256.Size]byte, use ...byte) [sha256.Size]byte {
	c := sha256.Sum256([]byte(caller))
	return sha256.Sum256(append(append(c[:], content[:]...), use...))
}

// parseOnce parses a PDF claimed in the cache, and always ends the claim, also
// on a panic, so that no request waits for it in vain.
func (st *state) parseOnce(ctx context.Context, a *attachment, ocrPages int, done func(string, error)) (string, error) {
	text, err := "", errParseAborted // what the waiters see if callParse panics
	defer func() { done(text, err) }()
	text, err = st.callParse(ctx, a, ocrPages)
	return text, err
}

// callParse has file-parse read a PDF, trying again while it, or the gateway's
// own slots for it, are busy (design v3 SF3, SF4). Of the attempts only the last
// is recorded: one that was replaced cost nothing and is not listed.
func (st *state) callParse(ctx context.Context, a *attachment, ocrPages int) (string, error) {
	for attempt := 0; ; attempt++ {
		seq := st.next()
		text, c, err := st.parseAttempt(ctx, seq, a.pdf, ocrPages)
		if (c.State == SF3 || c.State == SF4) && attempt < len(busyBackoff) {
			if st.l.Files.pause(ctx, busyBackoff[attempt]) == nil {
				continue
			}
			// The request's time ran out, or the caller left, in between. The
			// call is recorded as what it was: busy, not charged.
			err = context.Cause(ctx)
			st.record(seq, c)
			st.observe(0, c)
			return "", &ToolFailure{Tool: ToolFileParse, State: ST9, Err: err, Call: c}
		}
		st.record(seq, c)
		st.observe(0, c)
		switch c.State {
		case SF6:
			return text, nil
		case ST9:
			return "", &ToolFailure{Tool: ToolFileParse, State: ST9, Err: err, Call: c}
		}
		if err == nil {
			err = fmt.Errorf("file-parse call ended in %s", c.State)
		}
		return "", &FileFailure{State: c.State, Code: c.Code, File: a.label, OCR: ocrPages != noOCR, Err: err, Call: &c}
	}
}

// parseAttempt is one file-parse call and, when it can be used, its text.
func (st *state) parseAttempt(ctx context.Context, seq int, pdf []byte, ocrPages int) (string, Call, error) {
	callCtx, cancel := ctx, context.CancelFunc(func() {})
	if st.l.FileContext != nil {
		callCtx, cancel = st.l.FileContext(ctx)
	}
	defer cancel()
	returned := false
	defer func() {
		if !returned {
			// File panicked (Run recovers it, E18): the call may have been
			// sent, and is kept as one that may have been charged, unlisted
			// (S2, S4).
			st.record(seq, Call{Kind: ToolFileParse, State: SF10})
		}
	}()
	// The name is the caller's and may be personal; file-parse does not need it,
	// so it gets a fixed one. The bytes encode as base64.
	input := map[string]any{"filename": "file.pdf", "file_data": pdf}
	if ocrPages != noOCR {
		input["ocr_pages"] = ocrPages
	}
	out, c, err := st.l.File(callCtx, input)
	returned = true
	c.Kind, c.Round = ToolFileParse, 0
	if c.State != SF6 {
		return "", c, err
	}
	if ocrPages != noOCR {
		text, err := readParsedPDF(out, ocrPages)
		if err != nil {
			c.State = SF7
			st.refused(ToolFileParse, RefusalInvalidOutput)
		}
		return text, c, err
	}
	var o struct {
		Text *string `json:"text"`
		// Read apart: a value of another type is no reason to refuse text that
		// is there, and paid for.
		Truncated json.RawMessage `json:"truncated"`
	}
	if json.Unmarshal(out, &o) != nil || o.Text == nil {
		// Verified and charged, but not what file-parse answers (SF7).
		c.State = SF7
		st.refused(ToolFileParse, RefusalInvalidOutput)
		return "", c, errors.New("file-parse output: no text")
	}
	return limitText(*o.Text, string(o.Truncated) == "true"), c, nil
}

// limitText drops control characters and keeps at most maxTextBytes, saying when
// the text is not the whole file: cut here, or already by file-parse (more than
// 200 pages, or more text than it returns).
func limitText(text string, cut bool) string {
	text = dropControls(text)
	if len(text) > maxTextBytes {
		text = truncateUTF8(text, maxTextBytes)
		cut = true
	}
	if cut {
		text += fmt.Sprintf("\n[... truncated: at most %d bytes of text, and 200 pages of a PDF, are kept per file]", maxTextBytes)
	}
	return strings.Clone(text) // not a slice of the file it was cut from
}

// dropControls removes the C0 control characters other than tab, newline and
// carriage return. They carry nothing a model reads, and each would take six
// bytes (\u00XX) in the request.
func dropControls(s string) string {
	drop := func(r rune) bool { return r < 0x20 && r != '\t' && r != '\n' && r != '\r' }
	if strings.IndexFunc(s, drop) < 0 {
		return s
	}
	return strings.Map(func(r rune) rune {
		if drop(r) {
			return -1
		}
		return r
	}, s)
}

// truncateUTF8 cuts s to at most n bytes without splitting a character.
func truncateUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// part is the text part that takes the file's place (router replaceWithText).
func (a *attachment) part() (json.RawMessage, error) {
	header := "[File: " + a.name + "]\n"
	if a.context != "" {
		header += "[Context: " + a.context + "]\n"
	}
	out := map[string]any{"type": filePartReplacement[a.typ], "text": header + a.text + "\n[End of file: " + a.name + "]"}
	if a.cacheControl != nil {
		out["cache_control"] = a.cacheControl
	}
	return encodePlain(out)
}

// sleep waits d, or until ctx ends.
func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

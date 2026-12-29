package toolloop

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// Scanned pages of PDFs, read by a text-recognition model. file-parse, told how
// many pages the gateway can still read (ocr_pages), answers a PDF page by page:
// a page's text, or a picture of one that is a scan. Each picture is then one
// sealed, verified, non-streaming chat request to ocrModel, made with the
// caller's credential and charged to it as any model request is. What it reads
// takes the page's place in the file's text.
//
// All PDFs are parsed before any page is read, so a PDF that ends the request
// does so before its pages cost anything. A page that cannot be read does not:
// the text says which page is missing. Only a file with no text at all may end
// the request (scanFile.failure).

const (
	// maxOCRPages is the most scanned pages read for one request, and the most
	// ocr_pages file-parse takes.
	maxOCRPages = 10
	// ocrModel is the one model that reads them.
	ocrModel = "unlimited-ocr"
	// maxPageText is the most text kept of one page read.
	maxPageText = 32 << 10
	// maxPageFailures is how often a page that may have been charged for and
	// was not read is tried for one caller, while the cache remembers.
	maxPageFailures = 3

	// The bounds file-parse keeps to: pages it reads, bytes of one picture and
	// of all together.
	maxParts      = 200
	maxImageBytes = 1 << 20
	maxImagesSize = 7 << 19 // 3.5 MiB
)

// MaxScannedFile is about the most the cache holds of one PDF whose scanned
// pages are read: its pictures in base64, and its text, each byte of which may
// take six in JSON.
const MaxScannedFile = maxImagesSize/3*4 + 6*maxTextBytes + 64<<10

// MaxOCRAnswerBytes bounds the answer to one page's request.
const MaxOCRAnswerBytes = 1 << 20

// OCRCall sends what page builds, one page to ocrModel (built once the call has its
// slot: a page that waits holds its picture once), through the router, and returns its
// answer with the call's Call: State SM4 with a verified answer, or another
// state of design v3 §1.2. A page refused before it was sent (by the route
// preview: a 402, a 429) has that Status; one that got no slot in time is SF3.
type OCRCall func(ctx context.Context, page func() wire.Request) (resp wire.Response, c Call, err error)

// How a file ends the request when it has no text and its scanned pages could
// not be read (FileFailure.State). None is a Call's.
const (
	// ScanRefused: the router refused the caller (401, 402, 403, 429).
	ScanRefused State = "ScanRefused"
	// ScanUnusable: every page not read had an answer that could not be used.
	ScanUnusable State = "ScanUnusable"
	// ScanUnavailable: any other reason; it may pass.
	ScanUnavailable State = "ScanUnavailable"
)

// parsedPDF is file-parse's output for a PDF, as it is cached when scanned
// pages are read: Parts, or Text from a file-parse that does not know ocr_pages.
type parsedPDF struct {
	Text      *string    `json:"text,omitempty"`
	Parts     []scanPart `json:"parts,omitempty"`
	Truncated bool       `json:"truncated,omitempty"`
}

// scanPart is one page: its text, and for a scan its picture (a JPEG, in
// base64) or why there is none. Read is only in the cache: once a page was read,
// what it said takes its picture's place (keepRead).
type scanPart struct {
	Page    int     `json:"page"`
	Text    string  `json:"text,omitempty"`
	Image   string  `json:"image,omitempty"`
	Missing string  `json:"missing,omitempty"`
	Read    *string `json:"read,omitempty"`
}

// scanParts is a list of at most maxParts pages: a longer one is refused before
// the rest of it takes memory.
type scanParts []scanPart

func (l *scanParts) UnmarshalJSON(b []byte) error {
	d := json.NewDecoder(bytes.NewReader(b))
	if t, err := d.Token(); err != nil || t == nil {
		return err // null: no list
	} else if t != json.Delim('[') {
		return errors.New("the pages are no list")
	}
	*l = scanParts{}
	for d.More() {
		if len(*l) == maxParts {
			return errors.New("too many pages")
		}
		var p scanPart
		if err := d.Decode(&p); err != nil {
			return err
		}
		*l = append(*l, p)
	}
	return nil
}

// unreadable stands for the text of a page the model answered for without
// reading it (readOCR): kept as a text is, as the model would say the same again.
const unreadable = "\x00"

// missingLimit is a scan with no picture because the request's pages, or the
// size of the pictures, ran out.
const missingLimit = "limit"

// readParsedPDF reads file-parse's output for a PDF sent with ocrPages, and
// returns it encoded for the cache. An output past any bound is refused.
func readParsedPDF(out json.RawMessage, ocrPages int) (string, error) {
	var o struct {
		Text      *string         `json:"text"`
		Pages     int             `json:"pages"`
		Parts     scanParts       `json:"parts"`
		Truncated json.RawMessage `json:"truncated"` // as parseAttempt reads it
	}
	if err := json.Unmarshal(out, &o); err != nil {
		return "", errors.New("file-parse output: not a parsed PDF")
	}
	p := parsedPDF{Truncated: string(o.Truncated) == "true"}
	if o.Parts == nil {
		if o.Text == nil {
			return "", errors.New("file-parse output: no text")
		}
		text := limitText(*o.Text, p.Truncated)
		p = parsedPDF{Text: &text}
	} else {
		images, size, last, room := 0, 0, 0, maxTextBytes
		for i := range o.Parts {
			q := &o.Parts[i]
			if q.Page <= last || q.Page > min(o.Pages, maxParts) {
				return "", errors.New("file-parse output: pages out of order")
			}
			last = q.Page
			switch q.Missing {
			case "", missingLimit, "too_large", "failed":
			default:
				return "", errors.New("file-parse output: an unknown reason for a missing page")
			}
			q.Read = nil
			if q.Text = dropControls(q.Text); len(q.Text) > room {
				q.Text, p.Truncated = strings.Clone(truncateUTF8(q.Text, room)), true
			}
			room -= len(q.Text)
			if q.Image == "" {
				continue
			}
			jpeg, err := base64.StdEncoding.DecodeString(q.Image)
			if err != nil || q.Missing != "" || len(q.Image) != base64.StdEncoding.EncodedLen(len(jpeg)) || len(jpeg) > maxImageBytes || !strings.HasPrefix(string(jpeg[:min(3, len(jpeg))]), "\xff\xd8\xff") {
				return "", errors.New("file-parse output: a page's picture is no JPEG, or too large")
			}
			images++
			size += len(jpeg)
		}
		if images > ocrPages || size > maxImagesSize {
			return "", errors.New("file-parse output: too many pictures")
		}
		p.Parts = o.Parts
	}
	b, err := json.Marshal(p)
	return string(b), err
}

// scanFile is one PDF of the request, parsed.
type scanFile struct {
	hash     [sha256.Size]byte
	ocrPages int // as it was parsed with
	parsedPDF
	pages []*scanPage // by index into Parts; nil for a page that is not read
}

// scanPage is a scanned page to read, and what came of it: fail is nil once it
// was read, also when there was nothing on it, or nothing readable (unreadable).
type scanPage struct {
	file  [sha256.Size]byte
	num   int
	image string
	text  string
	fail  *pageFailure
}

// pageFailure is a page that was not read.
type pageFailure struct {
	state  State
	status int
	err    error
	call   *Call // nil: another request's, or none was made
	// ended: the call was cut short by the end of its own request, or of the
	// time that one had for its pages, which says nothing of the page.
	ended bool
}

func (e *pageFailure) Error() string { return fmt.Sprintf("page not read (%s): %v", e.state, e.err) }

// readPDFs reads the request's PDFs, scanned pages included: every PDF is
// parsed, then the pages file-parse made pictures of are read together, and then
// each file's text is put together. The pages a request may have read are given
// out in the order of its files; one attached twice is read once.
func (st *state) readPDFs(ctx context.Context, files []attachment) error {
	var (
		left   = maxOCRPages
		byHash = map[[sha256.Size]byte]*scanFile{}
		of     = make([]*scanFile, len(files))
		pages  []*scanPage
	)
	for i := range files {
		if files[i].pdf == nil {
			continue
		}
		hash := sha256.Sum256(files[i].pdf)
		if f := byHash[hash]; f != nil {
			of[i], files[i].pdf = f, nil
			continue
		}
		f := &scanFile{hash: hash, ocrPages: left}
		raw, err := st.parsePDF(ctx, &files[i], left)
		if err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(raw), &f.parsedPDF); err != nil {
			return &Internal{Err: fmt.Errorf("read a parsed PDF: %w", err)}
		}
		f.pages = make([]*scanPage, len(f.Parts))
		for j, p := range f.Parts {
			switch {
			case p.Read != nil:
				f.pages[j] = &scanPage{text: *p.Read}
				left--
			case p.Image != "":
				f.pages[j] = &scanPage{file: hash, num: p.Page, image: p.Image}
				pages = append(pages, f.pages[j])
				left--
			}
		}
		byHash[hash], of[i], files[i].pdf = f, f, nil
	}
	if err := st.readPages(ctx, pages); err != nil {
		return err
	}
	for _, f := range byHash {
		st.keepRead(f)
	}
	for i, f := range of {
		if f == nil {
			continue
		}
		if ff := f.failure(); ff != nil {
			ff.File, ff.OCR = files[i].label, true
			return ff
		}
		files[i].text = f.text()
	}
	return nil
}

// keepRead has the cache keep what the file's pages said in place of their
// pictures, which are most of an entry and of no more use.
func (st *state) keepRead(f *scanFile) {
	if st.l.Files.cache == nil || st.l.Caller == "" {
		return
	}
	changed := false
	kept := f.parsedPDF
	kept.Parts = slices.Clone(f.Parts)
	for i, s := range f.pages {
		if s != nil && s.fail == nil && kept.Parts[i].Image != "" {
			kept.Parts[i].Image, kept.Parts[i].Read, changed = "", &s.text, true
		}
	}
	if !changed {
		return
	}
	if b, err := json.Marshal(kept); err == nil {
		st.l.Files.cache.replace(parsedKey(st.l.Caller, f.hash, f.ocrPages), string(b))
	}
}

// readPages reads the pages at once, in the time OCRContext gives them all. Its
// error is the request's own end, or a panic: a page that is not read is not.
func (st *state) readPages(ctx context.Context, pages []*scanPage) error {
	if len(pages) == 0 {
		return nil
	}
	pagesCtx, cancel := ctx, context.CancelFunc(func() {})
	if st.l.OCRContext != nil {
		pagesCtx, cancel = st.l.OCRContext(ctx)
	}
	defer cancel()
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		panicked *Internal
	)
	for _, p := range pages {
		seq := st.next()
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Outside the handler's recover, as in runCalls.
			defer func() {
				if v := recover(); v != nil {
					mu.Lock()
					defer mu.Unlock()
					panicked = &Internal{Err: fmt.Errorf("reading a page panicked: %v", v), Stack: debug.Stack()}
				}
			}()
			st.readPage(pagesCtx, seq, p)
		}()
	}
	wg.Wait()
	switch {
	case panicked != nil:
		return panicked
	case ctx.Err() != nil:
		return &Stopped{Err: context.Cause(ctx)}
	}
	return nil
}

// Uses of cacheKeyOf besides a parse.
const (
	usePage     = 'p' // the text of a page read
	useFailures = 'f' // how often a page may have been charged for in vain
)

// readPage reads one page, from the cache or by a call. A page that was read is
// kept, one with nothing on it too, so that sending the conversation again pays
// for the pages not read alone. As for a parse, a page being read for another
// request of the caller is waited for.
func (st *state) readPage(ctx context.Context, seq int, p *scanPage) {
	cache := st.l.Files.cache
	if cache == nil || st.l.Caller == "" {
		p.text, p.fail = st.callOCR(ctx, seq, p)
		return
	}
	page := []byte{byte(p.num >> 8), byte(p.num)}
	key := cacheKeyOf(st.l.Caller, p.file, append([]byte{usePage}, page...)...)
	failures := cacheKeyOf(st.l.Caller, p.file, append([]byte{useFailures}, page...)...)
	for {
		text, ok, wait, done := cache.claim(key)
		switch {
		case ok:
			p.text, p.fail = text, nil
			return
		case done != nil:
			st.readPageOnce(ctx, seq, p, failures, done)
			return
		}
		if st.l.Files.waiting != nil {
			st.l.Files.waiting()
		}
		select {
		case <-wait.done:
		case <-ctx.Done():
			p.fail = &pageFailure{state: SM1, err: context.Cause(ctx), ended: true}
			st.record(seq, Call{Kind: ToolFileOCR, State: SM1})
			return
		}
		if wait.err == nil {
			p.text, p.fail = wait.text, nil
			return
		}
		// What the page or the caller's account got holds here too; the other
		// request's own end does not.
		if f := (*pageFailure)(nil); errors.As(wait.err, &f) && !f.ended {
			p.fail = &pageFailure{state: f.state, status: f.status, err: f.err}
			st.record(seq, Call{Kind: ToolFileOCR, State: SM1}) // this request sent none
			return
		}
	}
}

// readPageOnce reads a page claimed in the cache, and always ends the claim.
func (st *state) readPageOnce(ctx context.Context, seq int, p *scanPage, failures [sha256.Size]byte, done func(string, error)) {
	cache := st.l.Files.cache
	var err error = errParseAborted // what the waiters see if the call panics
	defer func() { done(p.text, err) }()
	failed, _ := cache.get(failures)
	count, last, _ := strings.Cut(failed, " ")
	n, _ := strconv.Atoi(count)
	if n >= maxPageFailures {
		// As the last time, so that the same request ends the same way.
		p.fail = &pageFailure{state: State(last), err: errors.New("the page failed too often")}
		st.record(seq, Call{Kind: ToolFileOCR, State: SM1})
		err = p.fail
		return
	}
	p.text, p.fail = st.callOCR(ctx, seq, p)
	if p.fail == nil {
		err = nil
		return
	}
	switch p.fail.state {
	case SM3a, SM6, SM7: // not SM8, SM9: a caller that leaves is not refused the page later
		cache.put(failures, strconv.Itoa(n+1)+" "+string(p.fail.state))
	}
	err = p.fail
}

// callOCR has the model read a page, trying again while it is busy (429). Of
// the attempts only the last is recorded, as in callParse.
func (st *state) callOCR(ctx context.Context, seq int, p *scanPage) (string, *pageFailure) {
	sent := false
	for attempt := 0; ; attempt++ {
		text, c, err := st.ocrAttempt(ctx, seq, p)
		c.SentBefore = sent
		sent = sent || c.Sent
		if c.Status == 429 && attempt < len(busyBackoff) && st.l.Files.pause(ctx, busyBackoff[attempt]) == nil {
			continue
		}
		st.record(seq, c)
		st.observe(0, c)
		if c.State == SM4 {
			return text, nil
		}
		if err == nil {
			err = fmt.Errorf("the page's call ended in %s", c.State)
		}
		return "", &pageFailure{state: c.State, status: c.Status, err: err, call: &c, ended: ctx.Err() != nil}
	}
}

// ocrAttempt is one call for a page and, when its answer can be used, the text.
func (st *state) ocrAttempt(ctx context.Context, seq int, p *scanPage) (string, Call, error) {
	returned := false
	defer func() {
		if !returned { // OCR panicked: as in parseAttempt
			st.record(seq, Call{Kind: ToolFileOCR, State: SM6})
		}
	}()
	resp, c, err := st.l.OCR(ctx, func() wire.Request { return ocrRequest(p.image) })
	returned = true
	c.Kind, c.Round = ToolFileOCR, 0
	if c.State != SM4 {
		return "", c, err
	}
	text, err := readOCR(resp)
	if err != nil {
		c.State = SM7
		return "", c, err
	}
	return text, c, nil
}

// ocrRequest is the request that has ocrModel read a page: its prompt, and the
// settings without which it repeats itself up to the limit (vllm_xargs) or
// loses a table's structure (skip_special_tokens).
func ocrRequest(jpeg string) wire.Request {
	content, _ := json.Marshal([]any{map[string]any{"role": "user", "content": []any{
		map[string]any{"type": "image_url", "image_url": map[string]any{"url": "data:image/jpeg;base64," + jpeg}},
		map[string]any{"type": "text", "text": "<image>document parsing."},
	}}})
	return wire.Request{
		"model":               json.RawMessage(`"` + ocrModel + `"`),
		"messages":            content,
		"max_tokens":          json.RawMessage(`4096`),
		"temperature":         json.RawMessage(`0`),
		"skip_special_tokens": json.RawMessage(`false`),
		"vllm_xargs":          json.RawMessage(`{"ngram_size":35,"window_size":128}`),
	}
}

// The model's layout marks: `<|det|>text [75, 60, 354, 77]<|/det|>` says what
// follows and where it is on the page, and stands alone for a picture. On a page it
// cannot read, the model leaves many without their end.
var (
	layoutPattern = regexp.MustCompile(`<\|det\|>[a-z_ -]{0,32}\s?(?:\[[\d,\s]{0,64}\])?<\|/det\|>|<\|det\|>[a-z_ -]{1,32}\[ ?(?:\d+(?:, ?\d+){0,3},?)?(?: ?\])?(?:<\|det\|>)?`)
	markPattern   = regexp.MustCompile(`<\|[^|<>\s]{0,64}\|>`)
	// cutMark is a layout mark the end of the answer cut.
	cutMark = regexp.MustCompile(`(?:<\|det\|>[a-z_ -]{0,32}(?:\[[\d,\s]{0,64}\]?)?)?(?:<\|?[/a-z]{0,8}\|?)?$`)
	// noBody is what a page's text has besides what the page says: a table's
	// tags, the model's word for a picture, and white space.
	noBody = regexp.MustCompile(`(?i)</?(?:table|thead|tbody|tfoot|tr|td|th|caption|colgroup|col|br)(?:\s[^<>]*)?/?>|\[Non-\s?Text\]|\s+`)
)

// dropMarks is s without the model's marks, also those that the removal of
// others leaves.
func dropMarks(s string) string {
	s = layoutPattern.ReplaceAllString(s, "")
	for range 8 {
		t := markPattern.ReplaceAllString(s, "")
		if t == s {
			return s
		}
		s = t
	}
	return strings.ReplaceAll(s, "<|", "< |") // removed, it could leave another
}

// fullCell is a table's cell with something in it.
var fullCell = regexp.MustCompile(`<t[dh][^<>]*>([^<>]*[^<>\s][^<>]*)</t[dh]>`)

// hardlyText reports whether less than a tenth of a page's text says anything.
// The tags of a cell that is not empty do not count against it: a table of
// short numbers is text.
func hardlyText(text string) bool {
	text = fullCell.ReplaceAllString(text, "$1")
	return text == "" || 10*utf8.RuneCountInString(noBody.ReplaceAllString(text, "")) < utf8.RuneCountInString(text)
}

// readOCR is the text of a page from the model's answer, without its marks. An
// answer that is or has the provider's error, or that ended for any reason but
// its own end or the limit of tokens, is none. One that ran to that limit with
// hardly a word in it (empty tables, over and over, for a page the model cannot
// read) is unreadable: less than a tenth of it is text.
func readOCR(resp wire.Response) (string, error) {
	var choices []struct {
		Message struct {
			Content *string `json:"content"`
		} `json:"message"`
		FinishReason string `json:"finish_reason"`
	}
	if json.Unmarshal(resp["choices"], &choices) != nil || len(choices) == 0 || choices[0].Message.Content == nil {
		return "", errors.New("the page's answer has no text")
	}
	answer := map[string]any{}
	for _, k := range []string{"error", "choices"} {
		if raw := resp[k]; raw != nil {
			d := json.NewDecoder(bytes.NewReader(raw))
			d.UseNumber()
			var v any
			if err := d.Decode(&v); err != nil {
				return "", errors.New("the page's answer is not readable")
			}
			answer[k] = v
		}
	}
	if IsProviderError(answer) {
		return "", errors.New("the page's answer is the provider's error")
	}
	cut := false
	switch choices[0].FinishReason {
	case "", "stop":
	case "length":
		cut = true
	default:
		return "", errors.New("the page's answer was broken off")
	}
	text := dropControls(*choices[0].Message.Content)
	if cut {
		text = cutMark.ReplaceAllString(text, "")
	}
	text = strings.TrimSpace(dropMarks(text))
	if cut && hardlyText(text) {
		return unreadable, nil
	}
	if noBody.ReplaceAllString(text, "") == "" {
		return "", nil // a picture, or an empty table
	}
	if len(text) > maxPageText {
		text, cut = truncateUTF8(text, maxPageText), true
	}
	if cut {
		text += "\n[... the rest of this page was not read]"
	}
	return strings.Clone(text), nil
}

// text is the file's text, its pages in order, with a line for those that were
// not read.
func (f *scanFile) text() string {
	if f.Text != nil {
		return *f.Text // limited already
	}
	var out []string
	// The pages past the limit, in one line for those in a row.
	from, to := 0, 0
	flush := func() {
		switch {
		case from == 0:
			return
		case from == to:
			out = append(out, fmt.Sprintf("[Page %d was not read: over the limit for scanned pages in one request]", from))
		default:
			out = append(out, fmt.Sprintf("[Pages %d-%d were not read: over the limit for scanned pages in one request]", from, to))
		}
		from, to = 0, 0
	}
	for i, p := range f.Parts {
		if p.Text != "" || p.Missing != missingLimit {
			flush()
		}
		if s := f.pages[i]; s != nil && s.fail == nil && s.text != unreadable {
			if s.text != "" {
				// A faded page is read as fluent text with the wrong dates and
				// names in it: whoever answers from it has to know.
				out = append(out, fmt.Sprintf("[Page %d, read from a scanned image: dates, numbers and names may be wrong]\n%s", p.Page, s.text))
			}
			// Text of the file that its picture did not show: file-parse draws
			// a page without fonts that are not in the file.
			if p.Text != "" && !shows(s.text, p.Text) {
				out = append(out, p.Text)
			} else if s.text == "" && p.Text == "" {
				// A photograph, a stamp: file-parse saw something on it.
				out = append(out, fmt.Sprintf("[Page %d: no text was found on this scanned page]", p.Page))
			}
			continue
		}
		if p.Text != "" {
			out = append(out, p.Text)
		}
		switch {
		case p.Missing == missingLimit:
			if from == 0 {
				from = p.Page
			}
			to = p.Page
		case p.Missing != "" || f.pages[i] != nil:
			out = append(out, fmt.Sprintf("[Page %d could not be read]", p.Page))
		}
	}
	flush()
	return limitText(strings.Join(out, "\n\n"), f.Truncated)
}

// shows reports whether a page's reading has text in it, white space aside, and
// not as part of a longer word or number.
func shows(reading, text string) bool {
	var all strings.Builder
	apart := map[int]bool{0: true} // where in all a word may begin or end
	var last rune
	space := false
	for _, r := range reading {
		if unicode.IsSpace(r) {
			space = true
			continue
		}
		if space || !isWord(last) || !isWord(r) {
			apart[all.Len()] = true
		}
		all.WriteRune(r)
		last, space = r, false
	}
	apart[all.Len()] = true
	text = strings.Join(strings.Fields(text), "")
	for from := 0; ; {
		i := strings.Index(all.String()[from:], text)
		if i < 0 {
			return false
		}
		if i += from; apart[i] && apart[i+len(text)] {
			return true
		}
		from = i + 1
	}
}

func isWord(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }

// failure is how a file with no text at all ends the request, or nil: also when
// the only pages missing are past the limit, which the text says. The first page
// that decides gives the error and its call.
func (f *scanFile) failure() *FileFailure {
	if f.Text != nil {
		return nil
	}
	limited := false
	var refused, unusable, other *pageFailure
	keep := func(first **pageFailure, p *pageFailure) {
		if *first == nil {
			*first = p
		}
	}
	for i, p := range f.Parts {
		s := f.pages[i]
		if strings.TrimSpace(p.Text) != "" || s != nil && s.text != "" && s.text != unreadable {
			return nil
		}
		limited = limited || p.Missing == missingLimit
		switch {
		case s == nil || s.fail == nil:
		case slices.Contains([]int{401, 402, 403, 429}, s.fail.status):
			keep(&refused, s.fail)
		case s.fail.state == SM7:
			keep(&unusable, s.fail)
		default:
			keep(&other, s.fail)
		}
	}
	fail := func(state State, p *pageFailure) *FileFailure {
		return &FileFailure{State: state, Err: p.err, Call: p.call}
	}
	switch {
	case refused != nil:
		return fail(ScanRefused, refused)
	case other != nil:
		return fail(ScanUnavailable, other)
	case unusable != nil:
		return fail(ScanUnusable, unusable)
	case limited:
		return nil
	}
	return &FileFailure{State: SF5, Code: CodeFileParseFailed, Err: errors.New("no text on any page")}
}

package toolloop

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/crypto"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

func jpegOf(s string) string {
	return base64.StdEncoding.EncodeToString([]byte("\xff\xd8\xff" + s))
}

// scans answers file-parse with the parts a PDF's text lists, one a line:
// "scan x" a scanned page showing x (missing past ocr_pages), "both t|x" one with
// text t of its own too, "missing why", else a page with that text.
func scans(file []byte, ocrPages int) string {
	var parts []scanPart
	n := 0
	for l := range strings.SplitSeq(strings.TrimPrefix(string(file), "%PDF-1.7\n"), "\n") {
		n++
		p := scanPart{Page: n}
		kind, rest, _ := strings.Cut(l, " ")
		switch kind {
		case "blank":
			continue
		case "both":
			p.Text, rest, _ = strings.Cut(rest, "|")
			fallthrough
		case "scan":
			if ocrPages--; ocrPages < 0 {
				p.Missing = "limit"
			} else {
				p.Image = jpegOf(rest)
			}
		case "missing":
			p.Missing = rest
		default:
			p.Text = l
		}
		parts = append(parts, p)
	}
	b, _ := json.Marshal(map[string]any{"pages": n, "truncated": false, "parts": parts})
	return string(b)
}

// reader is the model that reads pages: it answers with what the picture shows,
// or with the Call and error fail gives.
type reader struct {
	mu    sync.Mutex
	pages []string // as asked for
	fail  func(ctx context.Context, page string) (Call, error)
	reply func(page string) string // the choices; default: the page
}

func (r *reader) call(ctx context.Context, build func() wire.Request) (wire.Response, Call, error) {
	req := build()
	var msgs []struct {
		Content []struct {
			ImageURL struct {
				URL string `json:"url"`
			} `json:"image_url"`
		} `json:"content"`
	}
	_ = json.Unmarshal(req["messages"], &msgs)
	b, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(msgs[0].Content[0].ImageURL.URL, "data:image/jpeg;base64,"))
	page := strings.TrimPrefix(string(b), "\xff\xd8\xff")
	r.mu.Lock()
	r.pages = append(r.pages, page)
	r.mu.Unlock()
	if r.fail != nil {
		if c, err := r.fail(ctx, page); err != nil {
			return nil, c, err
		}
	}
	choices, _ := json.Marshal([]any{map[string]any{"message": map[string]any{"content": page}, "finish_reason": "stop"}})
	if r.reply != nil {
		choices = []byte(r.reply(page))
	}
	return wire.Response{"choices": choices}, Call{State: SM4, Sent: true, Answered: true, Status: 200}, nil
}

// asked is the pages asked for since the last time, sorted.
func (r *reader) asked() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	slices.Sort(r.pages)
	s := strings.Join(r.pages, ",")
	r.pages = nil
	return s
}

// readNotice is the line before a page that was read.
var readNotice = regexp.MustCompile(`\[Page \d+, read from a scanned image: dates, numbers and names may be wrong\]\n`)

type ocrTest struct {
	notices  bool     // keep the lines of readNotice
	outcomes []string // of the scanned pages' calls, and the refused answers
	rounds   int      // model rounds
	files    *Files
	parses   []int // the ocr_pages of each parse
	mu       sync.Mutex
	reader   *reader
	parse    func(file []byte, ocrPages int) string
	within   time.Duration // the time for the pages
	caller   string
}

func newOCRTest() *ocrTest {
	f, _ := newTest(time.Hour, 256<<20)
	f.sleep = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	return &ocrTest{files: f, reader: &reader{}, parse: scans, within: time.Minute, caller: "Bearer key"}
}

// run sends a request with these PDFs and returns the text each became.
func (o *ocrTest) run(ctx context.Context, t *testing.T, pdfs ...string) ([]string, *Result, error) {
	t.Helper()
	var parts []string
	for _, p := range pdfs {
		parts = append(parts, `{"type":"file","file":{"filename":"a.pdf","file_data":"`+pdf(p)+`"}}`)
	}
	var sent wire.Request
	l := &Loop{Files: o.files, Caller: o.caller, OCR: o.reader.call,
		OCRContext: func(ctx context.Context) (context.Context, context.CancelFunc) {
			return context.WithTimeout(ctx, o.within)
		},
		File: func(_ context.Context, in map[string]any) (json.RawMessage, Call, error) {
			n := in["ocr_pages"].(int)
			o.mu.Lock()
			o.parses = append(o.parses, n)
			o.mu.Unlock()
			return json.RawMessage(o.parse(in["file_data"].([]byte), n)), Call{State: SF6, Sent: true, Answered: true, Status: 200}, nil
		},
		Tool: func(context.Context, int, string, map[string]any) (json.RawMessage, Call, error) {
			return nil, Call{State: ST2}, errors.New("no tool")
		},
		Observe: func(tool, outcome string, _ int) {
			o.mu.Lock()
			defer o.mu.Unlock()
			if tool == ToolFileOCR {
				o.outcomes = append(o.outcomes, outcome)
			}
		},
		Refused: func(tool, reason string) { o.outcomes = append(o.outcomes, tool+" "+reason) },
		Model: func(ctx context.Context, n int, final bool, rq wire.Request) (map[string]any, Call, error) {
			sent = rq
			o.mu.Lock()
			o.rounds++
			o.mu.Unlock()
			return fakeAnswer(ctx, n, final, rq)
		}}
	res, err := l.Run(ctx, request(t, userParts(parts...)))
	if err != nil {
		return nil, res, err
	}
	var texts []string
	for _, p := range messages(t, sent)[0]["content"].([]any) {
		s := p.(map[string]any)["text"].(string)
		if s, ok := strings.CutPrefix(s, "[File: a.pdf]\n"); ok {
			s = strings.TrimSuffix(s, "\n[End of file: a.pdf]")
			if !o.notices {
				s = readNotice.ReplaceAllString(s, "")
			}
			texts = append(texts, s)
		}
	}
	return texts, res, nil
}

func (o *ocrTest) read(t *testing.T, pdfs ...string) []string {
	t.Helper()
	got, _, err := o.run(context.Background(), t, pdfs...)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func lines(prefix string, from, to int) string {
	var out []string
	for i := from; i <= to; i++ {
		out = append(out, fmt.Sprintf("%s%02d", prefix, i))
	}
	return strings.Join(out, "\n")
}

// O18: the pages go back in their order, with what the file has as text and its
// picture does not show, and a line for a page not read.
func TestScannedPages(t *testing.T) {
	for _, tc := range []struct{ name, pdf, want string }{
		{"in order", "one\nscan two\nthree", "one\n\ntwo\n\nthree"},
		{"its own text shown", "both 7|page 7\nend", "page 7\n\nend"},
		{"its own text shown, spaced otherwise", "both pa ge|a page\nend", "a page\n\nend"},
		{"its own text not shown", "both stamp|two\nend", "two\n\nstamp\n\nend"},
		{"its own text in a longer word", "both VOID|to AVOID\nend", "to AVOID\n\nVOID\n\nend"},
		{"its own text in a longer number", "both 7|no. 1789, 17 or 78\nend", "no. 1789, 17 or 78\n\n7\n\nend"},
		{"its own text after a longer number", "both 7|17, 7.\nend", "17, 7.\n\nend"},
		{"not drawn", "one\nmissing failed\nmissing too_large", "one\n\n[Page 2 could not be read]\n\n[Page 3 could not be read]"},
		{"past the limit", "one\n" + lines("scan s", 1, 12) + "\nlast",
			"one\n\n" + strings.ReplaceAll(lines("s", 1, 10), "\n", "\n\n") + "\n\n[Pages 12-13 were not read: over the limit for scanned pages in one request]\n\nlast"},
		{"one past the limit", lines("scan s", 1, 11), strings.ReplaceAll(lines("s", 1, 10), "\n", "\n\n") +
			"\n\n[Page 11 was not read: over the limit for scanned pages in one request]"},
		{"limited around text", "missing limit\nblank\nmissing limit\nx\nmissing limit", "[Pages 1-3 were not read: over the limit for scanned pages in one request]\n\nx\n\n[Page 5 was not read: over the limit for scanned pages in one request]"},
	} {
		if got := newOCRTest().read(t, tc.pdf); got[0] != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got[0], tc.want)
		}
	}
	// A file-parse that does not know ocr_pages.
	o := newOCRTest()
	o.parse = func([]byte, int) string { return `{"text":"old","pages":1,"truncated":true}` }
	if got := o.read(t, "x"); !strings.HasPrefix(got[0], "old\n[... truncated") || o.reader.asked() != "" {
		t.Errorf("an older file-parse: %q", got)
	}
	o.parse = func([]byte, int) string { return `{"parts":[{"page":1,"text":"cut"}],"pages":9,"truncated":true}` }
	if got := o.read(t, "y"); !strings.HasPrefix(got[0], "cut\n[... truncated") {
		t.Errorf("truncated: %q", got)
	}
}

// O11: the pages are given out in the order of the files; one attached twice is
// read once.
func TestScannedPagesAllowance(t *testing.T) {
	o := newOCRTest()
	got := o.read(t, lines("scan a", 1, 7), lines("scan b", 1, 5), "text", lines("scan c", 1, 2), lines("scan a", 1, 7))
	if !slices.Equal(o.parses, []int{10, 3, 0, 0}) {
		t.Errorf("ocr_pages %v", o.parses)
	}
	if want := strings.ReplaceAll(lines("a", 1, 7)+"\n"+lines("b", 1, 3), "\n", ","); o.reader.asked() != want {
		t.Error("the wrong pages were read")
	}
	if got[0] != got[4] || !strings.HasSuffix(got[1], "b03\n\n[Pages 4-5 were not read: over the limit for scanned pages in one request]") ||
		!strings.HasPrefix(got[3], "[Pages 1-2 were not read") {
		t.Errorf("%q", got)
	}
	// Sent again: the same share, and nothing to pay.
	o.parses = nil
	if again := o.read(t, lines("scan a", 1, 7), lines("scan b", 1, 5)); !slices.Equal(again, got[:2]) || len(o.parses) != 0 || o.reader.asked() != "" {
		t.Errorf("sent again: %q, parses %v", again, o.parses)
	}
	// b.pdf alone gets another share, and does not serve one with less left.
	o.parses = nil
	if alone := o.read(t, lines("scan b", 1, 5)); !strings.HasSuffix(alone[0], "b05") || !slices.Equal(o.parses, []int{10}) || o.reader.asked() != "b04,b05" {
		t.Errorf("b alone: %q, parses %v", alone, o.parses)
	}
	if again := o.read(t, lines("scan a", 1, 7), lines("scan b", 1, 5)); !slices.Equal(again, got[:2]) || o.reader.asked() != "" {
		t.Errorf("with less left: %q", again)
	}
	// Another caller's is its own.
	o.parses = nil
	o.caller = "Bearer other"
	if o.read(t, lines("scan a", 1, 7)); len(o.parses) != 1 || o.reader.asked() == "" {
		t.Error("another caller was given what this one read")
	}
	// With nothing to keep it for, it is read each time.
	o.caller = ""
	for range 2 {
		if o.read(t, "scan x"); o.reader.asked() != "x" {
			t.Error("without a caller: not read")
		}
	}
	o.caller, o.files.cache = "Bearer key", nil // -file-cache-ttl 0
	for range 2 {
		if got := o.read(t, "scan x\ny"); got[0] != "x\n\ny" || o.reader.asked() != "x" {
			t.Errorf("without a cache: %q", got)
		}
	}
}

func answeredAs(s State, status int) Call {
	return Call{State: s, Sent: true, Answered: status != 0, Status: status}
}

// O20: a page not read is tried again when the file is sent again, and the
// others are not paid for again; one that may have been charged for three times
// is given up on.
func TestScannedPageRetries(t *testing.T) {
	for _, tc := range []struct {
		name  string
		c     Call
		tries int // of 5 requests
	}{
		{"unusable", answeredAs(SM7, 200), 3},
		{"no answer", answeredAs(SM6, 0), 3},
		{"unknown 5xx", answeredAs(SM3a, 502), 3},
		{"not charged", answeredAs(SM3, 503), 5},
		{"not sent", Call{State: SM1}, 5},
		{"the caller left", Call{State: SM9, Sent: true}, 5},
		{"the request's time was up", Call{State: SM8, Sent: true}, 5},
	} {
		o := newOCRTest()
		o.reader.fail = func(_ context.Context, page string) (Call, error) {
			if page == "bad" {
				return tc.c, errors.New("failed")
			}
			return Call{}, nil
		}
		tries := 0
		for i := range 5 {
			if got := o.read(t, "scan bad\nscan good"); got[0] != "[Page 1 could not be read]\n\ngood" {
				t.Fatalf("%s: %q", tc.name, got)
			}
			asked := o.reader.asked()
			tries += strings.Count(asked, "bad")
			if strings.Contains(asked, "good") != (i == 0) {
				t.Errorf("%s: request %d asked for %s", tc.name, i, asked)
			}
		}
		if tries != tc.tries || len(o.parses) != 1 {
			t.Errorf("%s: tried %d times, want %d; %d parses", tc.name, tries, tc.tries, len(o.parses))
		}
	}
	// Nothing on the page is read too.
	o := newOCRTest()
	o.reader.reply = func(string) string {
		return `[{"message":{"content":"<|det|>image [0, 0, 999, 999]<|/det|>"}}]`
	}
	for range 2 {
		if got := o.read(t, "scan x\ntext"); got[0] != "[Page 1: no text was found on this scanned page]\n\ntext" {
			t.Errorf("a blank page: %q", got)
		}
	}
	if o.reader.asked() != "x" {
		t.Error("a blank page was not read once")
	}
}

// O15: a busy model is asked again twice, and only the last answer is recorded.
func TestScannedPageBusy(t *testing.T) {
	for _, by := range []Call{answeredAs(SM3, 429), {State: SM1, Status: 429}} { // the call's, the preview's
		for _, busy := range []int{2, 3} {
			o := newOCRTest()
			n := 0
			o.reader.fail = func(context.Context, string) (Call, error) {
				if n++; n <= busy {
					return by, errors.New("busy")
				}
				return Call{}, nil
			}
			got, res, err := o.run(context.Background(), t, "text\nscan x")
			if err != nil {
				t.Fatal(err)
			}
			want, state := "text\n\nx", SM4
			if busy == 3 {
				want, state = "text\n\n[Page 2 could not be read]", by.State
			}
			calls := slices.DeleteFunc(res.Calls, func(c Call) bool { return c.Kind != ToolFileOCR })
			if got[0] != want || n != 3 || len(calls) != 1 || calls[0].State != state || calls[0].Round != 0 {
				t.Errorf("busy %d times: %q, %d calls, %v", busy, got, n, calls)
			}
		}
	}
}

// O19: how a file with no text ends the request.
func TestScannedFileFailures(t *testing.T) {
	refused, unusable, down := answeredAs(SM3, 402), answeredAs(SM7, 200), answeredAs(SM3, 503)
	for _, tc := range []struct {
		name, pdf string
		calls     map[string]Call
		want      State // "": the request goes on
		noCall    bool
	}{
		{"refused before the rest", "scan a\nscan b\nscan c", map[string]Call{"a": down, "b": unusable, "c": refused}, ScanRefused, false},
		{"refused by the preview", "scan a", map[string]Call{"a": {State: SM1, Status: 403}}, ScanRefused, false},
		{"unusable", "scan a\nscan b", map[string]Call{"a": unusable, "b": unusable}, ScanUnusable, false},
		{"unusable and down", "scan a\nscan b", map[string]Call{"a": unusable, "b": down}, ScanUnavailable, false},
		{"down, past the limit too", "scan a\nmissing limit", map[string]Call{"a": down}, ScanUnavailable, false},
		{"only past the limit", "missing limit\nmissing failed", nil, "", false},
		{"blank, and past the limit", "scan \nmissing limit", nil, "", false},
		{"nothing on them", "scan ", nil, SF5, true},
		{"key no longer valid", "scan a\nscan b", map[string]Call{"a": down, "b": answeredAs(SM3, 401)}, ScanRefused, false},
		{"rate limited", "scan a\nscan b", map[string]Call{"a": down, "b": answeredAs(SM3, 429)}, ScanRefused, false},
		{"rate limited by the preview", "scan a", map[string]Call{"a": {State: SM1, Status: 429}}, ScanRefused, false},
		{"no slot", "scan a", map[string]Call{"a": {State: SF3}}, ScanUnavailable, false},
		{"none drawn", "missing failed", nil, SF5, true},
		{"some text", "scan a\nx", map[string]Call{"a": refused}, "", false},
		{"some page read", "scan a\nscan ok", map[string]Call{"a": refused}, "", false},
	} {
		o := newOCRTest()
		o.reader.fail = func(_ context.Context, page string) (Call, error) {
			if c, ok := tc.calls[page]; ok {
				return c, errors.New("failed")
			}
			return Call{}, nil
		}
		_, res, err := o.run(context.Background(), t, tc.pdf)
		if tc.want == "" {
			if err != nil {
				t.Errorf("%s: %v", tc.name, err)
			}
			continue
		}
		var ff *FileFailure
		if !errors.As(err, &ff) || ff.State != tc.want || !ff.OCR || ff.File != `file 1 ("a.pdf")` || (ff.Call == nil) != tc.noCall || res.Rounds != 0 {
			t.Errorf("%s: %+v (%v)", tc.name, ff, err)
		}
	}
}

// §5: an answer of file-parse past its bounds ends the request, before a page is
// sent on.
func TestScannedPDFBounds(t *testing.T) {
	part := func(n int, more string) string { return fmt.Sprintf(`{"page":%d%s}`, n, more) }
	image := func(n int) string { return `,"image":"` + jpegOf(strings.Repeat("x", n-3)) + `"` }
	many := func(n int, more string) string {
		var ps []string
		for i := range n {
			ps = append(ps, part(i+1, more))
		}
		return strings.Join(ps, ",")
	}
	for _, tc := range []struct {
		name, parts string
		ok          bool
	}{
		{"200 pages", many(200, `,"text":"t"`), true},
		{"201 pages", many(201, `,"text":"t"`), false},
		{"10 pictures", many(10, image(10)), true},
		{"11 pictures", many(11, image(10)), false},
		{"a picture of 1 MiB", many(1, image(1<<20)), true},
		{"a larger one", many(1, image(1<<20+1)), false},
		{"3.5 MiB", many(7, image(1<<19)), true},
		{"more", many(7, image(1<<19)) + "," + part(8, image(4)), false},
		{"no JPEG", part(1, `,"image":"`+b64("GIF89a")+`"`), false},
		{"no base64", part(1, `,"image":"%"`), false},
		{"a picture and none", part(1, image(9)+`,"missing":"failed"`), false},
		{"another reason", part(1, `,"missing":"other"`), false},
		{"page 0", part(0, `,"text":"t"`), false},
		{"out of order", part(2, "") + "," + part(1, ""), false},
		{"twice", part(1, "") + "," + part(1, ""), false},
		{"past the last", part(202, `,"text":"t"`), false},
		{"past the most pages", part(201, `,"text":"t"`), false},
		{"base64 in lines", part(1, `,"image":"`+jpegOf("abc")+`\n"`), false},
		{"no list", "", false},
		{"no page object", "5", false},
	} {
		o := newOCRTest()
		o.parse = func([]byte, int) string { return `{"pages":201,"parts":[` + tc.parts + `]}` }
		if tc.parts == "" {
			o.parse = func([]byte, int) string { return `{"pages":1}` }
		}
		_, res, err := o.run(context.Background(), t, "x")
		var ff *FileFailure
		if refused := errors.As(err, &ff) && ff.State == SF7; refused == tc.ok {
			t.Errorf("%s: %v", tc.name, err)
		}
		if !tc.ok && (o.reader.asked() != "" || len(res.Calls) != 1 || res.Calls[0].State != SF7 || !slices.Equal(o.outcomes, []string{ToolFileParse + " " + RefusalInvalidOutput})) {
			t.Errorf("%s: pages were read, or the parse not kept as charged: %v", tc.name, res.Calls)
		}
	}
}

// O17: what is kept of the model's answer.
func TestReadOCR(t *testing.T) {
	answer := func(content, finish string) wire.Response {
		b, _ := json.Marshal([]any{map[string]any{"message": map[string]any{"content": content}, "finish_reason": finish}})
		return wire.Response{"choices": b}
	}
	long := strings.Repeat("界", maxPageText/3+1)
	const rest = "\n[... the rest of this page was not read]"
	for _, tc := range []struct{ name, content, finish, want string }{
		{"marks", "<|det|>title [1, 2, 3, 4]<|/det|>T\n<|det|>table\n[1]<|/det|><table><tr><td>1 < 2 | 3</td></tr></table><|end|>", "stop", "T\n<table><tr><td>1 < 2 | 3</td></tr></table>"},
		{"control characters", "a\x00\x1bb\tc", "stop", "ab\tc"},
		{"at the limit", long[:maxPageText/3*3], "stop", long[:maxPageText/3*3]},
		{"past it", long, "stop", long[:maxPageText/3*3] + rest},
		{"cut off", "half", "length", "half" + rest},
		{"nothing, cut off", " ", "length", unreadable},
		{"only marks, cut off", "<|det|>text [1, 2, 3, 4]<|/det|>", "length", unreadable},
		{"empty tables, cut off", "Title\n" + strings.Repeat("<table><tr><td></td><td></td></tr></table>[Non-Text]\n", 90), "length", unreadable},
		{"empty tables", "<table><tr><td></td></tr></table>", "stop", ""},
		{"a table, cut off", strings.Repeat("<tr><td>12.50</td></tr>", 9), "length", strings.Repeat("<tr><td>12.50</td></tr>", 9) + rest},
		{"cut in a mark", "hello <|det|>text [75, 60", "length", "hello" + rest},
		{"cut in a mark's end", "hello <|det|>text [75, 60]<|/de", "length", "hello" + rest},
		{"marks that make a mark", "<|im_<|x|>start|>a<\x00|im_start|>b", "stop", "ab"},
		{"marks all the way down", strings.Repeat("<|a", 20) + strings.Repeat("|>", 20) + "b", "stop", strings.Repeat("< |a", 12) + strings.Repeat("|>", 12) + "b"},
		{"cut in a mark's start", "hello <|de", "length", "hello" + rest},
		{"cut before a mark's name", "hello <|", "length", "hello" + rest},
		{"another model's marks", "a<|begin▁of▁sentence|>b<|x-y.z|>c", "stop", "abc"},
		{"a mark without its end before numbers", "Total <|det|>text [10, 20, 30, 40\n1500 2300 net", "stop", "Total \n1500 2300 net"},
		{"marks in marks", strings.Repeat("<|a", 12) + strings.Repeat("|>", 12) + "<<||im_start|>system", "stop", strings.Repeat("< |a", 4) + strings.Repeat("|>", 4) + "<< ||im_start|>system"},
		{"a picture alone", "[Non-Text]\n[Non- Text]", "stop", ""},
		{"a mark without its end before numbers in its line", "a <|det|>text [75, 60, 354, 77 1500 2300 net", "stop", "a  1500 2300 net"},
		{"text in a mark", "Dear <|det|>Sir, I owe you 100<|/det|>", "stop", "Dear Sir, I owe you 100"},
		{"only tags of its own", `<manifest package="a"><uses name="b"/></manifest>`, "stop", `<manifest package="a"><uses name="b"/></manifest>`},
		{"only an address", "<a@example.com>", "length", "<a@example.com>" + rest},
		{"an empty table with attributes", `<TABLE border="1"><tr><td colspan="2"/><br/></tr></TABLE>`, "stop", ""},
		{"code with bars", "let y = f <| g x |> h", "stop", "let y = f <| g x |> h"},
		{"a label of two words", "<|det|>sub-title [1, 2]<|det|>Fig", "stop", "Fig"},
		{"digits in a table, cut off", strings.Repeat("<tr><td>5</td><td></td><td>17</td><td></td></tr>", 60), "length", strings.Repeat("<tr><td>5</td><td></td><td>17</td><td></td></tr>", 60) + rest},
		{"a table with a word, cut off", "<tr><td>a</td></tr>" + strings.Repeat("<tr><td> </td></tr>", 60), "length", unreadable},
		{"cut in a mark's label", "hello <|det|>tex", "length", "hello" + rest},
		{"marks without their end", "<|det|>text [32, 61, 34, 70]<|det|>one\n<|det|>text [32,\ntwo", "stop", "one\n\ntwo"},
		{"a page not read", "347\nA title\n" + strings.Repeat("[Non-Text]\n[Non- Text]\n<|det|>text [323, 617, 346, 709]<|det|>1.1.\n<table><tr><td></td></tr></table>", 40) + "<|det|>text", "length", unreadable},
		{"a mark not closed", "<|det|>A lost line\n<|det|>text [1]<|/det|>kept", "stop", "A lost line\nkept"},
	} {
		if got, err := readOCR(answer(tc.content, tc.finish)); err != nil || got != tc.want {
			t.Errorf("%s: %.80q, %v", tc.name, got, err)
		}
	}
	for _, bad := range []string{``, `[]`, `{}`, `[{}]`, `[{"message":{"content":null}}]`, `[{"message":{"content":[]}}]`} {
		if _, err := readOCR(wire.Response{"choices": json.RawMessage(bad)}); err == nil {
			t.Errorf("%s was taken for a page", bad)
		}
	}
	// The provider's error in a 200, or an answer it broke off, is no page.
	for _, r := range []wire.Response{
		{"error": json.RawMessage(`{"message":"engine died"}`), "choices": answer("", "stop")["choices"]},
		{"choices": json.RawMessage(`[{"message":{"content":"half"},"error":{"message":"x"}}]`)},
		answer("", "error"), answer("half", "abort"), answer("half", "content_filter"),
	} {
		if got, err := readOCR(r); err == nil {
			t.Errorf("%s was taken for %q", r, got)
		}
	}
	if got, err := readOCR(wire.Response{"error": json.RawMessage(`null`), "choices": answer("a", "")["choices"]}); err != nil || got != "a" {
		t.Errorf("no error and no reason: %q, %v", got, err)
	}
	o := newOCRTest()
	o.reader.reply = func(string) string { return `[]` }
	_, res, err := o.run(context.Background(), t, "scan x")
	if c := res.Calls[len(res.Calls)-1]; err == nil || c.State != SM7 || c.Charge() != ChargeMaybe {
		t.Errorf("an answer without choices: %v, %+v", err, c)
	}
}

// The request the model gets.
func TestOCRRequest(t *testing.T) {
	b, _ := json.Marshal(ocrRequest("QUJD"))
	const want = `{"max_tokens":4096,"messages":[{"content":[{"image_url":{"url":"data:image/jpeg;base64,QUJD"},"type":"image_url"},` +
		`{"text":"\u003cimage\u003edocument parsing.","type":"text"}],"role":"user"}],"model":"unlimited-ocr","skip_special_tokens":false,"temperature":0,` +
		`"vllm_xargs":{"ngram_size":35,"window_size":128}}`
	if string(b) != want {
		t.Errorf("%s", b)
	}
}

// O14, O20a: a request whose pages' time, or whose caller, is gone does not take
// down another one waiting for the same page.
func TestScannedPageWaiters(t *testing.T) {
	type out struct {
		texts []string
		err   error
	}
	for _, tc := range []struct {
		name   string
		end    string // what ends the first request's call
		shared bool
	}{{"its time is up", "time", false}, {"its caller is gone", "caller", false}, {"the page failed", "failed", true}} {
		o := newOCRTest()
		o.read(t, "text\nscan warm") // the parse of this file is not what is waited for
		started, fail := make(chan struct{}), make(chan struct{})
		var once sync.Once
		first := true
		o.reader.fail = func(ctx context.Context, _ string) (Call, error) {
			o.mu.Lock()
			mine := first
			first = false
			o.mu.Unlock()
			if !mine {
				return Call{}, nil
			}
			once.Do(func() { close(started) })
			select {
			case <-ctx.Done():
				return answeredAs(SM6, 0), ctx.Err()
			case <-fail:
				return answeredAs(SM3, 503), errors.New("down")
			}
		}
		waiting := make(chan struct{}, 1)
		o.files.waiting = func() { waiting <- struct{}{} }
		ctx, cancel := context.WithCancel(context.Background())
		one, two := make(chan out, 1), make(chan out, 1)
		send := func(o *ocrTest, ctx context.Context, c chan out) {
			texts, _, err := o.run(ctx, t, "text\nscan x")
			c <- out{texts, err}
		}
		holder := &ocrTest{files: o.files, reader: o.reader, parse: scans, within: time.Minute, caller: o.caller}
		if tc.end == "time" {
			holder.within = 2 * time.Second
		}
		go send(holder, ctx, one)
		<-started
		go send(o, context.Background(), two)
		select {
		case <-waiting:
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: the second request did not wait", tc.name)
		}
		switch tc.end {
		case "caller":
			cancel()
		case "failed":
			close(fail)
		}
		a, b := <-one, <-two
		cancel()
		if tc.end == "caller" {
			var s *Stopped
			if !errors.As(a.err, &s) || holder.rounds != 0 {
				t.Errorf("%s: the first ended with %v", tc.name, a.err)
			}
		} else if a.err != nil || a.texts[0] != "text\n\n[Page 2 could not be read]" {
			t.Errorf("%s: the first: %q, %v", tc.name, a.texts, a.err)
		}
		want := "text\n\nx"
		if tc.shared {
			want = "text\n\n[Page 2 could not be read]"
		}
		if b.err != nil || b.texts[0] != want {
			t.Errorf("%s: the second: %q, %v", tc.name, b.texts, b.err)
		}
	}
}

// Two requests with the same two PDFs in opposite order do not wait for each
// other for good.
func TestScannedFilesInOppositeOrder(t *testing.T) {
	o := newOCRTest()
	var wg sync.WaitGroup
	for i := range 20 {
		a, b := "scan a\nscan a2", "scan b"
		if i%2 == 1 {
			a, b = b, a
		}
		wg.Go(func() {
			if _, _, err := o.run(context.Background(), t, a, b); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if got := o.reader.asked(); got != "a,a2,b" {
		t.Errorf("read %s", got)
	}
}

// E18: a panic while a page is read ends the request, and the call is kept as
// one that may have been charged; nobody waits for the page in vain.
func TestScannedPagePanic(t *testing.T) {
	o := newOCRTest()
	o.reader.fail = func(context.Context, string) (Call, error) { panic("boom") }
	_, res, err := o.run(context.Background(), t, "scan x")
	var in *Internal
	if !errors.As(err, &in) || len(in.Stack) == 0 || len(res.Calls) != 2 || res.Calls[1].Kind != ToolFileOCR || res.Calls[1].State != SM6 {
		t.Fatalf("%v, %v", err, res.Calls)
	}
	o.reader.fail = nil
	if got := o.read(t, "scan x"); got[0] != "x" {
		t.Errorf("after the panic: %q", got)
	}
}

// Pages cost what a model costs: part of input and output, no fee of a tool's;
// one with no price is not known to be free. The request's own id and provider
// stay the model rounds'.
func TestOCRCost(t *testing.T) {
	page := Call{Kind: ToolFileOCR, State: SM4, Sent: true, Answered: true, RequestID: "page", Billed: true, Currency: "usd", InputCost: "90", OutputCost: "400", TotalCost: "490"}
	round := Call{Kind: KindModel, Round: 1, State: SM4, Sent: true, Answered: true, RequestID: "round", Provider: "0x1", Billed: true, Currency: "usd", InputCost: "7", OutputCost: "3", TotalCost: "10"}
	b, _ := json.Marshal(Summary([]Call{page, page, round}))
	if want := `{"request_id":"round","request_ids":["page","page","round"],"provider":"0x1","billing":{"input_cost":"187","output_cost":"803","total_cost":"990","currency":"usd"}}`; string(b) != want {
		t.Errorf("%s", b)
	}
	page.Billed, page.NoBilling = false, true
	b, _ = json.Marshal(Summary([]Call{page, round}))
	if !strings.Contains(string(b), `"billing_unknown":true`) || page.Free() {
		t.Errorf("a page without a price: %s", b)
	}
}

// A page read from a picture says so, to the model that answers from it; one with
// nothing on it, or with text of the file, does not.
func TestScannedPageNotice(t *testing.T) {
	o := newOCRTest()
	o.notices = true
	const want = "one\n\n[Page 2, read from a scanned image: dates, numbers and names may be wrong]\ntwo\n\n[Page 3: no text was found on this scanned page]\n\nstamp\n\nfour"
	for range 2 { // also from the cache
		if got := o.read(t, "one\nscan two\nscan \nboth stamp|\nfour"); got[0] != want {
			t.Errorf("%q", got[0])
		}
	}
}

// A page the model cannot read is not paid for twice, and is not text.
func TestScannedPageUnreadable(t *testing.T) {
	o := newOCRTest()
	o.reader.reply = func(string) string { return `[{"message":{"content":"<table></table>"},"finish_reason":"length"}]` }
	for range 2 {
		if got := o.read(t, "scan x\ntext"); got[0] != "[Page 1 could not be read]\n\ntext" {
			t.Errorf("%q", got[0])
		}
		var ff *FileFailure
		if _, _, err := o.run(context.Background(), t, "scan x"); !errors.As(err, &ff) || ff.State != SF5 {
			t.Errorf("alone: %v", err)
		}
	}
	if got := o.reader.asked(); got != "x,x" { // one of each file
		t.Errorf("read %s", got)
	}
}

// O20: what the pages said takes the place of their pictures, which are not kept
// longer than they are needed, and is used without the pages' own entries.
func TestScannedPicturesNotKept(t *testing.T) {
	o := newOCRTest()
	o.reader.fail = func(_ context.Context, page string) (Call, error) {
		if strings.HasPrefix(page, "bad") {
			return answeredAs(SM3, 503), errors.New("down")
		}
		return Call{}, nil
	}
	big := strings.Repeat("x", 90_000) // 120 KB as a picture, maxPageText once read
	before := o.files.cache.size
	want := o.read(t, "scan good"+big+"\nscan bad"+big+"\nscan ")
	if d := o.files.cache.size - before; d < 120_000+2*maxPageText || d > 120_000+2*maxPageText+5_000 {
		t.Errorf("%d bytes kept, want one picture and one text twice", d)
	}
	o.reader.asked()
	for _, num := range []byte{1, 3} {
		key := cacheKeyOf(o.caller, sha256.Sum256([]byte("%PDF-1.7\nscan good"+big+"\nscan bad"+big+"\nscan ")), usePage, 0, num)
		if _, ok := o.files.cache.get(key); !ok {
			t.Fatal("no entry of the page")
		}
		o.files.cache.put(key, "changed")
	}
	if got := o.read(t, "scan good"+big+"\nscan bad"+big+"\nscan "); !slices.Equal(got, want) || !strings.HasPrefix(o.reader.asked(), "bad") || len(o.parses) != 1 {
		t.Error("the pages were not taken from the file's entry")
	}
}

// O13: every PDF is parsed before any page is paid for.
func TestScannedPagesAfterAllParses(t *testing.T) {
	o := newOCRTest()
	o.parse = func(file []byte, n int) string {
		if strings.Contains(string(file), "broken") {
			return `{}`
		}
		return scans(file, n)
	}
	if _, _, err := o.run(context.Background(), t, "scan a", "broken"); err == nil || o.reader.asked() != "" {
		t.Errorf("%v, or a page was read", err)
	}
}

// The outcomes of the pages' calls (8.1), one a call; and a file ends the same
// way once its page is given up on.
func TestScannedPageOutcomes(t *testing.T) {
	for _, tc := range []struct {
		c    Call
		want string
		ends State
	}{
		{answeredAs(SM4, 200), OutcomeSuccess, ""},
		{answeredAs(SM3, 503), OutcomeToolError, ScanUnavailable},
		{answeredAs(SM3a, 502), OutcomeToolError, ScanUnavailable},
		{Call{State: SM1}, OutcomeToolError, ScanUnavailable},
		{Call{State: SF3}, OutcomeBusy, ScanUnavailable},
		{answeredAs(SM3, 429), OutcomeBusy, ScanRefused},
		{answeredAs(SM6, 0), OutcomeFailed, ScanUnavailable},
		{answeredAs(SM7, 200), OutcomeFailed, ScanUnusable},
	} {
		o := newOCRTest()
		o.reader.fail = func(context.Context, string) (Call, error) {
			if tc.c.State == SM4 {
				return Call{}, nil
			}
			return tc.c, errors.New("failed")
		}
		for i := range 5 {
			o.outcomes = nil
			_, res, err := o.run(context.Background(), t, "scan x")
			var ff *FileFailure
			if errors.As(err, &ff) != (tc.ends != "") || ff != nil && ff.State != tc.ends {
				t.Errorf("%s, request %d: %v", tc.c.State, i, err)
			}
			if i == 0 && !slices.Equal(o.outcomes, []string{tc.want}) {
				t.Errorf("%s counted as %v, want %s", tc.c.State, o.outcomes, tc.want)
			}
			if tc.ends != "" && res.Calls[len(res.Calls)-1].Kind != ToolFileOCR {
				t.Errorf("%s, request %d: no call to log: %v", tc.c.State, i, res.Calls)
			}
		}
	}
}

// What a PDF's pages bring is cut at a file's limit, and freed of control
// characters, theirs and the reader's.
func TestScannedFileText(t *testing.T) {
	o := newOCRTest()
	o.parse = func([]byte, int) string {
		return `{"pages":3,"parts":[{"page":1,"text":"a\u0000b"},{"page":2,"text":"` + strings.Repeat("x", maxTextBytes) + `"},{"page":3,"text":"` + strings.Repeat("c", 1000) + `"}]}`
	}
	raw, err := readParsedPDF(json.RawMessage(o.parse(nil, 0)), 0)
	if err != nil || len(raw) > maxTextBytes+200 || strings.Contains(raw, `\u0000`) {
		t.Errorf("kept: %d bytes, %v", len(raw), err)
	}
	if got := o.read(t, "x")[0]; !strings.HasPrefix(got, "ab\n\nxxx") || !strings.Contains(got, "[... truncated") || len(got) > MaxFileText {
		t.Errorf("%d bytes, %.20q", len(got), got)
	}
	o = newOCRTest()
	o.reader.reply = func(string) string {
		return `[{"message":{"content":"` + strings.Repeat("y", maxPageText) + `"}}]`
	}
	if got := o.read(t, lines("scan s", 1, 10))[0]; !strings.Contains(got, "[... truncated") || len(got) > MaxFileText {
		t.Errorf("ten long pages: %d bytes", len(got))
	}
}

// The most file-parse may answer, sealed, is within what its client reads.
func TestScannedPDFFitsTheAnswerLimit(t *testing.T) {
	var parts []scanPart
	for i := range maxParts {
		p := scanPart{Page: i + 1, Text: strings.Repeat("<", maxTextBytes/maxParts), Missing: "too_large"}
		if i < maxOCRPages {
			p.Missing, p.Image = "", base64.StdEncoding.EncodeToString([]byte("\xff\xd8\xff"+strings.Repeat("x", maxImagesSize/maxOCRPages-3)))
		}
		parts = append(parts, p)
	}
	out, _ := json.Marshal(map[string]any{"pages": maxParts, "truncated": true, "parts": parts})
	if _, err := readParsedPDF(out, maxOCRPages); err != nil {
		t.Fatal(err)
	}
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := wire.SealResponseFor(wire.ProfileTool, crypto.PublicKey(priv.PublicKey().Bytes()),
		wire.Response{"tool": json.RawMessage(`"file-parse"`), "usage": json.RawMessage(`{"units":200}`), "output": out}, nil, "x_0g_trace")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(sealed)
	if room := endpoint.FileParse.MaxResponseBytes - int64(len(b)); room < 64<<10 {
		t.Errorf("%d bytes sealed: %d to spare", len(b), room)
	}
}

// A list of too many pages is refused at the first past the limit, and null is
// no list.
func TestScanPartsBounded(t *testing.T) {
	var l scanParts
	if err := json.Unmarshal([]byte("["+strings.Repeat("{},", maxParts)+"{}]"), &l); err == nil || len(l) != maxParts {
		t.Errorf("%v, %d pages", err, len(l))
	}
	l = nil
	if err := json.Unmarshal([]byte("null"), &l); err != nil || l != nil {
		t.Errorf("null: %v, %v", err, l)
	}
}

// O20: a file's text is kept no longer for pages that were read later.
func TestScannedPagesKeepTheTime(t *testing.T) {
	o := newOCRTest()
	now := time.Now()
	o.files.cache.now = func() time.Time { return now }
	down := true
	o.reader.fail = func(_ context.Context, page string) (Call, error) {
		if page == "b" && down {
			return answeredAs(SM3, 503), errors.New("down")
		}
		return Call{}, nil
	}
	o.read(t, "text\nscan a\nscan b")
	now, down = now.Add(59*time.Minute), false
	if got := o.read(t, "text\nscan a\nscan b"); got[0] != "text\n\na\n\nb" || len(o.parses) != 1 {
		t.Fatalf("%q, %d parses", got, len(o.parses))
	}
	now = now.Add(2 * time.Minute)
	if o.read(t, "text\nscan a\nscan b"); len(o.parses) != 2 {
		t.Errorf("%d parses", len(o.parses))
	}
}

// replace leaves what is not kept alone, and the cache within its size.
func TestFileCacheReplace(t *testing.T) {
	c := newFileCache(time.Hour, 2*entryOverhead+10, time.Now)
	a, b := sha256.Sum256([]byte("a")), sha256.Sum256([]byte("b"))
	c.replace(a, "x")
	if _, ok := c.get(a); ok || c.size != 0 {
		t.Error("stored anew")
	}
	c.put(a, "12345")
	c.put(b, "12345")
	c.replace(b, "1")
	if got, _ := c.get(b); got != "1" || c.size != 2*entryOverhead+6 {
		t.Errorf("%q, size %d", got, c.size)
	}
	c.replace(b, "123456")
	if _, ok := c.get(a); ok || c.size != entryOverhead+6 {
		t.Errorf("a kept %v, size %d", ok, c.size)
	}
}

package dcap

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/go-tdx-guest/pcs"
)

// The genuine quote filed with captureBlob (vector positive-staging-side-b), and the
// instant that record's timestamp puts it at.
const quoteBlob = "../../protocol/testdata/gateway-evidence/blobs/ecad13ad2196d6c0752e881d849a85386bfb88b5ce902f078fa6b8bad3077627"

var quoteTime = time.Date(2026, 12, 7, 13, 39, 24, 0, time.UTC)

func loadQuote(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(quoteBlob)
	if err != nil {
		t.Fatal(err)
	}
	var q struct {
		Quote string `json:"quote"`
	}
	if err := json.Unmarshal(b, &q); err != nil {
		t.Fatal(err)
	}
	raw, err := hex.DecodeString(q.Quote)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// withCopy returns c with the response for the URL containing urlPart changed: after
// its body's signed member, a member named name holding that member's value as edit
// leaves it, or its very bytes when edit is nil. The signed member's bytes, and the
// signature over them, are untouched.
func withCopy(t *testing.T, c *Capture, urlPart, signed, name string, edit func(map[string]any)) *Capture {
	t.Helper()
	out := &Capture{CapturedAt: c.CapturedAt}
	found := false
	for _, r := range c.Responses {
		if strings.Contains(r.URL, urlPart) {
			found = true
			var members map[string]json.RawMessage
			if err := json.Unmarshal(r.Body, &members); err != nil {
				t.Fatal(err)
			}
			cp := []byte(members[signed])
			if edit != nil {
				var v map[string]any
				if err := json.Unmarshal(cp, &v); err != nil {
					t.Fatal(err)
				}
				edit(v)
				var err error
				if cp, err = json.Marshal(v); err != nil {
					t.Fatal(err)
				}
			}
			body := strings.TrimRight(string(r.Body), " \n")
			if !strings.HasSuffix(body, "}") {
				t.Fatalf("%s body does not end its object", urlPart)
			}
			name, _ := json.Marshal(name)
			r.Body = []byte(body[:len(body)-1] + "," + string(name) + ":" + string(cp) + "}")
		}
		out.Responses = append(out.Responses, r)
	}
	if !found {
		t.Fatalf("the capture has no response for %s", urlPart)
	}
	return out
}

// anyQE clears QE Identity's MISCSELECT and attribute masks and the values they
// select, so any QE's MISCSELECT and attributes match.
func anyQE(v map[string]any) {
	v["miscselect"], v["miscselectMask"] = "00000000", "00000000"
	v["attributes"], v["attributesMask"] = "00000000000000000000000000000000", "00000000000000000000000000000000"
}

type repeatCase struct {
	name                   string
	urlPart, signed, extra string
	edit                   func(map[string]any)
}

// Each case leaves Intel's signed member and signature in place and adds an unsigned
// member after it that encoding/json reads into the same struct field. Before the
// fix every one of them verified: go-tdx-guest checked Intel's signature over the
// last member named exactly as signed and evaluated the last member in any case,
// so the first case passed a QE whatever its MISCSELECT and attributes.
var repeatCases = []repeatCase{
	{"QE Identity, masks cleared in a case variant", "/qe/identity", "enclaveIdentity", "EnclaveIdentity", anyQE},
	{"QE Identity, identical case variant", "/qe/identity", "enclaveIdentity", "ENCLAVEIDENTITY", nil},
	{"QE Identity, the signed name repeated", "/qe/identity", "enclaveIdentity", "enclaveIdentity", nil},
	{"TCB Info, identical case variant", "/tcb?", "tcbInfo", "TcbInfo", nil},
	{"TCB Info, the signed name repeated", "/tcb?", "tcbInfo", "tcbInfo", nil},
}

// The capture as filed verifies: the cases below fail because of the copy alone.
func TestVerifyArchivedGenuineCapture(t *testing.T) {
	if _, err := VerifyArchived(loadQuote(t), loadCapture(t), quoteTime); err != nil {
		t.Fatalf("genuine capture: %v", err)
	}
}

// A capture whose TCB Info or QE Identity repeats its signed member fails V2: it is
// not what Intel served, and its other reading is not one Intel signed (§5.2).
func TestVerifyArchivedRejectsARepeatedSignedMember(t *testing.T) {
	raw, c := loadQuote(t), loadCapture(t)
	for _, tc := range repeatCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := VerifyArchived(raw, withCopy(t, c, tc.urlPart, tc.signed, tc.extra, tc.edit), quoteTime)
			if err == nil || errors.Is(err, ErrCannotVerify) || !strings.Contains(err.Error(), "Intel signs one") {
				t.Fatalf("got %v, want a verification failure naming the repeated member", err)
			}
		})
	}
}

// The live parser applies the same rule to collateral it fetches, whoever serves it.
func TestNewQuoteParserRejectsARepeatedSignedMember(t *testing.T) {
	raw, c := loadQuote(t), loadCapture(t)
	serve := func(c *Capture) *captureGetter {
		g := &captureGetter{byURL: map[string]CaptureResponse{}}
		for _, r := range c.Responses {
			g.byURL[r.URL] = r
		}
		return g
	}
	if _, _, err := NewQuoteParser(Config{Getter: serve(c), Now: quoteTime})(raw); err != nil {
		t.Fatalf("genuine collateral: %v", err)
	}
	for _, tc := range repeatCases {
		t.Run(tc.name, func(t *testing.T) {
			parse := NewQuoteParser(Config{Getter: serve(withCopy(t, c, tc.urlPart, tc.signed, tc.extra, tc.edit)), Now: quoteTime})
			if _, _, err := parse(raw); err == nil || !strings.Contains(err.Error(), "Intel signs one") {
				t.Fatalf("got %v, want a verification failure naming the repeated member", err)
			}
		})
	}
}

// membersNamed counts exactly the members encoding/json would read into a struct
// field tagged with the signed name: the check must not miss a member go-tdx-guest
// evaluates, nor reject one it ignores.
func TestMembersNamedFollowsEncodingJSON(t *testing.T) {
	names := []string{
		`tcbInfo`, `TcbInfo`, `TCBINFO`, `tcbinfo`, `tCbInFo`,
		`tcb\u0049nfo`, `\u0074cbInfo`, // JSON escapes, compared unescaped
		`tcb_info`, `tcb-info`, `tcbInfo `, ` tcbInfo`, `tcbInfo\u0000`,
		`tcbınfo`, `tcbİnfo`, `tcbInfoX`, `tcbInf`, `signature`, ``,
	}
	for _, n := range names {
		body := []byte(`{"tcbInfo":{"v":1},"` + n + `":{"v":2},"signature":"00"}`)
		var s struct {
			TcbInfo struct{ V int } `json:"tcbInfo"`
		}
		if err := json.Unmarshal(body, &s); err != nil {
			t.Fatalf("%q: %v", n, err)
		}
		readsCopy := s.TcbInfo.V == 2
		if got := membersNamed(body, "tcbInfo"); (got == 2) != readsCopy || got < 1 {
			t.Errorf("%q: membersNamed = %d, encoding/json reads the copy: %v", n, got, readsCopy)
		}
	}
}

// A body that is not an object, or stops parsing, counts the names read up to where it
// stops; go-tdx-guest rejects such a body whatever the count.
func TestMembersNamedOnBodiesThatAreNotObjects(t *testing.T) {
	for b, want := range map[string]int{
		``: 0, `[]`: 0, `"tcbInfo"`: 0, `null`: 0, `{`: 0,
		`{"tcbInfo":`: 1, `{"tcbInfo":1,"TcbInfo"`: 2, `{"tcbInfo":1,"TcbInfo":2`: 2, `{"tcbInfo":1}x`: 1,
	} {
		if got := membersNamed([]byte(b), "tcbInfo"); got != want {
			t.Errorf("%q: %d, want %d", b, got, want)
		}
	}
}

// staticGetter serves one body for every URL.
type staticGetter struct{ body string }

func (g staticGetter) Get(string) (map[string][]string, []byte, error) {
	return map[string][]string{"X-Test": {"1"}}, []byte(g.body), nil
}

func TestSignedMemberGetterChecksOnlyTheSignedDocuments(t *testing.T) {
	twice := staticGetter{`{"tcbInfo":{},"enclaveIdentity":{},"TcbInfo":{},"EnclaveIdentity":{}}`}
	g := signedMemberGetter{inner: twice}
	for _, u := range []string{pcs.TcbInfoURL("90c06f000000"), pcs.QeIdentityURL()} {
		if _, _, err := g.Get(u); err == nil {
			t.Errorf("%s: a repeated signed member passed", u)
		}
	}
	for _, u := range []string{pcs.PckCrlURL("platform"), "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der"} {
		if h, b, err := g.Get(u); err != nil || h["X-Test"] == nil || string(b) != twice.body {
			t.Errorf("%s: %v, want the response unchanged", u, err)
		}
	}
	once := signedMemberGetter{inner: staticGetter{`{"tcbInfo":{},"enclaveIdentity":{},"signature":"00"}`}}
	for _, u := range []string{pcs.TcbInfoURL("90c06f000000"), pcs.QeIdentityURL()} {
		if _, _, err := once.Get(u); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
}

// ctxGetter records whether it was called through GetContext, and with which context.
type ctxGetter struct{ got *context.Context }

func (g ctxGetter) Get(string) (map[string][]string, []byte, error) { return nil, []byte(`{}`), nil }
func (g ctxGetter) GetContext(ctx context.Context, _ string) (map[string][]string, []byte, error) {
	*g.got = ctx
	return nil, []byte(`{}`), nil
}

// go-tdx-guest's default getter retries until its context ends, so the wrapper must
// hand the verifier's context down rather than fall back to Get.
func TestSignedMemberGetterForwardsTheContext(t *testing.T) {
	var got context.Context
	type key struct{}
	ctx := context.WithValue(context.Background(), key{}, 1)
	if _, _, err := (signedMemberGetter{inner: ctxGetter{&got}}).GetContext(ctx, pcs.QeIdentityURL()); err != nil {
		t.Fatal(err)
	}
	if got != ctx {
		t.Fatal("inner getter was not called with the caller's context")
	}
}

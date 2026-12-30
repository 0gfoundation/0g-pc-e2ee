package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"golang.org/x/crypto/sha3"

	"github.com/0gfoundation/0g-pc-e2ee/client/chain"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/proof"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

const (
	contentRequest  = `{ "model": "glm-5", "messages": [{"role":"user","content":"caf\u00e9"}], "temperature": 0.70, "stream": true }`
	contentResponse = "data: {\"model\":\"glm-5\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"po\"}}]}\n\n" +
		"data: {\"model\":\"glm-5\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ng\"}}],\"x_0g_trace\":{\"a\":1}}\n\n" +
		"data: [DONE]\n\n"
	contentKey = "chat-1"
)

// contentTest is one signed turn, the provider that serves its signature and the
// files the person verifying it holds.
type contentTest struct {
	id        proof.ContentProofID
	request   string
	response  string
	info      chain.ServiceInfo
	chainErr  error
	signature proof.ChatSignature // what the provider serves
	status    int                 // instead of it
	fetched   int
	dir       string
}

// signContent signs text as the broker does and returns the signature and its address.
func signContent(t *testing.T, key *secp256k1.PrivateKey, text string) (signature, addr string) {
	t.Helper()
	h := sha3.NewLegacyKeccak256()
	h.Write([]byte("\x19Ethereum Signed Message:\n" + strconv.Itoa(len(text)) + text))
	c := ecdsa.SignCompact(key, h.Sum(nil), false) // V ‖ R ‖ S
	a := sha3.NewLegacyKeccak256()
	a.Write(key.PubKey().SerializeUncompressed()[1:])
	return "0x" + hex.EncodeToString(append(c[1:], c[0])), "0x" + hex.EncodeToString(a.Sum(nil)[12:])
}

func newContentTest(t *testing.T) *contentTest {
	t.Helper()
	salt, err := wire.NewContentSalt()
	if err != nil {
		t.Fatal(err)
	}
	c := &contentTest{id: proof.ContentProofID{ChatKey: contentKey, Provider: prov, Salt: salt}, dir: t.TempDir()}
	addr := c.sign(t, contentRequest, contentResponse)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.fetched++
		if r.URL.Path != "/v1/proxy/signature/"+contentKey || r.URL.RawQuery != "" {
			t.Errorf("the provider was asked for %s", r.URL)
		}
		if c.status != 0 {
			http.Error(w, "no", c.status)
			return
		}
		_ = json.NewEncoder(w).Encode(c.signature)
	}))
	t.Cleanup(srv.Close)
	// Cased as the chain reader returns it, not as the recovered address is.
	c.info = chain.ServiceInfo{URL: srv.URL, Signer: "0x" + strings.ToUpper(addr[2:]), Acknowledged: true, Model: "vendor/glm-5", Verifiability: "TeeML"}

	was := contentChain
	contentChain = func(string, string) (serviceReader, error) { return stubService{info: c.info, err: c.chainErr}, nil }
	t.Cleanup(func() { contentChain = was })
	return c
}

// sign makes c the turn with this request and response, signed by a new key, whose
// address it returns.
func (c *contentTest) sign(t *testing.T, request, response string) string {
	t.Helper()
	c.request, c.response = request, response
	req, err := proof.ParseContentRequest([]byte(request))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := proof.ParseContentResponse([]byte(response))
	if err != nil {
		t.Fatal(err)
	}
	reqH, err := proof.ContentRequestHash(c.id.Salt, req)
	if err != nil {
		t.Fatal(err)
	}
	respH, err := proof.ContentResponseHash(c.id.Salt, resp)
	if err != nil {
		t.Fatal(err)
	}
	key, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	text := proof.SignedTextContent(reqH, respH)
	signed, addr := signContent(t, key, text)
	c.signature = proof.ChatSignature{Text: "zg-sig-v1/e2ee-ct:a:b", Signature: "0x00", SigningAddress: addr,
		ContentProof: &proof.ContentProof{Text: text, Signature: signed}}
	c.info.Signer = addr
	return addr
}

func (c *contentTest) file(t *testing.T, name, text string) string {
	t.Helper()
	p := filepath.Join(c.dir, name)
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// run is "pcverify content" over the turn, with extra flags; a repeated flag wins.
func (c *contentTest) run(t *testing.T, args ...string) (int, string) {
	t.Helper()
	id, err := c.id.Encode()
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	code := run(context.Background(), &out, append([]string{"content", "-id", id,
		"-request", c.file(t, "request.json", c.request), "-response", c.file(t, "response.txt", c.response)}, args...))
	return code, out.String()
}

func wantReport(t *testing.T, code int, out string, want int, says ...string) {
	t.Helper()
	if code != want {
		t.Errorf("exit %d, want %d\n%s", code, want, out)
	}
	for _, s := range says {
		if !strings.Contains(out, s) {
			t.Errorf("the report lacks %q\n%s", s, out)
		}
	}
	if (want == 0) != strings.Contains(out, "PASS") {
		t.Errorf("exit %d and PASS disagree\n%s", want, out)
	}
}

func TestContent_Verifies(t *testing.T) {
	c := newContentTest(t)
	code, out := c.run(t)
	wantReport(t, code, out, 0, "✓ request", "✓ response", "✓ signed by "+c.info.Signer, `registered model: "vendor/glm-5"`,
		"not the model that answered", `registered as:    "TeeML"`, `"model" in the request and the response is not signed`, `any line of a stream but its "data:" lines`, "pcverify -provider "+prov)
	if strings.Contains(out, c.id.Salt) {
		t.Error("the report prints the salt")
	}
}

// Each part that differs is named, and the ones that do not are not blamed.
func TestContent_NamesWhatDiffers(t *testing.T) {
	const reqBad, respBad, sigBad = "✗ request: does not match", "✗ response: does not match", "✗ signed by"
	other, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		set  func(*contentTest) []string
		want []string
	}{
		{"request", func(c *contentTest) []string {
			return []string{"-request", c.file(t, "r2", strings.Replace(contentRequest, "0.70", "0.71", 1))}
		}, []string{reqBad, "✓ response", "✓ signed by"}},
		{"response", func(c *contentTest) []string {
			return []string{"-response", c.file(t, "r2", strings.Replace(contentResponse, "ng", "nG", 1))}
		}, []string{"✓ request", respBad, "✓ signed by"}},
		{"a frame left out", func(c *contentTest) []string {
			_, rest, _ := strings.Cut(contentResponse, "\n\n")
			return []string{"-response", c.file(t, "r2", rest)}
		}, []string{"✓ request", respBad, "✓ signed by"}},
		{"salt", func(c *contentTest) []string { c.id.Salt = strings.Repeat("0", 64); return nil },
			[]string{reqBad, respBad, "✓ signed by", "may belong to another conversation"}},
		{"signer", func(c *contentTest) []string { c.info.Signer = prov; return nil },
			[]string{"✓ request", "✓ response", sigBad, "does not match the TEE signer registered on chain (" + prov + ")", "may have changed its key since"}},
		{"signed by someone else", func(c *contentTest) []string {
			c.signature.ContentProof.Signature, _ = signContent(t, other, c.signature.ContentProof.Text)
			return nil
		}, []string{"✓ request", "✓ response", sigBad}},
		{"request and signer", func(c *contentTest) []string {
			c.info.Signer = prov
			return []string{"-request", c.file(t, "r2", "{}")}
		}, []string{reqBad, "✓ response", sigBad}},
		// A signature that recovers to nobody is not reported as the signer's.
		{"request and a signature that is none", func(c *contentTest) []string {
			c.signature.ContentProof.Signature = "0x1234"
			return []string{"-request", c.file(t, "r2", "{}")}
		}, []string{reqBad, "✓ response", sigBad + " nobody"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newContentTest(t)
			code, out := c.run(t, tc.set(c)...)
			wantReport(t, code, out, 1, tc.want...)
			if strings.Contains(out, "forged") {
				t.Errorf("the report says more than was found\n%s", out)
			}
		})
	}
}

func TestContent_NothingToCompare(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(*contentTest)
		says string
	}{
		{"no content proof", func(c *contentTest) { c.signature.ContentProof = nil }, "gives no reason"},
		{"cannot be hashed", func(c *contentTest) {
			c.signature.ContentProof, c.signature.ContentProofError = nil, "not_canonical"
		}, "cannot be hashed"},
		{"cut short", func(c *contentTest) {
			c.signature.ContentProof, c.signature.ContentProofError = nil, "incomplete"
		}, "cut short"},
		{"not signed", func(c *contentTest) {
			c.signature.ContentProof, c.signature.ContentProofError = nil, "sign_failed"
		}, "could not make the signature"},
		{"a reason of its own", func(c *contentTest) {
			c.signature.ContentProof, c.signature.ContentProofError = nil, "PASS"
		}, "gives no reason"},
		{"another scheme", func(c *contentTest) { c.signature.ContentProof.Text = "zg-sig-v1/e2ee-ct:a:b" }, "✗"},
		{"a signature that is none", func(c *contentTest) { c.signature.ContentProof.Signature = "0xzz" }, "✗"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newContentTest(t)
			tc.set(c)
			code, out := c.run(t)
			wantReport(t, code, out, 1, tc.says)
		})
	}
}

// Anyone can register a provider with a key of their own; until it is acknowledged a
// match says nothing.
func TestContent_UnacknowledgedSigner(t *testing.T) {
	c := newContentTest(t)
	c.info.Acknowledged = false
	code, out := c.run(t)
	wantReport(t, code, out, 1, "✓ signed by", "not acknowledged on chain")
}

// What could not be read is not a finding about the provider.
func TestContent_Incomplete(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(*contentTest)
		says string
	}{
		{"chain", func(c *contentTest) { c.chainErr = errors.New("rpc down") }, "rpc down"},
		{"signature gone", func(c *contentTest) { c.status = http.StatusNotFound }, "24 hours"},
		{"provider fails", func(c *contentTest) { c.status = http.StatusBadGateway }, "502"},
		{"no URL on chain", func(c *contentTest) { c.info.URL = "" }, "-endpoint"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newContentTest(t)
			tc.set(c)
			code, out := c.run(t)
			wantReport(t, code, out, 3, "INCOMPLETE", tc.says)
		})
	}
}

// A saved signature is checked after the provider has dropped it, and an earlier one is
// never overwritten.
func TestContent_SaveAndReadBack(t *testing.T) {
	c := newContentTest(t)
	saved := filepath.Join(c.dir, "signature.json")
	code, out := c.run(t, "-save", saved)
	wantReport(t, code, out, 0, saved)
	first, err := os.ReadFile(saved)
	if err != nil {
		t.Fatal(err)
	}

	c.status, c.fetched = http.StatusNotFound, 0
	code, out = c.run(t, "-signature", saved)
	wantReport(t, code, out, 0, "from "+saved)
	if c.fetched != 0 {
		t.Error("the provider was asked although the signature was given")
	}

	// Nor does it need the chain, with a signer checked earlier.
	c.chainErr = errors.New("rpc down")
	code, out = c.run(t, "-signature", saved, "-signer", c.info.Signer)
	wantReport(t, code, out, 0, "the address given with -signer")
	for _, same := range []string{c.info.Signer[2:], "0X" + c.info.Signer[2:], " " + c.info.Signer + " "} {
		code, out = c.run(t, "-signature", saved, "-signer", same)
		wantReport(t, code, out, 0, "the address given with -signer")
	}
	code, out = c.run(t, "-signature", saved, "-signer", prov)
	wantReport(t, code, out, 1, "does not match the address given with -signer")
	c.chainErr = nil

	c.status = 0
	code, out = c.run(t, "-save", saved)
	wantReport(t, code, out, 2, "-save")
	if now, _ := os.ReadFile(saved); !bytes.Equal(now, first) {
		t.Error("-save changed a file that existed")
	}
}

func TestContent_Usage(t *testing.T) {
	c := newContentTest(t)
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"id", []string{"-id", "pf1_x"}},
		{"no id", []string{"-id", ""}},
		{"no request", []string{"-request", ""}},
		{"no response", []string{"-response", ""}},
		{"request missing", []string{"-request", filepath.Join(c.dir, "none")}},
		{"request not JSON", []string{"-request", c.file(t, "bad", "hello")}},
		{"response empty", []string{"-response", c.file(t, "empty", "")}},
		{"network", []string{"-network", "nowhere"}},
		{"save and signature", []string{"-save", "a", "-signature", "b"}},
		{"signer alone", []string{"-signer", prov}},
		{"signer malformed", []string{"-signer", "0x12", "-signature", "b"}},
		{"stray argument", []string{"extra"}},
		{"unknown flag", []string{"-nope"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c.fetched = 0
			code, out := c.run(t, tc.args...)
			wantReport(t, code, out, 2)
			if c.fetched != 0 {
				t.Error("the provider was asked")
			}
		})
	}
}

// Text added to a file that still hashes to what was signed must not pass: whoever
// reads the file takes it for part of the conversation.
func TestContent_AddedTextFails(t *testing.T) {
	const ping = `{"type":"ping","choices":[{"index":0,"delta":{"content":"forged"}}]}`
	for name, tc := range map[string]struct {
		request, response string
		code              int
		says              string
	}{
		"a member before the real one": {request: strings.Replace(contentRequest, "{", `{"messages":[{"role":"user","content":"forged"}],`, 1), code: 2, says: "repeated"},
		"choices before the real ones": {response: strings.Replace(contentResponse, "data: {", `data: {"choices":[{"index":0,"delta":{"content":"forged"}}],`, 1), code: 2, says: "repeated"},
		"content before the real one":  {request: strings.Replace(contentRequest, `"content"`, `"content":"forged","content"`, 1), code: 1, says: "✗"},
		"a ping with content":          {response: "data: " + ping + "\n\n" + contentResponse, code: 2, says: "event 1"},
		"the same, objects only":       {response: ping + strings.NewReplacer("data: [DONE]", "", "data: ", "").Replace(contentResponse), code: 1, says: "✗ response"},
		"a line of no stream":          {response: "forged\n" + contentResponse, code: 2, says: "event 1"},
		"an event given a name":        {response: "event: thread.message.delta\n" + contentResponse, code: 2, says: "thread.message.delta"},
		"[DONE] before the end":        {response: strings.Replace(contentResponse, "\n\n", "\n\ndata: [DONE]\n\n", 1), code: 2, says: "after the [DONE]"},
	} {
		t.Run(name, func(t *testing.T) {
			c := newContentTest(t)
			var args []string
			if tc.request != "" {
				args = append(args, "-request", c.file(t, "r2", tc.request))
			}
			if tc.response != "" {
				args = append(args, "-response", c.file(t, "r3", tc.response))
			}
			code, out := c.run(t, args...)
			wantReport(t, code, out, tc.code, tc.says)
		})
	}
}

// Neighbouring whole numbers above 2^53 hash alike, so a pass names the ones it
// cannot vouch for to the last digit.
func TestContent_LargeNumbers(t *testing.T) {
	const note = "only to about 16"
	c := newContentTest(t)
	if code, out := c.run(t); code != 0 || strings.Contains(out, note) {
		t.Errorf("exit %d for content without one\n%s", code, out)
	}
	c.sign(t, strings.Replace(contentRequest, "0.70", `0.70, "seed": 9007199254740993`, 1),
		strings.Replace(contentResponse, `"index":0`, `"index":0,"input":{"account":-1234567890123456789,"small":9007199254740991,"text":"9007199254740993"}`, 1))
	code, out := c.run(t)
	wantReport(t, code, out, 0, note, "9007199254740993", "-1234567890123456789")
	if strings.Contains(out, "9007199254740991") {
		t.Errorf("a number that is covered is listed\n%s", out)
	}
	// Left out of the hash, so reported as that and not here.
	c.sign(t, contentRequest, strings.Replace(contentResponse, `"a":1`, `"a":9007199254740993`, 1))
	if code, out := c.run(t); code != 0 || strings.Contains(out, note) {
		t.Errorf("exit %d for one in x_0g_trace\n%s", code, out)
	}
}

// The signed text does not say where the model ran. The chain does.
func TestContent_ModelOutsideATEE(t *testing.T) {
	for _, v := range []string{"standard", "SPML", "Standard"} {
		c := newContentTest(t)
		c.info.Verifiability = v
		code, out := c.run(t)
		wantReport(t, code, out, 1, "✓ request", "✓ response", "✓ signed by", strconv.Quote(v), "does not run in a TEE")
	}
	// An enclave that forwards to a vendor is registered as TeeML too.
	for _, v := range []string{"centralized", "standard"} {
		c := newContentTest(t)
		c.info.ProviderType = v
		code, out := c.run(t)
		wantReport(t, code, out, 1, "✓ request", "✓ response", "✓ signed by", `"TeeML", `+strconv.Quote(v), "passes requests to an outside vendor")
	}
	c := newContentTest(t)
	sigFile := filepath.Join(c.dir, "sig.json")
	if code, out := c.run(t, "-save", sigFile); code != 0 {
		t.Fatal(out)
	}
	c.info.Verifiability = "standard"
	code, out := c.run(t, "-signature", sigFile, "-signer", c.signature.SigningAddress)
	wantReport(t, code, out, 0, "the chain was not read")
}

package proof

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gowebpki/jcs"
)

type contentVectors struct {
	Salt          string `json:"salt"`
	ChatKey       string `json:"chat_key"`
	Provider      string `json:"provider"`
	ProofID       string `json:"proof_id"`
	SignerAddress string `json:"signer_address"`
	Cases         []struct {
		Name              string   `json:"name"`
		Request           string   `json:"request"`
		SameRequest       []string `json:"same_request"`
		Response          string   `json:"response"`
		SameResponse      []string `json:"same_response"`
		JQ                bool     `json:"jq"`
		RequestCanonical  string   `json:"request_canonical"`
		RequestHash       string   `json:"request_hash"`
		ResponseCanonical string   `json:"response_canonical"`
		ResponseHash      string   `json:"response_hash"`
		Text              string   `json:"text"`
		Signature         string   `json:"signature"`
	} `json:"cases"`
}

// loadContentVectors reads the shared vectors, whose expected values another
// implementation computed (testdata/content-signature/README.md).
func loadContentVectors(t *testing.T) contentVectors {
	t.Helper()
	raw, err := os.ReadFile("../testdata/content-signature/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v contentVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Cases) == 0 {
		t.Fatal("no cases")
	}
	return v
}

func contentRequest(t *testing.T, body string) map[string]json.RawMessage {
	t.Helper()
	req, err := ParseContentRequest([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func contentResponse(t *testing.T, body string) []map[string]json.RawMessage {
	t.Helper()
	resp, err := ParseContentResponse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestContentVectors(t *testing.T) {
	v := loadContentVectors(t)
	for _, tc := range v.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			canonical, err := contentJSON(contentRequest(t, tc.Request), contentRequestOmitted)
			if err != nil {
				t.Fatal(err)
			}
			if string(canonical) != tc.RequestCanonical {
				t.Errorf("request canonical\n got %s\nwant %s", canonical, tc.RequestCanonical)
			}
			var reqH, respH [32]byte
			for i, body := range append([]string{tc.Request}, tc.SameRequest...) {
				reqH, err = ContentRequestHash(v.Salt, contentRequest(t, body))
				if err != nil {
					t.Fatal(err)
				}
				if got := hex.EncodeToString(reqH[:]); got != tc.RequestHash {
					t.Errorf("request spelling %d: hash %s, want %s", i, got, tc.RequestHash)
				}
			}
			for i, body := range append([]string{tc.Response}, tc.SameResponse...) {
				respH, err = ContentResponseHash(v.Salt, contentResponse(t, body))
				if err != nil {
					t.Fatal(err)
				}
				if got := hex.EncodeToString(respH[:]); got != tc.ResponseHash {
					t.Errorf("response spelling %d: hash %s, want %s", i, got, tc.ResponseHash)
				}
			}
			if got := SignedTextContent(reqH, respH); got != tc.Text {
				t.Errorf("text %s, want %s", got, tc.Text)
			}
		})
	}
}

// canonicalizeEnv makes this test binary act as the `canonicalize` command: it
// writes the JCS form of its standard input.
const canonicalizeEnv = "PROOF_TEST_CANONICALIZE"

func TestMain(m *testing.M) {
	if os.Getenv(canonicalizeEnv) == "" {
		os.Exit(m.Run())
	}
	in, err := io.ReadAll(os.Stdin)
	if err == nil {
		in, err = jcs.Transform(in)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Stdout.Write(in)
}

// The commands of SPEC §8.3, run as printed there, give the same hashes: the
// promise is that a person needs no tool of ours. `npx canonicalize` is replaced
// by this package's JCS, so that the test needs no network; what it checks is the
// rest of the line.
func TestContentShellCommands(t *testing.T) {
	for _, tool := range []string{"sh", "jq", "sed", "sha256sum"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed", tool)
		}
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	npx := "#!/bin/sh\n[ \"$*\" = canonicalize ] && GORACE=atexit_sleep_ms=0 " + canonicalizeEnv + "=1 exec '" + self + "'\n"
	if err := os.WriteFile(filepath.Join(bin, "npx"), []byte(npx), 0o700); err != nil {
		t.Fatal(err)
	}
	spec, err := os.ReadFile("../SPEC.md")
	if err != nil {
		t.Fatal(err)
	}
	// In the SPEC's order: with canonicalize, then with jq alone; the request, then
	// the response.
	var commands []string
	for _, line := range strings.Split(string(spec), "\n") {
		if strings.HasPrefix(line, "{ printf %s \"$SALT\"; ") {
			commands = append(commands, line)
		}
	}
	if len(commands) != 4 || !strings.Contains(commands[0], "npx") || !strings.Contains(commands[1], "npx") {
		t.Fatalf("SPEC §8.3 should print 4 commands, the first two with npx; found %q", commands)
	}
	v := loadContentVectors(t)
	for _, tc := range v.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			hash := func(command, file, body string) (string, error) {
				t.Helper()
				dir := t.TempDir()
				if err := os.WriteFile(filepath.Join(dir, file), []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
				cmd := exec.Command("sh", "-c", command)
				cmd.Dir = dir
				cmd.Env = append(os.Environ(), "SALT="+v.Salt, "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
				out, err := cmd.CombinedOutput()
				return strings.TrimSuffix(string(out), "  -\n"), err
			}
			run := func(command, file, body, want string) {
				t.Helper()
				if got, err := hash(command, file, body); err != nil || got != want {
					t.Errorf("%s\n got %s (%v)\nwant %s", command, got, err, want)
				}
			}
			for i := 0; i < len(commands); i += 2 {
				if i == 2 && !tc.JQ {
					continue
				}
				for _, body := range append([]string{tc.Request}, tc.SameRequest...) {
					run(commands[i], "request.json", body, tc.RequestHash)
				}
				for _, body := range append([]string{tc.Response}, tc.SameResponse...) {
					run(commands[i+1], "response.txt", body, tc.ResponseHash)
				}
				// Data after a [DONE], which clients do not read, does not hash alike.
				const done = "data: [DONE]\n\n"
				if !strings.HasSuffix(tc.Response, done) {
					continue
				}
				for name, body := range map[string]string{
					"[DONE] before the end": strings.Replace(tc.Response, "\n\n", "\n\n"+done, 1),
					"data after [DONE]":     tc.Response + "data: {\"forged\":1}\n\n",
					"two of them":           tc.Response + "data: {\"forged\":1}\n\n" + done,
				} {
					if got, _ := hash(commands[i+1], "response.txt", body); strings.Contains(got, tc.ResponseHash) {
						t.Errorf("%s: %s\nstill gives the signed hash", name, commands[i+1])
					}
				}
			}
		})
	}
}

// Which of the parts a change is reported on. Signature recovery is not under
// test here; client/sig runs the vectors with the real one.
func TestContentVerifyReportsWhatDiffers(t *testing.T) {
	v := loadContentVectors(t)
	otherSalt := strings.Repeat("ab", 32)
	for _, tc := range v.Cases {
		for _, change := range []struct {
			name                    string
			salt, request, response string
			signer                  string
			want                    []error
		}{
			{name: "nothing"},
			{name: "request", request: `{"messages":[{"role":"user","content":"1+1=!"}]}`, want: []error{ErrContentRequest}},
			{name: "response", response: `{"choices":[]}`, want: []error{ErrContentResponse}},
			{name: "salt", salt: otherSalt, want: []error{ErrContentRequest, ErrContentResponse}},
			{name: "signer", signer: testSigner, want: []error{ErrSigner}},
			{name: "everything", request: `{}`, response: `{}`, signer: testSigner, want: []error{ErrContentRequest, ErrContentResponse, ErrSigner}},
		} {
			t.Run(tc.Name+"/"+change.name, func(t *testing.T) {
				or := func(a, b string) string {
					if a != "" {
						return a
					}
					return b
				}
				err := ContentProof{Text: tc.Text, Signature: tc.Signature}.Verify(
					or(change.salt, v.Salt),
					contentRequest(t, or(change.request, tc.Request)),
					contentResponse(t, or(change.response, tc.Response)),
					or(change.signer, v.SignerAddress), stubRecover(v.SignerAddress))
				if (err == nil) != (len(change.want) == 0) {
					t.Fatalf("err = %v, want %v", err, change.want)
				}
				for _, sentinel := range []error{ErrContentRequest, ErrContentResponse, ErrSigner} {
					want := false
					for _, w := range change.want {
						want = want || w == sentinel
					}
					if errors.Is(err, sentinel) != want {
						t.Errorf("err = %v: reports %q = %v, want %v", err, sentinel, !want, want)
					}
				}
			})
		}
	}
}

// Every member but the omitted ones is covered, at any depth, `usage` included.
func TestContentHashCoversTheRest(t *testing.T) {
	v := loadContentVectors(t)
	reqHash := func(body string) [32]byte {
		h, err := ContentRequestHash(v.Salt, contentRequest(t, body))
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	respHash := func(body string) [32]byte {
		h, err := ContentResponseHash(v.Salt, contentResponse(t, body))
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	base := reqHash(`{"model":"m","messages":[{"role":"user","content":"x"}]}`)
	for _, body := range []string{
		`{"model":"m","messages":[{"role":"user","content":"y"}]}`,
		`{"model":"m","messages":[{"role":"user","content":"x"}],"temperature":0}`,
		`{"model":"m","messages":[{"role":"user","content":"x"}],"x_0g_trace":{}}`,
		`{"model":"m","messages":[{"role":"user","content":"x","model":"n"}]}`,
		`{"model":"m","messages":[{"content":"x"}]}`,
	} {
		if reqHash(body) == base {
			t.Errorf("same request hash for %s", body)
		}
	}
	base = respHash(`{"type":"a","usage":{"t":1}} {"type":"b"}`)
	for _, body := range []string{
		`{"type":"a","usage":{"t":2}} {"type":"b"}`,
		`{"type":"b"} {"type":"a","usage":{"t":1}}`, // order
		`{"type":"a","usage":{"t":1}}`,              // truncated
		`{"type":"a","usage":{"t":1}} {"type":"b"} {"type":"b"}`,
		`{"type":"a","usage":{"t":1}} {"type":"b"} {}`,
		`{"type":"a","usage":{"t":1}} {"type":"b","verify_tee":true}`,
		`{"type":"a","usage":{"t":1}} {"type":"b","message":{"model":"n"}}`,
	} {
		if respHash(body) == base {
			t.Errorf("same response hash for %s", body)
		}
	}
	if respHash(`{"type":"a","usage":{"t":1}} {"type":"ping"} {"type":"b"} {"type":"ping"}`) != base {
		t.Error("a ping must not change the hash")
	}
}

func TestContentHashRefusals(t *testing.T) {
	v := loadContentVectors(t)
	ok := map[string]json.RawMessage{"messages": json.RawMessage(`[]`)}
	for _, f := range []string{"_e2ee", "_bind", "_proof"} {
		msg := map[string]json.RawMessage{"messages": json.RawMessage(`[]`), f: json.RawMessage(`"x"`)}
		if _, err := ContentRequestHash(v.Salt, msg); err == nil {
			t.Errorf("a request with %s was hashed", f)
		}
		if _, err := ContentResponseHash(v.Salt, []map[string]json.RawMessage{ok, msg}); err == nil {
			t.Errorf("a response with %s was hashed", f)
		}
	}
	for name, salt := range map[string]string{
		"empty": "", "short": v.Salt[2:], "long": v.Salt + "00",
		"upper case": strings.ToUpper(v.Salt), "not hex": "g" + v.Salt[1:], "inner space": v.Salt[:10] + " " + v.Salt[11:],
	} {
		if _, err := ContentRequestHash(salt, ok); err == nil {
			t.Errorf("%s salt accepted for a request", name)
		}
		if _, err := NewContentResponseHasher(salt); err == nil {
			t.Errorf("%s salt accepted for a response", name)
		}
	}
	if _, err := ContentResponseHash(v.Salt, nil); err == nil {
		t.Error("an empty response was hashed")
	}
	if _, err := ContentResponseHash(v.Salt, contentResponse(t, `{"type":"ping"}`)); err == nil {
		t.Error("a response of pings alone was hashed")
	}
}

// A broker that ignores Add's error must not get a hash that leaves the frame out.
func TestContentResponseHasherKeepsItsError(t *testing.T) {
	v := loadContentVectors(t)
	good := map[string]json.RawMessage{"a": json.RawMessage(`1`)}
	h, err := NewContentResponseHasher(v.Salt)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Add(good); err != nil {
		t.Fatal(err)
	}
	if err := h.Add(map[string]json.RawMessage{"a": json.RawMessage(`"\ud800"`)}); err == nil {
		t.Fatal("ill-formed text must be refused")
	}
	if err := h.Add(good); err == nil {
		t.Error("Add worked after a failure")
	}
	if _, err := h.Sum(); err == nil {
		t.Error("Sum worked after a failure")
	}

	h, _ = NewContentResponseHasher(v.Salt)
	_ = h.Add(good)
	if _, err := h.Sum(); err != nil {
		t.Fatal(err)
	}
	if err := h.Add(good); err == nil {
		t.Error("Add worked after Sum")
	}
	if _, err := h.Sum(); err == nil {
		t.Error("a second Sum worked")
	}
}

func TestContentVerifyFailsClosed(t *testing.T) {
	v := loadContentVectors(t)
	tc := v.Cases[0]
	req, resp := contentRequest(t, tc.Request), contentResponse(t, tc.Response)
	hashes := ":" + tc.RequestHash + ":" + tc.ResponseHash
	good := ContentProof{Text: tc.Text, Signature: tc.Signature}
	for _, c := range []struct {
		name   string
		p      ContentProof
		signer string
		rec    RecoverFunc
	}{
		{"no recover function", good, v.SignerAddress, nil},
		{"no expected signer", good, " ", stubRecover(v.SignerAddress)},
		{"ciphertext scheme", ContentProof{SchemeE2EECiphertext + hashes, tc.Signature}, v.SignerAddress, stubRecover(v.SignerAddress)},
		{"later version", ContentProof{"zg-sig-v2/content" + hashes, tc.Signature}, v.SignerAddress, stubRecover(v.SignerAddress)},
		{"extra part", ContentProof{tc.Text + ":x", tc.Signature}, v.SignerAddress, stubRecover(v.SignerAddress)},
		{"upper-case hash", ContentProof{SchemeContent + strings.ToUpper(hashes), tc.Signature}, v.SignerAddress, stubRecover(v.SignerAddress)},
		{"no text", ContentProof{"", tc.Signature}, v.SignerAddress, stubRecover(v.SignerAddress)},
		{"short signature", ContentProof{tc.Text, "0x11"}, v.SignerAddress, stubRecover(v.SignerAddress)},
		{"recovery fails", good, v.SignerAddress, func(string, []byte) (string, error) { return "", errors.New("bad") }},
	} {
		if err := c.p.Verify(v.Salt, req, resp, c.signer, c.rec); err == nil {
			t.Errorf("%s: verified", c.name)
		}
	}
	if err := good.Verify(v.Salt, req, nil, v.SignerAddress, stubRecover(v.SignerAddress)); err == nil {
		t.Error("no response: verified")
	}
}

func TestParseContentResponse(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       int // 0: refused
	}{
		{"JSON", ` {"a":1}` + "\n", 1},
		{"no blank line at the end", "data: {\"a\":1}\n\ndata: {\"a\":2}", 2},
		{"blank lines removed", "data: {\"a\":1}\ndata: {\"a\":2}\n", 2},
		{"one object over two data lines", "data: {\"a\":\ndata: 1}\n\n", 1},
		{"other SSE fields", "id: 1\nretry: 5\nevent: x\ndata: {}\n\n", 1},
		{"empty", "", 0},
		{"only [DONE]", "data: [DONE]\n\n", 0},
		{"an array", `[{"a":1}]`, 0},
		{"not JSON", "hello", 0},
		{"null", "data: null\n\n", 0},
		{"not an object", "data: 1\n\n", 0},
		{"text after the JSON", `{"a":1} hello`, 0},
		{"cut short", "data: {\"a\":1}\n\ndata: {\"a\"", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseContentResponse([]byte(tc.body))
			if (err == nil) != (tc.want > 0) || len(got) != tc.want {
				t.Errorf("got %d objects, err %v; want %d", len(got), err, tc.want)
			}
		})
	}
}

func TestParseContentRequestRefusesNonObjects(t *testing.T) {
	for _, body := range []string{"", "null", "[]", `"x"`, `{"a":1} {}`, `{"a":`} {
		if _, err := ParseContentRequest([]byte(body)); err == nil {
			t.Errorf("%q accepted", body)
		}
	}
}

func TestContentProofID(t *testing.T) {
	v := loadContentVectors(t)
	want := ContentProofID{ChatKey: v.ChatKey, Provider: v.Provider, Salt: v.Salt}
	mixedCase := ContentProofID{ChatKey: v.ChatKey, Provider: "0x" + strings.ToUpper(v.Provider[2:]), Salt: v.Salt}
	for _, id := range []ContentProofID{want, mixedCase} {
		got, err := id.Encode()
		if err != nil || got != v.ProofID {
			t.Errorf("Encode = %q, %v; want %q", got, err, v.ProofID)
		}
	}
	for _, s := range []string{v.ProofID, strings.Replace(v.ProofID, v.Provider, mixedCase.Provider, 1)} {
		if got, err := ParseContentProofID(s); err != nil || got != want {
			t.Errorf("Parse(%q) = %+v, %v", s, got, err)
		}
	}
	id := func(chatKey, provider, salt string) string {
		return strings.Join([]string{"pf1", chatKey, provider, salt}, "_")
	}
	for name, s := range map[string]string{
		"empty":                "",
		"another version":      "pf2" + v.ProofID[3:],
		"no salt":              strings.TrimSuffix(v.ProofID, "_"+v.Salt),
		"extra part":           v.ProofID + "_x",
		"no chat key":          id("", v.Provider, v.Salt),
		"long chat key":        id(strings.Repeat("a", 129), v.Provider, v.Salt),
		"path in the chat key": id("../../admin", v.Provider, v.Salt),
		"query in chat key":    id("a?b", v.Provider, v.Salt),
		"address without 0x":   id(v.ChatKey, v.Provider[2:], v.Salt),
		"short address":        id(v.ChatKey, v.Provider[:41], v.Salt),
		"upper-case salt":      id(v.ChatKey, v.Provider, strings.ToUpper(v.Salt)),
		"trailing newline":     v.ProofID + "\n",
	} {
		if got, err := ParseContentProofID(s); err == nil {
			t.Errorf("%s: %q parsed as %+v", name, s, got)
		}
	}
	if s, err := (ContentProofID{ChatKey: "a_b", Provider: v.Provider, Salt: v.Salt}).Encode(); err == nil {
		t.Errorf("encoded %q, which would not parse", s)
	}
}

// The field sits next to the ciphertext signature and is absent without a proof.
func TestContentProofJSON(t *testing.T) {
	var sig ChatSignature
	if err := json.Unmarshal([]byte(`{"text":"a","signature":"b","content_proof":{"text":"c","signature":"d"}}`), &sig); err != nil {
		t.Fatal(err)
	}
	if sig.Text != "a" || sig.ContentProof == nil || *sig.ContentProof != (ContentProof{"c", "d"}) {
		t.Errorf("decoded %+v", sig)
	}
	out, err := json.Marshal(ChatSignature{Text: "a"})
	if err != nil || strings.Contains(string(out), "content_proof") {
		t.Errorf("without a proof: %s, %v", out, err)
	}
}

// An editor on Windows may save either file with a byte order mark. An SSE client
// ignores one, and here it must not cost the stream its first frame.
func TestParseContent_ByteOrderMark(t *testing.T) {
	const bom = "\xef\xbb\xbf"
	if _, err := ParseContentRequest([]byte(bom + `{"a":1}`)); err != nil {
		t.Errorf("request: %v", err)
	}
	for body, want := range map[string]int{
		`{"a":1}`: 1,
		"data: {\"a\":1}\n\ndata: {\"a\":2}\n\ndata: [DONE]\n\n": 2,
	} {
		frames, err := ParseContentResponse([]byte(bom + body))
		if err != nil || len(frames) != want {
			t.Errorf("%q: %d frames, %v, want %d", body, len(frames), err, want)
		}
	}
}

// Readers disagree on which of two members with one name counts, so a file that has
// them can show one thing and verify as another.
func TestParseContent_RepeatedMember(t *testing.T) {
	for name, body := range map[string]string{
		"forged first": `{"messages":"forged","messages":"real"}`,
		"forged last":  `{"messages":"real","model":"m","messages":"forged"}`,
		"left out":     `{"model":"a","model":"b"}`,
		"escaped name": `{"messages":"forged","\u006dessages":"real"}`,
		"same value":   `{"a":1,"a":1}`,
	} {
		if req, err := ParseContentRequest([]byte(body)); !errors.Is(err, ErrRepeatedMember) {
			t.Errorf("request, %s: %v, %v", name, req, err)
		}
		for form, file := range map[string]string{
			"body":    body,
			"stream":  "data: {\"b\":1}\n\ndata: " + body + "\n\ndata: [DONE]\n\n",
			"objects": "{\"b\":1}\n" + body + "\n",
		} {
			if resp, err := ParseContentResponse([]byte(file)); !errors.Is(err, ErrRepeatedMember) {
				t.Errorf("response as %s, %s: %v, %v", form, name, resp, err)
			}
		}
	}
	// The same name in two objects is no repetition.
	if _, err := ParseContentRequest([]byte(`{"a":{"b":1},"b":[{"a":1},{"a":2}]}`)); err != nil {
		t.Error(err)
	}
	// Further in, what is hashed is refused then. What is left out proves nothing
	// anyway, and the router writes some of it, which must not spoil a good proof.
	v := loadContentVectors(t)
	const twice = `[{"b":1,"c":2,"b":1}]`
	if _, err := ContentRequestHash(v.Salt, contentRequest(t, `{"a":`+twice+`}`)); err == nil {
		t.Error("a request with a repeated member further in was hashed")
	}
	if _, err := ContentResponseHash(v.Salt, contentResponse(t, `{"a":`+twice+`}`)); err == nil {
		t.Error("a response with a repeated member further in was hashed")
	}
	if _, err := ContentRequestHash(v.Salt, contentRequest(t, `{"a":1,"model":`+twice+`,"stream_options":`+twice+`}`)); err != nil {
		t.Error(err)
	}
	if _, err := ContentResponseHash(v.Salt, contentResponse(t, `{"a":1,"model":`+twice+`,"x_0g_trace":`+twice+`}`)); err != nil {
		t.Error(err)
	}
}

// A file that was cut off, or has something after its JSON, is not read as whole.
func TestParseContent_Incomplete(t *testing.T) {
	for _, body := range []string{`{`, `{"a"`, `{"a":`, `{"a":1`, `{"a":1,`, `{"a":1,}`, `{"a":[1}`, `{"a" 1}`, `{"a":1 "b":2}`, `{1:2}`, `[{"a":1}]`, `null`, `"a"`} {
		if req, err := ParseContentRequest([]byte(body)); err == nil {
			t.Errorf("request %s: %v", body, req)
		}
		if resp, err := ParseContentResponse([]byte("data: {\"b\":1}\n\ndata: " + body + "\n\n")); err == nil {
			t.Errorf("response %s: %v", body, resp)
		}
	}
	for _, body := range []string{`{"a":1} x`, `{"a":1}{"b":2}`, `{"a":1}]`} {
		if req, err := ParseContentRequest([]byte(body)); err == nil {
			t.Errorf("request %s: %v", body, req)
		}
	}
}

// Only a ping that says nothing is skipped. An OpenAI client shows the content of an
// object whatever its `type`, so one with more in it is hashed like any other.
func TestContentPingWithMoreInIt(t *testing.T) {
	v := loadContentVectors(t)
	hash := func(body string) [32]byte {
		h, err := ContentResponseHash(v.Salt, contentResponse(t, body))
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	base := hash(`{"a":1}`)
	for _, ping := range []string{
		`{"type":"ping"}`, `{ "type" : "\u0070ing" }`,
		`{"type":"ping","model":"m","x_0g_trace":{"a":1}}`, // what the router may add
	} {
		if hash(ping+`{"a":1}`) != base {
			t.Errorf("%s changed the hash", ping)
		}
	}
	for _, not := range []string{
		`{"type":"ping","choices":[{"index":0,"delta":{"content":"forged"}}]}`,
		`{"type":"ping","x":null}`, `{"type":"Ping"}`, `{"type":["ping"]}`,
	} {
		if hash(not+`{"a":1}`) == base {
			t.Errorf("%s was left out of the hash", not)
		}
	}
}

// Which numbers a changed digit could go unseen in: those of 2^53 or more, and those
// that say more than the double they are hashed as.
func TestInexactNumbers(t *testing.T) {
	parse := func(numbers string) (map[string]json.RawMessage, []map[string]json.RawMessage) {
		return contentRequest(t, `{"b":[{"c":[`+numbers+`]}],"a":"9007199254740993"}`), contentResponse(t, `{"d":[`+numbers+`]}`)
	}
	for _, n := range []string{"9007199254740992", "9007199254740993", "-1234567890123456789", "1e20", "123456789012345.678",
		"0.12345678901234567891", "0.10000000000000000001", "333333333.33333329", "1e-400"} {
		if got, err := InexactNumbers(parse("1," + n)); err != nil || len(got) != 2 || got[0] != n || got[1] != n {
			t.Errorf("%s: %v, %v, want it once for each file", n, got, err)
		}
	}
	exact := "0, -0, 0.0, 0e5, 1.0, 100, 1E+2, 0.70, 007e0, 9007199254740991, -9007199254740991, 0.30000000000000004, -0.000001234, 1.767e9, 5e-324, 1234567890.1234567"
	if got, err := InexactNumbers(parse(strings.Replace(exact, "007e0", "7e0", 1))); err != nil || len(got) != 0 {
		t.Errorf("%v, %v, want none", got, err)
	}
	// Left out of the hashes altogether, which is said elsewhere.
	req, resp := parse("1")
	for _, name := range []string{"model", "stream_options", "verify_tee"} {
		req[name] = json.RawMessage("9007199254740993")
	}
	resp[0]["model"], resp[0]["x_0g_trace"] = json.RawMessage("9007199254740993"), json.RawMessage(`{"a":9007199254740993}`)
	if got, err := InexactNumbers(req, resp); err != nil || len(got) != 0 {
		t.Errorf("%v, %v, want none from the members left out", got, err)
	}
}

// A lone carriage return ends a line of an event stream too, and hides nothing.
func TestParseContentResponse_CarriageReturns(t *testing.T) {
	const cr = ": hi\revent: message\rdata: {\"a\":1}\r\rdata: {\"a\":2}\r\rdata: [DONE]\r\r"
	if frames, err := ParseContentResponse([]byte(cr)); err != nil || len(frames) != 2 {
		t.Errorf("a stream with CR line ends: %d frames, %v", len(frames), err)
	}
	if frames, err := ParseContentResponse([]byte(": x\rdata: {\"forged\":1}\r\r\ndata: {\"a\":1}\n\n")); err != nil || len(frames) != 2 {
		t.Errorf("data after a comment: %d frames, %v, want it read", len(frames), err)
	}
	for _, line := range []string{"event: m\rFORGED", ": x\rFORGED\r", "id: 1\r\r{\"b\":1}"} {
		if frames, err := ParseContentResponse([]byte(line + "\ndata: {\"a\":1}\n\n")); err == nil {
			t.Errorf("%q was ignored: %d frames", line, len(frames))
		}
	}
}

// Text in the file that no reader of an event stream would take for part of it is
// refused: it was not signed, and somebody reading the file would see it.
func TestParseContentResponse_LinesOfNoStream(t *testing.T) {
	const stream = ": keep-alive\nevent: message\nid: 7\nretry: 10\ndata: {\"a\":1}\n\ndata:{\"a\":2}\r\n\r\ndata\n\ndata: [DONE]\n\n"
	if frames, err := ParseContentResponse([]byte(stream)); err != nil || len(frames) != 2 {
		t.Fatalf("%d frames, %v", len(frames), err)
	}
	for _, line := range []string{"FORGED", " data: {\"b\":1}", "Data: {\"b\":1}", "database: x", "HTTP/1.1 200 OK", `{"b":1}`} {
		for _, body := range []string{line + "\n" + stream, stream + line} {
			if frames, err := ParseContentResponse([]byte(body)); err == nil && !strings.HasPrefix(body, "{") {
				t.Errorf("%q was ignored: %d frames", line, len(frames))
			}
		}
	}
}

// Clients stop reading a stream at [DONE], so data after it is refused: with a [DONE]
// moved forward, a file would show a cut-off answer and still verify.
func TestParseContentResponse_DataAfterDone(t *testing.T) {
	for _, body := range []string{
		"data: {\"a\":1}\n\ndata: [DONE]\n\ndata: {\"a\":2}\n\n",
		"data: {\"a\":1}\n\ndata: [DONE]\n\ndata: {\"a\":2}\n\ndata: [DONE]\n\n",
		"data: [DONE]\n\ndata: {\"a\":1}\n\n",
		"data: {\"a\":1}\r\rdata:[DONE]\r\rdata: {\"a\":2}\r\r",
		"data: {\"a\":\ndata: [DONE]\ndata: 1}\n\n",
	} {
		if frames, err := ParseContentResponse([]byte(body)); err == nil {
			t.Errorf("%q: read as %d frames, want it refused", body, len(frames))
		}
	}
	// What says nothing may follow it.
	const after = "data: {\"a\":1}\n\ndata: [DONE]\n\n: bye\nevent: x\n\n"
	if frames, err := ParseContentResponse([]byte(after)); err != nil || len(frames) != 1 {
		t.Errorf("a comment after [DONE]: %d frames, %v", len(frames), err)
	}
}

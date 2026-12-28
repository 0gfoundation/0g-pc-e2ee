// Command gwcompare sends one set of requests that do not run the tool loop to
// two or more gateways and compares their answers: status, headers and body,
// with the fields that differ from run to run (ids, timestamps, the Date
// header, …: see volatile below) taken out. The first gateway is the baseline,
// usually one built from main; each other is compared with it.
//
// It is how a change to the gateway shows that requests it does not mean to
// change are answered as before: run main and the new build side by side,
// against the same upstream, and expect no difference. A difference fails the
// run unless it is listed in expected, with its reason; an expected one must
// be there whenever the baseline does not already answer as expected says.
//
// The upstream is cmd/mockupstream, run with -plaintext so a request the
// gateway forwards in the clear gets an answer that echoes what it received
// (and a sealed chat, messages or embeddings request one that echoes what was
// sealed). Cases that need it script the fixture with X-0G-Mock-Status (an
// error status), X-0G-Mock-Key-Expired (a 409 e2ee_key_mismatch and a key
// rotation, once per token), X-0G-Mock-Drop (a 200 stream dropped before its
// first frame, once per token or always) and X-0G-Mock-Answer (a 200 that
// does not decode, does not open, or is not the event stream asked for);
// gateways forward X-0G-* headers upstream. Each such case also sends an
// X-0G-Mock-Trace unique to it, the gateway and the run, and asks the fixture
// (-mock) afterwards what fired under it: a case whose script fired for no
// gateway tested nothing, and fails. Before any case, one ordinary chat
// request must get a 200 from the baseline: one that answers every case with
// the same error (a wrong API key) would otherwise match everything.
// scripts/compare-gateways.sh builds and starts everything for a local run.
// It runs the gateways without -verify-responses, so the §8 verification path
// is not compared.
//
//	gwcompare -gateway main=http://127.0.0.1:9001 -gateway new=http://127.0.0.1:9002 \
//	    -sealed-model mock-model -plain-model plain-model
//
// -tools-on names a gateway running with server tools on, and -tools which
// (by -seal-models name: web_search, web_fetch, file_parse, datetime). A case marked loop (a sealed
// request listing a server tool) runs the tool loop there and may differ from
// the baseline, but its answer is still checked (checkLoop): a 500, a 200 with
// no x_0g_trace or with an X-Provider, or an error with no code fails it, and so does a run in
// which every loop case of that gateway answered 501 tools_not_enabled, which
// ran no loop at all. A sealed request with a file and no server tool is a loop
// case only with file_parse among -tools (design v3 K7); without it, it is
// compared as any other. A sealed request listing a
// tool that is not on must answer 501 tools_not_enabled (design v3 K6), but
// not one whose caller sent X-0G-Encrypted-Transit: preferred.
// Every other case must match. That needs a gateway that can run the loop
// (-verify-responses, -attest): a real broker's.
//
// -tools-unavailable names a gateway with tools on (-tools) that cannot run
// the loop (design v3 K19: no -verify-responses or -attest, as against
// mockupstream, which has no quote). It refuses only the requests the loop
// would serve: there every sealed request listing a server tool (but
// one with a file while file_parse is off, K7), and with
// file_parse among -tools every one with a file, must answer 501
// tools_not_enabled with X-Should-Retry: false (K3, K6), and every other case,
// one whose caller sent preferred included, must match, served as before.
//
// Exit status: 0 no unexplained difference; 1 some, or a scripted case whose
// script did not fire; 2 a usage or transport error, or a gateway not healthy
// after the run; 3 the baseline answered nothing usable (the health probe, or
// a case: see checkBaseline).
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type gateway struct{ name, url string }

type gatewayFlags []gateway

func (g *gatewayFlags) String() string { return fmt.Sprint(*g) }
func (g *gatewayFlags) Set(v string) error {
	name, url, ok := strings.Cut(v, "=")
	if !ok || name == "" || url == "" {
		return fmt.Errorf("want name=URL, got %q", v)
	}
	*g = append(*g, gateway{name, strings.TrimRight(url, "/")})
	return nil
}

// tcase is one request.
type tcase struct {
	name   string
	method string // "" is POST
	path   string
	header map[string]string
	body   string // JSON; for multipart, the fields as a JSON object of strings
	multi  bool   // send body as multipart/form-data, file_base64 as the file
	// loop: on a gateway with tools on, this request runs the tool loop.
	loop bool
	// mayFail: the baseline is expected to answer it with a 5xx of its own
	// (checkBaseline).
	mayFail bool
	// mayDrop: a gateway may drop the connection instead of answering (the
	// upstream drops it): that is recorded, as status 0, rather than ending the
	// run.
	mayDrop bool
	// forwarded: every gateway passes the request to the router as sent. With
	// -mock, the answer must carry the fixture's X-0G-Mock-Echo naming its
	// method and path (forwardedBy).
	forwarded bool
	// inClear: the baseline sends the request in the clear because no provider
	// can be sealed to (checkBaseline), else the case tests nothing.
	inClear bool
	// refused: the baseline answers the request with an error, sent nowhere in
	// the clear, because no provider can be sealed to and its caller permitted
	// nothing else (checkBaseline).
	refused bool
	// serverTool is the server tool a sealed request lists, as spelled
	// ("0g:web_fetch"), "" for none, or for a preferred caller's, which gets
	// no 501 (notEnabledFor).
	serverTool string
	// file: a sealed request that attaches a file. Where file_parse is on it
	// runs the tool loop, listing a tool or not (design v3 K7); elsewhere it is
	// served as main does.
	file bool
}

// needs says what a request wants of the tool loop.
func (c tcase) needs() string {
	if c.serverTool == "" {
		return "attaches a file"
	}
	return "lists " + c.serverTool
}

// record is one gateway's answer, normalized.
type record struct {
	Status int                 `json:"status"`
	Header map[string][]string `json:"header"`
	Body   any                 `json:"body"`
	// ReadError is how reading the body failed (readFailure), "" when it was
	// read to its end; Body is then what arrived.
	ReadError string `json:"read_error,omitempty"`
}

// volatileHeaders differ between runs or processes whatever the code.
var volatileHeaders = map[string]string{
	"Date":                  "the time of the answer",
	"Content-Length":        "follows the body, whose ids and times differ in length",
	"X-0g-Gateway-Instance": "names the gateway process",
}

// volatileValues are headers whose value differs per request, given as the
// part that does: the value is kept with that part masked, so a header that
// appears or goes is still a difference.
var volatileValues = map[string]struct {
	re  *regexp.Regexp
	why string
}{
	// The gateway's own request id, before the router's when it passes one on.
	"X-Request-Id": {regexp.MustCompile(`^[0-9a-f]{16}\b`), "the gateway makes up its request id per request"},
	// The sealed path's handle for the §8 signature, which the provider makes
	// up per response: 32 hex digits from mockupstream, a UUID from a broker.
	"Zg-Res-Key": {regexp.MustCompile(`^([0-9a-f]{32}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$`), "the provider makes up the signature handle per response"},
}

// volatileKeys are body fields that differ between runs: ids and timestamps
// the upstream or the gateway makes up per request.
var volatileKeys = map[string]string{
	"id":                 "a per-response id",
	"created":            "a timestamp",
	"created_at":         "a timestamp",
	"system_fingerprint": "per response",
}

// volatileEchoHeaders are request headers the fixture echoes that differ per
// request: the gateway signs the caller's address with a timestamp, a trace id
// is per request, and a sealed request's length differs with its keys.
var volatileEchoHeaders = map[string]string{
	"X-0g-Client-Ip":           "signed by the gateway, with a timestamp",
	"X-0g-Client-Ip-Signature": "signed by the gateway, with a timestamp",
	"X-0g-Client-Ip-Timestamp": "signed by the gateway, with a timestamp",
	"Traceparent":              "a per-request trace id",
	"X-0g-Mock-Key-Expired":    "gwcompare makes the token unique per gateway and run",
	"X-0g-Mock-Drop":           "gwcompare makes the token unique per gateway and run",
	"X-0g-Mock-Answer":         "gwcompare makes a token unique per gateway and run",
	"X-0g-Mock-Trace":          "gwcompare makes the trace unique per case, gateway and run",
}

// expectation explains the differences of a case that is not a regression:
// the compared gateway answers it as answers says, where the baseline does
// not. Where the baseline does not, a gateway that does not answer so has
// regressed (missingExpected); a baseline that already answers so (a base
// that has the change) needs no difference explained, and its case is
// compared as any other. It explains a difference of status or body, and of
// the headers it lists; any other header that differs is still reported.
type expectation struct {
	gateway, cas *regexp.Regexp
	answers      func(record) bool
	// what answers checks, to say when it is not met
	answer string
	// headers whose difference it explains too
	headers map[string]bool
	why     string
}

// The names scripts/compare-gateways.sh gives the build under test: with two
// models sealed, with every model sealed, with tool:web_search on, and with every
// tool on. An expectation names the gateways it is about, never the baseline:
// all of them for a change seen whatever is sealed or on, else those it is seen
// on, since it must be there wherever it is named.
const (
	newGateway      = "new"
	newStarGateway  = "new-star"
	newToolGateway  = "new-tool"
	newToolsGateway = "new-tools"
)

// expected are the changes on purpose of the change under test. One already on
// main explains nothing and is to be taken out
// (scripts/compare-gateways.sh, "A CHANGE THAT IS MEANT").
var expected []expectation

// Exit statuses.
const (
	exitOK      = 0 // no unexplained difference
	exitDiffers = 1 // some unexplained difference, or a case whose script did not fire
	exitUsage   = 2 // a usage or transport error, or a gateway not healthy after the run
	exitBroken  = 3 // the baseline answered nothing usable: the health probe, or a case's answer
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, os.Getenv("GWCOMPARE_API_KEY")))
}

// run is the command, given its arguments, where to write, and the API key
// to send (GWCOMPARE_API_KEY); it returns the exit status.
func run(args []string, stdout, stderr io.Writer, apiKey string) int {
	fs := flag.NewFlagSet("gwcompare", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var gws gatewayFlags
	fs.Var(&gws, "gateway", "name=URL of a gateway; repeat, the first is the baseline")
	sealed := fs.String("sealed-model", "mock-model", "a model every gateway seals (in -seal-models)")
	plain := fs.String("plain-model", "plain-model", "a model no gateway seals")
	unsealable := fs.String("unsealable-model", "", "a model every gateway seals and no provider of it can be sealed to (mockupstream's unsealable-model); \"\" skips its cases")
	sealedMedia := fs.String("sealed-media-model", "", "the model for sealed images, speech and embeddings (default -sealed-model; \"\" with -no-sealed-media)")
	noSealedMedia := fs.Bool("no-sealed-media", false, "skip sealed images, speech and embeddings, for an upstream that cannot seal them")
	noScripted := fs.Bool("no-scripted", false, "skip the cases that script the upstream (X-0G-Mock-*), for an upstream that is not mockupstream")
	mock := fs.String("mock", "", "URL of the cmd/mockupstream fixture the gateways reach, asked whether each scripted case's script fired (needed unless -no-scripted)")
	allSealed := fs.Bool("all-sealed", false, "the gateways seal every model (-seal-models '*'), -plain-model too: its server-tool cases are loop cases")
	toolsOn := fs.String("tools-on", "", "comma-separated names of gateways with server tools on")
	toolsUnavailable := fs.String("tools-unavailable", "", "comma-separated names of gateways with server tools on that cannot run the loop (no -verify-responses or -attest)")
	toolNames := fs.String("tools", "web_search", "with -tools-on or -tools-unavailable: the tools on there, by -seal-models name, comma-separated")
	only := fs.String("run", "", "only cases whose name matches this regexp")
	out := fs.String("out", "", "write every answer, normalized, to this JSON file")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	on, filter, err := checkFlags(gws, *toolsOn, *only)
	var unavailable map[string]bool
	if err == nil {
		unavailable, _, err = checkFlags(gws, *toolsUnavailable, "")
		for n := range unavailable {
			if on[n] && err == nil {
				err = fmt.Errorf("-tools-on and -tools-unavailable both name %s", n)
			}
		}
	}
	toolsSet, terr := checkTools(*toolNames)
	if err == nil {
		err = terr
	}
	if err == nil && !*noScripted && *mock == "" {
		err = errors.New("give -mock, the fixture's URL, to check that each scripted case's script fired (or -no-scripted)")
	}
	if err != nil {
		fmt.Fprintln(stderr, "gwcompare:", err)
		return exitUsage
	}
	if apiKey == "" {
		apiKey = "sk-gwcompare"
	}
	if *sealedMedia == "" {
		*sealedMedia = *sealed
	}
	runID := strconv.FormatInt(time.Now().UnixNano(), 36)
	client := &http.Client{Timeout: 2 * time.Minute}

	// One ordinary chat request first: a baseline that does not answer it 200
	// (a wrong API key, a router it cannot reach) would answer every case with
	// the same error as the other side, and the run would show no difference
	// while comparing nothing.
	if why, err := probe(client, gws[0], *plain, apiKey, runID); err != nil {
		fmt.Fprintf(stderr, "gwcompare: health probe → %s: %v\n", gws[0].name, err)
		return exitUsage
	} else if why != "" {
		fmt.Fprintf(stderr, "gwcompare: %s %s: nothing it answers is worth comparing\n", gws[0].name, why)
		return exitBroken
	}

	cases := buildCases(*sealed, *plain, *sealedMedia, !*noSealedMedia, !*noScripted, *allSealed)
	if *unsealable != "" {
		cases = append(cases, unsealableCases(*unsealable)...)
	}
	all := map[string]map[string]record{}
	failed, explained, loopDiffs, broken := 0, 0, 0, 0
	loops := map[string]*loopTally{} // per gateway with tools on
	for _, c := range cases {
		if filter != nil && !filter.MatchString(c.name) {
			continue
		}
		raws := map[string][]byte{}
		recs := map[string]record{}
		fired := false
		for _, g := range gws {
			rec, raw, err := send(client, g, c, apiKey, runID)
			if err != nil {
				fmt.Fprintf(stderr, "gwcompare: %s → %s: %v\n", c.name, g.name, err)
				return exitUsage
			}
			recs[g.name], raws[g.name] = rec, raw
			if scriptedCase(c) {
				got, err := firedFor(client, *mock, trace(c, g, runID))
				if err != nil {
					fmt.Fprintf(stderr, "gwcompare: %s: asking the fixture what fired: %v\n", c.name, err)
					return exitUsage
				}
				fired = fired || len(got) > 0
			}
		}
		all[c.name] = recs
		if c.forwarded && *mock != "" {
			var not []string
			for _, g := range gws {
				if !forwardedBy(c, recs[g.name]) {
					not = append(not, g.name)
				}
			}
			if len(not) > 0 {
				failed++
				fmt.Fprintf(stdout, "DIFFERS   %-40s not forwarded as sent by %s: no fixture echo of %s %s\n", c.name, strings.Join(not, ", "), c.method, c.path)
				continue
			}
		}
		if scriptedCase(c) && !fired {
			// The case's script never reached the fixture: whatever the
			// gateways answered, it is not what the case is about.
			failed++
			fmt.Fprintf(stdout, "DIFFERS   %-40s its script (%s) fired for no gateway: the case tested nothing\n", c.name, scriptOf(c))
			continue
		}
		base := recs[gws[0].name]
		if why := checkBaseline(c, base); why != "" {
			// Nothing is compared against an answer that is not one: a
			// gateway that reaches no router answers both sides alike.
			broken++
			fmt.Fprintf(stdout, "BROKEN    %-40s %s: %s\n", c.name, gws[0].name, why)
			continue
		}
		for _, g := range gws[1:] {
			diffs := compare(base, recs[g.name])
			if notEnabledFor(c, on[g.name], unavailable[g.name], toolsSet) {
				if why := checkNotEnabled(recs[g.name]); why != "" {
					failed++
					fmt.Fprintf(stdout, "DIFFERS   %-40s %s: %s, which cannot run there, and %s\n", c.name, g.name, c.needs(), why)
				} else {
					explained++
					fmt.Fprintf(stdout, "explained %-40s %s: 501 tools_not_enabled\n            because it %s, which cannot run there (design v3 K3, K6, K19)\n", c.name, g.name, c.needs())
				}
				continue
			}
			runsLoop := on[g.name] && (c.loop || c.file && toolsSet[fileParse])
			if runsLoop {
				if loops[g.name] == nil {
					loops[g.name] = &loopTally{}
				}
				loops[g.name].note(recs[g.name], raws[g.name])
				if why := checkLoop(recs[g.name], raws[g.name]); why != "" {
					failed++
					fmt.Fprintf(stdout, "DIFFERS   %-40s %s: runs the tool loop there and %s\n", c.name, g.name, why)
					continue
				}
			}
			if missing := missingExpected(g.name, c.name, base, recs[g.name]); len(missing) > 0 && !runsLoop {
				failed++
				fmt.Fprintf(stdout, "DIFFERS   %-40s %s: an expected difference is missing (if this answer changed again on purpose, the entry in `expected` is out of date: remove or narrow it)\n", c.name, g.name)
				for _, why := range missing {
					fmt.Fprintf(stdout, "            %s\n", why)
				}
				continue
			}
			if len(diffs) == 0 {
				fmt.Fprintf(stdout, "same      %-40s %s = %s (%d)\n", c.name, g.name, gws[0].name, base.Status)
				continue
			}
			if runsLoop {
				loopDiffs++
				fmt.Fprintf(stdout, "loop      %-40s %s: runs the tool loop there, %d differences\n", c.name, g.name, len(diffs))
				for _, d := range diffs {
					fmt.Fprintf(stdout, "            %s\n", d)
				}
				continue
			}
			var open []string
			for _, d := range diffs {
				if why := explain(g.name, c.name, d, base, recs[g.name]); why != "" {
					explained++
					fmt.Fprintf(stdout, "explained %-40s %s: %s\n            because %s\n", c.name, g.name, d, why)
				} else {
					open = append(open, d)
				}
			}
			if len(open) > 0 {
				failed++
				fmt.Fprintf(stdout, "DIFFERS   %-40s %s vs %s\n", c.name, g.name, gws[0].name)
				for _, d := range open {
					fmt.Fprintf(stdout, "            %s\n", d)
				}
			}
		}
	}
	if *out != "" {
		b, _ := json.MarshalIndent(all, "", "  ")
		if err := os.WriteFile(*out, b, 0o644); err != nil {
			fmt.Fprintln(stderr, "gwcompare:", err)
			return exitUsage
		}
	}
	for _, g := range gws {
		if t := loops[g.name]; t != nil && t.unexercised() {
			failed++
			fmt.Fprintf(stdout, "DIFFERS   %-40s %s: all %d loop cases answered 501 tools_not_enabled: no tool loop ran\n",
				"(loop cases)", g.name, t.cases)
		}
	}
	fmt.Fprintf(stdout, "\n%d cases, %d with unexplained differences, %d explained differences, %d loop cases that differ, %d with no usable baseline answer\n",
		len(all), failed, explained, loopDiffs, broken)
	for _, g := range gws {
		// A gateway that died during the run, or was another process all
		// along, would have answered nothing worth comparing.
		if err := healthy(client, g.url); err != nil {
			fmt.Fprintf(stderr, "gwcompare: %s is not healthy after the run: %v\n", g.name, err)
			return exitUsage
		}
	}
	switch {
	case len(all) == 0:
		fmt.Fprintln(stderr, "gwcompare: no case ran (check -run)")
		return exitUsage
	case broken > 0:
		return exitBroken
	case failed > 0:
		return exitDiffers
	}
	return exitOK
}

// probe sends g one ordinary chat request, buffered, for model, and says why
// its answer is not a 200, or "".
func probe(client *http.Client, g gateway, model, apiKey, runID string) (string, error) {
	rec, _, err := send(client, g, tcase{name: "probe", path: chatPath, body: chat(model, "", false)}, apiKey, runID)
	if err != nil {
		return "", err
	}
	if rec.Status != http.StatusOK {
		return fmt.Sprintf("answers an ordinary chat request %d, not 200 (%v)", rec.Status, rec.Body), nil
	}
	return "", nil
}

// forwardedBy reports whether r is the fixture's answer to c as sent: its
// X-0G-Mock-Echo names c's method and path.
func forwardedBy(c tcase, r record) bool {
	method := c.method
	if method == "" {
		method = http.MethodPost
	}
	echo := r.Header["X-0g-Mock-Echo"]
	return len(echo) == 1 && echo[0] == method+" "+c.path
}

// scriptedCase reports whether c scripts the fixture (an X-0G-Mock-* header).
func scriptedCase(c tcase) bool { return scriptOf(c) != "" }

// scriptOf names c's X-0G-Mock-* headers, "" for none.
func scriptOf(c tcase) string {
	var names []string
	for k := range c.header {
		if strings.HasPrefix(http.CanonicalHeaderKey(k), "X-0g-Mock-") {
			names = append(names, k)
		}
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}

// trace is the X-0G-Mock-Trace a scripted case sends g with, unique per
// case, gateway and run.
func trace(c tcase, g gateway, runID string) string {
	return strings.ReplaceAll(c.name, "/", "-") + "-" + g.name + "-" + runID
}

// firedFor asks the fixture at mock what fired for trace (mockupstream's
// /v1/mock/fired).
func firedFor(client *http.Client, mock, tr string) ([]string, error) {
	resp, err := client.Get(strings.TrimRight(mock, "/") + "/v1/mock/fired?trace=" + url.QueryEscape(tr))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("answered %d", resp.StatusCode)
	}
	var got struct {
		Fired []string `json:"fired"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		return nil, err
	}
	return got.Fired, nil
}

// transitReason is the header that says why the gateway sent a request in the
// clear, as a record has it.
const transitReason = "X-0g-Encrypted-Transit-Reason"

// checkBaseline says why the baseline's answer is not one to compare against,
// or "": a scripted error case must get the status it scripted, any other
// case no 5xx, unless it is expected to (mayFail), and a body read to its end,
// unless the upstream drops it (mayDrop). A case about the way out in the
// clear (inClear) must have gone that way, and one that is to be refused
// (refused) must have been.
func checkBaseline(c tcase, base record) string {
	if base.ReadError != "" && !c.mayDrop {
		return fmt.Sprintf("its body could not be read (%s)", base.ReadError)
	}
	if want := c.header["X-0G-Mock-Status"]; want != "" {
		if strconv.Itoa(base.Status) != want {
			return fmt.Sprintf("answered %d where the upstream scripted %s", base.Status, want)
		}
		return ""
	}
	if c.refused {
		if transit := base.Header["X-0g-Encrypted-Transit-Status"]; base.Status < 400 || !slices.Equal(transit, []string{"encrypted"}) {
			return fmt.Sprintf("answered %d, transit status %q, want an error and encrypted: its caller did not permit the clear", base.Status, transit)
		}
		return ""
	}
	if base.Status >= 500 && !c.mayFail {
		return fmt.Sprintf("answered %d: %v", base.Status, base.Body)
	}
	if got := base.Header[transitReason]; c.inClear && !slices.Equal(got, []string{"no_encrypted_provider"}) {
		return fmt.Sprintf("%s is %q, want no_encrypted_provider: it did not go out in the clear for want of a provider to seal to", transitReason, got)
	}
	return ""
}

// notEnabledFor reports whether c must be answered 501 tools_not_enabled by a
// gateway with tools on (on) or with tools on that cannot run the loop
// (unavailable), tools being those on: a sealed request that lists a server
// tool there, when the loop cannot run or the tool is not on (design v3 K3,
// K6, K19), or one with a file, when file_parse is on and the loop cannot run.
func notEnabledFor(c tcase, on, unavailable bool, tools map[string]bool) bool {
	if c.file && unavailable && tools[fileParse] {
		return true
	}
	name, ok := serverToolNames[c.serverTool]
	if !ok {
		return false
	}
	if !tools[name] {
		return on || unavailable
	}
	// K7: with file_parse off, a request with a file is not the loop's.
	return unavailable && (!c.file || tools[fileParse])
}

// checkTools reads -tools: -seal-models names of server tools, each one this
// command has cases for (serverToolNames), so a misspelt one ("web-search")
// is a usage error, not a run that expects the wrong 501s.
func checkTools(s string) (map[string]bool, error) {
	known := map[string]bool{fileParse: true}
	for _, n := range serverToolNames {
		known[n] = true
	}
	out := map[string]bool{}
	for _, n := range strings.Split(s, ",") {
		if n = strings.TrimSpace(n); n == "" {
			continue
		}
		if !known[n] {
			return nil, fmt.Errorf("-tools: %q is no server tool (web_search, web_fetch, file_parse, datetime)", n)
		}
		out[n] = true
	}
	return out, nil
}

// fileParse is file_parse's -seal-models name. No request lists it: a file
// attached to a sealed request is what it is for (tcase.file).
const fileParse = "file_parse"

// serverToolNames maps each spelling of a server tool the gateway's loop
// takes to the tool's -seal-models name (toolloop.ListedTools).
var serverToolNames = map[string]string{
	"0g:web_search":        "web_search",
	"0g:web_fetch":         "web_fetch",
	"openrouter:web_fetch": "web_fetch",
	"0g:datetime":          "datetime",
}

// checkNotEnabled says what is wrong with an answer that must be the
// gateway's 501 tools_not_enabled with X-Should-Retry: false, or "".
func checkNotEnabled(r record) string {
	body, _ := r.Body.(map[string]any)
	e, _ := body["error"].(map[string]any)
	switch {
	case r.Status != http.StatusNotImplemented || e["code"] != "tools_not_enabled":
		return fmt.Sprintf("answered %d %v, want 501 tools_not_enabled", r.Status, e["code"])
	case len(r.Header["X-Should-Retry"]) != 1 || r.Header["X-Should-Retry"][0] != "false":
		return fmt.Sprintf("X-Should-Retry is %v, want false", r.Header["X-Should-Retry"])
	}
	return ""
}

// checkLoop says what is wrong with a tool loop's answer, or "": it is never
// a 500, a 200 carries the request's x_0g_trace, and an error is a coded one.
// The router's answer to one ordinary round has an x_0g_trace too, but the
// gateway names its provider in X-Provider, which a loop's answer never has.
func checkLoop(r record, raw []byte) string {
	switch {
	case r.Status == 0:
		return "dropped the connection"
	case r.Status != http.StatusOK && r.Status < 400:
		return fmt.Sprintf("answered %d, neither 200 nor an error", r.Status)
	case r.Status == http.StatusInternalServerError:
		return "answered 500"
	case r.Status == http.StatusOK && !bytes.Contains(raw, []byte(`x_0g_trace`)):
		return "answered 200 without x_0g_trace"
	case r.Status == http.StatusOK && len(r.Header["X-Provider"]) > 0:
		return "answered 200 with X-Provider: one ordinary round, not the loop"
	case r.Status >= 400:
		var e struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		if json.Unmarshal(raw, &e) != nil || e.Error.Code == "" {
			return fmt.Sprintf("answered %d with no error code: %s", r.Status, raw)
		}
	}
	return ""
}

// missingExpected lists the expectations that name this gateway and case
// whose answer got is not, where the baseline's is not either: what they
// expect must be there, or what they explain has regressed (to the baseline's
// behaviour, or to another). Where the baseline already answers so, nothing
// is required: the case is compared as any other.
func missingExpected(gw, cas string, base, got record) []string {
	var out []string
	for _, e := range expected {
		if e.gateway.MatchString(gw) && e.cas.MatchString(cas) && !e.answers(base) && !e.answers(got) {
			out = append(out, fmt.Sprintf("answered %d, want %s: %s", got.Status, e.answer, e.why))
		}
	}
	return out
}

// explain is why got may differ from base in d (one of compare's
// differences), or "": an expectation naming this gateway and case that got
// meets and base does not, and that covers d: its status or body, or a header
// it lists.
func explain(gw, cas, d string, base, got record) string {
	for _, e := range expected {
		if !e.gateway.MatchString(gw) || !e.cas.MatchString(cas) || !e.answers(got) || e.answers(base) {
			continue
		}
		if h, ok := strings.CutPrefix(d, "header "); ok {
			name, _, _ := strings.Cut(h, ":")
			if !e.headers[name] {
				continue
			}
		} else if !strings.HasPrefix(d, "status:") && !strings.HasPrefix(d, "body") {
			continue
		}
		return e.why
	}
	return ""
}

// checkFlags reads -gateway, -tools-on and -run: at least two gateways, no
// name twice, every -tools-on name one of them, and -run a regexp.
func checkFlags(gws []gateway, toolsOn, only string) (map[string]bool, *regexp.Regexp, error) {
	if len(gws) < 2 {
		return nil, nil, errors.New("give at least two -gateway name=URL")
	}
	names := map[string]bool{}
	for _, g := range gws {
		if names[g.name] {
			return nil, nil, fmt.Errorf("-gateway %s given twice", g.name)
		}
		names[g.name] = true
	}
	on := map[string]bool{}
	for _, n := range strings.Split(toolsOn, ",") {
		if n == "" {
			continue
		}
		if !names[n] {
			return nil, nil, fmt.Errorf("-tools-on %s names no -gateway", n)
		}
		on[n] = true
	}
	var filter *regexp.Regexp
	if only != "" {
		var err error
		if filter, err = regexp.Compile(only); err != nil {
			return nil, nil, fmt.Errorf("-run: %w", err)
		}
	}
	return on, filter, nil
}

// healthy checks url's /healthz answers 200, closing the body.
func healthy(client *http.Client, url string) error {
	resp, err := client.Get(url + "/healthz")
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("/healthz answered %d", resp.StatusCode)
	}
	return nil
}

// loopTally counts one gateway's loop cases, and those answered 501
// tools_not_enabled.
type loopTally struct{ cases, notEnabled int }

func (t *loopTally) note(r record, raw []byte) {
	t.cases++
	var e struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if r.Status == http.StatusNotImplemented && json.Unmarshal(raw, &e) == nil && e.Error.Code == "tools_not_enabled" {
		t.notEnabled++
	}
}

// unexercised reports whether every loop case answered tools_not_enabled:
// a gateway said to have tools on that ran no loop.
func (t *loopTally) unexercised() bool { return t.cases > 0 && t.notEnabled == t.cases }

// multipartBody is fields as multipart/form-data, file_base64 as the file,
// with a fixed boundary so both gateways get the same bytes.
func multipartBody(fields map[string]string) (*bytes.Buffer, string, error) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	if err := mw.SetBoundary("gwcompare-boundary"); err != nil {
		return nil, "", err
	}
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if k != "file_base64" {
			if err := mw.WriteField(k, fields[k]); err != nil {
				return nil, "", err
			}
			continue
		}
		data, err := base64.StdEncoding.DecodeString(fields[k])
		if err != nil {
			return nil, "", fmt.Errorf("file_base64: %w", err)
		}
		fw, err := mw.CreateFormFile("file", "audio.wav")
		if err != nil {
			return nil, "", err
		}
		if _, err := fw.Write(data); err != nil {
			return nil, "", err
		}
	}
	if err := mw.Close(); err != nil {
		return nil, "", err
	}
	return &buf, mw.FormDataContentType(), nil
}

func send(client *http.Client, g gateway, c tcase, apiKey, run string) (record, []byte, error) {
	var body io.Reader
	contentType := "application/json"
	if c.multi {
		var fields map[string]string
		if err := json.Unmarshal([]byte(c.body), &fields); err != nil {
			return record{}, nil, fmt.Errorf("case body: %w", err)
		}
		buf, ct, err := multipartBody(fields)
		if err != nil {
			return record{}, nil, fmt.Errorf("case body: %w", err)
		}
		body, contentType = buf, ct
	} else {
		body = strings.NewReader(c.body)
	}
	method := c.method
	if method == "" {
		method = http.MethodPost
	} else {
		body = http.NoBody
	}
	req, err := http.NewRequest(method, g.url+c.path, body)
	if err != nil {
		return record{}, nil, err
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Authorization", "Bearer "+apiKey)
	for k, v := range c.header {
		if k == "X-0G-Mock-Key-Expired" || (k == "X-0G-Mock-Drop" && v != "always") || (k == "X-0G-Mock-Answer" && strings.Contains(v, "/")) {
			v = v + "-" + g.name + "-" + run
		}
		req.Header.Set(k, v)
	}
	if scriptedCase(c) {
		req.Header.Set("X-0G-Mock-Trace", trace(c, g, run))
	}
	resp, err := client.Do(req)
	if err != nil {
		what, dropped := connDropped(err)
		if !c.mayDrop || !dropped {
			return record{}, nil, err
		}
		// The gateway dropped the connection before its answer's head, as it
		// may pass on an upstream's drop: recorded as what happened, in words
		// that hold no address or port.
		raw := []byte("[gwcompare: no answer: " + what + "]")
		return record{Body: string(raw)}, raw, nil
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		// A body cut off (a stream the upstream dropped, passed on as dropped)
		// is recorded as cut off, with what arrived: two gateways compare alike
		// only if both cut it off the same way. A timeout is no answer at all.
		what, dropped := connDropped(err)
		if !dropped {
			return record{}, nil, fmt.Errorf("read the body: %w", err)
		}
		rec := normalize(resp, raw)
		rec.ReadError = what
		return rec, raw, nil
	}
	return normalize(resp, raw), raw, nil
}

// connDropped says whether err is the connection ending under a request or a
// body, EOF or a reset, and names which without an address or a port. A
// timeout, or anything else, is not.
func connDropped(err error) (string, bool) {
	var ne interface{ Timeout() bool }
	if errors.As(err, &ne) && ne.Timeout() {
		return "", false
	}
	switch {
	case errors.Is(err, io.ErrUnexpectedEOF):
		return "unexpected EOF", true
	case errors.Is(err, io.EOF):
		return "EOF", true
	case errors.Is(err, syscall.ECONNRESET):
		return "connection reset", true
	}
	return "", false
}

func normalize(resp *http.Response, raw []byte) record {
	h := map[string][]string{}
	for k, v := range resp.Header {
		if _, ok := volatileHeaders[http.CanonicalHeaderKey(k)]; ok {
			continue
		}
		name := http.CanonicalHeaderKey(k)
		if vv, ok := volatileValues[name]; ok {
			masked := make([]string, len(v))
			for i := range v {
				masked[i] = vv.re.ReplaceAllString(v[i], "<volatile>")
			}
			v = masked
		}
		h[name] = v
	}
	rec := record{Status: resp.StatusCode, Header: h}
	ct := resp.Header.Get("Content-Type")
	switch {
	case strings.HasPrefix(ct, "text/event-stream"):
		rec.Body = normalizeSSE(string(raw))
	default:
		var v any
		if json.Unmarshal(raw, &v) == nil {
			rec.Body = scrub(v, "")
		} else {
			rec.Body = string(raw)
		}
	}
	return rec
}

// normalizeSSE keeps a stream's lines in order, with each data payload that is
// JSON scrubbed.
func normalizeSSE(s string) []any {
	var out []any
	for _, line := range strings.Split(strings.TrimRight(s, "\n"), "\n") {
		if line == "" {
			// An event boundary: one event of two data lines is not two events.
			out = append(out, "")
			continue
		}
		if data, ok := strings.CutPrefix(line, "data: "); ok {
			var v any
			if json.Unmarshal([]byte(data), &v) == nil {
				out = append(out, map[string]any{"data": scrub(v, "")})
				continue
			}
		}
		out = append(out, line)
	}
	return out
}

// scrub masks what volatileKeys, volatileEchoHeaders and Content-Length name.
// An id or timestamp is masked only at the top of a body or of its message
// (an Anthropic message_start's): deeper, a tool call's or a catalog entry's
// id is compared.
func scrub(v any, parent string) any { return scrubAt(v, parent, 0) }

func scrubAt(v any, parent string, depth int) any {
	switch t := v.(type) {
	case map[string]any:
		m := map[string]any{}
		top := depth == 0 || (depth == 1 && parent == "message")
		for k, val := range t {
			if _, ok := volatileKeys[k]; ok && top {
				switch val.(type) {
				case string, float64:
					m[k] = "<volatile>"
					continue
				}
			}
			if parent == "headers" {
				if _, ok := volatileEchoHeaders[http.CanonicalHeaderKey(k)]; ok {
					m[k] = "<volatile>"
					continue
				}
			}
			if k == "Content-Length" && parent == "headers" {
				m[k] = "<volatile>"
				continue
			}
			m[k] = scrubAt(val, k, depth+1)
		}
		return m
	case []any:
		out := make([]any, len(t))
		for i := range t {
			out[i] = scrubAt(t[i], parent, depth+1)
		}
		return out
	}
	return v
}

// compare lists where b differs from a, as "status", "header X" or "body
// <path>" with both values.
func compare(a, b record) []string {
	var d []string
	if a.Status != b.Status {
		d = append(d, fmt.Sprintf("status: %d vs %d", a.Status, b.Status))
	}
	if a.ReadError != b.ReadError {
		d = append(d, fmt.Sprintf("read error: %s vs %s", show(a.ReadError != "", a.ReadError), show(b.ReadError != "", b.ReadError)))
	}
	names := map[string]bool{}
	for k := range a.Header {
		names[k] = true
	}
	for k := range b.Header {
		names[k] = true
	}
	sorted := make([]string, 0, len(names))
	for k := range names {
		sorted = append(sorted, k)
	}
	sort.Strings(sorted)
	for _, k := range sorted {
		av, bv := strings.Join(a.Header[k], ", "), strings.Join(b.Header[k], ", ")
		_, ain := a.Header[k]
		_, bin := b.Header[k]
		if ain != bin || av != bv {
			d = append(d, fmt.Sprintf("header %s: %s vs %s", k, show(ain, av), show(bin, bv)))
		}
	}
	d = append(d, diffValue("body", a.Body, b.Body)...)
	return d
}

func show(present bool, v string) string {
	if !present {
		return "(absent)"
	}
	return strconv.Quote(v)
}

func diffValue(path string, a, b any) []string {
	am, aok := a.(map[string]any)
	bm, bok := b.(map[string]any)
	if aok && bok {
		keys := map[string]bool{}
		for k := range am {
			keys[k] = true
		}
		for k := range bm {
			keys[k] = true
		}
		sorted := make([]string, 0, len(keys))
		for k := range keys {
			sorted = append(sorted, k)
		}
		sort.Strings(sorted)
		var d []string
		for _, k := range sorted {
			av, ain := am[k]
			bv, bin := bm[k]
			switch {
			case !ain:
				d = append(d, fmt.Sprintf("%s.%s: (absent) vs %s", path, k, js(bv)))
			case !bin:
				d = append(d, fmt.Sprintf("%s.%s: %s vs (absent)", path, k, js(av)))
			default:
				d = append(d, diffValue(path+"."+k, av, bv)...)
			}
		}
		return d
	}
	al, aok := a.([]any)
	bl, bok := b.([]any)
	if aok && bok && len(al) == len(bl) {
		var d []string
		for i := range al {
			d = append(d, diffValue(fmt.Sprintf("%s[%d]", path, i), al[i], bl[i])...)
		}
		return d
	}
	if full(a) != full(b) {
		return []string{fmt.Sprintf("%s: %s vs %s", path, js(a), js(b))}
	}
	return nil
}

// full is v's whole encoding, to compare; js shortens it, only to show.
func full(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func js(v any) string {
	b := []byte(full(v))
	if len(b) > 300 {
		return string(b[:300]) + "…"
	}
	return string(b)
}

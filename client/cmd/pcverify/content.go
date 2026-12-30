package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/chain"
	"github.com/0gfoundation/0g-pc-e2ee/client/sig"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/proof"
)

// pcverify content: did a TEE provider receive this request and return this
// response? (SPEC §8.3)
//
//  1. Take the chat key, the provider's address and the salt out of the proof ID.
//  2. Read the provider's URL, TEE signer, registered model and verifiability from the
//     chain. One registered as running its model outside a TEE, or as passing requests
//     to a vendor, fails.
//  3. Fetch the signature from the provider, and require a zg-sig-v1/content one.
//  4. Hash the request and the response here, and compare each with the signed text.
//  5. Recover the signature's address, and compare it with the signer on chain.
//
// Neither file, nor the salt, leaves the machine: the provider is asked only for the
// signature under the chat key.
//
// A provider keeps the signature for 24 hours and in memory, so -save writes it to a
// file and -signature reads it back. Step 5 still needs the chain, unless -signer
// gives an address somebody checked before.

// maxSignatureReply bounds the signature read; one is under a kilobyte.
const maxSignatureReply = 64 << 10

// contentChain opens the on-chain registry; a variable so tests can answer for it.
var contentChain = func(rpcURL, contract string) (serviceReader, error) {
	return chain.NewOnChainRegistry(chain.Config{RPCURL: rpcURL, ContractAddress: contract})
}

func runContent(ctx context.Context, out io.Writer, args []string) int {
	fs := flag.NewFlagSet("pcverify content", flag.ContinueOnError)
	fs.SetOutput(out)
	idText := fs.String("id", "", "the proof ID, from the response header X-0G-Proof-Id (required). It is as private as the conversation")
	requestPath := fs.String("request", "", "the request JSON as it was sent (required)")
	responsePath := fs.String("response", "", "the response as it was received: the JSON body, or for a stream the whole text of the event stream (required)")
	network := fs.String("network", chain.NetworkMainnet, "0G network the provider is registered on: "+strings.Join(chain.NetworkNames(), " or "))
	rpcURL := fs.String("chain-rpc-url", "", "0G chain JSON-RPC endpoint (default: the network's public endpoint)")
	contract := fs.String("serving-contract", "", "InferenceServing contract address (default: the network's)")
	endpoint := fs.String("endpoint", "", "provider URL to fetch the signature from (default: the one on chain)")
	savePath := fs.String("save", "", "also write the fetched signature to this new file; the provider keeps it for 24 hours only")
	signaturePath := fs.String("signature", "", "read the signature from a file written by -save instead of asking the provider")
	signer := fs.String("signer", "", "compare with this signer address instead of reading the chain, for a signer checked earlier")
	timeout := fs.Duration("timeout", 30*time.Second, "overall timeout")
	fs.Usage = func() {
		fmt.Fprintln(out, "usage: pcverify content -id pf1_... -request request.json -response response.txt")
		fmt.Fprintln(out, "Exit status: 0 verified, 1 not verified, 2 usage, 3 the chain or the provider's signature could not be read.")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	usage := func(format string, a ...any) int {
		fmt.Fprintf(out, "pcverify content: "+format+"\n", a...)
		return 2
	}
	switch {
	case *idText == "" || *requestPath == "" || *responsePath == "":
		fmt.Fprintln(out, "pcverify content: -id, -request and -response are required")
		fs.Usage()
		return 2
	case fs.NArg() > 0:
		return usage("unexpected argument %q", fs.Arg(0))
	case *savePath != "" && *signaturePath != "":
		return usage("-save and -signature exclude each other")
	case *signer != "" && *signaturePath == "" && *endpoint == "":
		return usage("-signer skips the chain, so it needs -signature or -endpoint")
	}
	id, err := proof.ParseContentProofID(strings.TrimSpace(*idText))
	if err != nil {
		return usage("%v", err)
	}
	req, resp, err := readContent(*requestPath, *responsePath)
	if err != nil {
		return usage("%v", err)
	}
	root, err := chain.LookupNetwork(*network)
	if err != nil {
		return usage("%v", err)
	}
	if *rpcURL != "" {
		root.RPCURL = *rpcURL
	}
	if *contract != "" {
		root.ServingContract = *contract
	}
	if *signer != "" {
		addr, err := parseAddress(*signer)
		if err != nil {
			return usage("-signer: %q is not 0x and 40 hex characters", *signer)
		}
		*signer = "0x" + hex.EncodeToString(addr[:]) // as a signature recovers to
	}

	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()

	fmt.Fprintln(out, "Content proof (zg-sig-v1/content)")
	fmt.Fprintf(out, "  provider:         %s\n", id.Provider)
	want := chain.ServiceInfo{Signer: *signer, Acknowledged: true}
	if *signer == "" {
		reader, err := contentChain(root.RPCURL, root.ServingContract)
		if err != nil {
			return usage("%v", err)
		}
		if want, err = reader.ServiceInfo(ctx, id.Provider); err != nil {
			return incomplete(out, "read the provider from the chain: %v", err)
		}
		// Written by whoever registered the provider, so quoted.
		fmt.Fprintf(out, "  registered model: %q (what the provider has registered now, not the model that answered)\n", want.Model)
		fmt.Fprintf(out, "  registered as:    %q", want.Verifiability)
		if want.ProviderType != "" {
			fmt.Fprintf(out, ", %q", want.ProviderType)
		}
		fmt.Fprintln(out)
	}
	if *endpoint == "" {
		*endpoint = want.URL
	}

	var raw []byte
	if *signaturePath != "" {
		if raw, err = os.ReadFile(*signaturePath); err != nil {
			return usage("%v", err)
		}
		fmt.Fprintf(out, "  signature:        from %s\n", *signaturePath)
	} else {
		if raw, err = fetchContentSignature(ctx, *endpoint, id.ChatKey); err != nil {
			return incomplete(out, "fetch the signature from the provider: %v", err)
		}
		fmt.Fprintf(out, "  signature:        from %q\n", *endpoint)
	}
	var signature proof.ChatSignature
	if err := json.Unmarshal(raw, &signature); err != nil {
		return incomplete(out, "read the signature: %v", err)
	}
	if signature.NoContentProofReason() != "" {
		fmt.Fprintf(out, "\n  ✗ the provider signed this response but made no content proof for it. %s\n", noContentProof(signature))
		return fail(out)
	}
	if *savePath != "" {
		// O_EXCL: this may be the only copy of an earlier one.
		if err := writeNew(*savePath, raw); err != nil {
			return usage("-save: %v", err)
		}
		fmt.Fprintf(out, "  saved to:         %s\n", *savePath)
	}
	return reportContent(out, id, req, resp, *signature.ContentProof, want, *signer != "")
}

// noContentProof explains why s has no content proof, as the provider says; it does not
// sign its reason.
func noContentProof(s proof.ChatSignature) string {
	switch reason := s.NoContentProofReason(); reason {
	case proof.ContentProofNotCanonical:
		return "Its reason: " + reason + ", the response cannot be hashed, for example because of a number out of range or a name given twice."
	case proof.ContentProofIncomplete:
		return "Its reason: " + reason + ", the response was cut short."
	case proof.ContentProofSignFailed:
		return "Its reason: " + reason + ", the provider could not make the signature."
	}
	return "It gives no reason. The request may not have asked for one."
}

// reportContent prints each check and what a pass does not cover.
func reportContent(out io.Writer, id proof.ContentProofID, req map[string]json.RawMessage, resp []map[string]json.RawMessage,
	p proof.ContentProof, want chain.ServiceInfo, pinned bool) int {
	fmt.Fprintln(out)
	err := p.Verify(id.Salt, req, resp, want.Signer, sig.Recover)
	badRequest, badResponse := errors.Is(err, proof.ErrContentRequest), errors.Is(err, proof.ErrContentResponse)
	if err != nil && !badRequest && !badResponse && !errors.Is(err, proof.ErrSigner) {
		// Not a comparison that failed: a signature of another scheme, content that
		// cannot be hashed, or a signature that is not one.
		fmt.Fprintf(out, "  ✗ %v\n", err)
		return fail(out)
	}
	// Compared here rather than read off err: a signature that recovers to nobody is
	// joined to a mismatched hash as another error than ErrSigner.
	signer := signedBy(p)
	badSigner := !strings.EqualFold(signer, want.Signer)
	line := func(bad bool, yes, no string) {
		if bad {
			fmt.Fprintf(out, "  %s %s\n", mark(false), no)
			return
		}
		fmt.Fprintf(out, "  %s %s\n", mark(true), yes)
	}
	line(badRequest, "request: matches what was signed", "request: does not match what was signed")
	line(badResponse, "response: matches what was signed", "response: does not match what was signed")
	if badRequest && badResponse {
		fmt.Fprintln(out, "    (both differ, so the proof ID may belong to another conversation)")
	}
	from := "the TEE signer registered on chain"
	if pinned {
		from = "the address given with -signer"
	}
	line(badSigner, fmt.Sprintf("signed by %s, %s", want.Signer, from),
		fmt.Sprintf("signed by %s, which does not match %s (%s)%s", signer, from, want.Signer, rotatedHint(pinned)))
	// Anybody can register a provider with a key of their own. The acknowledgement is
	// what says the key was checked.
	if !want.Acknowledged {
		fmt.Fprintln(out, "  ✗ the provider's signer is not acknowledged on chain, so nobody has confirmed that its key is in a TEE")
	}
	// Neither may sign content (SPEC §8.3), and nothing in the text it signed says
	// that it did.
	outside, forwards := chain.GPUOutsideTEE(want.Verifiability), chain.ForwardsToVendor(want.ProviderType)
	if outside {
		fmt.Fprintf(out, "  ✗ the provider is registered as %q: its model does not run in a TEE\n", want.Verifiability)
	}
	if forwards {
		fmt.Fprintf(out, "  ✗ the provider is registered as %q: it passes requests to an outside vendor\n", want.ProviderType)
	}
	if err != nil || !want.Acknowledged || outside || forwards {
		return fail(out)
	}
	inexact, err := proof.InexactNumbers(req, resp)
	if err != nil {
		fmt.Fprintf(out, "  ✗ %v\n", err)
		return fail(out)
	}
	fmt.Fprintf(out, `
This provider received this request and returned this response. It does not prove:
  - which model answered: "model" in the request and the response is not signed;
  - "stream_options" and "verify_tee" in the request, "x_0g_trace" in the response, or
    any line of a stream but its "data:" lines;
  - that the signing key is in a TEE running approved code: pcverify -provider %s;
  - who sent the request, when, or what it cost.
`, id.Provider)
	if pinned {
		fmt.Fprintln(out, `  - that the model runs in a TEE: with -signer the chain was not read, which would say
    when the provider is registered as one whose model does not.`)
	}
	if len(inexact) > 0 {
		fmt.Fprintf(out, "  - the last digits of these numbers, which are signed only to about 16: %s.\n", listNumbers(inexact))
	}
	fmt.Fprintln(out, "\nPASS")
	return 0
}

// listNumbers is the first few of numbers, which may be many and long.
func listNumbers(numbers []string) string {
	const most, digits = 5, 40
	var shown []string
	for _, n := range numbers {
		if len(shown) == most {
			return fmt.Sprintf("%s and %d more", strings.Join(shown, ", "), len(numbers)-most)
		}
		if len(n) > digits {
			n = n[:digits] + "..."
		}
		shown = append(shown, n)
	}
	return strings.Join(shown, ", ")
}

func rotatedHint(pinned bool) string {
	if pinned {
		return ""
	}
	return ". The provider may have changed its key since"
}

// signedBy is the address p's signature recovers to, for the report.
func signedBy(p proof.ContentProof) string {
	b, err := hex.DecodeString(strings.TrimPrefix(p.Signature, "0x"))
	if err != nil {
		return "nobody (the signature is not hex)"
	}
	addr, err := sig.Recover(p.Text, b)
	if err != nil {
		return fmt.Sprintf("nobody (%v)", err)
	}
	return addr
}

// incomplete ends a run in which nothing was found wrong and something could not be
// read.
func incomplete(out io.Writer, format string, a ...any) int {
	fmt.Fprintf(out, "\n  - could not "+format+"\n", a...)
	fmt.Fprintln(out, "\nINCOMPLETE: nothing was verified")
	return 3
}

func readContent(requestPath, responsePath string) (map[string]json.RawMessage, []map[string]json.RawMessage, error) {
	b, err := os.ReadFile(requestPath)
	if err != nil {
		return nil, nil, err
	}
	req, err := proof.ParseContentRequest(b)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", requestPath, err)
	}
	if b, err = os.ReadFile(responsePath); err != nil {
		return nil, nil, err
	}
	resp, err := proof.ParseContentResponse(b)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", responsePath, err)
	}
	return req, resp, nil
}

// fetchContentSignature asks the provider for the signature stored under chatKey,
// which ParseContentProofID has limited to letters, digits and hyphens.
func fetchContentSignature(ctx context.Context, endpoint, chatKey string) ([]byte, error) {
	if endpoint == "" {
		return nil, errors.New("the chain has no URL for it; pass -endpoint")
	}
	base, err := v1BaseFromEndpoint(endpoint)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/proxy/signature/"+chatKey, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSignatureReply+1))
	switch {
	case err != nil:
		return nil, err
	case resp.StatusCode == http.StatusNotFound:
		return nil, errors.New("it has none under this ID. It keeps one for 24 hours, and loses it when it restarts")
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("it answered %d", resp.StatusCode)
	case len(body) > maxSignatureReply:
		return nil, fmt.Errorf("the reply is larger than %d bytes", maxSignatureReply)
	}
	return body, nil
}

// writeNew writes b to a file that must not exist yet.
func writeNew(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

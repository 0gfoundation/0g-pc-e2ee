package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/0gfoundation/0g-pc-e2ee/protocol/crypto"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/proof"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// serviceTypeTool is the router's service type for server-side tools.
const serviceTypeTool = "tool"

// handleTools is the sealed tools path, POST /v1/tools/run (SPEC §7.8): it
// opens under the TOOL profile and answers with `output` sealed, and `tool`
// and `usage.units` cleartext and bound (contract v2 §3), as the web-search,
// web-fetch and file-parse tools would. It also plays the router's last step, adding `x_0g_trace`
// beside the sealed frame after it is signed, a bill in it only when there was
// something to charge.
//
// Markers in the query, in the link to fetch, or in a PDF's bytes script what the tool does
// (toolMarkers).
func (s *server) handleTools(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBytes))
	if err != nil {
		writeError(w, http.StatusBadRequest, "read request body")
		return
	}
	var env wire.Request
	if err := json.Unmarshal(body, &env); err != nil {
		writeError(w, http.StatusBadRequest, "request body is not a JSON object")
		return
	}
	meta, err := env.E2EE()
	if err != nil {
		writeError(w, http.StatusBadRequest, "request carries no readable _e2ee metadata")
		return
	}
	opened, err := s.open(wire.ProfileTool, env)
	if err != nil {
		writeError(w, http.StatusBadRequest, "sealed tool request did not open: "+err.Error())
		return
	}
	var tool string
	if _, ok := opened["model"]; ok || json.Unmarshal(opened["tool"], &tool) != nil || (tool != "web-search" && tool != "web-fetch" && tool != "file-parse") {
		writeToolError(w, http.StatusBadRequest, "invalid_tool_input")
		return
	}
	var in struct {
		Query    string `json:"query"`
		URL      string `json:"url"`
		MaxChars int    `json:"max_chars"`
		Filename string `json:"filename"`
		FileData []byte `json:"file_data"`
		OCRPages *int   `json:"ocr_pages"`
	}
	if json.Unmarshal(opened["input"], &in) != nil || (tool == "web-fetch" && (in.URL == "" || in.MaxChars < 1)) ||
		(tool == "file-parse" && (in.Filename == "" || len(in.FileData) == 0 || in.OCRPages != nil && (*in.OCRPages < 0 || *in.OCRPages > 10))) {
		writeToolError(w, http.StatusBadRequest, "invalid_tool_input")
		return
	}
	q := in.Query
	if tool == "web-fetch" {
		q = in.URL
	}
	if tool == "file-parse" {
		// What a PDF "says" is its bytes after the first line.
		_, text, _ := strings.Cut(string(in.FileData), "\n")
		q = text
	}
	pdf := q
	if in.OCRPages != nil {
		q = withoutScans(q)
	}
	if status, code, ok := mockToolFailure(q); ok {
		if code == "uncoded" {
			writeJSON(w, status, map[string]any{"message": "no router code"})
			return
		}
		writeToolError(w, status, code)
		return
	}
	if strings.Contains(q, "mock-slow") {
		<-r.Context().Done()
		return
	}
	units := 1
	results := []any{map[string]string{"title": "mock result", "url": "https://example.com/mock", "content": q}}
	if n, ok := markerInt(q, "mock-units-"); ok {
		units = n
	}
	if n, ok := markerInt(q, "mock-results-"); ok {
		results = nil
		for i := range n {
			results = append(results, map[string]string{"title": "mock result", "url": fmt.Sprintf("https://example.com/mock/%d", i), "content": "c"})
		}
	}
	var first map[string]string
	if len(results) > 0 {
		first, _ = results[0].(map[string]string)
	}
	for field, marker := range map[string]string{"title": "mock-title-", "content": "mock-content-", "url": "mock-url-"} {
		// A field of n code points, in a script of three bytes each (a url
		// of n ≤ 20 is its prefix alone).
		if n, ok := markerInt(q, marker); ok && first != nil {
			if field == "url" {
				first[field] = "https://example.com/" + strings.Repeat("界", max(0, n-len("https://example.com/")))
			} else {
				first[field] = strings.Repeat("界", n)
			}
		}
	}
	output := map[string]any{"sent_query": q, "redactions": []any{}, "results": results}
	if strings.Contains(q, "mock-bad-output") {
		output["results"] = map[string]any{}
	}
	if tool == "web-fetch" {
		output = map[string]any{"url": q, "title": "mock page", "text": fmt.Sprintf("mock page of %s, at most %d characters", q, in.MaxChars), "truncated": false}
		switch {
		case strings.Contains(q, "mock-unavailable"):
			units, output["text"], output["fetch_error"] = 0, "", "page_unavailable"
		case strings.Contains(q, "mock-bad-output"):
			output["text"] = 7
		}
	}
	if tool == "file-parse" {
		output = map[string]any{"text": q, "pages": units, "truncated": strings.Contains(q, "mock-truncated")}
		if strings.Contains(q, "mock-bad-output") {
			output["text"] = 7
		}
		if in.OCRPages != nil {
			output, units = scannedPDF(pdf, *in.OCRPages)
		}
	}
	ephPub, err := b64.DecodeString(meta.ClientEphPub)
	if err != nil || len(ephPub) != 32 {
		writeError(w, http.StatusBadRequest, "bad _e2ee.client_eph_pub")
		return
	}
	var reqH [32]byte
	if s.cfg.Sign {
		if reqH, err = proof.FrameBindingHash(env); err != nil {
			writeError(w, http.StatusBadRequest, "cannot bind the sealed request")
			return
		}
	}
	chatKey, err := newChatKey()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "generate chat key")
		return
	}
	var outputRaw, usageRaw, traceRaw json.RawMessage
	if err := marshalInto(&outputRaw, output); err != nil {
		writeError(w, http.StatusInternalServerError, "encode output")
		return
	}
	if err := marshalInto(&usageRaw, map[string]int{"units": units}); err != nil {
		writeError(w, http.StatusInternalServerError, "encode usage")
		return
	}
	trace := map[string]any{"request_id": "mock-" + chatKey}
	if units > 0 && !strings.Contains(q, "mock-no-billing") {
		fee := mockSearchFee
		if tool == "web-fetch" {
			fee = mockFetchFee
		}
		if tool == "file-parse" {
			fee = mockParseFee
		}
		trace["billing"] = map[string]string{"currency": "usd", "total_cost": strconv.Itoa(fee * units)}
	}
	if err := marshalInto(&traceRaw, trace); err != nil {
		writeError(w, http.StatusInternalServerError, "encode trace")
		return
	}
	// An enclave answering, sealed and signed, as another tool.
	answeredAs := opened["tool"]
	if strings.Contains(q, "mock-wrong-tool") {
		answeredAs = json.RawMessage(`"another-tool"`)
	}
	frame := wire.Response{"tool": answeredAs, "usage": usageRaw, "output": outputRaw}
	sealed, err := wire.SealResponseFor(wire.ProfileTool, crypto.PublicKey(ephPub), frame, nil, "x_0g_trace")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "seal tool response: "+err.Error())
		return
	}
	if s.cfg.Sign {
		respH, err := proof.FrameBindingHash(sealed)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "bind sealed response")
			return
		}
		s.sigs.put(chatKey, s.sign(proof.SignedTextE2EEFromHashes(reqH, respH)))
	}
	sealed["x_0g_trace"] = traceRaw
	w.Header().Set("ZG-Res-Key", chatKey)
	if strings.Contains(q, "mock-wide") {
		// More top-level members than a tool response may have (L5a).
		for i := range 16 << 10 {
			sealed[fmt.Sprintf("x_wide_%d", i)] = json.RawMessage(`0`)
		}
	}
	writeJSON(w, http.StatusOK, sealed)
}

// toolMarkers, in a web-search query, a link to fetch or a PDF, script the
// tool:
//
//   - mock-tool-error-<status>-<code>: the router relays the tool's error,
//     {"error": {message, type, code}}; the code "uncoded" answers a body
//     with no router code, as a 5xx after the charge may be;
//   - mock-slow: no answer until the caller gives up;
//   - mock-units-<n>: the signed answer reports n units;
//   - mock-wrong-tool: the signed answer names another tool;
//   - mock-bad-output: the output's results are not a list, or a page's or
//     PDF's text no string;
//   - mock-unavailable: the page to fetch cannot be read (fetch_error);
//   - mock-truncated: the PDF's text is not all of it;
//   - a line "MOCKSCAN <text>" in a PDF: a scanned page (ocr.go), when asked
//     for with ocr_pages: mock-units, mock-bad-output and mock-truncated do
//     nothing then;
//   - mock-results-<n>: the output has n results;
//   - mock-title-<n>, mock-content-<n>, mock-url-<n>: the first result's
//     title, content or url is n code points long, of three bytes each but
//     for the url's scheme and host;
//   - mock-wide: the answer has more top-level members than allowed;
//   - mock-no-billing: the trace carries no billing.
const mockToolError = "mock-tool-error-"

func mockToolFailure(q string) (status int, code string, ok bool) {
	i := strings.Index(q, mockToolError)
	if i < 0 {
		return 0, "", false
	}
	rest := q[i+len(mockToolError):]
	if j := strings.IndexAny(rest, ` "\`); j >= 0 {
		rest = rest[:j]
	}
	parts := strings.SplitN(rest, "-", 2)
	if len(parts) != 2 {
		return 0, "", false
	}
	n, err := strconv.Atoi(parts[0])
	if err != nil {
		return 0, "", false
	}
	return n, parts[1], true
}

func markerInt(q, marker string) (int, bool) {
	i := strings.Index(q, marker)
	if i < 0 {
		return 0, false
	}
	rest := q[i+len(marker):]
	if j := strings.IndexAny(rest, ` "\`); j >= 0 {
		rest = rest[:j]
	}
	n, err := strconv.Atoi(rest)
	return n, err == nil
}

// writeToolError answers in the router's tool error shape.
func writeToolError(w http.ResponseWriter, status int, code string) {
	typ := "invalid_request_error"
	switch {
	case status == http.StatusTooManyRequests:
		typ = "rate_limit_error"
	case status >= 500:
		typ = "api_error"
	}
	writeJSON(w, status, map[string]any{"error": map[string]string{
		"message": "mock tool error", "type": typ, "code": code}})
}

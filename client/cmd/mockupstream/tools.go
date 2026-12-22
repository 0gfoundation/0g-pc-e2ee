package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/0gfoundation/0g-pc-e2ee/protocol/crypto"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/proof"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// serviceTypeTool is the router's service type for server-side tools.
const serviceTypeTool = "tool"

// handleTools is the sealed tools path — handleDecisions' counterpart for POST
// /v1/tools/run (SPEC §7.8). It opens under the TOOL profile and answers with
// `output` sealed, and `model` and `usage.units` cleartext and bound.
//
// The answer is DERIVED from what it opened (toolAnswer). `model` is whatever the
// request names, as the enclave reports the tool it ran.
//
// It also plays the router's last step, adding `x_0g_trace` to the sealed frame
// after it is signed. A bill is in it only when there was something to charge.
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
	opened, err := wire.OpenRequestFor(wire.ProfileTool, s.encPriv, env)
	if err != nil {
		writeError(w, http.StatusBadRequest, "sealed tool request did not open: "+err.Error())
		return
	}
	var model string
	if err := json.Unmarshal(opened["model"], &model); err != nil {
		writeError(w, http.StatusBadRequest, "model must be a string")
		return
	}
	output, units, err := toolAnswer(model, opened["input"])
	if err != nil {
		writeError(w, http.StatusBadRequest, "input does not fit the tool")
		return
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
	if units > 0 {
		trace["billing"] = map[string]string{"currency": "usd", "total_cost": strconv.Itoa(20000 * units)}
	}
	if err := marshalInto(&traceRaw, trace); err != nil {
		writeError(w, http.StatusInternalServerError, "encode trace")
		return
	}

	frame := wire.Response{"model": opened["model"], "usage": usageRaw, "output": outputRaw}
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
	writeJSON(w, http.StatusOK, sealed)
}

// The file-parse limits: pages read, and bytes of text returned.
const (
	mockMaxPages     = 200
	mockMaxTextBytes = 200_000
)

// toolAnswer is what the named tool makes of input, and the units it reports:
//
//   - web-fetch: a text naming the URL, cut to max_chars; a host under .invalid
//     cannot be reached, which is an answer of zero units and not a failure.
//   - file-parse: file_data itself as text, pages separated by form feeds, one
//     unit for each page up to the last that has text returned. Every file is
//     treated as a paged one; a real text file is always one page.
//   - web-search, and any other name: one result whose content is the query, or
//     none and zero units for an empty one.
func toolAnswer(tool string, input json.RawMessage) (output map[string]any, units int, err error) {
	switch tool {
	case "web-fetch":
		var in struct {
			URL      string `json:"url"`
			MaxChars int    `json:"max_chars"`
		}
		if err := json.Unmarshal(input, &in); err != nil {
			return nil, 0, err
		}
		u, err := url.Parse(in.URL)
		if err != nil || u.Host == "" || strings.HasSuffix(u.Hostname(), ".invalid") {
			return map[string]any{"url": in.URL, "title": "", "text": "", "truncated": false, "fetch_error": "page_unavailable"}, 0, nil
		}
		text := []rune("mock page at " + in.URL)
		cut := in.MaxChars > 0 && len(text) > in.MaxChars
		if cut {
			text = text[:in.MaxChars]
		}
		return map[string]any{"url": in.URL, "title": "mock page", "text": string(text), "truncated": cut}, 1, nil
	case "file-parse":
		var in struct {
			FileData []byte `json:"file_data"`
		}
		if err := json.Unmarshal(input, &in); err != nil {
			return nil, 0, err
		}
		if len(in.FileData) == 0 {
			return map[string]any{"text": "", "pages": 0, "truncated": false}, 0, nil
		}
		all := strings.Split(string(in.FileData), "\f")
		text := strings.Join(all[:min(len(all), mockMaxPages)], "\f")
		if len(text) > mockMaxTextBytes {
			text = strings.ToValidUTF8(text[:mockMaxTextBytes], "")
		}
		// Blank pages count between pages with text, not after the last one.
		if last := strings.TrimRight(text, "\f"); last != "" {
			units = strings.Count(last, "\f") + 1
		}
		return map[string]any{"text": text, "pages": len(all), "truncated": len(text) < len(in.FileData)},
			units, nil
	}
	var in struct {
		Query string `json:"query"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return nil, 0, err
	}
	results := []map[string]string{}
	if in.Query != "" {
		results = append(results, map[string]string{
			"title": "mock result", "url": "https://example.com/mock", "content": in.Query,
		})
	}
	return map[string]any{"sent_query": in.Query, "redactions": []any{}, "results": results}, len(results), nil
}

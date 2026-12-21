package main

import (
	"encoding/json"
	"io"
	"net/http"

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
// The answer is DERIVED from what it opened: one result whose content is the
// query, or none for an empty one (zero units, which is a valid answer). `model`
// is whatever the request names, as the enclave reports the tool it ran.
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
	var input struct {
		Query string `json:"query"`
	}
	if err := json.Unmarshal(opened["input"], &input); err != nil {
		writeError(w, http.StatusBadRequest, "input must be an object with a query string")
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

	results := []map[string]string{}
	if input.Query != "" {
		results = append(results, map[string]string{
			"title": "mock result", "url": "https://example.com/mock", "content": input.Query,
		})
	}
	var outputRaw, usageRaw, traceRaw json.RawMessage
	if err := marshalInto(&outputRaw, map[string]any{
		"sent_query": input.Query, "redactions": []any{}, "results": results,
	}); err != nil {
		writeError(w, http.StatusInternalServerError, "encode output")
		return
	}
	if err := marshalInto(&usageRaw, map[string]int{"units": len(results)}); err != nil {
		writeError(w, http.StatusInternalServerError, "encode usage")
		return
	}
	trace := map[string]any{"request_id": "mock-" + chatKey}
	if len(results) > 0 {
		trace["billing"] = map[string]string{"currency": "usd", "total_cost": "20000"}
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

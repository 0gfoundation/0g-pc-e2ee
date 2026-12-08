package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/0gfoundation/0g-pc-e2ee/protocol/crypto"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// Row refusal (SPEC §7.8), the client's half.
//
// A provider whose row cannot serve a request (its parameter rules say the row
// refuses or ignores a parameter the request carries) may refuse it before the
// upstream call with a 400 whose body is a refusal sealed under the request's
// binding value. Only the client can open it — the router cannot read it, and
// cannot forge one: a frame it seals to the cleartext client_eph_pub does not
// open in mode_psk. Nor can it move a genuine refusal from one candidate to
// another: the refusal names the `_e2ee.enc` of the envelope it answers, fresh
// for every attempt. So a refusal that opens is the enclave's own word that it
// cannot serve this attempt, and the right move is the next candidate,
// which a plain 400 (terminal, retryableStatus) would never reach.
//
// When the walk ends on a refusal — every candidate refused, or the earlier
// ones failed otherwise, or the walk's budget left the rest untried — the
// caller gets 400 unsupported_parameter naming the parameter, the code the
// router gives a plain request no row can serve. The message says only what
// is known: the last provider tried refused.

// codeUnsupportedParameter is the caller-facing error code when the walk ended
// on a refusal for a parameter the row cannot serve.
const codeUnsupportedParameter = "unsupported_parameter"

// errRowRefusal marks an attempt error that is a row refusal, for the fallback
// metric's reason.
var errRowRefusal = errors.New("provider refused the request")

// acceptsRefusal reports whether a request to provider carries `_accept`, and so
// whether a 400 from it may be a refusal to open. One predicate for the seal and
// the read, so the two cannot disagree.
func (c *Client) acceptsRefusal(provider Provider) bool {
	return provider.AcceptRefusal && c.bindsResponse(provider) &&
		(c.ep.Profile == wire.ProfileChat || c.ep.Profile == wire.ProfileAnthropic)
}

// refusal returns the error for a non-200 answer that is a row refusal this
// client can open, or nil when it is not one — then the answer is handled as
// before. Only a 400 to a request that carried `_accept` is tried: anything
// else was never a refusal, and opening it would only cost time.
func (c *Client) refusal(provider Provider, ephPriv crypto.PrivateKey, sealed wire.Request, resp *http.Response, body []byte) *Error {
	if resp.StatusCode != http.StatusBadRequest || !c.acceptsRefusal(provider) {
		return nil
	}
	env, err := sealed.E2EE()
	if err != nil {
		return nil
	}
	r, err := wire.OpenRefusal(ephPriv, body, env.Enc)
	if err != nil || r.Code != wire.RefusalRowUnsupportedParameter {
		return nil
	}
	return refusalError(r, resp.Header.Clone())
}

// refusalError is what the caller sees if this refusal is the walk's last word:
// a 400 with an OpenAI-shaped `{"error":{...}}` body, carried as Body so the
// proxy relays the inner object (parseUpstreamErrorObject) the way it relays
// any provider error, Anthropic endpoints included. The content came out of a
// frame only the provider could seal, about the caller's own request, so it is
// safe to show.
func refusalError(r *wire.Refusal, header http.Header) *Error {
	// The refusal carries no text (§7.8): the message is this client's.
	msg := "The last provider tried cannot serve this request"
	if !isParamName(r.Param) {
		r.Param = "" // shown to the caller only as a parameter name (§7.8)
	}
	if r.Param != "" {
		msg = "The last provider tried does not support parameter " + r.Param
	}
	detail := map[string]any{"message": msg, "type": "invalid_request_error", "code": codeUnsupportedParameter}
	if r.Param != "" {
		detail["param"] = r.Param
	}
	body, _ := json.Marshal(map[string]any{"error": detail})
	return &Error{
		Stage:  StageUpstream,
		Status: http.StatusBadRequest,
		Err:    fmt.Errorf("%w: %s (%s)", errRowRefusal, r.Code, r.Param),
		Body:   string(body),
		Header: header,
	}
}

// isParamName reports whether s is a parameter name as the caller-facing error
// may show it: letters, digits, '.', '_' and '-'. Anything else from the
// enclave (free text, markup) is dropped rather than relayed (SPEC §7.8).
func isParamName(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

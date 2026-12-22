package wire

import (
	"encoding/json"
	"fmt"
)

// ToolName returns the tool a tool-profile request or response names: its
// cleartext `tool` (SPEC §7.8), read by its exact key — the one the AAD covers.
// It refuses a message without one, or with one that is not a non-empty JSON
// string.
//
// It is key-free and works on a sealed envelope or frame as well as on an opened
// one, because `tool` is never sealed. It does not check that the field is
// bound: OpenRequestFor and the response opener do that, and MatchToolResponse
// does it for a caller that cannot open.
func ToolName(msg map[string]json.RawMessage) (string, error) {
	return cleartextField(ProfileTool, "message", msg, fieldTool)
}

// MatchToolResponse checks that a tool-profile response names the tool its
// request did (SPEC §7.8). Run it wherever both are in hand: a router before it
// bills, a gateway after it opens.
//
// It is key-free, so either message may be sealed or opened. For one that is
// sealed (carries `_e2ee`) it also checks what the key-free side can: a request
// does not declare `tool` unbound, and a response frees nothing but
// `x_0g_trace`, so the two names compared here are both inside an AAD. It does
// not verify a signature or open anything: a router still verifies the §8
// signature, and a client still opens the frame, which runs every response check.
//
// The request's `tool` is bound, so a router cannot redirect a sealed input to
// another tool without the enclave's Open failing. This is the check that holds
// even so — against an enclave that answers as a different tool, or a caller
// comparing against the wrong request.
func MatchToolResponse(req Request, resp Response) error {
	want, err := cleartextField(ProfileTool, "request", req, fieldTool)
	if err != nil {
		return err
	}
	if _, sealed := req[e2eeKey]; sealed {
		e, err := req.E2EE()
		if err != nil {
			return err
		}
		if err := validateRequestBoundNotUnbound(ProfileTool, profiles[ProfileTool], e.UnboundFields); err != nil {
			return err
		}
	}
	got, err := cleartextField(ProfileTool, "response", resp, fieldTool)
	if err != nil {
		return err
	}
	if _, sealed := resp[e2eeKey]; sealed {
		e, err := resp.E2EE()
		if err != nil {
			return err
		}
		if err := validateResponseUnboundFieldsFor(ProfileTool, e.UnboundFields); err != nil {
			return err
		}
	}
	if got != want {
		return fmt.Errorf("tool response names %q, but the request named %q", got, want)
	}
	return nil
}

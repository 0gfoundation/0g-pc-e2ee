package core

import (
	"encoding/json"
	"net/http"
	"strings"
)

// UpstreamErrorCode returns error.code of a router or provider error body in the
// OpenAI or Anthropic shape ({"error": {"code": ...}}), or "" when there is none.
func UpstreamErrorCode(body []byte) string {
	var e struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal(body, &e)
	return e.Error.Code
}

// AccountRefusal reports whether a router reply refused the caller — its
// account, API key or address — rather than a provider: the same request sent
// again, sealed to another provider or in the clear, gets the same answer. By
// status where that alone says it (401, 402, 423), else by error code. 0g/auto's
// classification (cmd/gateway) relays these rather than going on unclassified.
// (The downgrade does not need this list: it overflows only on an answer a
// provider gave, see declined.)
func AccountRefusal(status int, body []byte) bool {
	switch status {
	case http.StatusUnauthorized, http.StatusPaymentRequired, http.StatusLocked:
		return true
	}
	code := UpstreamErrorCode(body)
	switch code {
	case "rate_limit_exceeded", // the wallet's RPM / daily cap
		"credit_limit_exceeded",      // the API key's credit limit for the period
		"auth_failure_rate_limited",  // failed credentials from the client's address
		"reset_unavailable",          // the key's credit-limit reset could not be read
		"routing_policy_unavailable", // the account's routing rules could not be read
		"usd_billing_frozen", "vault_unavailable":
		return true
	}
	// 0G Pay's balance gate (pay_no_balance, pay_account_cap, …).
	return strings.HasPrefix(code, "pay_")
}

// codeNoAvailableProvider is the router's 503 when the provider a request is
// pinned to cannot be reached right now (unhealthy, or gone since the preview):
// a provider-side condition the router answers itself, before dispatching.
const codeNoAvailableProvider = "no_available_provider"

// tracedProvider returns x_0g_trace.provider of a router error body: the
// provider the router dispatched the attempt to, present on every answer a
// provider gave (0g-router withErrorTrace) and on none the router gave itself.
func tracedProvider(body []byte) string {
	var e struct {
		Trace struct {
			Provider string `json:"provider"`
		} `json:"x_0g_trace"`
	}
	_ = json.Unmarshal(body, &e)
	return e.Trace.Provider
}

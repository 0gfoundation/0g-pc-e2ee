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
// status where that alone says it (401, 402, 423), else by error code. The one
// list both the downgrade (declined) and 0g/auto's classification
// (cmd/gateway) read, so the two cannot drift.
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

// codeFairShareExceeded is the router's 429 for a wallet over its in-flight
// limit on a self-hosted pool while that pool is full. Not an account refusal —
// another provider would serve the request — but not a provider declining it
// either: the limit asks the wallet to wait for a place on an engine whose
// marginal cost is near zero, and sending it to a paid third-party upstream
// instead, in the clear, is what the limit exists to prevent (see declined).
const codeFairShareExceeded = "fair_share_exceeded"

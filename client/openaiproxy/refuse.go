package openaiproxy

import "net/http"

// RefuseUnread writes a gateway-origin error (WriteError) for a request whose
// body the handler is not going to read, and closes the connection when that
// body may still be arriving.
//
// The close is what makes the refusal prompt. net/http, before writing a
// response to a request whose body is unread, reads up to 256 KiB of the rest
// of it so the connection can be reused (response.WriteHeader → body.Close,
// net/http's maxPostHandlerReadBytes). A client that sent its headers and is
// trickling the body therefore gets its refusal only once the body arrives, or
// at the listener's read timeout (the gateway's is 90 s): a connection and a
// goroutine held for a request already decided, and an answer that says nothing
// until then. A reply that closes the connection skips that read, so it is
// written at once, whatever the body is doing.
//
// Only a request that has a body pays for it: ContentLength is 0 for one with
// none (a GET, a poll), which keeps its connection, and -1 (chunked, length
// unknown) or positive for one that may still be sending. The cost on those is
// a new connection for the next request, which a refused caller is unlikely to
// send on this one anyway. (The gateway listens on HTTP/1.1; on HTTP/2 the
// header would instead start a graceful shutdown of the whole connection.)
//
// Every refusal made before the body is read goes through here: the in-flight
// shed (LimitInFlight), the credential gate (RequireInferenceCredential), the
// cookie origin check (AcceptCookieCredential), and the gateway's own refusals
// of routes it does not serve. Pinned by TestRefuseUnread_* and
// TestLimitInFlight_ShedDoesNotWaitForTheBody.
func RefuseUnread(w http.ResponseWriter, r *http.Request, status int, msg string) {
	closeUnread(w, r)
	WriteError(w, status, "gateway", msg)
}

// RefuseUnknownTool is RefuseUnread for a path under endpoint.ToolsPath that is
// no tool's: 404 with the code the tool server uses for a name it does not know.
// The message does not echo the path.
func RefuseUnknownTool(w http.ResponseWriter, r *http.Request) {
	closeUnread(w, r)
	writeCodedError(w, http.StatusNotFound, "gateway", "invalid_request_error", "unknown_tool", "Unknown tool.")
}

// RefuseToolsNotEnabled is RefuseUnread for a tool call on a deployment that
// does not seal tools. There is no cleartext path for one, so it is not served.
func RefuseToolsNotEnabled(w http.ResponseWriter, r *http.Request) {
	closeUnread(w, r)
	writeCodedError(w, http.StatusNotImplemented, "gateway", "gateway_error", "tools_not_enabled",
		"tools are not enabled on this gateway: a tool request is only ever sent encrypted, and nothing was sent")
}

// refuseToolsUnverified is RefuseToolsNotEnabled for a gateway that does not
// verify responses (core.Client.VerifiesResponses).
func refuseToolsUnverified(w http.ResponseWriter, r *http.Request) {
	closeUnread(w, r)
	writeCodedError(w, http.StatusNotImplemented, "gateway", "gateway_error", "tools_not_enabled",
		"tools are not enabled on this gateway: a tool response must be verified, and this gateway does not verify responses; nothing was sent")
}

func closeUnread(w http.ResponseWriter, r *http.Request) {
	if r.ContentLength != 0 {
		w.Header().Set("Connection", "close")
	}
}

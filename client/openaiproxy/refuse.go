package openaiproxy

import (
	"net/http"

	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
)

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

// closeUnread is RefuseUnread's first half, for a refusal with a body of its
// own (RefuseToolsPath).
func closeUnread(w http.ResponseWriter, r *http.Request) {
	if r.ContentLength != 0 {
		w.Header().Set("Connection", "close")
	}
}

// RefuseToolsPath answers a request in the tools namespace that is not the
// catalog (GET or HEAD of exactly endpoint.ToolsPath, forwarded): 404, without
// reading the body or echoing the path (contract v2 §4.3). A tool is not called
// directly; the message says only that, so that it holds whichever requests
// run tools. The body has WriteError's shape, an error object with a type, a
// code and a message, here invalid_request_error and not_found, and is tagged
// _0g.source "gateway".
func RefuseToolsPath(w http.ResponseWriter, r *http.Request) {
	closeUnread(w, r)
	writeErrorObject(w, http.StatusNotFound, map[string]any{
		"error": map[string]any{"type": "invalid_request_error", "code": "not_found",
			"message": "Not found: this gateway serves nothing under " + endpoint.ToolsPath + " but GET and HEAD " +
				endpoint.ToolsPath + ", the tool catalog, which it forwards to the router. A tool is not called directly."},
		"_0g": map[string]any{"source": "gateway"},
	})
}

package main

import (
	"net/http"

	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/openaiproxy"
)

// toolsGuard keeps the whole tools namespace (endpoint.ToolsPath) off the
// cleartext catch-all. A path in it is either a tool's surface, handed on under
// its canonical spelling, or refused here with 404: the request to a tool this
// build does not know carries that tool's input, which the router must not see.
//
// It decides on the decoded path (endpoint.ToolPath), so it does not depend on
// which spelling ServeMux would match (see sealedNamespaceGuard):
// `/V1/tools%2Fweb-fetch`, `/v1%2F/tools/web-fetch` and `/v1/tools/web-search/`
// are all in the namespace.
func toolsGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch tool, in := endpoint.ToolPath(r.URL.Path); {
		case !in:
			next.ServeHTTP(w, r)
		case tool != "":
			next.ServeHTTP(w, withPath(r, tool))
		default:
			openaiproxy.RefuseUnknownTool(w, r)
		}
	})
}

// refuseToolMethod answers a tool's path on any method but POST.
func refuseToolMethod(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Allow", http.MethodPost)
	openaiproxy.RefuseUnread(w, r, http.StatusMethodNotAllowed, "a tool is called with POST")
}

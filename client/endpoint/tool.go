package endpoint

import (
	"fmt"
	"path"
	"strings"

	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// ToolsPath is the router's tools namespace: GET ToolsPath is its read-only
// tool catalog, and a tool runs at ToolsPath/run, called by the gateway's tool
// loop (the tool rows below), not by the gateway's caller. ToolsRefused says
// which requests in the namespace a front end is to refuse, since one may
// carry a tool's input.
const ToolsPath = "/v1/tools"

// InToolsNamespace reports whether a request path is in the tools namespace,
// and whether it is exactly ToolsPath (the catalog's spelling). In is
// ToolsPath itself and every path under ToolsPath/, without regard to case,
// judged on the path as sent and on its cleaned form: so `/V1/tools/x`,
// `//v1/tools/x`, `/v1/./tools/run` and `/v1/tools/` are in it, and
// `/v1/tools-x`, `/v1/tools.`, `/v1/tools;x/run`, `/v1/tools ` (`%20`) and
// `/v1/toolsx` are not: those are forwarded as on main.
//
// It reads the decoded path only. A front end must also look at the path as
// spelled (ToolsRefused's rawPath), or `/v1%2Ftools` would pass for the
// catalog.
func InToolsNamespace(p string) (in, catalog bool) {
	n := len(ToolsPath)
	prefixed := func(s string) bool {
		return len(s) >= n && strings.EqualFold(s[:n], ToolsPath) && (len(s) == n || s[n] == '/')
	}
	if !prefixed(p) && !prefixed(path.Clean("/"+p)) {
		return false, false
	}
	return true, p == ToolsPath
}

// ToolsRefused reports whether a front end refuses a request in the tools
// namespace: every one but GET or HEAD of exactly ToolsPath, spelled so
// (rawPath, the request's URL.RawPath, is the path as sent when it differs
// from p's default escaping, so `/v1%2Ftools` is refused). False for a path
// not in the namespace.
func ToolsRefused(method, p, rawPath string) bool {
	in, catalog := InToolsNamespace(p)
	if !in {
		return false
	}
	spelled := p
	if rawPath != "" {
		spelled = rawPath
	}
	return !(catalog && spelled == ToolsPath && (method == "GET" || method == "HEAD"))
}

// The server-side tools, as the gateway's tool loop calls them: sealed under
// the tool profile and POSTed to ToolsPath/run (SPEC §7.8). They are not
// surfaces: no row of All, no path of their own on this gateway.
//
// Each reads at most so much of a 200 (MaxResponseBytes, design v3 D9): the
// worst a conforming answer comes to, sealed, is about 155 KiB for a search,
// 0.8 MB for a page and 1.6 MB for a parsed file, so each cap leaves room and
// an answer past it is refused as unusable rather than held in memory.
var (
	WebSearch = toolEndpoint("web-search", 1<<20)
	WebFetch  = toolEndpoint("web-fetch", 2<<20)
	FileParse = toolEndpoint("file-parse", 8<<20)
)

// Tools are the tool rows, one per tool.
var Tools = []Endpoint{WebSearch, WebFetch, FileParse}

// toolEndpoint is the row of one server-side tool. The tools share a service
// type, a profile and an upstream path; the sealed request's cleartext `tool`
// names which one runs, so neither ServiceType nor UpstreamPath identifies a
// row, and Tool does. It panics on a row without a name or a read cap
// (maxResponse ≤ 0): a cap of 0 would refuse every answer, and a tool row is
// never meant to read its 200 whole.
func toolEndpoint(name string, maxResponse int64) Endpoint {
	if name == "" || maxResponse <= 0 {
		panic(fmt.Sprintf("endpoint: tool row %q needs a name and a MaxResponseBytes above 0, got %d", name, maxResponse))
	}
	return Endpoint{
		ServiceType:      "tool",
		Profile:          wire.ProfileTool,
		UpstreamPath:     ToolsPath + "/run",
		Streams:          false,
		Tool:             name,
		MaxResponseBytes: maxResponse,
	}
}

package endpoint

import (
	"bytes"
	"encoding/json"
	"path"
	"strings"

	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// ToolsPath is the namespace the tool surfaces are served under. The gateway
// owns all of it: a path here that is no row's Path is refused, never forwarded,
// because its body is a tool's input.
const ToolsPath = "/v1/tools"

// ToolPath places a request path relative to ToolsPath: in reports whether it is
// in that namespace, and tool is the Path of the row it names, "" when it names
// none. It decides on the cleaned path, compared without case, so one rule covers
// `/V1/tools/x`, `//v1/tools/x` and `/v1/tools/web-search/` alike.
func ToolPath(p string) (tool string, in bool) {
	p = path.Clean("/" + p)
	n := len(ToolsPath)
	if len(p) < n || !strings.EqualFold(p[:n], ToolsPath) || (len(p) > n && p[n] != '/') {
		return "", false
	}
	for _, ep := range All {
		if ep.Tool != "" && strings.EqualFold(p, ep.Path) {
			return ep.Path, true
		}
	}
	return "", true
}

// The server-side tools, each POST ToolsPath/<name>. Their arguments and results
// are the tool server's to define; nothing here depends on them.
var (
	WebSearch = toolEndpoint("web-search", smallToolBytes)
	WebFetch  = toolEndpoint("web-fetch", smallToolBytes)
	FileParse = toolEndpoint("file-parse", 0) // up to the proxy's cap: a 7 MB file in base64
)

// smallToolBytes caps the body of a tool whose arguments are text: the tool
// server takes at most 16 KiB (web-search) and 32 KiB (web-fetch) of input, so
// a larger body can only be refused there, after it has held a large-request
// slot on every hop. The rest is room for whitespace and `provider`.
const smallToolBytes = 64 << 10

// toolEndpoint is the row of one server-side tool (SPEC §7.8). Tools share a
// service type, a profile and an upstream path; the tool is named by the sealed
// request's `model`, so neither ServiceType nor UpstreamPath identifies a row.
func toolEndpoint(name string, maxRequestBytes int64) Endpoint {
	return Endpoint{
		ServiceType:  "tool",
		Profile:      wire.ProfileTool,
		Path:         ToolsPath + "/" + name,
		UpstreamPath: ToolsPath + "/run",
		Streams:      false,
		Tool:         name,
		PreSeal:      toolPreSeal(name),
		PostOpen:     toolPostOpen(name),

		MaxRequestBytes: maxRequestBytes,
	}
}

// The request and response fields the two conversions name.
const (
	fieldModel    = "model"
	fieldInput    = "input"
	fieldOutput   = "output"
	fieldProvider = "provider"
	fieldUsage    = "usage"
	fieldTrace    = "x_0g_trace"
	fieldE2EE     = "_e2ee"
)

// toolError is a conversion failure. Its text is fixed and reaches the caller,
// so it never quotes the request or the response.
type toolError string

func (e toolError) Error() string { return string(e) }

const (
	errToolBody     = toolError("request body is not a JSON object")
	errToolReserved = toolError(`"model" and "input" are set by the gateway: send the tool's arguments as top-level fields`)

	// ErrWrongTool: the response comes from another tool than the one requested.
	ErrWrongTool     = toolError("the tool response does not come from the requested tool")
	errToolOutput    = toolError("the tool response has no output object")
	errToolCollision = toolError("the tool output uses a reserved field name")
)

// toolPreSeal turns the caller's arguments into the tool profile's request:
//
//	{"query": "…"}  →  {"model": "web-search", "input": {"query": "…"}}
//
// Everything the caller sent goes into `input`, which is sealed, known or not: a
// misspelled argument left outside would reach the router in the clear. The two
// exceptions are not arguments. `provider` is the router's routing preferences
// and stays where the router reads it, as on every surface. `stream` can only be
// false here (Register refuses true) and says nothing to a tool, so it is dropped.
func toolPreSeal(name string) func(wire.Request) (wire.Request, error) {
	return func(req wire.Request) (wire.Request, error) {
		if req == nil { // a JSON null
			return nil, errToolBody
		}
		input := make(map[string]json.RawMessage, len(req))
		out := make(wire.Request, 3)
		for k, v := range req {
			switch k {
			case fieldModel, fieldInput:
				return nil, errToolReserved
			case fieldProvider:
				out[k] = v
			case fieldStream:
			default:
				input[k] = v
			}
		}
		raw, err := json.Marshal(input)
		if err != nil {
			return nil, errToolBody
		}
		out[fieldInput] = raw
		out[fieldModel] = json.RawMessage(`"` + name + `"`)
		return out, nil
	}
}

// toolPostOpen turns an opened, verified tool response into the caller's:
//
//	{"model": "web-search", "output": {…}, "usage": {…}, "x_0g_trace": {…}}
//	→  {…output's fields, "usage": {…}, "x_0g_trace": {…}}
//
// The comparison of `model` is the caller's half of SPEC §7.8: the request's
// `model` is not authenticated, so a router can have another tool run on the
// sealed input, and only the response's says which one did.
//
// An output field that would land on a name with a meaning of its own is an
// error, whether or not the response carries that name this time: merging it
// would let a tool's result pass for the bill or the trace.
func toolPostOpen(name string) func(wire.Response) (wire.Response, error) {
	return func(resp wire.Response) (wire.Response, error) {
		var model string
		if json.Unmarshal(resp[fieldModel], &model) != nil || model != name {
			return nil, ErrWrongTool
		}
		var output map[string]json.RawMessage
		if raw := bytes.TrimSpace(resp[fieldOutput]); json.Unmarshal(raw, &output) != nil || output == nil {
			return nil, errToolOutput
		}
		for _, k := range []string{fieldModel, fieldInput, fieldOutput, fieldUsage, fieldTrace, fieldE2EE} {
			if _, taken := output[k]; taken {
				return nil, errToolCollision
			}
		}
		out := make(wire.Response, len(output)+2)
		for k, v := range output {
			out[k] = v
		}
		for _, k := range []string{fieldUsage, fieldTrace} {
			if v, ok := resp[k]; ok {
				out[k] = v
			}
		}
		return out, nil
	}
}

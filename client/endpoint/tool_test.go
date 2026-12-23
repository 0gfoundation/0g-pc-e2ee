package endpoint

import (
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// A tool row is not a surface: no row of All names a tool, and no tool row
// is in All, so nothing that iterates the surfaces (the gateway's mux, the
// warmer's counted types, the route labels) meets one.
func TestToolRowsAreNotSurfaces(t *testing.T) {
	for _, ep := range All {
		if ep.Tool != "" {
			t.Errorf("surface %s names tool %q", ep.Path, ep.Tool)
		}
		if ep.ServiceType == Tools[0].ServiceType {
			t.Errorf("surface %s has the tools' service type %q", ep.Path, ep.ServiceType)
		}
	}
	seen := map[string]bool{}
	for _, ep := range Tools {
		if ep.Tool == "" || seen[ep.Tool] {
			t.Errorf("tool row %+v: empty or repeated name", ep)
		}
		seen[ep.Tool] = true
		if ep.Path != "" || ep.Streams || ep.Profile != wire.ProfileTool || ep.UpstreamPath != ToolsPath+"/run" {
			t.Errorf("tool row %s = %+v", ep.Tool, ep)
		}
	}
	for _, name := range []string{"web-search", "web-fetch", "file-parse"} {
		if !seen[name] {
			t.Errorf("no tool row %q", name)
		}
	}
	for _, ep := range All {
		if ep.MaxResponseBytes != 0 {
			t.Errorf("surface %s caps its 200 at %d bytes", ep.Path, ep.MaxResponseBytes)
		}
	}
	for ep, want := range map[*Endpoint]int64{&WebSearch: 1 << 20, &WebFetch: 2 << 20, &FileParse: 8 << 20} {
		if ep.MaxResponseBytes != want {
			t.Errorf("%s reads %d bytes of a 200, want %d (D9)", ep.Tool, ep.MaxResponseBytes, want)
		}
	}
}

// A tool row is not built without a name or a read cap: a cap of 0 would
// refuse every answer, and a tool row never reads its 200 whole.
func TestToolEndpointNeedsACap(t *testing.T) {
	for _, tc := range []struct {
		name string
		max  int64
	}{{"web-search", 0}, {"web-search", -1}, {"", 1 << 20}} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("toolEndpoint(%q, %d) built a row", tc.name, tc.max)
				}
			}()
			_ = toolEndpoint(tc.name, tc.max)
		}()
	}
	if ep := toolEndpoint("x", 1); ep.Tool != "x" || ep.MaxResponseBytes != 1 {
		t.Errorf("toolEndpoint(x, 1) = %+v", ep)
	}
}

func TestInToolsNamespace(t *testing.T) {
	for _, tc := range []struct {
		path        string
		in, catalog bool
	}{
		{"/v1/tools", true, true},
		{"/v1/tools/", true, false},
		{"/V1/tools", true, false},
		{"/v1/Tools/run", true, false},
		{"//v1/tools/x", true, false},
		{"/v1/./tools/run", true, false},
		{"/v1/tools/run", true, false},
		{"/v1/tools/web-search/x", true, false},
		{"/v1/tools/.", true, false},
		{"/v1/tools/..", true, false},
		{"/v1/tools.", false, false},
		{"/v1/tools;x/run", false, false},
		{"/v1/tools ", false, false},
		{"/V1/TOOLS%20", false, false},
		{"/v1/tools-x", false, false},
		{"/v1/tools-x/run", false, false},
		{"/v1/toolset", false, false},
		{"/v1/toolsx", false, false},
		{"/v1/tools2", false, false},
		{"/v1/tools_v2", false, false},
		{"/V1/TOOLSX/run", false, false},
		{"/x/../v1/tools", true, false},
		{"/v1/tool", false, false},
		{"/v1/models", false, false},
		{"/", false, false},
		{"", false, false},
	} {
		in, catalog := InToolsNamespace(tc.path)
		if in != tc.in || catalog != tc.catalog {
			t.Errorf("%q: in %v catalog %v, want %v %v", tc.path, in, catalog, tc.in, tc.catalog)
		}
	}
}

// ToolsRefused: every request in the namespace but GET or HEAD of exactly
// /v1/tools, spelled so; nothing outside it.
func TestToolsRefused(t *testing.T) {
	for _, tc := range []struct {
		method, path, raw string
		refused           bool
	}{
		{"GET", "/v1/tools", "", false},
		{"HEAD", "/v1/tools", "", false},
		{"POST", "/v1/tools", "", true},
		{"DELETE", "/v1/tools", "", true},
		{"OPTIONS", "/v1/tools", "", true},
		{"get", "/v1/tools", "", true},
		{"GET", "/v1/tools", "/v1%2Ftools", true},
		{"GET", "/v1/tools", "/v1/tool%73", true},
		{"GET", "/v1/tools/", "", true},
		{"GET", "/V1/tools", "", true},
		{"GET", "/v1/tools ", "/v1/tools%20", false},
		{"GET", "/v1/tools.", "", false},
		{"POST", "/v1/tools;x/run", "", false},
		{"GET", "/v1/tools/.", "", true},
		{"POST", "/v1/tools/run", "", true},
		{"GET", "/v1/models", "", false},
		{"POST", "/v1/chat/completions", "", false},
		{"GET", "/v1/tool", "", false},
		{"GET", "/v1/toolsx", "", false},
		{"POST", "/v1/tools2", "", false},
		{"GET", "/v1/tools_x", "", false},
		{"POST", "/v1/tools-x", "", false},
		{"POST", "//v1/tools/run", "", true},
	} {
		if got := ToolsRefused(tc.method, tc.path, tc.raw); got != tc.refused {
			t.Errorf("%s %q (raw %q): refused %v, want %v", tc.method, tc.path, tc.raw, got, tc.refused)
		}
	}
}

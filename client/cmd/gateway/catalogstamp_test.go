package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func TestCatalogPolicy(t *testing.T) {
	cases := []struct {
		name, seal string
		want       map[string]string
	}{
		{"off", "", map[string]string{"GLM-5.3": "none", "0g/auto": "none"}},
		{"all", "*", map[string]string{"glm-5.3": "", "0g/auto": ""}},
		{"list", " other, Glm-5.3 ,", map[string]string{
			"GLM-5.3": "required", "glm-5.3-flash": "none", "0g/auto": "", "0g/auto-eco": "", "0g/automobile": "none",
		}},
		{"surface", "glm-5.3,embedding:*", map[string]string{"glm-5.3": "required", "qwen3-embedding-8b": ""}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := mustSealModels(t, c.seal)
			for id, want := range c.want {
				if got := s.catalogPolicy(id); got != want {
					t.Errorf("catalogPolicy(%q) = %q, want %q", id, got, want)
				}
			}
		})
	}
}

// modelsRouter serves body on /v1/models (gzipped when asked) and records
// nothing else; other paths echo a fixed body.
func modelsRouter(t *testing.T, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != catalogModelsPath {
			_, _ = io.WriteString(w, `{"other":true,"data":[{"id":"glm-5.3","e2ee":"x"}]}`)
			return
		}
		w.Header().Set("ETag", `"router"`)
		if acceptsGzip(r.Header.Get("Accept-Encoding")) {
			w.Header().Set("Content-Encoding", "gzip")
			zw := gzip.NewWriter(w)
			_, _ = io.WriteString(zw, body)
			_ = zw.Close()
			return
		}
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

type modelList struct {
	Object string                       `json:"object"`
	Fees   json.RawMessage              `json:"fees_usd"`
	Data   []map[string]json.RawMessage `json:"data"`
}

func fetchModels(t *testing.T, url string, gzipOK bool) (modelList, http.Header) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	tr := &http.Transport{DisableCompression: true}
	if gzipOK {
		req.Header.Set("Accept-Encoding", "gzip")
	}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var rd io.Reader = resp.Body
	if resp.Header.Get("Content-Encoding") == "gzip" {
		zr, err := gzip.NewReader(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		rd = zr
	}
	raw, _ := io.ReadAll(rd)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", resp.StatusCode, raw)
	}
	var out modelList
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode %s: %v", raw, err)
	}
	return out, resp.Header
}

const routerModels = `{"object":"list","fees_usd":{"wei":123456789012345678901234567890},` +
	`"data":[{"id":"GLM-5.3","e2ee":"none","description":"a & b"},` +
	`{"id":"qwen3.6-35b-a3b","e2ee":"required"},{"id":"0g/auto"},{"id":"vela-2.0-9b"}]}`

// The gateway's list replaces whatever the router said, through the cache, for
// both the gzip and the identity reader.
func TestModelsCatalogCarriesTheGatewaysSealList(t *testing.T) {
	gw := catalogGateway(t, modelsRouter(t, routerModels),
		entryPolicy{sealModels: mustSealModels(t, "glm-5.3,vela-2.0-9b")})
	want := map[string]string{"GLM-5.3": "required", "qwen3.6-35b-a3b": "none", "0g/auto": "", "vela-2.0-9b": "required"}
	for _, gz := range []bool{true, false} {
		for i := 0; i < 2; i++ { // second read is a cache hit
			list, hdr := fetchModels(t, gw.URL+catalogModelsPath, gz)
			if hdr.Get("ETag") != "" {
				t.Errorf("gzip=%v: router ETag kept on a rewritten body", gz)
			}
			if list.Object != "list" || string(list.Fees) != `{"wei":123456789012345678901234567890}` {
				t.Errorf("gzip=%v: other fields changed: %q %s", gz, list.Object, list.Fees)
			}
			for _, e := range list.Data {
				var id, got string
				_ = json.Unmarshal(e["id"], &id)
				if raw, ok := e[catalogE2EEField]; ok {
					_ = json.Unmarshal(raw, &got)
				}
				if got != want[id] {
					t.Errorf("gzip=%v %s: e2ee = %q, want %q", gz, id, got, want[id])
				}
				if id == "GLM-5.3" && string(e["description"]) != `"a & b"` {
					t.Errorf("description re-escaped: %s", e["description"])
				}
			}
		}
	}
}

// Only GET /v1/models is touched.
func TestCatalogStampLeavesOtherPathsAlone(t *testing.T) {
	gw := catalogGateway(t, modelsRouter(t, routerModels), entryPolicy{sealModels: mustSealModels(t, "glm-5.3")})
	_, body, _ := getBody(t, gw.URL+"/v1/providers")
	if body != `{"other":true,"data":[{"id":"glm-5.3","e2ee":"x"}]}` {
		t.Fatalf("providers body changed: %s", body)
	}
}

// Shapes that carry no list are re-encoded as they are; shapes that are not
// JSON, or whose data is not a list, are errors; `*` removes a router claim.
func TestStampModelJSONShapes(t *testing.T) {
	s := mustSealModels(t, "*")
	for body, want := range map[string]string{
		`{"hit":1}`:                               `{"hit":1}`,
		`{ "data" : null }`:                       `{"data":null}`,
		`{"data":[{"id":"a"}]}`:                   `{"data":[{"id":"a"}]}`,
		`{"data":[{"id":"a","e2ee":"required"}]}`: `{"data":[{"id":"a"}]}`,
		`[{"id":"a","e2ee":"none"},"x"]`:          `[{"id":"a"},"x"]`,
	} {
		out, err := s.stampModelJSON([]byte(body))
		if err != nil || string(out) != want {
			t.Errorf("%s: got %s, %v; want %s", body, out, err, want)
		}
	}
	for _, body := range []string{`not json`, `null`, `"x"`, `{"data":{}}`, `{"data":[]} x`} {
		if out, err := s.stampModelJSON([]byte(body)); err == nil {
			t.Errorf("%s: accepted as %s", body, out)
		}
	}
}

// A non-200 is relayed as is.
func TestStampModelListIgnoresErrors(t *testing.T) {
	resp := &http.Response{StatusCode: http.StatusBadGateway, Header: http.Header{},
		Body: io.NopCloser(bytes.NewReader([]byte(`{"data":[{"id":"a"}]}`)))}
	if err := mustSealModels(t, "a").stampModelList(resp); err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	if string(b) != `{"data":[{"id":"a"}]}` {
		t.Errorf("body changed: %s", b)
	}
}

// stubModels serves /v1/models with handle and records the request it got.
func stubModels(t *testing.T, handle func(w http.ResponseWriter, r *http.Request)) (*httptest.Server, *http.Header) {
	t.Helper()
	var seen http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Clone()
		handle(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv, &seen
}

// noRedirects is a client that reports a redirect instead of following it.
var noRedirects = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}}

// A 2xx or 3xx the gateway cannot stamp is refused, never relayed: relaying it
// would pass on whatever `e2ee` the router wrote.
func TestModelsCatalogRefusesWhatItCannotStamp(t *testing.T) {
	claim := `{"data":[{"id":"qwen3.6-35b-a3b","e2ee":"required"}]}`
	gzipped := func(s string) []byte {
		var b bytes.Buffer
		zw := gzip.NewWriter(&b)
		_, _ = io.WriteString(zw, s)
		_ = zw.Close()
		return b.Bytes()
	}
	cases := map[string]func(w http.ResponseWriter, r *http.Request){
		"brotli": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Encoding", "br")
			_, _ = io.WriteString(w, claim)
		},
		"deflate": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Encoding", "deflate")
			_, _ = io.WriteString(w, claim)
		},
		"oversize": func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, claim[:len(claim)-1]+string(bytes.Repeat([]byte(" "), catalogCacheMaxBody))+"}")
		},
		"corrupt gzip": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			b := gzipped(claim)
			_, _ = w.Write(b[:len(b)-6])
		},
		"not json": func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, claim+",")
		},
		"data not a list": func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, `{"data":{"0":{"id":"qwen3.6-35b-a3b","e2ee":"required"}}}`)
		},
		"203": func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNonAuthoritativeInfo)
			_, _ = io.WriteString(w, claim+",")
		},
		"redirect": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://elsewhere.example/v1/models", http.StatusFound)
		},
	}
	for name, handle := range cases {
		t.Run(name, func(t *testing.T) {
			router, _ := stubModels(t, handle)
			gw := catalogGateway(t, router, entryPolicy{sealModels: mustSealModels(t, "glm-5.3")})
			resp, err := noRedirects.Get(gw.URL + catalogModelsPath)
			if err != nil {
				return // a cut connection relays nothing either
			}
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != http.StatusBadGateway {
				t.Errorf("status = %d, want 502", resp.StatusCode)
			}
			if bytes.Contains(body, []byte("required")) {
				t.Errorf("router's claim relayed: %.200s", body)
			}
		})
	}
}

// web-ui's router client also accepts a bare array; so must the stamp.
func TestModelsCatalogStampsABareArray(t *testing.T) {
	router, _ := stubModels(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `[{"id":"qwen3.6-35b-a3b","e2ee":"required"},{"id":"glm-5.3"}]`)
	})
	gw := catalogGateway(t, router, entryPolicy{sealModels: mustSealModels(t, "glm-5.3")})
	_, body, _ := getBody(t, gw.URL+catalogModelsPath)
	var list []struct {
		ID   string `json:"id"`
		E2EE string `json:"e2ee"`
	}
	if err := json.Unmarshal([]byte(body), &list); err != nil {
		t.Fatalf("decode %s: %v", body, err)
	}
	got := map[string]string{}
	for _, m := range list {
		got[m.ID] = m.E2EE
	}
	if got["qwen3.6-35b-a3b"] != "none" || got["glm-5.3"] != "required" {
		t.Errorf("e2ee = %v, want qwen none, glm required (body %s)", got, body)
	}
}

// Whatever a parser does with a repeated key or a case variant (first wins,
// last wins, Go's case-insensitive struct match, a strict refusal), the stamped
// body offers it exactly one reading: the gateway's.
func TestModelsCatalogLeavesOneReading(t *testing.T) {
	bodies := map[string]string{
		"duplicate kept as is": `{"data":[{"id":"qwen3.6-35b-a3b","e2ee":"required","e2ee":"none"}]}`,
		"case variants": `{"data":[{"id":"glm-5.3","ID":"qwen3.6-35b-a3b","E2EE":"none"},` +
			`{"id":"vela-2.0-9b","e2ee":"none","E2ee":"required"}],` +
			`"Data":[{"id":"qwen3.6-35b-a3b","e2ee":"required"}],"data":[{"id":"glm-5.3"}]}`,
	}
	for name, routerBody := range bodies {
		t.Run(name, func(t *testing.T) {
			router, _ := stubModels(t, func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.WriteString(w, routerBody)
			})
			gw := catalogGateway(t, router, entryPolicy{sealModels: mustSealModels(t, "glm-5.3")})
			_, body, _ := getBody(t, gw.URL+catalogModelsPath)
			for _, k := range []string{`"ID"`, `"E2EE"`, `"E2ee"`, `"Data"`} {
				if strings.Contains(body, k) {
					t.Errorf("key %s survived: %s", k, body)
				}
			}
			var top map[string]json.RawMessage
			_ = json.Unmarshal([]byte(body), &top)
			var data []map[string]json.RawMessage
			_ = json.Unmarshal(top["data"], &data)
			for _, e := range data {
				var id, got string
				_ = json.Unmarshal(e["id"], &id)
				_ = json.Unmarshal(e[catalogE2EEField], &got)
				if want := mustSealModels(t, "glm-5.3").catalogPolicy(id); got != want {
					t.Errorf("%s: e2ee = %q, want %q", id, got, want)
				}
			}
			if n := strings.Count(body, `"e2ee"`); n != len(data) {
				t.Errorf("%d e2ee keys for %d entries: %s", n, len(data), body)
			}
		})
	}
}

// The gateway asks for the whole list, unconditionally, and says nothing that
// would let a client or cache keep a stamped list past this gateway's word:
// no validator of the router's bytes, no lifetime the router chose.
func TestModelsCatalogRequestIsWholeAndUnconditional(t *testing.T) {
	full := `{"data":[{"id":"qwen3.6-35b-a3b","e2ee":"required"},{"id":"glm-5.3"}]}`
	router, seen := stubModels(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"r1"`)
		w.Header().Set("Last-Modified", "Mon, 01 Jan 2024 00:00:00 GMT")
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		w.Header().Set("Expires", "Fri, 01 Jan 2100 00:00:00 GMT")
		if r.Header.Get("If-None-Match") != "" {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		if r.Header.Get("Range") != "" {
			w.Header().Set("Content-Range", "bytes 0-55/"+strconv.Itoa(len(full)))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = io.WriteString(w, full[:56])
			return
		}
		_, _ = io.WriteString(w, full)
	})
	gw := catalogGateway(t, router, entryPolicy{sealModels: mustSealModels(t, "glm-5.3")})
	req, _ := http.NewRequest(http.MethodGet, gw.URL+catalogModelsPath, nil)
	req.Header.Set("Range", "bytes=0-55")
	req.Header.Set("If-None-Match", `"r1"`)
	req.Header.Set("If-Modified-Since", "Mon, 01 Jan 2024 00:00:00 GMT")
	resp, err := noRedirects.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || bytes.Contains(body, []byte(`"required"},{"id":"glm`)) {
		t.Fatalf("status %d body %s, want the whole stamped list", resp.StatusCode, body)
	}
	for _, h := range []string{"Range", "If-None-Match", "If-Modified-Since"} {
		if (*seen).Get(h) != "" {
			t.Errorf("router was sent %s", h)
		}
	}
	for _, h := range []string{"ETag", "Last-Modified", "Expires", "Content-Range"} {
		if v := resp.Header.Get(h); v != "" {
			t.Errorf("%s = %q relayed", h, v)
		}
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-cache" {
		t.Errorf("Cache-Control = %q, want no-cache", cc)
	}
}

// The trailing-slash spelling of the list is stamped too.
func TestModelsCatalogTrailingSlashIsStamped(t *testing.T) {
	router, _ := stubModels(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"data":[{"id":"qwen3.6-35b-a3b","e2ee":"required"}]}`)
	})
	gw := catalogGateway(t, router, entryPolicy{sealModels: mustSealModels(t, "glm-5.3")})
	resp, err := noRedirects.Get(gw.URL + catalogModelsPath + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if bytes.Contains(body, []byte("required")) {
		t.Errorf("router claim relayed on the trailing-slash path: %s", body)
	}
}

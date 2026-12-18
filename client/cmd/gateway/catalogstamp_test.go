package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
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
			"GLM-5.3": "required", "glm-5.3-flash": "none", "0g/auto": "", "0g/auto-eco": "none",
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

// A body with nothing to change, or not a model list, passes byte for byte.
func TestStampModelJSONUnchanged(t *testing.T) {
	s := mustSealModels(t, "*")
	for _, body := range []string{`{"hit":1}`, `not json`, `{"data":[{"id":"a"}]}`, `[{"id":"a","e2ee":"none"}]`} {
		out, changed := s.stampModelJSON([]byte(body))
		if changed || !bytes.Equal(out, []byte(body)) {
			t.Errorf("%s: changed=%v out=%s", body, changed, out)
		}
	}
	// `*` removes a claim the router made.
	out, changed := s.stampModelJSON([]byte(`{"data":[{"id":"a","e2ee":"required"}]}`))
	if !changed || string(out) != `{"data":[{"id":"a"}]}` {
		t.Errorf("router claim kept under *: %s", out)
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

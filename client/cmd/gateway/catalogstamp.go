package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httputil"
	"strconv"
	"strings"
)

// The `e2ee` field on GET /v1/models, written by the gateway that seals.
//
// # Why here and not in the router
//
// The field tells a client, before it sends anything, whether this gateway
// seals a model: "required" or "none". The router used to publish it from a
// hand-copied mirror of -seal-models (its gateway_seal_models config), which
// drifted the day a model was added here and not there. It is also the wrong
// party to say it: this gateway does not trust the router, and a claim about
// encryption made by the router is exactly the kind it would not accept.
//
// Every public read of the catalog already crosses this gateway (the
// catch-all passthrough), so the gateway writes the field from the same
// sealModels value its dispatcher acts on. The claim and the behaviour cannot
// disagree, and each side of a blue/green pair answers with its own list. A
// caller that reaches the router directly, without this gateway, gets
// whatever the router says — and is not sealed by anybody.
//
// # What it says
//
// It is a model-ID answer, like the dispatcher's: matched case-insensitively
// against the listed ID, before any alias resolution, in both the canonical
// and the ?legacy=true view. It says nothing about surfaces this gateway does
// not seal (a sealed model named on /v1/responses still goes in the clear), and
// it is not a receipt: X-0G-Encrypted-Transit-Status on the response is.
//
//   - empty -seal-models (nothing sealed): "none" on every entry.
//   - a model list: "required" for a listed ID, "none" for the rest — except
//     that with a `<service type>:*` entry an unlisted ID may still be sealed
//     by its surface, and the catalog's `type` is not a service type (see
//     endpoint.Endpoint.ServiceType), so an unlisted ID gets no field.
//   - `*` (everything sealed): no field. Whether a request is sealed then
//     depends on the surface it is sent to, which a model ID does not name.
//   - the auto model (isAutoModel): no field, because the dispatcher chooses a
//     concrete model before it consults the list.
//
// Whatever the router put in the field is replaced or removed, never kept.
//
// # When the body cannot be read
//
// A response that is not a 200, is encoded in anything but gzip or identity,
// is over catalogCacheMaxBody, or is not a `{"data":[…]}` object is passed on
// as it arrived. That leaves the router's own field, if it sends one, which is
// the state before this existed; once the router stops publishing it, the
// fallback is no field, which clients read as "not encrypted".

// catalogModelsPath is the one catalog read whose entries carry `e2ee`.
const catalogModelsPath = "/v1/models"

// catalogE2EEField is the per-entry field name, the router's spelling.
const catalogE2EEField = "e2ee"

// Values of catalogE2EEField.
const (
	catalogE2EERequired = "required"
	catalogE2EENone     = "none"
)

// catalogPolicy is the value of the `e2ee` field for a listed model ID, or ""
// for no field.
func (s sealModels) catalogPolicy(id string) string {
	if s.off {
		return catalogE2EENone
	}
	if s.all() || isAutoModel(id) {
		return ""
	}
	if s.seals(id) {
		return catalogE2EERequired
	}
	if len(s.surfaces) > 0 {
		return ""
	}
	return catalogE2EENone
}

// stampCatalog returns a handler that serves GET /v1/models through a copy of
// proxy whose responses carry this gateway's `e2ee` field, and everything else
// through proxy untouched.
//
// It is a copy of the proxy, not a second one: the struct shares proxy's
// Transport, so the router keeps one connection pool. Mount it UNDER the
// catalog cache, so a cached body is stamped once per fill rather than once per
// reader.
func (s sealModels) stampCatalog(proxy *httputil.ReverseProxy) http.Handler {
	stamping := *proxy
	base := proxy.ModifyResponse
	stamping.ModifyResponse = func(resp *http.Response) error {
		if base != nil {
			if err := base(resp); err != nil {
				return err
			}
		}
		return s.stampModelList(resp)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == catalogModelsPath {
			stamping.ServeHTTP(w, r)
			return
		}
		proxy.ServeHTTP(w, r)
	})
}

// stampModelList rewrites resp's body in place. It returns an error only when
// the upstream body could not be read, which is a broken response either way.
func (s sealModels) stampModelList(resp *http.Response) error {
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	enc := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
	if enc != "" && enc != "identity" && enc != "gzip" {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, catalogCacheMaxBody+1))
	if err != nil {
		return err
	}
	if len(raw) > catalogCacheMaxBody {
		// Too large to hold: hand on what was read and the rest as it comes.
		resp.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(raw), resp.Body), resp.Body}
		return nil
	}
	_ = resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(raw))

	plain := raw
	if enc == "gzip" {
		zr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil
		}
		plain, err = io.ReadAll(io.LimitReader(zr, catalogCacheMaxBody+1))
		if err != nil || len(plain) > catalogCacheMaxBody {
			return nil
		}
	}
	out, changed := s.stampModelJSON(plain)
	if !changed {
		return nil
	}
	if enc == "gzip" {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		if _, err := zw.Write(out); err != nil {
			return nil
		}
		if err := zw.Close(); err != nil {
			return nil
		}
		out = buf.Bytes()
	}
	resp.Body = io.NopCloser(bytes.NewReader(out))
	resp.ContentLength = int64(len(out))
	resp.Header.Set("Content-Length", strconv.Itoa(len(out)))
	// The router's validator names its own bytes, not these.
	resp.Header.Del("ETag")
	return nil
}

// stampModelJSON returns body with every entry's `e2ee` set from the seal
// list, and whether anything changed. An unchanged body is returned as is, so
// a listing that already agrees is passed on byte for byte.
//
// Entries are re-encoded from json.RawMessage, so every other value keeps its
// exact bytes (no float64 round trip for a large number); only key order and
// whitespace can change.
func (s sealModels) stampModelJSON(body []byte) ([]byte, bool) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(body, &top); err != nil {
		return body, false
	}
	var data []json.RawMessage
	if err := json.Unmarshal(top["data"], &data); err != nil || data == nil {
		return body, false
	}
	changed := false
	for i, raw := range data {
		var entry map[string]json.RawMessage
		if err := json.Unmarshal(raw, &entry); err != nil || entry == nil {
			continue
		}
		var id string
		want := ""
		if err := json.Unmarshal(entry["id"], &id); err == nil {
			want = s.catalogPolicy(id)
		}
		var have string
		cur, present := entry[catalogE2EEField]
		if present {
			if json.Unmarshal(cur, &have) != nil {
				have = "\x00" // not a string: never equal to a value we write
			}
		}
		if (want == "" && !present) || (want != "" && present && have == want) {
			continue
		}
		if want == "" {
			delete(entry, catalogE2EEField)
		} else {
			entry[catalogE2EEField] = json.RawMessage(strconv.Quote(want))
		}
		enc, err := marshalNoEscape(entry)
		if err != nil {
			return body, false
		}
		data[i] = enc
		changed = true
	}
	if !changed {
		return body, false
	}
	encData, err := marshalNoEscape(data)
	if err != nil {
		return body, false
	}
	top["data"] = encData
	out, err := marshalNoEscape(top)
	if err != nil {
		return body, false
	}
	return out, true
}

// marshalNoEscape is json.Marshal without HTML escaping, so a `&` in a
// description stays a `&` rather than becoming `\u0026` on the way through.
func marshalNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

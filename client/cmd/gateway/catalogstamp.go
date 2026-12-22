package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
//   - the auto model and its tiers (isAutoModel): no field, because the
//     dispatcher chooses a concrete model before it consults the list.
//
// Whatever the router put in the field is replaced or removed, never kept.
//
// # When the body cannot be read: refuse
//
// The router is the party this field exists to keep honest, so anything the
// gateway cannot stamp is refused (502), never relayed with the router's own
// field in it. That covers a 2xx in an encoding other than identity (the
// gateway asks for none, and the Transport decodes the gzip it asks for
// itself), a body over catalogCacheMaxBody, one that is not JSON, one whose
// `data` is not a list, and any 3xx (a redirect elsewhere would hand the
// client an unstamped list). An error status is relayed as it is: no client
// reads a model list out of it.
//
// The request is made whole and unconditional (no Range, no If-*), so the
// router cannot answer with a 206 or 304 that bypasses the rewrite, and the
// response carries no validator or lifetime the router chose: ETag,
// Last-Modified and Expires are dropped and Cache-Control is no-cache, so a
// client does not keep a stamped list past a change to the seal list.
//
// # One reading for every parser
//
// A stamped body is always re-encoded from its parsed form, never relayed as
// it arrived, so a repeated key collapses to the one the gateway stamped and a
// first-wins parser cannot read the router's. Keys that a case-insensitive
// decoder (Go's encoding/json matching a struct tag) would take for `data`,
// `id` or `e2ee` are removed, so it cannot read a different list, a different
// id, or a different claim. A top-level array, which web-ui's router client
// also accepts, is stamped like `data`.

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
	rewrite := proxy.Rewrite
	stamping.Rewrite = func(pr *httputil.ProxyRequest) {
		if rewrite != nil {
			rewrite(pr)
		}
		for _, h := range catalogDroppedRequestHeaders {
			pr.Out.Header.Del(h)
		}
	}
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
		// The trailing-slash spelling is the same list to a client, so it is
		// stamped too, and asked of the router under the canonical path.
		if r.Method == http.MethodGet && (r.URL.Path == catalogModelsPath || r.URL.Path == catalogModelsPath+"/") {
			gz := acceptsGzip(r.Header.Get("Accept-Encoding"))
			r = withPath(r, catalogModelsPath)
			stamping.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), catalogGzipKey{}, gz)))
			return
		}
		proxy.ServeHTTP(w, r)
	})
}

// catalogDroppedRequestHeaders make the router's answer a whole, fresh,
// uncompressed 200. Without Accept-Encoding the Transport asks for gzip itself
// and decodes it, so the body arrives as identity.
var catalogDroppedRequestHeaders = []string{
	"Accept-Encoding", "Range", "If-Range",
	"If-None-Match", "If-Modified-Since", "If-Match", "If-Unmodified-Since",
}

// catalogDroppedResponseHeaders describe the router's bytes or its choice of
// lifetime, neither of which holds for the stamped body.
var catalogDroppedResponseHeaders = []string{
	"ETag", "Last-Modified", "Expires", "Age",
	"Content-Range", "Accept-Ranges",
	"Content-MD5", "Digest", "Content-Digest", "Repr-Digest",
}

// catalogGzipKey carries whether the CLIENT accepts gzip to ModifyResponse,
// which sees only the outbound request.
type catalogGzipKey struct{}

// errCatalogUnstampable is a router answer the gateway refuses rather than
// relay with the router's own `e2ee` in it. ReverseProxy's ErrorHandler turns
// it into the passthrough's 502 and logs it.
var errCatalogUnstampable = errors.New("router model list could not be stamped")

// stampModelList rewrites resp's body in place, or returns
// errCatalogUnstampable for an answer that must not reach the client.
func (s sealModels) stampModelList(resp *http.Response) error {
	switch {
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		return fmt.Errorf("%w: status %d", errCatalogUnstampable, resp.StatusCode)
	case resp.StatusCode < 200 || resp.StatusCode >= 300:
		return nil
	}
	if ce := strings.TrimSpace(resp.Header.Get("Content-Encoding")); ce != "" && !strings.EqualFold(ce, "identity") {
		return fmt.Errorf("%w: content encoding %q", errCatalogUnstampable, ce)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, catalogCacheMaxBody+1))
	_ = resp.Body.Close()
	if err != nil {
		return fmt.Errorf("%w: %v", errCatalogUnstampable, err)
	}
	if len(raw) > catalogCacheMaxBody {
		return fmt.Errorf("%w: body over %d bytes", errCatalogUnstampable, catalogCacheMaxBody)
	}
	out, err := s.stampModelJSON(raw)
	if err != nil {
		return fmt.Errorf("%w: %v", errCatalogUnstampable, err)
	}
	resp.Header.Del("Content-Encoding")
	if gz, _ := resp.Request.Context().Value(catalogGzipKey{}).(bool); gz {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		_, _ = zw.Write(out)
		if err := zw.Close(); err != nil {
			return fmt.Errorf("%w: %v", errCatalogUnstampable, err)
		}
		out = buf.Bytes()
		resp.Header.Set("Content-Encoding", "gzip")
	}
	for _, h := range catalogDroppedResponseHeaders {
		resp.Header.Del(h)
	}
	resp.Header.Set("Cache-Control", "no-cache")
	addVary(resp.Header, "Accept-Encoding")
	resp.Body = io.NopCloser(bytes.NewReader(out))
	resp.ContentLength = int64(len(out))
	resp.Header.Set("Content-Length", strconv.Itoa(len(out)))
	return nil
}

// addVary adds name to Vary unless some Vary value already lists it.
func addVary(h http.Header, name string) {
	for _, v := range h.Values("Vary") {
		for _, f := range strings.Split(v, ",") {
			if f = strings.TrimSpace(f); f == "*" || strings.EqualFold(f, name) {
				return
			}
		}
	}
	h.Add("Vary", name)
}

// stampModelJSON returns body re-encoded with every entry's `e2ee` set from the
// seal list: a `{"data":[…]}` object (a `data` of null, or no `data` at all, is
// a list of nothing) or a bare array. Anything else is an error.
//
// Values are carried as json.RawMessage, so their bytes survive (no float64
// round trip for a large number); key order and whitespace do not.
func (s sealModels) stampModelJSON(body []byte) ([]byte, error) {
	if t := bytes.TrimLeft(body, " \t\r\n"); len(t) > 0 && t[0] == '[' {
		var data []json.RawMessage
		if err := json.Unmarshal(body, &data); err != nil {
			return nil, err
		}
		if err := s.stampEntries(data); err != nil {
			return nil, err
		}
		return marshalNoEscape(data)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(body, &top); err != nil {
		return nil, err
	}
	if top == nil {
		return nil, errors.New("not a JSON object or array")
	}
	for k := range top {
		if k != "data" && strings.EqualFold(k, "data") {
			delete(top, k)
		}
	}
	if raw, ok := top["data"]; ok {
		var data []json.RawMessage
		if err := json.Unmarshal(raw, &data); err != nil {
			return nil, fmt.Errorf("data: %w", err)
		}
		if data != nil {
			if err := s.stampEntries(data); err != nil {
				return nil, err
			}
			enc, err := marshalNoEscape(data)
			if err != nil {
				return nil, err
			}
			top["data"] = enc
		}
	}
	return marshalNoEscape(top)
}

// stampEntries rewrites each object entry in place: every key a parser could
// read as `e2ee`, and every case variant of `id`, removed, then the gateway's
// value set from the exact `id`. An entry that is not an object carries no
// field and is left as it is.
func (s sealModels) stampEntries(data []json.RawMessage) error {
	for i, raw := range data {
		var entry map[string]json.RawMessage
		if json.Unmarshal(raw, &entry) != nil || entry == nil {
			continue
		}
		for k := range entry {
			if strings.EqualFold(k, catalogE2EEField) || (k != "id" && strings.EqualFold(k, "id")) {
				delete(entry, k)
			}
		}
		var id string
		if json.Unmarshal(entry["id"], &id) == nil {
			if want := s.catalogPolicy(id); want != "" {
				entry[catalogE2EEField] = json.RawMessage(strconv.Quote(want))
			}
		}
		enc, err := marshalNoEscape(entry)
		if err != nil {
			return err
		}
		data[i] = enc
	}
	return nil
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

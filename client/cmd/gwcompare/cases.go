package main

import (
	"encoding/base64"
	"fmt"
	"strings"
)

// pdf is a file part's data: a PDF of one page with text on it, so that a real
// file-parse reads it.
var pdf = base64.StdEncoding.EncodeToString(onePagePDF("gwcompare"))

func onePagePDF(text string) []byte {
	page := "BT /F1 24 Tf 72 700 Td (" + text + ") Tj ET"
	b := []byte("%PDF-1.4\n")
	var at []int
	for i, obj := range []string{
		"<</Type/Catalog/Pages 2 0 R>>",
		"<</Type/Pages/Kids[3 0 R]/Count 1>>",
		"<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Contents 4 0 R/Resources<</Font<</F1 5 0 R>>>>>>",
		fmt.Sprintf("<</Length %d>>stream\n%s\nendstream", len(page), page),
		"<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>",
	} {
		at = append(at, len(b))
		b = fmt.Appendf(b, "%d 0 obj%s\nendobj\n", i+1, obj)
	}
	xref := len(b)
	b = append(b, "xref\n0 6\n0000000000 65535 f \n"...)
	for _, n := range at {
		b = fmt.Appendf(b, "%010d 00000 n \n", n)
	}
	return fmt.Appendf(b, "trailer<</Size 6/Root 1 0 R>>\nstartxref\n%d\n%%%%EOF\n", xref)
}

// png is a 1×1 PNG.
const png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="

// transits are the caller's X-0G-Encrypted-Transit settings: none sent,
// preferred and required.
var transits = []string{"", "preferred", "required"}

func transitName(t string) string {
	if t == "" {
		return "default"
	}
	return t
}

func headers(kv ...string) map[string]string {
	h := map[string]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] != "" {
			h[kv[i]] = kv[i+1]
		}
	}
	return h
}

func chat(model, extra string, stream bool) string {
	return fmt.Sprintf(`{"model":%q,"stream":%t,"max_tokens":16,"messages":[{"role":"user","content":"hello"}]%s}`, model, stream, extra)
}

func chatContent(model, content string) string {
	return fmt.Sprintf(`{"model":%q,"max_tokens":16,"messages":[{"role":"user","content":%s}]}`, model, content)
}

func messages(model, extra string, stream bool) string {
	return fmt.Sprintf(`{"model":%q,"stream":%t,"max_tokens":16,"messages":[{"role":"user","content":"hello"}]%s}`, model, stream, extra)
}

const (
	chatPath     = "/v1/chat/completions"
	messagesPath = "/v1/messages"
)

// Client tools the caller runs itself, which never start the loop.
const (
	chatFunctionTool     = `,"tools":[{"type":"function","function":{"name":"get_weather","description":"weather","parameters":{"type":"object","properties":{"city":{"type":"string"}}}}}]`
	messagesFunctionTool = `,"tools":[{"name":"get_weather","description":"weather","input_schema":{"type":"object","properties":{"city":{"type":"string"}}}}]`
)

// Server tools, in each spelling the loop reads.
var serverTools = map[string]string{
	"0g:datetime":          `,"tools":[{"type":"0g:datetime","parameters":{"timezone":"Asia/Tokyo"}}]`,
	"0g:web_search":        `,"tools":[{"type":"0g:web_search"}]`,
	"0g:web_fetch":         `,"tools":[{"type":"0g:web_fetch"}]`,
	"openrouter:web_fetch": `,"tools":[{"type":"openrouter:web_fetch","parameters":{"max_uses":2}}]`,
}

func buildCases(sealed, plain, media string, sealedMedia, scripted, allSealed bool) []tcase {
	var cs []tcase
	add := func(c tcase) { cs = append(cs, c) }
	kinds := []struct {
		name, model string
		sealed      bool
	}{{"sealed", sealed, true}, {"plain", plain, allSealed}}

	// Chat and messages, streamed or not, under each transit setting.
	for _, k := range kinds {
		for _, stream := range []bool{false, true} {
			s := map[bool]string{false: "buffered", true: "stream"}[stream]
			for _, t := range transits {
				h := headers("X-0G-Encrypted-Transit", t)
				add(tcase{name: fmt.Sprintf("chat/%s/%s/%s", k.name, s, transitName(t)), path: chatPath, header: h, body: chat(k.model, "", stream)})
				add(tcase{name: fmt.Sprintf("messages/%s/%s/%s", k.name, s, transitName(t)), path: messagesPath, header: h, body: messages(k.model, "", stream)})
			}
			// The caller's own tools.
			add(tcase{name: fmt.Sprintf("chat/%s/%s/client-tools", k.name, s), path: chatPath, body: chat(k.model, chatFunctionTool, stream)})
			add(tcase{name: fmt.Sprintf("messages/%s/%s/client-tools", k.name, s), path: messagesPath, body: messages(k.model, messagesFunctionTool, stream)})
		}
		// Server tools in every spelling: in the clear they go to the router as
		// sent; sealed they run the loop where tools are on.
		for _, spelling := range []string{"0g:web_search", "0g:web_fetch", "openrouter:web_fetch", "0g:datetime"} {
			tools := serverTools[spelling]
			lists := ""
			if k.sealed {
				lists = spelling
			}
			add(tcase{name: fmt.Sprintf("chat/%s/server-tool/%s", k.name, spelling), path: chatPath, body: chat(k.model, tools, false), loop: k.sealed, serverTool: lists})
			add(tcase{name: fmt.Sprintf("messages/%s/server-tool/%s", k.name, spelling), path: messagesPath, body: messages(k.model, tools, false), loop: k.sealed, serverTool: lists})
		}
		// File parts: sealed, they run the loop where file_parse is on (design
		// v3 K7); images are no file parts.
		add(tcase{name: fmt.Sprintf("chat/%s/pdf", k.name), path: chatPath, file: k.sealed,
			body: chatContent(k.model, `[{"type":"text","text":"read it"},{"type":"file","file":{"filename":"a.pdf","file_data":"data:application/pdf;base64,`+pdf+`"}}]`)})
		add(tcase{name: fmt.Sprintf("chat/%s/image", k.name), path: chatPath,
			body: chatContent(k.model, `[{"type":"text","text":"see it"},{"type":"image_url","image_url":{"url":"data:image/png;base64,`+png+`"}}]`)})
		add(tcase{name: fmt.Sprintf("messages/%s/pdf", k.name), path: messagesPath, file: k.sealed,
			body: fmt.Sprintf(`{"model":%q,"max_tokens":16,"messages":[{"role":"user","content":[{"type":"text","text":"read it"},{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":%q}}]}]}`, k.model, pdf)})
		// The caller's own "off": forwarded as sent, before the loop, tools
		// and files included, streamed or not.
		off := headers("X-0G-Encrypted-Transit", "off")
		add(tcase{name: fmt.Sprintf("chat/%s/off", k.name), path: chatPath, header: off, body: chat(k.model, "", false)})
		add(tcase{name: fmt.Sprintf("chat/%s/off/stream", k.name), path: chatPath, header: off, body: chat(k.model, "", true)})
		add(tcase{name: fmt.Sprintf("chat/%s/off/server-tool", k.name), path: chatPath, header: off, body: chat(k.model, serverTools["0g:web_search"], false)})
		add(tcase{name: fmt.Sprintf("messages/%s/off/server-tool", k.name), path: messagesPath, header: off, body: messages(k.model, serverTools["0g:web_fetch"], false)})
		add(tcase{name: fmt.Sprintf("chat/%s/off/pdf", k.name), path: chatPath, header: off,
			body: chatContent(k.model, `[{"type":"text","text":"read it"},{"type":"file","file":{"filename":"a.pdf","file_data":"data:application/pdf;base64,`+pdf+`"}}]`)})
	}

	// "0g/auto", the gateway choosing the model, with and without files. The
	// fixture's preview offers -sealed-model.
	for _, t := range []string{"", "preferred", "required"} {
		add(tcase{name: "auto/text/" + transitName(t), path: chatPath, header: headers("X-0G-Encrypted-Transit", t), body: chat("0g/auto", "", false)})
	}
	add(tcase{name: "auto/image", path: chatPath,
		body: chatContent("0g/auto", `[{"type":"text","text":"see it"},{"type":"image_url","image_url":{"url":"data:image/png;base64,`+png+`"}}]`)})
	// With a file, 0g/auto avoids sealed models (contract v2 §5.1). Files
	// are served as main with tools on too.
	add(tcase{name: "auto/pdf", path: chatPath,
		body: chatContent("0g/auto", `[{"type":"text","text":"read it"},{"type":"file","file":{"filename":"a.pdf","file_data":"data:application/pdf;base64,`+pdf+`"}}]`)})
	add(tcase{name: "auto/pdf/preferred", path: chatPath, header: headers("X-0G-Encrypted-Transit", "preferred"),
		body: chatContent("0g/auto", `[{"type":"text","text":"read it"},{"type":"file","file":{"filename":"a.pdf","file_data":"data:application/pdf;base64,`+pdf+`"}}]`)})
	add(tcase{name: "auto/messages", path: messagesPath, body: messages("0g/auto", "", false)})
	// The router's web plugin: 0g/auto avoids sealed models for it too.
	add(tcase{name: "auto/plugin-web", path: chatPath, body: chat("0g/auto", `,"plugins":[{"id":"web"}]`, false)})
	add(tcase{name: "auto/pdf/required", path: chatPath, mayFail: true, header: headers("X-0G-Encrypted-Transit", "required"),
		body: chatContent("0g/auto", `[{"type":"text","text":"read it"},{"type":"file","file":{"filename":"a.pdf","file_data":"data:application/pdf;base64,`+pdf+`"}}]`)})
	// A malformed message list beside a file part: main reads no file part in
	// it (a non-object element voids the list), and that reading still decides
	// sealing and the model choice; the router reads one, so where file_parse
	// is on the loop takes it (K8).
	add(tcase{name: "auto/pdf/malformed-list", path: chatPath, file: true,
		body: `{"model":"0g/auto","max_tokens":16,"messages":["x",{"role":"user","content":[{"type":"file","file":{"filename":"a.pdf","file_data":"data:application/pdf;base64,` + pdf + `"}}]}]}`})

	// Images, speech and embeddings.
	mediaKinds := []struct{ name, model string }{{"plain", plain}}
	if sealedMedia {
		mediaKinds = append(mediaKinds, struct{ name, model string }{"sealed", media})
	}
	for _, k := range mediaKinds {
		add(tcase{name: "images/" + k.name, path: "/v1/images/generations",
			body: fmt.Sprintf(`{"model":%q,"prompt":"a cat","n":1,"response_format":"b64_json"}`, k.model)})
		add(tcase{name: "embeddings/" + k.name, path: "/v1/embeddings",
			body: fmt.Sprintf(`{"model":%q,"input":"hello"}`, k.model)})
		add(tcase{name: "speech/" + k.name, path: "/v1/audio/transcriptions", multi: true,
			body: fmt.Sprintf(`{"model":%q,"response_format":"json","file_base64":%q}`, k.model, base64.StdEncoding.EncodeToString([]byte("RIFFgwcompare-audio")))})
	}

	// What the caller sends beside a request: the API version, its provider
	// directives, on both a sealed and a plain model.
	for _, k := range kinds {
		add(tcase{name: "messages/" + k.name + "/anthropic-version", path: messagesPath,
			header: headers("Anthropic-Version", "2023-06-01"), body: messages(k.model, "", false)})
		add(tcase{name: "chat/" + k.name + "/provider-directives", path: chatPath,
			header: map[string]string{"X-0G-Provider-Sort": "price", "X-0G-Provider-Block": "0xbad"}, body: chat(k.model, "", false)})
	}
	// The router's catalog of models, forwarded.
	add(tcase{name: "models", method: "GET", path: "/v1/models", forwarded: true})

	// The tool namespace: only GET and HEAD /v1/tools, the router's catalog,
	// are forwarded; the rest of it is refused.
	add(tcase{name: "tools/catalog", method: "GET", path: "/v1/tools", forwarded: true})
	add(tcase{name: "tools/catalog-head", method: "HEAD", path: "/v1/tools", forwarded: true})
	add(tcase{name: "tools/catalog-slash", method: "GET", path: "/v1/tools/"})
	add(tcase{name: "tools/run", path: "/v1/tools/run", body: `{"tool":"web-search","input":{"query":"q"}}`})
	add(tcase{name: "tools/web-search", path: "/v1/tools/web-search", body: `{"query":"q"}`})
	// The catalog's path by another method, and other spellings of it: each is
	// refused like a path below it.
	add(tcase{name: "tools/catalog-post", path: "/v1/tools", body: `{"tool":"web-search","input":{"query":"q"}}`})
	add(tcase{name: "tools/catalog-delete", method: "DELETE", path: "/v1/tools"})
	add(tcase{name: "tools/encoded", method: "GET", path: "/v1%2Ftools"})
	// Paths that only start with its letters are neither /v1/tools nor under
	// /v1/tools/, so not in it: forwarded as sent, as on main.
	add(tcase{name: "tools/prefix", method: "GET", path: "/v1/toolsx", forwarded: true})
	add(tcase{name: "tools/prefix-digit", path: "/v1/tools2", body: `{"x":1}`, forwarded: true})
	add(tcase{name: "tools/prefix-underscore", method: "GET", path: "/v1/tools_v2", forwarded: true})
	add(tcase{name: "tools/prefix-dash", path: "/v1/tools-x", body: `{"tool":"web-search","input":{"query":"q"}}`, forwarded: true})
	add(tcase{name: "tools/prefix-dot", method: "GET", path: "/v1/tools.", forwarded: true})
	add(tcase{name: "tools/prefix-semicolon", path: "/v1/tools;x/run", body: `{"x":1}`, forwarded: true})
	add(tcase{name: "tools/prefix-space", method: "GET", path: "/v1/tools%20", forwarded: true})

	if scripted {
		// Upstream errors: the router's answer, passed on.
		for _, status := range []string{"400", "500", "502", "429"} {
			for _, k := range kinds {
				add(tcase{name: fmt.Sprintf("error/%s/chat/%s", status, k.name), path: chatPath,
					header: headers("X-0G-Mock-Status", status), body: chat(k.model, "", false)})
				add(tcase{name: fmt.Sprintf("error/%s/chat/%s/stream", status, k.name), path: chatPath,
					header: headers("X-0G-Mock-Status", status), body: chat(k.model, "", true)})
				add(tcase{name: fmt.Sprintf("error/%s/messages/%s", status, k.name), path: messagesPath,
					header: headers("X-0G-Mock-Status", status), body: messages(k.model, "", false)})
				add(tcase{name: fmt.Sprintf("error/%s/messages/%s/stream", status, k.name), path: messagesPath,
					header: headers("X-0G-Mock-Status", status), body: messages(k.model, "", true)})
			}
			for _, k := range mediaKinds {
				add(tcase{name: fmt.Sprintf("error/%s/images/%s", status, k.name), path: "/v1/images/generations",
					header: headers("X-0G-Mock-Status", status), body: fmt.Sprintf(`{"model":%q,"prompt":"a cat","n":1,"response_format":"b64_json"}`, k.model)})
				add(tcase{name: fmt.Sprintf("error/%s/speech/%s", status, k.name), path: "/v1/audio/transcriptions", multi: true,
					header: headers("X-0G-Mock-Status", status),
					body:   fmt.Sprintf(`{"model":%q,"response_format":"json","file_base64":%q}`, k.model, base64.StdEncoding.EncodeToString([]byte("RIFFgwcompare-audio")))})
			}
			add(tcase{name: fmt.Sprintf("error/%s/embeddings/plain", status), path: "/v1/embeddings",
				header: headers("X-0G-Mock-Status", status), body: fmt.Sprintf(`{"model":%q,"input":"hello"}`, plain)})
			if sealedMedia {
				add(tcase{name: fmt.Sprintf("error/%s/embeddings/sealed", status), path: "/v1/embeddings",
					header: headers("X-0G-Mock-Status", status), body: fmt.Sprintf(`{"model":%q,"input":"hello"}`, media)})
			}
		}
		// A stream the upstream answers 200 and drops before its first frame
		// (design v3 §8.1, the core/stream.go row): once (the next attempt is
		// served), and on every attempt. Main may answer a 5xx of its own or
		// pass the drop on; either way the new build must answer the same,
		// status, headers (X-Request-ID above all: not the dropped attempt's)
		// and body.
		for _, k := range kinds {
			for _, p := range []struct{ name, path, body string }{
				{"chat", chatPath, chat(k.model, "", true)},
				{"messages", messagesPath, messages(k.model, "", true)},
			} {
				add(tcase{name: fmt.Sprintf("drop-before-first-frame/%s/%s", p.name, k.name), path: p.path, mayFail: true, mayDrop: true,
					header: headers("X-0G-Mock-Drop", fmt.Sprintf("drop-%s-%s", p.name, k.name)), body: p.body})
				add(tcase{name: fmt.Sprintf("drop-before-first-frame/%s/%s/every-attempt", p.name, k.name), path: p.path, mayFail: true, mayDrop: true,
					header: headers("X-0G-Mock-Drop", "always"), body: p.body})
			}
		}
		// A 200 the gateway cannot use (design v3 §8.1, the core/client.go and
		// core/stream.go rows): a body that does not decode or does not open,
		// and, to a stream, a whole JSON body. On every attempt, and once (the
		// next attempt is served). Main may answer a 5xx of its own; the new
		// build must answer the same.
		for _, k := range kinds {
			for _, a := range []struct{ name, path, body, kind string }{
				{"chat/undecodable", chatPath, chat(k.model, "", false), "undecodable"},
				{"chat/unopenable", chatPath, chat(k.model, "", false), "unopenable"},
				{"messages/undecodable", messagesPath, messages(k.model, "", false), "undecodable"},
				{"chat/stream/not-stream", chatPath, chat(k.model, "", true), "not-stream"},
				{"messages/stream/not-stream", messagesPath, messages(k.model, "", true), "not-stream"},
			} {
				add(tcase{name: fmt.Sprintf("unusable-200/%s/%s/every-attempt", a.name, k.name), path: a.path, mayFail: true,
					header: headers("X-0G-Mock-Answer", a.kind), body: a.body})
				add(tcase{name: fmt.Sprintf("unusable-200/%s/%s/once", a.name, k.name), path: a.path, mayFail: true,
					header: headers("X-0G-Mock-Answer", a.kind+"/"+strings.ReplaceAll(a.name, "/", "-")+"-"+k.name), body: a.body})
			}
		}
		// A stale key: 409 e2ee_key_mismatch, then the gateway seals again to
		// the provider's new key.
		for _, c := range []tcase{
			{name: "key-expired/chat", path: chatPath, body: chat(sealed, "", false)},
			{name: "key-expired/chat/stream", path: chatPath, body: chat(sealed, "", true)},
			{name: "key-expired/messages", path: messagesPath, body: messages(sealed, "", false)},
			{name: "key-expired/messages/stream", path: messagesPath, body: messages(sealed, "", true)},
		} {
			c.header = headers("X-0G-Mock-Key-Expired", strings.ReplaceAll(c.name, "/", "-"))
			add(c)
		}
		if sealedMedia {
			add(tcase{name: "key-expired/embeddings", path: "/v1/embeddings",
				header: headers("X-0G-Mock-Key-Expired", "key-expired-embeddings"), body: fmt.Sprintf(`{"model":%q,"input":"hello"}`, media)})
		}
	}
	return cs
}

// unsealableCases are requests for a model no provider can be sealed to, with
// and without a server tool. A preferred caller's goes to the router in the
// clear, whatever tools are on, as the baseline sends it; it has no
// serverTool: preferred is spared the 501s (openaiproxy admitLoop). A caller
// that sent nothing, or required, permitted no such thing: it gets the
// baseline's error (the 404 its provider's key was answered with), and an
// answer from the router is a prompt let out.
func unsealableCases(model string) []tcase {
	var cs []tcase
	for _, t := range transits {
		preferred := t == "preferred"
		for _, spelling := range []string{"", "0g:web_search", "0g:web_fetch", "openrouter:web_fetch", "0g:datetime"} {
			name, lists := spelling, spelling
			if spelling == "" {
				name = "no-tool"
			}
			if preferred {
				lists = ""
			}
			for _, stream := range []bool{false, true} {
				s := map[bool]string{false: "buffered", true: "stream"}[stream]
				c := tcase{header: headers("X-0G-Encrypted-Transit", t), inClear: preferred, refused: !preferred, loop: lists != "", serverTool: lists}
				c.name, c.path, c.body = fmt.Sprintf("chat/unsealable/%s/%s/%s", s, transitName(t), name), chatPath, chat(model, serverTools[spelling], stream)
				cs = append(cs, c)
				c.name, c.path, c.body = fmt.Sprintf("messages/unsealable/%s/%s/%s", s, transitName(t), name), messagesPath, messages(model, serverTools[spelling], stream)
				cs = append(cs, c)
			}
		}
	}
	return cs
}

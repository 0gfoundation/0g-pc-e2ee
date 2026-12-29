package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"slices"
	"strings"

	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// Scanned PDF pages, for testing the gateway's reading of them. In a PDF sent to
// the mock file-parse with ocr_pages, each line
//
//	MOCKSCAN <text>
//
// is a scanned page: its "picture" is a JPEG's first bytes and the text. The
// lines between are the pages with text. The model that reads pictures is any
// chat request with the prompt of one, and reads the text back, with the marks
// the real one has. The markers of toolMarkers in it are not file-parse's; these
// are the reader's:
//
//   - mock-tool-error-<status>-<code>: the router's error for this page;
//   - mock-slow: no answer until the caller gives up;
//   - mock-ocr-unusable: an answer with no text at all;
//   - mock-ocr-blank: nothing on the page.
const (
	scanMarker = "MOCKSCAN"
	scanPrompt = "<image>document parsing."
	jpegStart  = "\xff\xd8\xff\xe0"
)

// scannedPDF is file-parse's output and units for such a PDF.
func scannedPDF(text string, ocrPages int) (output map[string]any, units int) {
	parts := []map[string]any{}
	page := 0
	add := func(p map[string]any) {
		page++
		p["page"] = page
		parts = append(parts, p)
	}
	for _, l := range strings.Split(text, "\n") {
		scan, isScan := strings.CutPrefix(l, scanMarker+" ")
		switch {
		case !isScan && l != "":
			add(map[string]any{"text": l})
			units++
		case !isScan:
		case ocrPages > 0:
			ocrPages--
			add(map[string]any{"image": []byte(jpegStart + scan)})
		default:
			add(map[string]any{"missing": "limit"})
		}
	}
	return map[string]any{"pages": page, "truncated": false, "parts": parts}, units
}

// withoutScans is a PDF's text but for its scanned pages.
func withoutScans(text string) string {
	lines := strings.Split(text, "\n")
	return strings.Join(slices.DeleteFunc(lines, func(l string) bool { return strings.HasPrefix(l, scanMarker+" ") }), "\n")
}

// scannedPage is the text in the picture of a request to read a page.
func scannedPage(opened wire.Request) (string, bool) {
	if !bytes.Contains(opened["messages"], []byte("document parsing.")) {
		return "", false
	}
	var msgs []struct {
		Content []struct {
			Text     string `json:"text"`
			ImageURL struct {
				URL string `json:"url"`
			} `json:"image_url"`
		} `json:"content"`
	}
	if json.Unmarshal(opened["messages"], &msgs) != nil || len(msgs) != 1 || len(msgs[0].Content) != 2 || msgs[0].Content[1].Text != scanPrompt {
		return "", false
	}
	data, isJPEG := strings.CutPrefix(msgs[0].Content[0].ImageURL.URL, "data:image/jpeg;base64,")
	b, err := base64.StdEncoding.DecodeString(data)
	page, start := strings.CutPrefix(string(b), jpegStart)
	return page, isJPEG && start && err == nil
}

func (s *server) serveScannedPage(w http.ResponseWriter, r *http.Request, ephPub []byte, reqH [32]byte, chatKey string, idRaw, createdRaw json.RawMessage, page string) {
	if status, code, ok := mockToolFailure(page); ok {
		writeToolError(w, status, code)
		return
	}
	if strings.Contains(page, "mock-slow") {
		<-r.Context().Done()
		return
	}
	message := map[string]any{"role": "assistant", "content": "<|det|>text [75, 60, 354, 77]<|/det|>" + page}
	switch {
	case strings.Contains(page, "mock-ocr-unusable"):
		message["content"] = nil
	case strings.Contains(page, "mock-ocr-blank"):
		message["content"] = "<|det|>image [0, 0, 999, 999]<|/det|>"
	}
	choices, _ := json.Marshal([]any{map[string]any{"index": 0, "message": message, "finish_reason": "stop"}})
	s.serveBuffered(w, r, ephPub, reqH, chatKey, idRaw, createdRaw, choices, scriptMods{})
}

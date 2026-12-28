package toolloop

import (
	"errors"
	"strings"
	"testing"
)

// A provider's error chunk ends the round, with choices or without, and the
// usage it carries is read first; an empty error is not one.
func TestChatStreamErrorChunk(t *testing.T) {
	for _, tc := range []struct {
		frame          string
		refused, usage bool
	}{
		{`{"id":"a","choices":[],"error":{"message":"upstream failed"}}`, true, false},
		{`{"id":"a","error":"upstream failed"}`, true, false},
		{`{"id":"a","choices":[{"index":0,"delta":{"content":"x"}}],"error":{"code":500}}`, true, false},
		{`{"id":"a","choices":[],"error":{"code":500},"usage":{"total_tokens":3}}`, true, true},
		{`{"id":"a","choices":[{"index":0,"delta":{},"error":{"message":"x"}}]}`, true, false},
		{`{"id":"a","choices":[{"index":0,"delta":{},"finish_reason":"error"}]}`, true, false},
		{`{"id":"a","type":"error"}`, true, false},
		{`{"id":"a","choices":[{"index":0,"delta":{},"finish_reason":"stop","error":{}}]}`, false, false},
		{`{"id":"a","choices":[],"error":null}`, false, false},
		{`{"id":"a","choices":[],"error":{}}`, false, false},
		{`{"id":"a","choices":[],"error":""}`, false, false},
		{`{"id":"a","choices":[],"error":false}`, false, false},
		{`{"id":"a","choices":[],"error":0}`, false, false},
		{`{"id":"a","choices":[],"error":[]}`, false, false},
		{`{"id":"a","choices":[],"error":[{"message":"x"}]}`, true, false},
		{`{"id":"a","choices":[],"error":500}`, true, false},
		{`{"id":"a","choices":[],"error":true}`, true, false},
	} {
		s := &ChatStream{Emit: func([]byte) error { return nil }}
		err := s.Frame([]byte(tc.frame))
		if errors.Is(err, ErrProviderError) != tc.refused || (err != nil) != tc.refused || s.UsageSeen() != tc.usage {
			t.Errorf("%s: %v, usage seen %v", tc.frame, err, s.UsageSeen())
		}
	}
}

// An empty error on a chunk of the answer is not passed on.
func TestChatStreamDropsAnEmptyError(t *testing.T) {
	var out string
	s := &ChatStream{Emit: func(b []byte) error { out += string(b); return nil }}
	if err := s.Frame([]byte(`{"id":"a","choices":[{"index":0,"delta":{"content":"x"}}],"error":{}}`)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `"content":"x"`) || strings.Contains(out, "error") {
		t.Errorf("emitted %s", out)
	}
}

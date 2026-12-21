package openaiproxy

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

// A 1xx is passed on and is not the response's status; a 101 is.
func TestStatusRecorder_Informational(t *testing.T) {
	for _, tc := range []struct {
		codes []int
		want  int
		sent  []int
	}{
		{[]int{100, 400}, 400, []int{100, 400}},
		{[]int{103, 103, 204}, 204, []int{103, 103, 204}},
		{[]int{101}, 101, []int{101}},
		{[]int{400, 100, 200}, 400, []int{400}},
	} {
		var sent []int
		s := &statusRecorder{ResponseWriter: codeWriter{httptest.NewRecorder(), &sent}, status: http.StatusOK}
		for _, c := range tc.codes {
			s.WriteHeader(c)
		}
		if s.status != tc.want || !slices.Equal(sent, tc.sent) {
			t.Errorf("%v: recorded %d, sent %v; want %d, %v", tc.codes, s.status, sent, tc.want, tc.sent)
		}
	}
}

type codeWriter struct {
	http.ResponseWriter
	sent *[]int
}

func (w codeWriter) WriteHeader(code int) { *w.sent = append(*w.sent, code) }

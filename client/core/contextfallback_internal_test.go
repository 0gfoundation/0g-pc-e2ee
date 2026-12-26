package core

import (
	"context"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
)

type sizedCandidates struct{ staticCandidates }

func (sizedCandidates) ContextLengths(context.Context, int) ([]int64, error) {
	return []int64{100, 200}, nil
}

// A tool row never moves on, whatever its candidates' windows.
func TestContextFallbackNotOnAToolRow(t *testing.T) {
	cands := sizedCandidates{make(staticCandidates, 2)}
	for _, tool := range []string{"", "web_search"} {
		c := &Client{contextFallback: true, ep: endpoint.Endpoint{Tool: tool}}
		w := c.wider(t.Context(), &candidateWalk{}, cands, 0)
		moves := w != nil && w(Refusal{Reason: RefusalContextLength, Requested: 150, Limit: 100})
		if moves != (tool == "") {
			t.Errorf("tool %q: moves on = %v", tool, moves)
		}
	}
}

package wire

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"testing"
)

// reducedRequestVector is one known answer of SPEC §10.4: the reduced request
// (§7.8) an enclave derives for a row-refusal decision, which is the routing
// preview of §5.1 without the routing metadata.
type reducedRequestVector struct {
	Name    string   `json:"name"`
	Profile Profile  `json:"profile"`
	Request Request  `json:"request"`
	Sealed  []string `json:"sealed_fields"`
	Reduced Request  `json:"reduced"`
}

// reducedRequestVectorsPath holds the vectors. They are fixed by the feature
// name "row-refusal": a change that alters any answer here changes what an
// enclave may refuse on, and needs a new feature name (§7.8), not an edit.
const reducedRequestVectorsPath = "testdata/row-refusal-reduced-request.json"

func loadReducedRequestVectors(t *testing.T) []reducedRequestVector {
	t.Helper()
	b, err := os.ReadFile(reducedRequestVectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	var vs []reducedRequestVector
	if err := json.Unmarshal(b, &vs); err != nil {
		t.Fatal(err)
	}
	if len(vs) == 0 {
		t.Fatal("no vectors")
	}
	return vs
}

// compactRaw compacts JSON keeping member order and duplicates, which the
// response_format signal depends on.
func compactRaw(t *testing.T, raw json.RawMessage) string {
	t.Helper()
	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err != nil {
		t.Fatalf("compact %s: %v", raw, err)
	}
	return buf.String()
}

func TestReducedRequestKnownAnswers(t *testing.T) {
	for _, v := range loadReducedRequestVectors(t) {
		t.Run(v.Name, func(t *testing.T) {
			got := ReducedRequest(v.Profile, v.Request, v.Sealed)
			if len(got) != len(v.Reduced) {
				t.Errorf("fields: got %v, want %v", keysOf(got), keysOf(v.Reduced))
			}
			for k, want := range v.Reduced {
				g, ok := got[k]
				if !ok {
					t.Errorf("%q missing", k)
					continue
				}
				if compactRaw(t, g) != compactRaw(t, want) {
					t.Errorf("%q = %s, want %s", k, compactRaw(t, g), compactRaw(t, want))
				}
			}
		})
	}
}

func keysOf(r Request) []string {
	var out []string
	for k := range r {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// A signal stands in for a field the sender withholds by default; one for a
// field outside a profile's default sealed set would never be sent by the
// gateway's preview and never derived by ReducedRequest, so the two would
// silently disagree on what the table says.
func TestEverySignalIsForADefaultSealedField(t *testing.T) {
	for _, f := range PreviewSignalFields() {
		for _, p := range PreviewSignalProfiles(f) {
			if !slices.Contains(DefaultSealedFieldsFor(p), f) {
				t.Errorf("%s/%q has a signal but is not sealed by default on that profile", p, f)
			}
		}
	}
}

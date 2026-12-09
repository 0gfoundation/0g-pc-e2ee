package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/client/evidence"
)

func TestReportKeyProvider(t *testing.T) {
	for _, tc := range []struct {
		name string
		f    evidence.BootFacts
		want []string
	}{
		{"kms", evidence.BootFacts{KeyProvider: evidence.KeyProvider{Kind: "kms", ID: "3059ab"}, KMSNode: "89c2"},
			[]string{"key provider     kms, which holds this app's keys (not judged)", "kms root key     3059ab", "kms node         89c2 "}},
		{"kms without id", evidence.BootFacts{KeyProvider: evidence.KeyProvider{Kind: "kms"}},
			[]string{"kms root key     not logged"}},
		{"local", evidence.BootFacts{KeyProvider: evidence.KeyProvider{Kind: "local"}},
			[]string{"key provider     local\n"}},
		{"none logged", evidence.BootFacts{}, []string{"key provider     not logged"}},
		{"unreadable", evidence.BootFacts{KeyProviderErr: errors.New("boom")}, []string{"key provider     unreadable: boom"}},
	} {
		var out bytes.Buffer
		reportKeyProvider(&out, tc.f)
		for _, w := range tc.want {
			if !strings.Contains(out.String(), w) {
				t.Errorf("%s: output lacks %q:\n%s", tc.name, w, out.String())
			}
		}
		if tc.f.KMSNode == "" && strings.Contains(out.String(), "kms node") {
			t.Errorf("%s: printed a kms node that was not logged:\n%s", tc.name, out.String())
		}
	}
}

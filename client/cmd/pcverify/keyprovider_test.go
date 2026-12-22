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
		if !reportKeyProvider(&out, tc.f, nil) {
			t.Errorf("%s: judged with nothing expected", tc.name)
		}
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

// A root key this build knows is printed with its name, and an expected one is judged.
func TestReportKeyProvider_Expected(t *testing.T) {
	phala, err := evidence.ParseKMSRoot("phala")
	if err != nil {
		t.Fatal(err)
	}
	facts := func(id string) evidence.BootFacts {
		return evidence.BootFacts{KeyProvider: evidence.KeyProvider{Kind: "kms", ID: id}}
	}
	for _, tc := range []struct {
		name string
		f    evidence.BootFacts
		want *evidence.KMSRoot
		ok   bool
		says string
	}{
		{"named without being asked", facts(phala.Key), nil, true, "kms root key     " + phala.Key + " (phala)\n"},
		{"expected", facts(phala.Key), &phala, true, "✓ kms root         the expected phala\n"},
		{"another", facts("3059ab"), &phala, false, "✗ kms root         not the expected phala: the keys come from a KMS with another root key\n"},
	} {
		var out bytes.Buffer
		if ok := reportKeyProvider(&out, tc.f, tc.want); ok != tc.ok {
			t.Errorf("%s: ok = %v, want %v\n%s", tc.name, ok, tc.ok, out.String())
		}
		if !strings.Contains(out.String(), tc.says) {
			t.Errorf("%s: output lacks %q:\n%s", tc.name, tc.says, out.String())
		}
		if judged := !strings.Contains(out.String(), "(not judged)"); judged != (tc.want != nil) {
			t.Errorf("%s: judged = %v:\n%s", tc.name, judged, out.String())
		}
	}
}

package evidence

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestParseKMSRoot(t *testing.T) {
	phala := KMSRoot{Name: "phala", Key: knownKMSRoots["phala"]}
	for _, tc := range []struct {
		name, in string
		want     KMSRoot
		err      string
	}{
		{"a name", "phala", phala, ""},
		{"a name, any case", " Phala ", phala, ""},
		{"a known key gets its name", phala.Key, phala, ""},
		{"0x and upper case", "0x" + strings.ToUpper(phala.Key), phala, ""},
		{"another key", vectorKMSRoot, KMSRoot{Key: vectorKMSRoot}, ""},
		{"empty", " ", KMSRoot{}, "no KMS root given"},
		{"an unknown name", "base", KMSRoot{}, "neither a KMS known here (phala) nor hex"},
		// A truncated paste, and the elided form the docs print.
		{"truncated", phala.Key[:len(phala.Key)-2], KMSRoot{}, "is not a DER public key"},
		{"elided", "3059…f844ee", KMSRoot{}, "nor hex"},
	} {
		got, err := ParseKMSRoot(tc.in)
		if tc.err == "" && err != nil || tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.err)
		}
		if got != tc.want {
			t.Errorf("%s: got %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

// Every built-in key is spelled as Check and ParseKMSRoot compare it, and is a key.
func TestKnownKMSRoots(t *testing.T) {
	names := KnownKMSRoots()
	if !slices.Contains(names, "phala") {
		t.Fatalf("phala is not known: %v", names)
	}
	for _, name := range names {
		if got, err := ParseKMSRoot(knownKMSRoots[name]); err != nil || got != (KMSRoot{Name: name, Key: knownKMSRoots[name]}) {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
}

func TestKMSRootCheck(t *testing.T) {
	phala, err := ParseKMSRoot("phala")
	if err != nil {
		t.Fatal(err)
	}
	other := KMSRoot{Key: vectorKMSRoot}
	kms := func(id string) BootFacts { return BootFacts{KeyProvider: KeyProvider{Kind: "kms", ID: id}} }
	for _, tc := range []struct {
		name string
		want KMSRoot
		f    BootFacts
		err  string
	}{
		{"the expected KMS", phala, kms(phala.Key), ""},
		{"logged in upper case", phala, kms(strings.ToUpper(phala.Key)), ""},
		{"a key with no name", other, kms(vectorKMSRoot), ""},
		{"another KMS", phala, kms(vectorKMSRoot), "a KMS with another root key"},
		{"another KMS, known", other, kms(phala.Key), "come from the phala KMS"},
		{"a prefix of the key", phala, kms(phala.Key[:40]), "a KMS with another root key"},
		{"no id", phala, kms(""), "does not say which KMS"},
		// The id decides nothing unless the provider is a KMS.
		{"local, with the KMS's id", phala, BootFacts{KeyProvider: KeyProvider{Kind: "local", ID: phala.Key}}, "is local, not a KMS"},
		{"nothing logged", phala, BootFacts{}, "names no key provider"},
		{"unreadable", phala, BootFacts{KeyProviderErr: errors.New("boom")}, "unreadable: boom"},
	} {
		err := tc.want.Check(tc.f)
		if tc.err == "" && err != nil || tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.err)
		}
	}
}

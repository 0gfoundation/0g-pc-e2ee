package wire_test

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// Fields sealed by default but not yet required (SPEC §5.1): the default seals
// them, a receiver still accepts them in cleartext. These tests pin both halves
// and the round trip, per profile that has such fields.

// defaultOnlyCases: a body carrying the profile's payload plus every field it
// seals by default without requiring, and the fields that must be sealed under
// a nil (default) set.
var defaultOnlyCases = []struct {
	profile wire.Profile
	body    string
	extra   []string
}{
	{
		profile: wire.ProfileChat,
		body: `{"model":"m","messages":[{"role":"user","content":"hi"}],` +
			`"response_format":{"type":"json_schema","json_schema":{"name":"r","strict":true,"schema":{"type":"object"}}},` +
			`"metadata":{"k":"v"},"user":"end-user-42","prompt_cache_key":"conv-7",` +
			`"stop":["ZZZ"],"logit_bias":{"50256":-100},"temperature":0.2}`,
		extra: []string{"response_format", "metadata", "user", "prompt_cache_key", "stop", "logit_bias"},
	},
	{
		profile: wire.ProfileAnthropic,
		body: `{"model":"m","max_tokens":16,"messages":[{"role":"user","content":"hi"}],` +
			`"metadata":{"user_id":"end-user-42"},"stop_sequences":["ZZZ"]}`,
		extra: []string{"metadata", "stop_sequences"},
	},
	{
		profile: wire.ProfileImage,
		body:    `{"model":"m","prompt":"a cat","response_format":"b64_json","user":"end-user-42"}`,
		extra:   []string{"user"},
	},
	{
		profile: wire.ProfileAsyncImage,
		body:    `{"model":"m","prompt":"a cat","response_format":"b64_json","_bind":"AA","user":"end-user-42"}`,
		extra:   []string{"user"},
	},
	{
		profile: wire.ProfileEmbedding,
		body:    `{"model":"m","input":["chunk"],"user":"end-user-42"}`,
		extra:   []string{"user"},
	},
}

func decodeReq(t *testing.T, body string) wire.Request {
	t.Helper()
	var req wire.Request
	if err := json.Unmarshal([]byte(body), &req); err != nil {
		t.Fatalf("fixture: %v", err)
	}
	return req
}

// The sender half: a nil sealed set seals every default-only field the request
// carries, and opening gives back the request as sent.
func TestDefaultOnlyFieldsAreSealedByDefault(t *testing.T) {
	encPriv, encPub, ephPub := toolsKeys(t)
	for _, tc := range defaultOnlyCases {
		t.Run(string(tc.profile), func(t *testing.T) {
			req := decodeReq(t, tc.body)
			env, err := wire.SealRequestFor(tc.profile, encPub, req, nil, testProvider, ephPub)
			if err != nil {
				t.Fatalf("seal: %v", err)
			}
			for _, f := range tc.extra {
				if !slices.Contains(wire.DefaultSealedFieldsFor(tc.profile), f) {
					t.Errorf("%q is not in the %s default sealed set", f, tc.profile)
				}
				if _, leaked := env[f]; leaked {
					t.Errorf("%q reached the cleartext half under the default set", f)
				}
			}
			opened, err := wire.OpenRequestFor(tc.profile, encPriv, env)
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			for k, v := range req {
				if string(opened[k]) != string(v) {
					t.Errorf("%q = %s after open, want %s", k, opened[k], v)
				}
			}
		})
	}
}

// The receiver half: the same request with the default-only fields left in
// cleartext (a sender that predates them) seals and opens. Required would
// refuse it — that is the step 7b takes, not this one.
func TestDefaultOnlyFieldsAreNotRequired(t *testing.T) {
	encPriv, encPub, ephPub := toolsKeys(t)
	for _, tc := range defaultOnlyCases {
		t.Run(string(tc.profile), func(t *testing.T) {
			req := decodeReq(t, tc.body)
			var sealed []string
			for _, f := range wire.DefaultSealedFieldsFor(tc.profile) {
				if _, in := req[f]; in && !slices.Contains(tc.extra, f) {
					sealed = append(sealed, f)
				}
			}
			env, err := wire.SealRequestFor(tc.profile, encPub, req, sealed, testProvider, ephPub)
			if err != nil {
				t.Fatalf("a sender leaving default-only fields cleartext must still seal: %v", err)
			}
			for _, f := range tc.extra {
				if _, clear := env[f]; !clear {
					t.Errorf("%q should have stayed cleartext", f)
				}
			}
			if _, err := wire.OpenRequestFor(tc.profile, encPriv, env); err != nil {
				t.Fatalf("a receiver must accept default-only fields in cleartext: %v", err)
			}
		})
	}
}

// Every default-only field is a valid member of its profile's sealed set: not
// pinned cleartext (ValidateSealedFieldsFor would refuse the default), and the
// full default set validates on every profile.
func TestDefaultSealedSetValidatesOnEveryProfile(t *testing.T) {
	for _, p := range wire.Profiles() {
		d := wire.DefaultSealedFieldsFor(p)
		if err := wire.ValidateSealedFieldsFor(p, d); err != nil {
			t.Errorf("%s: default sealed set %v does not validate: %v", p, d, err)
		}
		seen := map[string]bool{}
		for _, f := range d {
			if seen[f] {
				t.Errorf("%s: %q listed twice in the default sealed set", p, f)
			}
			seen[f] = true
		}
	}
	// image keeps response_format pinned cleartext (§7.1), never sealed by default
	for _, p := range []wire.Profile{wire.ProfileImage, wire.ProfileAsyncImage} {
		if slices.Contains(wire.DefaultSealedFieldsFor(p), "response_format") {
			t.Errorf("%s seals response_format by default: it is pinned cleartext", p)
		}
	}
}

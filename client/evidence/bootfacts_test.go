package evidence

import (
	"errors"
	"strings"
	"testing"
)

// The KMS root keys the vectors' guests logged (DER SubjectPublicKeyInfo, P-256). cn-1
// booted against a different KMS than the other three, which is exactly what the
// key-provider event is there to show.
const (
	vectorKMSRoot = "3059301306072a8648ce3d020106082a8648ce3d030107034200048844eb42ccdf8c52fd4f174f362fcb9bbd19c45fd48f1edec2d8f1ca23536ec1a74021b4cee610c074f8294d431b2b7fee2c39e5333fdaf0a4522d43fb159d9f"
	cn1KMSRoot    = "3059301306072a8648ce3d020106082a8648ce3d03010703420004ed2c095f2e03fb08228affa678f563dd3095003cc0c2716fbf7521fed362d11e004136dc3378d96e3763962d1a98cd0022b4861d2fa9d64a2f462fc78fa0de2c"
	// vectorKMSNode is the mr-kms both dstack-0.5 vectors logged: the same KMS node.
	vectorKMSNode = "89c2714125e7583fe5b2cd4303cf874126d5e14210d230e04772586e90358b2e"
)

func TestBootFactsOf_Vectors(t *testing.T) {
	for _, tc := range []struct {
		name             string
		appID, instance  string
		kmsRoot, kmsNode string
	}{
		{"testnet-rehearsal-v0.5.4", "da119d701936c44a8628d58317ed5c8f9cabdbd5", "c2b38163754caefde1e5a95e9fd61e3085adfee0", vectorKMSRoot, vectorKMSNode},
		{"cn20-2026-10-16", "2976fd82d98ef01474a28b61e9a0a60437d6405a", "191f48ccd9ccdb821361586d51e617e368034f82", vectorKMSRoot, vectorKMSNode},
		// cn-1's log has no mr-kms event although it is dstack 0.5 too; KMSNode stays
		// empty rather than being guessed.
		{"cn1-2026-10-16", "9c17184ac9aca4781d768890607ade2702770fe2", "826077a32680d9f0e0778176333898ebad230d4e", cn1KMSRoot, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reply, rtmr3, _ := vectorReply(t, tc.name)
			f, err := BootFactsOf(reply, rtmr3)
			if err != nil {
				t.Fatal(err)
			}
			want := BootFacts{AppID: tc.appID, InstanceID: tc.instance,
				KeyProvider: KeyProvider{Kind: "kms", ID: tc.kmsRoot}, KMSNode: tc.kmsNode}
			if f != want {
				t.Fatalf("got %+v\nwant %+v", f, want)
			}
		})
	}
}

// dstack 0.6 logs no mr-kms; the key provider is still there.
func TestBootFactsOf_Dstack061(t *testing.T) {
	reply, _, rtmr3 := mrVector(t, nil)
	f, err := BootFactsOf(reply, rtmr3)
	if err != nil {
		t.Fatal(err)
	}
	if f.AppID != "98965c22ed76848ed50757608271ab5e118db683" || f.KeyProvider != (KeyProvider{"kms", vectorKMSRoot}) || f.KMSNode != "" {
		t.Fatalf("got %+v", f)
	}
}

// A log that does not replay to the quote's RTMR3 yields nothing: the facts are only as
// good as the replay.
func TestBootFactsOf_WrongRTMR3(t *testing.T) {
	reply, rtmr3, _ := vectorReply(t, "cn20-2026-10-16")
	rtmr3[0] ^= 1
	if f, err := BootFactsOf(reply, rtmr3); err == nil || f != (BootFacts{}) {
		t.Fatalf("a log that does not replay gave %+v, %v", f, err)
	}
	if _, err := BootFactsOf([]byte(`{}`), rtmr3); !errors.Is(err, ErrNoEventLog) {
		t.Fatalf("no log: %v", err)
	}
}

func TestBootFactsFrom_StopsAtSystemReady(t *testing.T) {
	f := bootFactsFrom([]rtmr3Entry{
		{Event: evKeyProvider, payload: []byte(`{"name":"kms","id":"ab"}`)},
		{Event: systemReady},
		// Anything after system-ready is the workload's, not the boot's.
		{Event: evKeyProvider, payload: []byte(`{"name":"local-sgx","id":""}`)},
		{Event: evMrKMS, payload: []byte{1}},
	})
	if f.KeyProvider != (KeyProvider{"kms", "ab"}) || f.KMSNode != "" {
		t.Fatalf("got %+v", f)
	}
}

// The guest writes one key-provider event. With a second, neither is believed: taking the
// last (or the first) would let whoever wrote the other one name the KMS.
func TestBootFactsFrom_TwoKeyProviders(t *testing.T) {
	kp := func(id string) rtmr3Entry {
		return rtmr3Entry{Event: evKeyProvider, payload: []byte(`{"name":"kms","id":"` + id + `"}`)}
	}
	for _, log := range [][]rtmr3Entry{
		{kp("ab"), kp("cd"), {Event: systemReady}},
		{kp("ab"), kp("cd"), kp("ab"), {Event: systemReady}},
	} {
		f := bootFactsFrom(log)
		if f.KeyProvider != (KeyProvider{}) || f.KeyProviderErr == nil || !strings.Contains(f.KeyProviderErr.Error(), "twice") {
			t.Fatalf("got %+v", f)
		}
	}
}

func TestParseKeyProvider(t *testing.T) {
	for _, tc := range []struct {
		payload string
		want    KeyProvider
		err     string
	}{
		{`{"name":"kms","id":"AbCd"}`, KeyProvider{"kms", "AbCd"}, ""},
		{`{"name":"local-sgx","id":""}`, KeyProvider{"local", ""}, ""},
		{`{"name":"kms","id":"xyz"}`, KeyProvider{}, "not hex"},
		{`{"name":"vault","id":""}`, KeyProvider{}, "does not know"},
		{`kms`, KeyProvider{}, "not JSON"},
	} {
		got, err := parseKeyProvider([]byte(tc.payload))
		if got != tc.want || (tc.err == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.err)) {
			t.Errorf("%s: got %+v, %v", tc.payload, got, err)
		}
	}
	// A key-provider event that cannot be parsed is reported, not dropped silently.
	f := bootFactsFrom([]rtmr3Entry{{Event: evKeyProvider, payload: []byte(`nope`)}})
	if f.KeyProviderErr == nil || f.KeyProvider != (KeyProvider{}) {
		t.Fatalf("got %+v", f)
	}
}

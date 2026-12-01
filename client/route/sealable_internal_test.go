package route

import (
	"encoding/json"
	"testing"
)

// dropUnsealable skips exactly the candidates the router marks sealable:false,
// in order; a candidate without the field (an older router) is kept.
func TestDropUnsealable(t *testing.T) {
	var got []previewProvider
	if err := json.Unmarshal([]byte(`[
		{"address":"0x00000000e585ac23f1689fd3073c6ceceb21b0a0","provider_identity":"baidu","endpoint":"http://10.0.0.3:3000","canonical_id":"glm-5.3-flash","sealable":false},
		{"address":"0x2161583F7Ba3A01C011987e418f8cE957649348c","endpoint":"https://broker.example","canonical_id":"glm-5.3-flash","sealable":true},
		{"address":"0x00000000e585ac23f1689fd3073c6ceceb21b0a0","provider_identity":"tencent","endpoint":"http://10.0.0.3:3000","canonical_id":"glm-5.3-flash","sealable":false},
		{"address":"0x1111111111111111111111111111111111111111","endpoint":"https://old-router.example","canonical_id":"glm-5.3-flash"}
	]`), &got); err != nil {
		t.Fatal(err)
	}
	kept := dropUnsealable(got)
	if len(kept) != 2 {
		t.Fatalf("kept %d candidates, want 2: %+v", len(kept), kept)
	}
	if kept[0].Address != "0x2161583F7Ba3A01C011987e418f8cE957649348c" || kept[1].Address != "0x1111111111111111111111111111111111111111" {
		t.Errorf("kept %s, %s; want the sealable one, then the one without the field, in order", kept[0].Address, kept[1].Address)
	}
	if len(got) != 4 {
		t.Errorf("the input was modified: %d candidates", len(got))
	}
	if out := dropUnsealable(got[:1]); len(out) != 0 {
		t.Errorf("a list of only unsealable candidates must come back empty, got %+v", out)
	}
}

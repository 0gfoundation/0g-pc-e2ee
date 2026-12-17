package route

import (
	"encoding/json"
	"testing"
)

// Without a local policy the gateway skips exactly the candidates whose address carries the supply
// line prefix (in either case), keeping the order of the rest.
func TestDropSupplyLines(t *testing.T) {
	var got []previewProvider
	if err := json.Unmarshal([]byte(`[
		{"address":"0x00000000e585ac23f1689fd3073c6ceceb21b0a0","provider_identity":"baidu","endpoint":"http://10.0.0.3:3000","canonical_id":"glm-5.3-flash"},
		{"address":"0x2161583F7Ba3A01C011987e418f8cE957649348c","endpoint":"https://broker.example","canonical_id":"glm-5.3-flash"},
		{"address":"0X00000000E585AC23F1689FD3073C6CECEB21B0A0","provider_identity":"tencent","endpoint":"http://10.0.0.3:3000","canonical_id":"glm-5.3-flash"},
		{"address":"0x0000000a11111111111111111111111111111111","endpoint":"https://other-broker.example","canonical_id":"glm-5.3-flash"}
	]`), &got); err != nil {
		t.Fatal(err)
	}
	kept := TeeLines(nil).candidates(got)
	if len(kept) != 2 {
		t.Fatalf("kept %d candidates, want 2: %+v", len(kept), kept)
	}
	if kept[0].Address != "0x2161583F7Ba3A01C011987e418f8cE957649348c" || kept[1].Address != "0x0000000a11111111111111111111111111111111" {
		t.Errorf("kept %s, %s; want the two brokers, in order", kept[0].Address, kept[1].Address)
	}
	if len(got) != 4 {
		t.Errorf("the input was modified: %d candidates", len(got))
	}
	if out := TeeLines(nil).candidates(got[:1]); len(out) != 0 {
		t.Errorf("a list of only supply lines must come back empty, got %+v", out)
	}
}

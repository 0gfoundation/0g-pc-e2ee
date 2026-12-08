//go:build registryrecord

package registry

import (
	"encoding/json"
	"net/http"
	"os"
	"testing"
)

// TestRecord runs every case against the live anvil that testdata/record.sh set up,
// checks it, and writes the traffic to testdata/rpc.json.
func TestRecord(t *testing.T) {
	url := os.Getenv("REGISTRY_RECORD_RPC")
	if url == "" {
		t.Skip("REGISTRY_RECORD_RPC not set; run testdata/record.sh")
	}
	s := loadScenario(t)
	rec := &recorder{tape: map[string]json.RawMessage{}}
	hc := &http.Client{Transport: rec}
	for _, c := range checkCases {
		c.assert(t, s, c.run(s, url, hc))
	}
	if t.Failed() {
		return
	}
	if err := rec.write("testdata/rpc.json"); err != nil {
		t.Fatal(err)
	}
}

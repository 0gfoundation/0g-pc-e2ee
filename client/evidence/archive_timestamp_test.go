package evidence

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

// V3 with timestamps (§5.4, §7), the DCAP and Sigstore checks faked: which timestamp
// counts, what floor the capture is evaluated at, and what a record without one gets.
func TestCheckQuoteTimestamps(t *testing.T) {
	quoteJSON := []byte(`{"quote":"…"}`)
	digest := sha256.Sum256(quoteJSON)
	notBefore := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	early := time.Date(2026, 12, 7, 7, 0, 0, 0, time.UTC)
	late := early.Add(24 * time.Hour)
	issued := time.Date(2026, 12, 7, 6, 34, 32, 0, time.UTC)

	// A timestamp file's content names the time it vouches for; "other" is over
	// another artifact and "junk" does not verify.
	verifyTS := func(d [32]byte, b []byte) (time.Time, string, error) {
		switch {
		case d != digest:
			return time.Time{}, "", errors.New("wrong artifact")
		case bytes.Equal(b, []byte("early")):
			return early, "https://github.com/o/r/.github/workflows/a.yml@refs/heads/main", nil
		case bytes.Equal(b, []byte("late")):
			return late, "someone", nil
		}
		return time.Time{}, "", errors.New("does not verify")
	}
	var gotFloor time.Time
	verifyQuote := func(raw, capture []byte, floor time.Time) (time.Time, bool, error) {
		gotFloor = floor
		if floor.After(issued) {
			return floor, false, nil
		}
		return issued, false, nil
	}
	cfg := ArchiveConfig{VerifyQuote: verifyQuote, VerifyTimestamp: verifyTS}

	rec := func(stamps map[string]string) fstest.MapFS {
		fsys := fstest.MapFS{"r/collateral/20261207T072019Z.json": {Data: []byte("{}")}}
		for n, c := range stamps {
			fsys["r/timestamps/"+n] = &fstest.MapFile{Data: []byte(c)}
		}
		return fsys
	}

	for _, c := range []struct {
		name      string
		stamps    map[string]string
		cfg       ArchiveConfig
		want      Outcome
		wantFloor time.Time
		wantTS    time.Time
		detail    string
	}{
		{"earliest verified timestamp counts", map[string]string{
			"20261208T070000Z.sigstore.json": "late", "20261207T070000Z.sigstore.json": "early",
			"20261201T000000Z.sigstore.json": "junk"},
			cfg, Pass, early, early, "quote timestamped by 2026-12-07T07:00:00Z (20261207T070000Z.sigstore.json)"},
		{"no timestamp: verifies, but only incomplete", nil,
			cfg, Incomplete, notBefore, time.Time{}, "the record has no timestamp"},
		{"only timestamps that do not verify", map[string]string{"a.sigstore.json": "junk"},
			cfg, Incomplete, notBefore, time.Time{}, "no timestamp verifies (a.sigstore.json: does not verify)"},
		{"a file without the suffix is not a timestamp", map[string]string{"a.json": "early"},
			cfg, Incomplete, notBefore, time.Time{}, "the record has no timestamp"},
		{"timestamps not checked", map[string]string{"a.sigstore.json": "early"},
			ArchiveConfig{VerifyQuote: verifyQuote}, Incomplete, notBefore, time.Time{}, "timestamps were not checked"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var r RecordResult
			gotFloor = time.Time{}
			s := checkQuote(rec(c.stamps), "r", []byte{4, 0}, quoteJSON, notBefore, c.cfg, &r)
			if s.Outcome != c.want || !strings.Contains(s.Detail, c.detail) {
				t.Fatalf("%s: %s, want %s containing %q", s.Outcome, s.Detail, c.want, c.detail)
			}
			if !gotFloor.Equal(c.wantFloor) {
				t.Errorf("evaluated with floor %s, want %s", gotFloor, c.wantFloor)
			}
			if !r.Timestamp.Equal(c.wantTS) {
				t.Errorf("timestamp %s, want %s", r.Timestamp, c.wantTS)
			}
		})
	}
}

// A timestamp never rescues a quote that fails DCAP: the failure stands.
func TestCheckQuoteTimestampDoesNotRescueAFailure(t *testing.T) {
	quoteJSON := []byte("q")
	cfg := ArchiveConfig{
		VerifyQuote: func(raw, capture []byte, floor time.Time) (time.Time, bool, error) {
			return floor, false, errors.New("signature does not verify")
		},
		VerifyTimestamp: func(d [32]byte, b []byte) (time.Time, string, error) { return time.Now(), "", nil },
	}
	fsys := fstest.MapFS{
		"r/collateral/c.json":          {Data: []byte("{}")},
		"r/timestamps/t.sigstore.json": {Data: []byte("t")},
	}
	var r RecordResult
	if s := checkQuote(fsys, "r", []byte{4, 0}, quoteJSON, time.Time{}, cfg, &r); s.Outcome != Fail {
		t.Fatalf("%s: %s, want fail", s.Outcome, s.Detail)
	}
	fsys = fstest.MapFS{"r/collateral/c.json": {Data: []byte("{}")}}
	if s := checkQuote(fsys, "r", []byte{4, 0}, quoteJSON, time.Time{}, cfg, &r); s.Outcome != Fail {
		t.Fatalf("without a timestamp: %s: %s, want fail", s.Outcome, s.Detail)
	}
}

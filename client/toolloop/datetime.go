package toolloop

import (
	"encoding/json"
	"path"
	"time"
	_ "time/tzdata" // the zones, where the system the gateway runs on has none
)

// The datetime tool (0g:datetime) tells the model the current date and time. It
// is the one tool the gateway runs itself: no call goes out, so it has no
// provider, no Call and no fee, and its result is not in x_0g_trace.

// datetimeSpec is the caller's datetime options.
type datetimeSpec struct {
	zone *time.Location
}

// loadZone is the time zone name, an IANA one, or UTC when it is none. "Local" is
// none: it would be the gateway's own zone. Nor is another way to write a
// zone's path, or another file of the zone directory ("posixrules",
// "localtime", "right/…"): every IANA name begins with a capital. "Factory" is
// IANA's name for no zone.
func loadZone(name string) *time.Location {
	if name == "" || name[0] < 'A' || name[0] > 'Z' || path.Clean(name) != name || name == "Local" || name == "Factory" {
		return time.UTC
	}
	zone, err := time.LoadLocation(name)
	if err != nil {
		return time.UTC
	}
	return zone
}

// zoneOption is the timezone a datetime entry asks for, "" when it names none
// that is a string. Like web_fetch's options (parseFetchOptions) it is under
// "parameters" whenever that is there at all, else beside the type.
func zoneOption(entry json.RawMessage) string {
	var o struct {
		Timezone string `json:"timezone"`
	}
	if json.Unmarshal(entryOptions(entry), &o) != nil {
		return ""
	}
	return o.Timezone
}

// datetimeLayout is RFC 3339 with milliseconds; UTC's offset is written "Z".
const datetimeLayout = "2006-01-02T15:04:05.000Z07:00"

// now answers a datetime call.
func (s *datetimeSpec) now(at time.Time) result {
	b, _ := json.Marshal(struct {
		Datetime string `json:"datetime"`
		Timezone string `json:"timezone"`
	}{at.In(s.zone).Format(datetimeLayout), s.zone.String()})
	return result{text: string(b)}
}

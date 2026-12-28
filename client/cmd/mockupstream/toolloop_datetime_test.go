package main

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/toolloop"
)

const datetimeTool = `,"tools":[{"type":"0g:datetime","parameters":{"timezone":"Asia/Tokyo"}}]`

// The gateway tells the model the time itself, on both surfaces, streamed or
// not: the router sees two model rounds and no tool run, x_0g_trace has the
// rounds' cost alone, and a stream has no comment for it.
func TestToolLoopDatetime(t *testing.T) {
	answer := regexp.MustCompile(`\{\\"datetime\\":\\"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}\+09:00\\",\\"timezone\\":\\"Asia/Tokyo\\"\}`)
	for _, path := range []string{endpoint.Chat.Path, endpoint.Anthropic.Path} {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s stream=%v", path, stream), func(t *testing.T) {
				gw, tp := loopGateway(t, loopOpts{on: map[string]bool{toolloop.NameDatetime: true}})
				more := datetimeTool
				if stream {
					more += `,"stream":true`
				}
				const counted = `tool_loop_calls_total{outcome="success",round="1",tool="datetime"}`
				before := scrape(t, counted)
				resp, raw := post(t, gw, path, userTurn("MOCKTOOL 1 current_datetime {}", more))
				// A stream's chunks cut the text the fixture answers with.
				if resp.StatusCode != http.StatusOK || !stream && !answer.Match(raw) || !strings.Contains(string(raw), "Asia/Tokyo") {
					t.Fatalf("%d %s", resp.StatusCode, raw)
				}
				if n, runs := len(tp.to(path)), len(tp.to("/v1/tools/run")); n != 2 || runs != 0 {
					t.Errorf("%d rounds, %d tool runs", n, runs)
				}
				body := string(raw)
				if !strings.Contains(body, `"x_0g_trace"`) || strings.Contains(body, "_search_cost") || strings.Contains(body, "_fetch_cost") || strings.Contains(body, ": 0g ") {
					t.Errorf("answer %s", raw)
				}
				if !stream && chargesOf(decode(t, raw)) != "model*2" {
					t.Errorf("charges %q", chargesOf(decode(t, raw)))
				}
				if got := scrape(t, counted) - before; got != 1 {
					t.Errorf("counted %v", got)
				}
				noRoundHeaders(t, resp)
			})
		}
	}
}

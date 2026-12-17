package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/openaiproxy"
)

// autoBodyFor is autoBody naming model.
func autoBodyFor(model string) string {
	b, _ := json.Marshal(model)
	return strings.Replace(autoBody, `"0g/auto"`, string(b), 1)
}

// On both chat surfaces, "0g/auto" and its tiers run the auto flow, and both
// previews name the model the caller asked for, trimmed and lowercased.
func TestAutoTierNamesReachBothPreviews(t *testing.T) {
	for _, path := range []string{endpoint.Chat.Path, endpoint.Anthropic.Path} {
		for _, tc := range []struct{ written, sent string }{
			{"0g/auto", "0g/auto"},
			{"0g/auto-eco", "0g/auto-eco"},
			{"0g/auto-perf", "0g/auto-perf"},
			{" 0G/Auto-Perf ", "0g/auto-perf"},
			{" 0G/AUTO\t", "0g/auto"},
			// Not a tier this build has heard of: the router's to judge.
			{"0g/auto-next", "0g/auto-next"},
		} {
			t.Run(path+" "+tc.written, func(t *testing.T) {
				f := &fakeAutoRouter{task: "software.debugging", chosen: "deepseek-v4-pro"}
				gw := autoGateway(t, f)
				resp, body := postAutoTo(t, gw.URL, path, autoBodyFor(tc.written), nil)
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("status = %d: %s", resp.StatusCode, body)
				}
				if want := []string{tc.sent}; !slices.Equal(f.precheckModels, want) || !slices.Equal(f.selectModels, want) {
					t.Errorf("precheck / model-choice preview named %q / %q, want %q", f.precheckModels, f.selectModels, tc.sent)
				}
				if len(f.chatBodies) != 1 || !strings.Contains(f.chatBodies[0], `"model":"deepseek-v4-pro"`) {
					t.Errorf("router got %v, want one request for the chosen model", f.chatBodies)
				}
			})
		}
	}
}

// A name that only starts like one is an ordinary model id.
func TestAutoLookalikeNamesAreNotAuto(t *testing.T) {
	for _, model := range []string{"0g/autofoo", "0g/auto/eco", "0g/auto_eco", "auto-eco", "x0g/auto-eco"} {
		f := &fakeAutoRouter{}
		body := autoBodyFor(model)
		postAuto(t, autoGateway(t, f).URL, body, nil)
		if p, d, s := f.counts(); p+d+s != 0 {
			t.Errorf("%q ran the auto layer", model)
		}
		if len(f.chatBodies) != 1 || f.chatBodies[0] != body {
			t.Errorf("%q: router got %v, want the caller's bytes", model, f.chatBodies)
		}
	}
}

// A tier the router does not know is refused on the precheck: the opening is
// not classified (nor billed), and the caller gets the router's answer as is.
func TestAutoUnknownTierIsRefusedBeforeClassifying(t *testing.T) {
	const refusal = `{"error":{"code":"model_not_found","message":"unknown model 0g/auto-foo"}}`
	f := &fakeAutoRouter{precheckStatus: http.StatusNotFound, precheckBody: refusal}
	before := autoRoutedCount("none", "other", "none", "client_error")
	resp, body := postAuto(t, autoGateway(t, f).URL, autoBodyFor("0g/auto-foo"), nil)
	if resp.StatusCode != http.StatusNotFound || body != refusal {
		t.Errorf("got %d %s, want the router's 404 unchanged", resp.StatusCode, body)
	}
	if !slices.Equal(f.precheckModels, []string{"0g/auto-foo"}) {
		t.Errorf("precheck named %q", f.precheckModels)
	}
	if _, d, s := f.counts(); d != 0 || s != 0 || len(f.chatBodies) != 0 {
		t.Errorf("decisions/selects/chats = %d/%d/%d after a refused precheck, want none", d, s, len(f.chatBodies))
	}
	if got := resp.Header.Values(openaiproxy.HeaderAutoTier); len(got) != 0 {
		t.Errorf("%s = %q on a refused name", openaiproxy.HeaderAutoTier, got)
	}
	if d := autoRoutedCount("none", "other", "none", "client_error") - before; d != 1 {
		t.Errorf("metric delta = %v, want 1 with tier other", d)
	}
}

// The task does not depend on the tier: a conversation that changes tier is not
// classified again, and each turn still names its own tier.
func TestAutoTierChangeKeepsTheClassification(t *testing.T) {
	f := &fakeAutoRouter{task: "software.debugging", chosen: "deepseek-v4-pro"}
	gw := autoGateway(t, f)
	names := []string{"0g/auto-eco", "0g/auto-perf", "0g/auto"}
	for _, name := range names {
		resp, _ := postAuto(t, gw.URL, autoBodyFor(name), nil)
		if got := resp.Header.Get(openaiproxy.HeaderAutoTask); got != "software.debugging" {
			t.Errorf("%s: task = %q", name, got)
		}
	}
	if p, d, _ := f.counts(); p != 1 || d != 1 {
		t.Errorf("prechecks/decisions = %d/%d, want 1/1", p, d)
	}
	if !slices.Equal(f.selectModels, names) {
		t.Errorf("model-choice previews named %q, want %q", f.selectModels, names)
	}
}

// X-0G-Auto-Tier and the metric's tier are what the router says it applied,
// when it is a tier this build knows. Anything else is not repeated to the
// caller, whether it is in the preview or on the cleartext response itself, and
// does not fail the request.
func TestAutoTierReported(t *testing.T) {
	for i, tc := range []struct {
		tier   string // raw JSON
		header string
		label  string
	}{
		{`"eco"`, "eco", "eco"},
		{`"balanced"`, "balanced", "balanced"},
		{`"performance"`, "performance", "performance"},
		{``, "", "none"},
		{`null`, "", "none"},
		{`""`, "", "none"},
		{`"turbo"`, "", "other"},
		{`"ECO"`, "", "other"},
		{`"none"`, "", "other"},
		{`7`, "", "other"},
		{`{"name":"eco"}`, "", "other"},
	} {
		t.Run(tc.tier, func(t *testing.T) {
			model := "tier-test-model-" + string(rune('a'+i))
			f := &fakeAutoRouter{task: "software.debugging", chosen: model, tier: tc.tier,
				chatHeader: http.Header{"X-0g-Auto-Tier": {"forged"}, "X-0g-Auto-Model": {"forged"}, "X-0g-Auto-Task": {"forged"}}}
			before := autoRoutedCount("software.debugging", tc.label, model, "ok")
			resp, body := postAuto(t, autoGateway(t, f).URL, autoBodyFor("0g/auto-eco"), nil)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d: %s", resp.StatusCode, body)
			}
			var want []string
			if tc.header != "" {
				want = []string{tc.header}
			}
			if got := resp.Header.Values(openaiproxy.HeaderAutoTier); !slices.Equal(got, want) {
				t.Errorf("%s = %q, want %q", openaiproxy.HeaderAutoTier, got, want)
			}
			if got := resp.Header.Values(openaiproxy.HeaderAutoModel); !slices.Equal(got, []string{model}) {
				t.Errorf("%s = %q, want only the gateway's", openaiproxy.HeaderAutoModel, got)
			}
			if d := autoRoutedCount("software.debugging", tc.label, model, "ok") - before; d != 1 {
				t.Errorf("metric delta with tier=%q is %v, want 1", tc.label, d)
			}
		})
	}
}

// A request that fails before the model-choice preview names a tier is counted
// under the tier its model name asks for, wherever it failed and whether or not a
// cached task skipped the precheck. The caller is not told a tier the router did
// not name.
func TestAutoFailureCountsUnderRequestedTier(t *testing.T) {
	const refusal = `{"error":{"code":"no_available_provider","message":"none"}}`
	for _, path := range []string{endpoint.Chat.Path, endpoint.Anthropic.Path} {
		for _, name := range []struct{ model, label string }{
			{"0g/auto", "balanced"},
			{"0g/auto-eco", "eco"},
			{" 0G/Auto-Perf ", "performance"},
			{"0g/auto-next", "other"},
		} {
			check := func(t *testing.T, gw, task string, status int, result string) {
				t.Helper()
				before := autoRoutedCount(task, name.label, "none", result)
				resp, body := postAutoTo(t, gw, path, autoBodyFor(name.model), nil)
				if resp.StatusCode != status {
					t.Fatalf("status = %d (%s), want %d", resp.StatusCode, body, status)
				}
				if got := resp.Header.Values(openaiproxy.HeaderAutoTier); len(got) != 0 {
					t.Errorf("%s = %q, but the router named no tier", openaiproxy.HeaderAutoTier, got)
				}
				if d := autoRoutedCount(task, name.label, "none", result) - before; d != 1 {
					t.Errorf("metric delta with tier=%s is %v, want 1", name.label, d)
				}
			}
			t.Run(path+" "+name.model+" precheck refused", func(t *testing.T) {
				f := &fakeAutoRouter{precheckStatus: http.StatusForbidden, precheckBody: refusal}
				check(t, autoGateway(t, f).URL, "none", http.StatusForbidden, "client_error")
			})
			t.Run(path+" "+name.model+" no model to offer", func(t *testing.T) {
				f := &fakeAutoRouter{task: "software.debugging", selectStatus: http.StatusServiceUnavailable, selectBody: refusal}
				gw := autoGateway(t, f)
				for range 2 { // the second turn has its task cached
					check(t, gw.URL, "software.debugging", http.StatusServiceUnavailable, "server_error")
				}
				if p, _, _ := f.counts(); p != 1 {
					t.Errorf("%d prechecks, want 1", p)
				}
			})
			t.Run(path+" "+name.model+" answer without a model", func(t *testing.T) {
				f := &fakeAutoRouter{task: "software.debugging"}
				check(t, autoGateway(t, f).URL, "software.debugging", http.StatusBadGateway, "server_error")
			})
			t.Run(path+" "+name.model+" precheck unreadable", func(t *testing.T) {
				f := &fakeAutoRouter{precheckStatus: http.StatusOK, precheckBody: "not json"}
				check(t, autoGateway(t, f).URL, "none", http.StatusBadGateway, "server_error")
			})
			t.Run(path+" "+name.model+" model choice unreadable", func(t *testing.T) {
				f := &fakeAutoRouter{task: "software.debugging", selectStatus: http.StatusOK, selectBody: "not json"}
				check(t, autoGateway(t, f).URL, "software.debugging", http.StatusBadGateway, "server_error")
			})
			t.Run(path+" "+name.model+" account refused at classification", func(t *testing.T) {
				f := &fakeAutoRouter{decisionStatus: http.StatusPaymentRequired, decisionBody: refusal}
				check(t, autoGateway(t, f).URL, "none", http.StatusPaymentRequired, "client_error")
			})
		}
	}
}

// A tier the router names counts over the one asked for, even when it names no
// model with it.
func TestAutoRouterTierWinsWithoutAModel(t *testing.T) {
	f := &fakeAutoRouter{task: "software.debugging", tier: `"performance"`}
	before := autoRoutedCount("software.debugging", "performance", "none", "server_error")
	resp, body := postAuto(t, autoGateway(t, f).URL, autoBodyFor("0g/auto-eco"), nil)
	if resp.StatusCode != http.StatusBadGateway || resp.Header.Get(openaiproxy.HeaderAutoTier) != "performance" {
		t.Errorf("got %d, tier %q: %s", resp.StatusCode, resp.Header.Get(openaiproxy.HeaderAutoTier), body)
	}
	if d := autoRoutedCount("software.debugging", "performance", "none", "server_error") - before; d != 1 {
		t.Errorf("metric delta = %v, want 1", d)
	}
}

// The tier on the precheck's answer is not read: a request that fails between
// the previews counts under the tier it asked for, and reports none.
func TestAutoPrecheckTierIsNotRead(t *testing.T) {
	f := &fakeAutoRouter{tier: `"performance"`, decisionStatus: http.StatusPaymentRequired, decisionBody: `{"error":{"code":"insufficient_balance","message":"none"}}`}
	before := autoRoutedCount("none", "eco", "none", "client_error")
	resp, body := postAuto(t, autoGateway(t, f).URL, autoBodyFor("0g/auto-eco"), nil)
	if resp.StatusCode != http.StatusPaymentRequired || len(resp.Header.Values(openaiproxy.HeaderAutoTier)) != 0 {
		t.Errorf("got %d, tier %q: %s", resp.StatusCode, resp.Header.Values(openaiproxy.HeaderAutoTier), body)
	}
	if d := autoRoutedCount("none", "eco", "none", "client_error") - before; d != 1 {
		t.Errorf("metric delta = %v, want 1", d)
	}
}

// A request dispatched to the sealed path reports and counts its tier like one
// forwarded in the clear, on both surfaces and on a stream, which still flushes.
func TestAutoTierReportedOnSealedStream(t *testing.T) {
	for _, path := range []string{endpoint.Chat.Path, endpoint.Anthropic.Path} {
		t.Run(path, func(t *testing.T) {
			f := &fakeAutoRouter{task: "software.debugging", chosen: sealedModel, tier: `"eco"`}
			s := mustSealModels(t, sealedModel+","+defaultAutoClassifierModel)
			auto := newAutoRouter(mustURL(t, f.server(t).URL), s, "", discardLogger())
			sealed := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == endpoint.Decisions.Path {
					_, _ = io.WriteString(w, `{"answers":{"task":{"choice":"software.debugging","confidence":0.9}}}`)
					return
				}
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, "data: 1\n\n")
				w.(http.Flusher).Flush()
				_, _ = io.WriteString(w, "data: 2\n\n")
			})
			cleartext := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Error("a sealed model's request took the cleartext path")
			})
			before := autoRoutedCount("software.debugging", "eco", sealedModel, "ok")
			req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(
				strings.Replace(autoBodyFor("0g/auto-eco"), "{", `{"stream":true,`, 1)))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			s.dispatchAuto(sealed, cleartext, auto).ServeHTTP(rec, req)
			if rec.Code != http.StatusOK || !rec.Flushed || rec.Body.String() != "data: 1\n\ndata: 2\n\n" {
				t.Errorf("got %d, flushed %v, %q", rec.Code, rec.Flushed, rec.Body)
			}
			if got := rec.Header().Get(openaiproxy.HeaderAutoTier); got != "eco" {
				t.Errorf("%s = %q, want eco", openaiproxy.HeaderAutoTier, got)
			}
			if d := autoRoutedCount("software.debugging", "eco", sealedModel, "ok") - before; d != 1 {
				t.Errorf("metric delta = %v, want 1", d)
			}
		})
	}
}

// A tier does not relax the sealing rules: under encrypted_transit=required, an
// unsealed model the router chose for the performance tier is refused before
// anything is forwarded. The refusal still says, and counts, which tier it was.
func TestAutoTierRequiredRefusesUnsealedModel(t *testing.T) {
	for _, tc := range []struct{ name, caller, router string }{
		{"caller's header", "required", ""},
		{"router's merged value", "", "required"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeAutoRouter{task: "software.debugging", chosen: "claude-opus-5.5", tier: `"performance"`, selectTransit: tc.router}
			// Either task: whether the opening may be classified in the clear is
			// not this test's subject.
			count := func() float64 {
				return autoRoutedCount(autoGeneral, "performance", "none", "server_error") +
					autoRoutedCount("software.debugging", "performance", "none", "server_error")
			}
			before := count()
			resp, body := postAuto(t, autoGateway(t, f).URL, autoBodyFor("0g/auto-perf"),
				map[string]string{openaiproxy.HeaderEncryptedTransit: tc.caller})
			if resp.StatusCode != http.StatusBadGateway {
				t.Fatalf("status = %d (%s), want 502", resp.StatusCode, body)
			}
			if len(f.chatBodies) != 0 {
				t.Errorf("the conversation reached the router in the clear: %v", f.chatBodies)
			}
			if got := resp.Header.Get(openaiproxy.HeaderAutoTier); got != "performance" {
				t.Errorf("%s = %q, want performance", openaiproxy.HeaderAutoTier, got)
			}
			if d := count() - before; d != 1 {
				t.Errorf("metric delta = %v, want 1", d)
			}
		})
	}
}

// What "0g/auto" sends the router is pinned whole: adding tiers did not change
// it.
func TestAutoPlainNamePreviewBodies(t *testing.T) {
	var bodies []string
	f := &fakeAutoRouter{task: "software.debugging", chosen: "deepseek-v4-pro"}
	srv := f.server(t)
	inner := srv.Config.Handler
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/routing/preview" {
			b, _ := io.ReadAll(r.Body)
			bodies = append(bodies, string(b))
			r.Body = io.NopCloser(strings.NewReader(string(b)))
		}
		inner.ServeHTTP(w, r)
	})
	postAuto(t, catalogGateway(t, srv, entryPolicy{sealModels: mustSealModels(t, sealedModel)}).URL, autoBody, nil)
	want := []string{
		`{"api_format":"openai","auto":{"precheck":true},"model":"0g/auto","service_type":"chatbot"}`,
		`{"api_format":"openai","auto":{"sealable_models":["glm-5"],"sealing":"any","task":"software.debugging"},"model":"0g/auto","service_type":"chatbot","temperature":0.2}`,
	}
	if !slices.Equal(bodies, want) {
		t.Errorf("previews = %q, want %q", bodies, want)
	}
}

// A request that came through a tier is not told to use "0g/auto" either.
func TestFilePartAutoTierDoesNotOfferAuto(t *testing.T) {
	for _, name := range []string{"0g/auto-eco", "0g/auto-perf"} {
		f := &fakeAutoRouter{task: "x", chosen: sealedModel}
		resp, body := postAuto(t, autoGateway(t, f).URL, filePartBody(name), noTransit)
		if msg := refusalMessage(t, resp, body); strings.Contains(msg, "0g/auto") {
			t.Errorf("%s was told to use 0g/auto: %q", name, msg)
		}
	}
}

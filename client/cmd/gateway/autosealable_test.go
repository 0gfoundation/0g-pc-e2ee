package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/openaiproxy"
	"github.com/0gfoundation/0g-pc-e2ee/client/route"
)

// asModel is one model of an asRouter's ranking: its providers, best first.
type asModel struct {
	model     string
	providers []string
}

// asRouter answers a model-choice preview as the 0G Router does: the first model of its
// ranking with a provider that X-0G-Provider-Block does not name and that
// auto.exclude_models does not, with the best 4 of those providers; 400 when there is none.
type asRouter struct {
	ranking []asModel
	// transit is the encrypted_transit of the first answer.
	transit string
	// ignoresBlock is a router that does not read the header; again answers every preview
	// after the first, when set.
	ignoresBlock bool
	again        http.HandlerFunc
	previews     int
}

func (s *asRouter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.previews++
	if s.previews > 1 && s.again != nil {
		s.again(w, r)
		return
	}
	var body struct {
		Auto struct {
			ExcludeModels []string `json:"exclude_models"`
		} `json:"auto"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	block := strings.Split(strings.Join(r.Header.Values(route.ProviderBlockHeader), ","), ",")
	for _, m := range s.ranking {
		var offered []map[string]string
		for _, p := range m.providers {
			if len(offered) < 4 && (s.ignoresBlock || !slices.Contains(block, p)) {
				offered = append(offered, map[string]string{"address": p})
			}
		}
		if len(offered) == 0 || slices.Contains(body.Auto.ExcludeModels, m.model) {
			continue
		}
		transit := ""
		if s.previews == 1 {
			transit = s.transit
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"providers": offered, "auto": map[string]string{"model": m.model}, "encrypted_transit": transit,
		})
		return
	}
	w.WriteHeader(http.StatusBadRequest)
	_, _ = io.WriteString(w, `{"error":{"code":"auto_no_eligible_model"}}`)
}

// asChosen posts an auto request to the auto layer in front of s, and returns the model it
// was dispatched as and how. A provider whose address starts 0x5 is SPML.
func asChosen(t *testing.T, s *asRouter, headers map[string]string) (model, how string) {
	t.Helper()
	router := httptest.NewServer(s)
	t.Cleanup(router.Close)
	seal := mustSealModels(t, sealedModel+","+sealedToo)
	auto := newAutoRouter(mustURL(t, router.URL), seal, "", discardLogger())
	auto.noneSealable = func(_ context.Context, addresses []string) bool {
		return !slices.ContainsFunc(addresses, func(a string) bool { return !strings.HasPrefix(a, "0x5") })
	}
	sent := func(path string) http.Handler {
		return http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			model, how = modelOfSent(t, string(b)), path
		})
	}
	// No user message, so nothing is classified.
	req := httptest.NewRequest(http.MethodPost, endpoint.Chat.Path, strings.NewReader(`{"model":"0g/auto","messages":[]}`))
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	seal.dispatchAuto(sent("sealed"), sent("clear"), auto).ServeHTTP(rec, req)
	if got := rec.Header().Get(openaiproxy.HeaderAutoModel); got != model {
		t.Errorf("%s = %q, sent as %q", openaiproxy.HeaderAutoModel, got, model)
	}
	return model, how
}

// The router ranks a model without telling apart the providers nothing can be sealed to. One
// this gateway seals that has no other is not chosen for a request that must be sealed: it
// would be refused, though the next model can serve it.
func TestAutoPassesOverModelsNobodyCanBeSealedToFor(t *testing.T) {
	spml, tee := []string{"0x51"}, []string{"0x71"}
	preferred := map[string]string{openaiproxy.HeaderEncryptedTransit: "preferred"}
	unavailable := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }
	for name, tc := range map[string]struct {
		s          *asRouter
		headers    map[string]string
		model, how string
		previews   int
	}{
		"the next model": {&asRouter{ranking: []asModel{{sealedModel, spml}, {sealedToo, tee}}}, nil, sealedToo, "sealed", 2},
		"the caller requires sealing": {&asRouter{ranking: []asModel{{sealedModel, spml}, {sealedToo, tee}}},
			map[string]string{openaiproxy.HeaderEncryptedTransit: "required"}, sealedToo, "sealed", 2},
		"several in a row": {&asRouter{ranking: []asModel{{sealedModel, spml}, {sealedToo, []string{"0x52"}}, {clearModel, tee}}},
			nil, clearModel, "clear", 3},
		"one ranked behind them": {&asRouter{ranking: []asModel{{sealedModel, []string{"0x51", "0x52", "0x53", "0x54", "0x71"}}, {sealedToo, tee}}},
			nil, sealedModel, "sealed", 2},
		"one among them":              {&asRouter{ranking: []asModel{{sealedModel, []string{"0x51", "0x71"}}}}, nil, sealedModel, "sealed", 1},
		"a model that is not sealed":  {&asRouter{ranking: []asModel{{clearModel, spml}, {sealedToo, tee}}}, nil, clearModel, "clear", 1},
		"the caller allows the clear": {&asRouter{ranking: []asModel{{sealedModel, spml}, {sealedToo, tee}}}, preferred, sealedModel, "sealed", 1},
		"but the router does not": {&asRouter{ranking: []asModel{{sealedModel, spml}, {sealedToo, tee}}, transit: "required"},
			preferred, sealedToo, "sealed", 2},
		// The sealed path then says why it cannot be served.
		"no other model":           {&asRouter{ranking: []asModel{{sealedModel, spml}}}, nil, sealedModel, "sealed", 2},
		"the router fails":         {&asRouter{ranking: []asModel{{sealedModel, spml}, {sealedToo, tee}}, again: unavailable}, nil, sealedModel, "sealed", 2},
		"it ignores the exclusion": {&asRouter{ranking: []asModel{{sealedModel, spml}, {sealedToo, tee}}, ignoresBlock: true}, nil, sealedModel, "sealed", 2},
	} {
		t.Run(name, func(t *testing.T) {
			model, how := asChosen(t, tc.s, tc.headers)
			if model != tc.model || how != tc.how || tc.s.previews != tc.previews {
				t.Errorf("sent as %q (%s) after %d previews, want %q (%s) after %d", model, how, tc.s.previews, tc.model, tc.how, tc.previews)
			}
		})
	}
}

// The router's required holds whichever of its answers has it: the model it names once asked
// again must still be one this gateway seals.
func TestAutoPassingOverKeepsTheRoutersRequired(t *testing.T) {
	for _, transit := range []string{"required", " Required ", "a value newer than this gateway"} {
		s := &asRouter{ranking: []asModel{{sealedModel, []string{"0x51"}}, {clearModel, []string{"0x71"}}}, transit: transit}
		if model, how := asChosen(t, s, nil); model != "" {
			t.Errorf("%q: sent as %q (%s), want it refused", transit, model, how)
		}
	}
}

func TestAutoSkipsDisabledTeeTLS(t *testing.T) {
	line := "0x000000019ca703412a4823a3892cfaa63b20f9c9"
	s := &asRouter{ranking: []asModel{
		{sealedModel, []string{line}},
		{sealedToo, []string{"0x1111111111111111111111111111111111111111"}},
	}, transit: "required"}
	srv := httptest.NewServer(s)
	defer srv.Close()
	a := newAutoRouter(mustURL(t, srv.URL), mustSealModels(t, sealedModel+","+sealedToo), "", discardLogger())
	a.noneSealable = route.New(srv.URL).NoneSealable
	req := httptest.NewRequest(http.MethodPost, endpoint.Chat.Path, nil)
	req.Header.Set(openaiproxy.HeaderEncryptedTransit, "required")
	pr, status, _, _, err := a.choose(req, "", endpoint.Chat, autoModel, map[string]any{}, nil)
	if err != nil || status != http.StatusOK || pr.Auto.Model != sealedToo || pr.EncryptedTransit != "required" || s.previews != 2 {
		t.Fatalf("choice=%+v status=%d previews=%d err=%v", pr, status, s.previews, err)
	}
}

// What the router lists does not decide how many providers are looked up on chain.
func TestAutoLooksUpAFewProviders(t *testing.T) {
	router := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"auto":{"model":"`+sealedModel+`"},"providers":[{"address":"0x51"}`+strings.Repeat(`,{"address":"0x52"}`, 1000)+`]}`)
	}))
	t.Cleanup(router.Close)
	a := newAutoRouter(mustURL(t, router.URL), mustSealModels(t, sealedModel), "", discardLogger())
	most := 0
	a.noneSealable = func(_ context.Context, addresses []string) bool { most = max(most, len(addresses)); return true }
	r := httptest.NewRequest(http.MethodPost, endpoint.Chat.Path, nil)
	if _, status, _, _, err := a.choose(r, "", endpoint.Chat, autoModel, map[string]any{}, nil); err != nil || status != http.StatusOK {
		t.Fatalf("status %d, %v", status, err)
	}
	if most != maxChoiceProviders {
		t.Errorf("looked up %d providers, want %d", most, maxChoiceProviders)
	}
}

// The gateway hands its auto layer what tells such a model.
func TestGatewayAutoPassesOverModelsNobodyCanBeSealedToFor(t *testing.T) {
	preview := &asRouter{ranking: []asModel{{sealedModel, []string{"0x51"}}, {clearModel, []string{"0x71"}}}}
	sent := make(chan string, 1)
	router := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/routing/preview" {
			preview.ServeHTTP(w, r)
			return
		}
		b, _ := io.ReadAll(r.Body)
		sent <- modelOfSent(t, string(b))
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	t.Cleanup(router.Close)
	gw := catalogGateway(t, router, entryPolicy{sealModels: mustSealModels(t, sealedModel),
		noneSealable: func(_ context.Context, addresses []string) bool { return slices.Equal(addresses, []string{"0x51"}) }})
	resp, body := postRetry(t, gw.URL, endpoint.Chat.Path, `{"model":"0g/auto","messages":[]}`, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	if got := <-sent; got != clearModel {
		t.Errorf("sent as %q, want %q", got, clearModel)
	}
}

// The retry's choice of a model passes over them too.
func TestAutoRetryPassesOverModelsNobodyCanBeSealedToFor(t *testing.T) {
	router := httptest.NewServer(&asRouter{ranking: []asModel{
		{clearModel, []string{"0x71"}}, {sealedModel, []string{"0x51"}}, {clearToo, []string{"0x72"}}}})
	t.Cleanup(router.Close)
	a := newAutoRouter(mustURL(t, router.URL), mustSealModels(t, sealedModel), "", discardLogger())
	a.noneSealable = func(_ context.Context, addresses []string) bool { return slices.Equal(addresses, []string{"0x51"}) }
	r := httptest.NewRequest(http.MethodPost, endpoint.Chat.Path, nil)
	next, _, why := a.retryModel(r, &autoChoice{ep: endpoint.Chat, requested: "0g/auto", auto: map[string]any{}, model: clearModel,
		orig: []byte(retryBody)}, retryReasonContextLength, 0)
	if next != clearToo {
		t.Errorf("retry with %q (%s), want %q", next, why, clearToo)
	}
}

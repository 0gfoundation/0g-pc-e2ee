package main

import (
	"bytes"
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/0gfoundation/0g-pc-e2ee/client/clientip"
	"github.com/0gfoundation/0g-pc-e2ee/client/core"
	"github.com/0gfoundation/0g-pc-e2ee/client/endpoint"
	"github.com/0gfoundation/0g-pc-e2ee/client/openaiproxy"
	"github.com/0gfoundation/0g-pc-e2ee/client/route"
	"github.com/0gfoundation/0g-pc-e2ee/protocol/wire"
)

// Model "0g/auto": the caller asks this gateway to choose the model.
//
// For a chat request (POST /v1/chat/completions or /v1/messages) naming it,
// the gateway takes the conversation's opening — the system prompt and the
// first user message — asks a classifier model which task it is, asks the
// router's route preview which model serves that task for this caller, and
// rewrites `model` to that model. From there the request is exactly one that
// named the model: dispatch seals it if the model is in -seal-models and
// forwards it in the clear otherwise. The router never sees "0g/auto" on an
// inference request. With -auto-retry, a request the chosen model refuses may
// be sent once more to another model, dispatched the same way (autoretry.go).
//
// The router ranks a model by its providers without telling apart those nothing
// can be sealed to. So a chosen model this gateway seals may have no provider to
// seal to, and naming it would only have the request refused; unless the caller
// allows the clear, such a model is passed over (choose).
//
// The router is not trusted, and here it picks the model — so it would also
// pick whether the request is sealed. Under encrypted_transit=required (the
// caller's header, or the router's merged value) a chosen model this gateway
// does not seal is refused, not forwarded. Without it, "0g/auto" promises no
// encryption and the chosen model is dispatched as any request naming it.
//
// # Tiers
//
// "0g/auto-eco", "0g/auto-perf" and every other "0g/auto-…" name are auto
// requests too. Which of them exist is the router's to say: both previews name
// the model the caller asked for, the router ranks the models for that tier, and
// it answers 404 to a name it does not know — on the precheck, where there is one,
// so before the opening is sent to be classified. A new tier is routed without a change here.
// The tier the router says it applied is reported in X-0G-Auto-Tier and the
// metrics when it is one this build knows (autoTierLabel); a request that fails
// before the model-choice preview says so is counted under the tier its name asks
// for (requestedTierLabel). The tier has no say in anything else: the task does not
// depend on it (one classification serves every tier), and neither do the
// sealing rules.
//
// # The classification
//
// The opening (classifierSystemBytes + classifierUserBytes, truncated) goes to
// the classifier at POST /v1/decisions through this gateway's own dispatch, so
// it is sealed exactly when a caller's request naming the classifier would be:
// when the classifier is in -seal-models.
//
// The opening crosses the router in the clear only when the caller's own
// X-0G-Encrypted-Transit allows it with "off" or "preferred": a sealed
// classification falls back to the clear on those, and a classifier outside
// -seal-models is used only for such callers. For anyone else that
// classifier is not called; the task is "general" and nothing is sent. Whenever the
// opening has gone out, the response says how (X-0G-Auto-Classifier-E2EE:
// sealed or none).
//
// It is sent once per conversation — the task is cached by credential and
// opening, and later turns share the opening — and not at all when the
// request could not use auto anyway (a precheck preview runs first) or the
// caller pinned a provider.
//
// The cache keeps a conversation on one task within one gateway instance and
// one credential, for the cache TTL. A conversation can still change model:
// on another instance, after a credential change (a refreshed JWT), when its
// entry expires or is evicted (a cached failure after autoFailureTTL), when a
// turn that was not classified (pinned provider, no consent to cleartext) is
// followed by one that is, or when the router's ranking for the task changes
// (the model is chosen again every turn).
//
// The classification is a normal inference request on the caller's own
// credential: the router authenticates and bills it, applies the caller's
// rules to it, and the caller pays for it.
//
// Enabled whenever -seal-models is a list (the only configuration that has
// models to choose between sealed and not). A list that seals the chat
// surface whole (chatbot:*) sends chat requests to the sealed path before the
// auto layer sees them, so "0g/auto" does not work there; the router's
// features.auto_routing
// decides whether it does anything (the precheck answers 404 or 400 when off).

const (
	// autoModel is the model id that asks for auto routing, and
	// autoTierPrefix starts the ids that ask for it in a tier (see "Tiers").
	autoModel      = "0g/auto"
	autoTierPrefix = autoModel + "-"
	// autoGeneral is the task for a request that was not classified.
	autoGeneral = "general"

	// defaultAutoClassifierModel answers the classification question.
	defaultAutoClassifierModel = "vela-2.0-9b"

	// The opening sent to be classified, in bytes so the classifier's input,
	// and so its latency and cost, has a fixed bound whatever the script.
	classifierSystemBytes = 2000
	classifierUserBytes   = 6000

	// classifierTimeout bounds the classification call; on expiry the request
	// goes on as "general". Measured against staging: a cleartext call peaked
	// at 2.6 s; sealed adds about 0.25 s warm, and an instance's first sealed
	// call took 2.5-3.5 s.
	classifierTimeout = 5 * time.Second
	// autoPreviewTimeout bounds each of the two preview calls.
	autoPreviewTimeout = 10 * time.Second

	autoCacheEntries = 10000
	autoCacheTTL     = 24 * time.Hour
	// autoFailureTTL is how long a failed classification is remembered as
	// "general": long enough that a conversation does not switch model on
	// every turn while the classifier is failing, short enough to retry soon.
	// (Within one instance; see "The classification" above.)
	autoFailureTTL = time.Hour

	// maxMoreChoices is how many more previews one model choice asks for to get
	// past models with no provider to seal to (choose).
	maxMoreChoices = 3
	// maxChoiceProviders is how many of a chosen model's providers choose looks up,
	// on chain: twice what the router offers, whatever it sends.
	maxChoiceProviders = 8

	maxAutoControlBody = 1 << 20
)

// autoTaskCategories are the classifier's choices, each with the description
// the classifier reads. The tags are OpenRouter's task taxonomy (2026-11, its
// per-task leaderboard), minus the media.* and retrieval.* tags no chat request
// is: the router ranks models per tag and must list the same ones
// (0g-router pkg/autoroute Categories). A tag the router does not know routes as
// "general", so deploy the router first when they change. The descriptions are
// ours; OpenRouter publishes only the tags.
var autoTaskCategories = []struct{ tag, desc string }{
	{"assistance.advice_coaching", "Personal or professional advice, coaching or recommendations for the user's own situation (career, habits, relationships, choices)"},
	{"assistance.casual_conversation", "Casual chit-chat, greetings, small talk or open-ended conversation with no specific task"},
	{"assistance.service_issue_resolution", "Handling a customer's service issue, complaint, order, refund or account problem (customer support)"},
	{"assistance.transactional_assistance", "Doing a concrete everyday errand for the user: booking, ordering, scheduling, filling in a form, writing a short message to send"},
	{"assistance.workflow_control", "Acting as an agent: carrying out a multi-step task end to end, choosing and calling tools / functions / APIs, browsing or searching the web, operating other systems"},
	{"creative.creative_writing", "Writing fiction, poetry, song lyrics, scripts or other creative prose"},
	{"creative.interactive_roleplay", "Role-play, interactive fiction or playing a character in an ongoing conversation"},
	{"data.analysis", "Analysing data the user gives (tables, numbers, logs, datasets) for patterns, trends, statistics or insights"},
	{"data.classification_tagging", "Assigning labels, categories, sentiment or tags to given items"},
	{"data.evaluation", "Judging, scoring, grading or comparing given items against criteria (rating answers, evaluating model outputs)"},
	{"data.extraction", "Pulling structured fields or entities out of unstructured text or documents"},
	{"data.reconciliation_consolidation", "Matching, merging, de-duplicating or reconciling records from several sources into one consistent set"},
	{"data.transformation", "Converting, reformatting, cleaning or reshaping data between formats (JSON, CSV, tables, schemas)"},
	{"data.visualization", "Producing charts, graphs or dashboards from data, or the code / spec that draws them"},
	{"information.context_grounded_qa", "Answering a question from documents, text or other context the user provides, not from general knowledge"},
	{"information.explanation_tutoring", "Explaining or teaching a concept step by step, tutoring, helping the user learn or understand something"},
	{"information.factual_qa", "Answering a factual or general-knowledge question"},
	{"information.math_logic", "Solving mathematical problems, proofs, calculations or logic puzzles"},
	{"information.planning_decision_support", "Helping plan or decide: weighing options, making a plan, schedule or strategy, recommending a decision"},
	{"information.research_synthesis", "Researching a topic in depth and synthesising it into a report, literature review or analysis"},
	{"software.architecture_requirements_planning", "Designing software architecture or systems, or writing requirements, specs or technical plans before coding"},
	{"software.code_explanation_documentation", "Explaining what code does or how a codebase is structured, or writing code comments and documentation"},
	{"software.code_review", "Reviewing code for quality, bugs, style or correctness"},
	{"software.database_sql", "Writing or optimizing SQL queries, database schemas or migrations"},
	{"software.debugging", "Finding and fixing the cause of an error, crash, failing test or wrong behaviour in code"},
	{"software.implementation", "Writing new code: implementing a function, class, script, feature or UI, or editing files in a codebase"},
	{"software.infrastructure_devops", "Infrastructure and operations: Dockerfiles, Kubernetes, Terraform, CI/CD, shell commands, servers, deployments, monitoring"},
	{"software.refactoring_optimization", "Restructuring, cleaning up or speeding up existing code without changing what it does"},
	{"software.security_assessment", "Assessing code, systems or configurations for security vulnerabilities and risks"},
	{"software.testing_verification", "Writing or running tests, test cases or other checks that code works as intended"},
	{"writing.drafting", "Writing new non-fiction prose: articles, blog posts, marketing copy, emails, reports"},
	{"writing.rewriting_editing", "Rewriting, editing, proofreading, shortening or changing the tone of text the user gives"},
	{"writing.summarization", "Condensing a given text into a shorter summary"},
	{"writing.translation_localization", "Translating text from one language to another, or adapting it for a locale"},
}

const classifierInstructions = "Which task category best describes what the user is asking the assistant to do? The state holds the assistant's system prompt (if any) and the user's first message."

// classifierRestrictionHeaders are the caller's headers that RESTRICT where a
// request may go; the classification carries them so a provider the caller
// excluded never sees the opening. Preferences (sort, fallbacks, pins) are
// not forwarded: they are about the main model.
var classifierRestrictionHeaders = []string{
	"X-0G-Provider-Trust-Mode", "X-0G-Provider-Allow", "X-0G-Provider-Block",
	"X-0G-Provider-Max-Price-Usd-Prompt", "X-0G-Provider-Max-Price-Usd-Completion", "X-0G-Provider-Max-Price-Usd-Image",
	"X-0G-Encrypted-Transit",
}

type autoRouter struct {
	previewURL string
	client     *http.Client
	classifier string
	// classifierSealed: the classification is dispatched to the sealed path
	// (the classifier is in -seal-models). That path can still forward it in
	// the clear at the caller's own request; see classify.
	classifierSealed bool
	// decide serves the classification: the gateway's model dispatch, which
	// seals it or forwards it in the clear as it would a caller's request.
	// Set by dispatchAuto.
	decide http.Handler
	// seals reports whether the dispatch seals a model (sealModels.seals). The
	// chosen model comes from the router, which is not trusted: under
	// encrypted_transit=required it must be one this gateway seals.
	seals    func(model string) bool
	sealable []string
	// retry: send a request the chosen model refused once more, to another
	// model (-auto-retry; autoretry.go).
	retry bool
	// providers, when set, adds the providers a cleartext request may not be routed to
	// to the preview: the model it chooses must have one left.
	providers route.CleartextProviders
	// noneSealable, when set, reports whether nothing can be sealed to any of the
	// providers at addresses (route.Router.NoneSealable); see choose.
	noneSealable func(ctx context.Context, addresses []string) bool
	cache        *autoTaskCache
	logger       *slog.Logger
}

// newAutoRouter returns nil — auto off — unless s is a model list.
func newAutoRouter(routerTarget *url.URL, s sealModels, classifier string, logger *slog.Logger) *autoRouter {
	if routerTarget == nil || s.off || s.all() {
		return nil
	}
	if classifier == "" {
		classifier = defaultAutoClassifierModel
	}
	sealable := make([]string, 0, len(s.allow))
	for m := range s.allow {
		sealable = append(sealable, m)
	}
	base := strings.TrimRight(routerTarget.String(), "/")
	return &autoRouter{
		previewURL:       base + "/v1/routing/preview",
		client:           &http.Client{Transport: core.NewPooledTransport()},
		classifier:       classifier,
		classifierSealed: s.seals(classifier) || s.surfaces[endpoint.Decisions.Path] != "",
		seals:            s.seals,
		sealable:         sealable,
		cache:            newAutoTaskCache(autoCacheEntries),
		logger:           logger,
	}
}

// autoModelName is model as it is compared and sent to the router: trimmed and
// lowercased.
func autoModelName(model string) string { return strings.ToLower(strings.TrimSpace(model)) }

// isAutoRequest reports whether r is a chat request naming "0g/auto" or a tier
// of it.
func isAutoRequest(r *http.Request, model string) bool {
	return r.Method == http.MethodPost &&
		(r.URL.Path == endpoint.Chat.Path || r.URL.Path == endpoint.Anthropic.Path) &&
		isAutoModel(model)
}

// isAutoModel reports whether model names auto routing: "0g/auto" or a tier of
// it ("0g/auto-…", whether or not the router knows that tier). The catalog's
// `e2ee` field (catalogstamp.go) reads it too, so the two cannot disagree on
// which model the dispatcher replaces before it consults the seal list.
func isAutoModel(model string) bool {
	name := autoModelName(model)
	return name == autoModel || strings.HasPrefix(name, autoTierPrefix)
}

// autoChoice is what resolve decided for a request: the model, the body naming
// it, and what a retry (autoretry.go) asks the router again with.
type autoChoice struct {
	ep endpoint.Endpoint
	// req is the parsed request, for deciding whether it may be retried; the
	// dispatch drops it before sending (see retryModel).
	req wire.Request
	// requested is the auto model the caller named (autoModelName).
	requested string
	// auto is the model-choice preview's auto object.
	auto map[string]any
	// transit is the encrypted_transit the model-choice preview answered.
	transit string
	model   string
	body    []byte
	// orig is the request as the caller sent it. A retry rewrites it again
	// rather than keep body; serveWithRetry says how long it is held.
	orig []byte
}

// resolve chooses the model for an auto request naming requested, and returns
// body with `model` rewritten to it. On ok=false the response has been written.
func (a *autoRouter) resolve(w *autoOutcome, r *http.Request, requested string, body []byte) (choice *autoChoice, ok bool) {
	ep := endpoint.Chat
	if r.URL.Path == endpoint.Anthropic.Path {
		ep = endpoint.Anthropic
	}
	var req wire.Request
	if err := json.Unmarshal(body, &req); err != nil {
		openaiproxy.WriteError(w, http.StatusBadRequest, "gateway", "request body is not a JSON object")
		return nil, false
	}
	requested = autoModelName(requested)
	opening := parseOpening(req)
	cred := openaiproxy.Credential(r)
	// classified: this conversation's opening has gone to the classifier,
	// this turn or an earlier one (a cached task); inClear: it went to the
	// router in the clear.
	task, classified, inClear := autoGeneral, false, false

	switch {
	case opening.user == "":
		// Nothing to classify.
	case pinsProvider(r.Header, req):
		// The pin is for the main model; the classifier cannot be sent there,
		// and sending the opening anywhere else goes against the pin.
	case !a.classifierSealed && !callerAllowsClear(r):
		// The classification would cross the router in the clear, and only
		// the caller's own header may allow that.
	default:
		key := a.cacheKey(cred, opening.input())
		if t, clear, hit := a.cache.get(key); hit {
			task, classified, inClear = t, true, clear
			break
		}
		// The body's provider object (routing preferences, no content) rides
		// along, so a trust mode in it is checked before anything goes out.
		var preReq wire.Request
		if p, ok := req["provider"]; ok {
			preReq = wire.Request{"provider": p}
		}
		pre, status, rbody, rh, err := a.preview(r, cred, ep, requested, map[string]any{"precheck": true}, preReq, nil)
		if err != nil {
			openaiproxy.WriteError(w, http.StatusBadGateway, "gateway", "route preview failed")
			return nil, false
		}
		if status != http.StatusOK {
			relayRouterError(w, status, rbody, rh)
			return nil, false
		}
		if strings.EqualFold(pre.EncryptedTransit, "required") && !a.classifierSealed {
			// The opening may not leave in the clear at all.
			break
		}
		classified = true
		t, clear, accountRefusal, ttl := a.classify(r, cred, req, opening.input())
		inClear = clear
		if accountRefusal != nil {
			markClassified(w, inClear)
			relayRouterError(w, accountRefusal.status, accountRefusal.body, accountRefusal.header)
			return nil, false
		}
		task = t
		// A caller that went away cut the classification short; that says
		// nothing about this conversation, so it is not remembered.
		if r.Context().Err() == nil {
			a.cache.put(key, task, inClear, ttl)
		}
	}

	w.Header().Set(openaiproxy.HeaderAutoTask, task)
	if classified {
		w.Header().Set(openaiproxy.HeaderAutoClassifierE2EE, classifierE2EE(inClear))
	}
	// Errors written from here on are this layer's own, not a sealed exchange.
	fail := func() {
		if classified && inClear {
			markPlaintext(w)
		}
	}

	auto := map[string]any{
		"task":            task,
		"sealable_models": a.sealable,
		"sealing":         sealingFor(req, len(body)),
	}
	if len(opening.media) > 0 {
		auto["input_modalities"] = opening.media
	}
	sel, status, rbody, rh, err := a.choose(r, cred, ep, requested, auto, req)
	if err != nil {
		fail()
		openaiproxy.WriteError(w, http.StatusBadGateway, "gateway", "route preview failed")
		return nil, false
	}
	// The tier is the router's word, so only a known one is repeated to the
	// caller. A refusal carries none and keeps the requested tier in the metric;
	// a choice made without one is counted as that.
	tier := autoTierLabel(sel.Auto.Tier)
	if tier != "none" || sel.Auto.Model != "" {
		w.tier = tier
	}
	if isAutoTier(tier) {
		w.Header().Set(openaiproxy.HeaderAutoTier, tier)
	}
	if status != http.StatusOK || sel.Auto.Model == "" {
		fail()
		if status == http.StatusOK {
			openaiproxy.WriteError(w, http.StatusBadGateway, "gateway", "route preview chose no model")
			return nil, false
		}
		relayRouterError(w, status, rbody, rh)
		return nil, false
	}
	model := sel.Auto.Model
	// The router chose the model, and with it whether dispatch seals this
	// request or forwards it in the clear. Under encrypted_transit=required —
	// the caller's own header, or the router's merged value, which can only be
	// stricter — a model this gateway does not seal is refused here: the
	// cleartext path forwards the conversation to the router as it is, and the
	// router's own check would come after it already had it.
	if transitRequired(r, sel.EncryptedTransit) && !a.seals(model) {
		fail()
		a.logger.Warn("auto routing chose a model that is not sealed under encrypted_transit=required", "model", model)
		openaiproxy.WriteError(w, http.StatusBadGateway, "gateway",
			"route preview chose a model that cannot be sent end-to-end encrypted, and encrypted_transit is required")
		return nil, false
	}
	out, err := setModel(body, model)
	if err != nil {
		fail()
		openaiproxy.WriteError(w, http.StatusBadRequest, "gateway", "request body is not a JSON object")
		return nil, false
	}
	w.Header().Set(openaiproxy.HeaderAutoModel, model)
	a.logger.Debug("auto routing", "task", task, "tier", w.tier, "model", model, "classified", classified, "classified_in_clear", inClear)
	return &autoChoice{ep: ep, req: req, requested: requested, auto: auto, transit: sel.EncryptedTransit, model: model, body: out, orig: body}, true
}

// callerAllowsClear reports whether the caller's own X-0G-Encrypted-Transit
// allows a cleartext request: off or preferred.
func callerAllowsClear(r *http.Request) bool {
	switch strings.ToLower(strings.TrimSpace(r.Header.Get(openaiproxy.HeaderEncryptedTransit))) {
	case "off", "preferred":
		return true
	}
	return false
}

// transitRequired reports whether encrypted_transit is required for r: by the
// caller's own X-0G-Encrypted-Transit, or by the router's merged value (which
// may only make it stricter, so it is honoured but never relaxes anything).
func transitRequired(r *http.Request, routerTransit string) bool {
	return strings.EqualFold(strings.TrimSpace(r.Header.Get(openaiproxy.HeaderEncryptedTransit)), "required") ||
		strings.EqualFold(strings.TrimSpace(routerTransit), "required")
}

// classifierE2EE is X-0G-Auto-Classifier-E2EE for a classified conversation.
func classifierE2EE(inClear bool) string {
	if inClear {
		return openaiproxy.E2EEValueNone
	}
	return openaiproxy.E2EEValueSealed
}

// markClassified labels a response this layer writes after classifying: the
// disclosure header, and X-0G-E2EE none when the opening went out in the clear.
func markClassified(w http.ResponseWriter, inClear bool) {
	w.Header().Set(openaiproxy.HeaderAutoClassifierE2EE, classifierE2EE(inClear))
	if inClear {
		markPlaintext(w)
	}
}

// markPlaintext overrides the sealed gate's channel markers on a response this
// layer writes after the opening went out in the clear — both names, which
// MarkE2EE keeps in agreement.
func markPlaintext(w http.ResponseWriter) { setPlaintext(w.Header()) }

// setPlaintext sets both channel markers in h to their cleartext values.
func setPlaintext(h http.Header) {
	h.Set(openaiproxy.HeaderE2EE, openaiproxy.E2EEValueNone)
	h.Set(openaiproxy.HeaderEncryptedTransitStatus, openaiproxy.TransitStatusPlaintext)
}

// opening is the part of a conversation the classifier reads.
type opening struct {
	system, user string
	// media are the non-text input modalities anywhere in the conversation
	// ("image", "video"), which narrow the models that can serve it.
	media []string
}

func (o opening) input() string {
	var b strings.Builder
	if o.system != "" {
		b.WriteString("<system_prompt>\n" + o.system + "\n</system_prompt>\n")
	}
	b.WriteString("<user_message>\n" + o.user + "\n</user_message>")
	return b.String()
}

// parseOpening reads the system prompt and the first user message's text, for
// either surface: OpenAI puts the system prompt in role system / developer
// messages, Anthropic in top-level `system`. Non-text parts are not read, only
// noted when they are images.
func parseOpening(req wire.Request) opening {
	var o opening
	var sys []string
	if raw, ok := req["system"]; ok {
		if t := contentText(raw); t != "" {
			sys = append(sys, t)
		}
	}
	var msgs []struct {
		Role    string          `json:"role"`
		Content json.RawMessage `json:"content"`
	}
	_ = json.Unmarshal(req["messages"], &msgs)
	o.media = mediaIn(req["messages"])
	// The opening ends at the first user message: what comes later is not
	// read (it changes every turn, and the opening must not).
	opened := false
	for _, m := range msgs {
		t := contentText(m.Content)
		if opened {
			continue
		}
		switch m.Role {
		case "system", "developer":
			if t != "" {
				sys = append(sys, t)
			}
		case "user":
			o.user, opened = t, true
		}
	}
	o.system = truncateUTF8(strings.Join(sys, "\n"), classifierSystemBytes)
	o.user = truncateUTF8(o.user, classifierUserBytes)
	return o
}

// contentText returns a message content's text: a string, or the text parts
// of an array.
func contentText(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var parts []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if json.Unmarshal(raw, &parts) != nil {
		return ""
	}
	var texts []string
	for _, p := range parts {
		if (p.Type == "text" || p.Type == "input_text") && p.Text != "" {
			texts = append(texts, p.Text)
		}
	}
	return strings.Join(texts, "\n")
}

// mediaPartModality maps a content part type to the modality the router
// routes on, as the router's own detector does (pkg/inference DetectInputMedia).
var mediaPartModality = map[string]string{
	"image_url": "image", "image": "image", "input_image": "image",
	"video_url": "video", "video": "video",
}

// mediaIn lists the modalities of the media parts in messages, looking into
// nested content (an Anthropic tool_result carries a screenshot a tool read)
// but not into a tool call's arguments, like the router's detector, so the
// model chosen can take what the request carries.
func mediaIn(raw json.RawMessage) []string {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return nil
	}
	var out []string
	var scan func(any)
	scan = func(v any) {
		switch t := v.(type) {
		case []any:
			for _, e := range t {
				scan(e)
			}
		case map[string]any:
			typ, _ := t["type"].(string)
			if m, ok := mediaPartModality[typ]; ok {
				if !slices.Contains(out, m) {
					out = append(out, m)
				}
				return
			}
			scan(t["content"])
		}
	}
	scan(v)
	return out
}

// truncateUTF8 cuts s to at most n bytes on a character boundary.
func truncateUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// pinsProvider reports whether the caller pinned a provider.
func pinsProvider(h http.Header, req wire.Request) bool {
	if h.Get("X-0G-Provider-Address") != "" || h.Get("X-0G-Provider-Identity") != "" {
		return true
	}
	var p struct {
		Address string `json:"address"`
	}
	_ = json.Unmarshal(req["provider"], &p)
	return p.Address != ""
}

// sealingFor is "avoid" when the request could not be sent sealed: it uses a
// feature the router refuses on a sealed request (router
// SealedPromptInjectionConflict: features that work by inserting into the
// prompt), it carries an inline file part, or it is over the sealed path's
// size cap.
func sealingFor(req wire.Request, size int) string {
	if size > openaiproxy.MaxRequestBytes {
		return "avoid"
	}
	if openaiproxy.HasFilePart(req) {
		return "avoid"
	}
	var plugins []struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(req["plugins"], &plugins)
	for _, p := range plugins {
		if p.ID == "web" {
			return "avoid"
		}
	}
	var attachments []struct {
		FileID string `json:"file_id"`
	}
	_ = json.Unmarshal(req["attachments"], &attachments)
	for _, at := range attachments {
		if at.FileID != "" {
			return "avoid"
		}
	}
	var tools []struct {
		Type string `json:"type"`
	}
	_ = json.Unmarshal(req["tools"], &tools)
	for _, t := range tools {
		// Not 0g:datetime: the router has no such tool, so it has nothing to
		// refuse, and only a sealed request gets the tool (the gateway's loop).
		switch t.Type {
		case "0g:web_search", "0g:web_fetch", "openrouter:web_fetch":
			return "avoid"
		}
	}
	return "any"
}

type autoPreviewResponse struct {
	EncryptedTransit string `json:"encrypted_transit"`
	// Providers are the chosen model's, the router's best few.
	Providers []struct {
		Address string `json:"address"`
	} `json:"providers"`
	Auto struct {
		Model string `json:"model"`
		// Tier is the tier the router applied, absent from a router without
		// tiers. Of any type, so that an odd one is not a failed request.
		Tier any `json:"tier"`
	} `json:"auto"`
}

// choose is preview for the choice of a model. When the request can only go out
// sealed as the model chosen, and nothing can be sealed to any of the providers
// offered for it, the router is asked again without those: for a provider of the
// model ranked behind them, or else the next model. An answer that names no other
// leaves the last choice, for the sealed path to refuse with its reason.
func (a *autoRouter) choose(r *http.Request, cred string, ep endpoint.Endpoint, model string, auto map[string]any, req wire.Request) (
	pr autoPreviewResponse, status int, body []byte, header http.Header, err error) {
	pr, status, body, header, err = a.preview(r, cred, ep, model, auto, req, nil)
	var past []string
	for range maxMoreChoices {
		if err != nil || status != http.StatusOK || a.noneSealable == nil || !a.seals(pr.Auto.Model) ||
			callerAllowsClear(r) && !vetoesClear(pr.EncryptedTransit) {
			break
		}
		addresses := make([]string, 0, len(pr.Providers))
		for _, p := range pr.Providers[:min(len(pr.Providers), maxChoiceProviders)] {
			addresses = append(addresses, strings.ToLower(p.Address))
		}
		if !a.noneSealable(r.Context(), addresses) ||
			!slices.ContainsFunc(addresses, func(p string) bool { return !slices.Contains(past, p) }) {
			break // it can be sealed, or the router does not honour the block list
		}
		past = append(past, addresses...)
		next, nextStatus, nextBody, nextHeader, nextErr := a.preview(r, cred, ep, model, auto, req, past)
		if nextErr != nil || nextStatus != http.StatusOK || next.Auto.Model == "" {
			break
		}
		a.logger.Debug("auto routing passed over a model with no provider to seal to",
			"model", openaiproxy.LogSafeModel(pr.Auto.Model), "next", openaiproxy.LogSafeModel(next.Auto.Model))
		if vetoesClear(pr.EncryptedTransit) {
			// Whichever answer has it, and as required, whatever the router called it:
			// that is all the caller of choose looks for.
			next.EncryptedTransit = core.TransitRequired
		}
		pr, status, body, header = next, nextStatus, nextBody, nextHeader
	}
	return pr, status, body, header, err
}

// vetoesClear reports whether the router's encrypted_transit rules out the clear:
// required, or a value this build predates, read as required like everywhere the
// router's value enters (route.normalizeTransit).
func vetoesClear(routerTransit string) bool {
	switch strings.ToLower(strings.TrimSpace(routerTransit)) {
	case "", core.TransitOff, core.TransitPreferred:
		return false
	}
	return true
}

// preview calls the router's route preview for model — the auto model the
// caller named (autoModelName) — with req stripped as the sealed path strips it
// (the whole request for the model choice, only its provider object for the
// precheck), excluding the providers at block. A non-200 answer is returned, not
// an error.
func (a *autoRouter) preview(r *http.Request, cred string, ep endpoint.Endpoint, model string, auto map[string]any, req wire.Request, block []string) (
	pr autoPreviewResponse, status int, body []byte, header http.Header, err error) {
	payload := map[string]any{}
	if req != nil {
		for k, v := range route.PreviewPayload(ep, req) {
			payload[k] = v
		}
	}
	payload["model"] = model
	payload["service_type"] = ep.ServiceType
	// Name the surface for chat too: an omitted api_format previews either
	// one, and a model that serves only /v1/messages must not be chosen for
	// /v1/chat/completions.
	payload["api_format"] = "openai"
	if ep.APIFormat != "" {
		payload["api_format"] = ep.APIFormat
	}
	payload["auto"] = auto
	b, err := json.Marshal(payload)
	if err != nil {
		return pr, 0, nil, nil, err
	}
	ctx, cancel := context.WithTimeout(r.Context(), autoPreviewTimeout)
	defer cancel()
	h := openaiproxy.RoutingHeaders(r.Header)
	if h == nil { // the caller sent none
		h = http.Header{}
	}
	blockProviders(h, a.providers)
	route.BlockProviders(h, block)
	status, body, header, err = a.post(ctx, a.previewURL, cred, h, b)
	if err != nil || status != http.StatusOK {
		return pr, status, body, header, err
	}
	if err := json.Unmarshal(body, &pr); err != nil {
		return pr, 0, nil, nil, fmt.Errorf("decode route preview: %w", err)
	}
	return pr, status, body, header, nil
}

type routerRefusal struct {
	status int
	body   []byte
	header http.Header
}

// classify asks the classifier for the opening's task. A refusal of the
// account itself (no credential, no money, rate or credit limit) is returned
// for the caller: the main request would be refused the same way. Anything
// else — a timeout, the classifier unavailable or excluded by the caller's
// rules, an answer outside the categories — is "general", remembered for
// autoFailureTTL.
//
// inClear reports whether the opening went to the router in the clear. Even
// with the classifier in -seal-models it can: the sealed path forwards in the
// clear when the caller's X-0G-Encrypted-Transit (forwarded with the other
// restrictions) says off, or says preferred and no provider can be sealed to.
// It is read from what the dispatch did — the cleartext path marks X-0G-E2EE
// none — and, when no answer came back, assumed whenever it was possible.
func (a *autoRouter) classify(r *http.Request, cred string, req wire.Request, input string) (task string, inClear bool, refusal *routerRefusal, ttl time.Duration) {
	criteria := make(map[string]string, len(autoTaskCategories))
	for _, c := range autoTaskCategories {
		criteria[c.tag] = c.desc
	}
	b, err := json.Marshal(map[string]any{
		"model": a.classifier,
		"state": input,
		"questions": map[string]any{"task": map[string]any{
			"type": "choice", "instructions": classifierInstructions, "criteria": criteria,
		}},
	})
	if err != nil {
		return autoGeneral, false, nil, autoFailureTTL
	}
	h := http.Header{}
	for _, name := range classifierRestrictionHeaders {
		if v := r.Header.Values(name); len(v) > 0 {
			h[http.CanonicalHeaderKey(name)] = v
		}
	}
	// A trust mode in the body applies to the classification too.
	if h.Get("X-0G-Provider-Trust-Mode") == "" {
		var p struct {
			TrustMode string `json:"trust_mode"`
		}
		if json.Unmarshal(req["provider"], &p) == nil && p.TrustMode != "" {
			h.Set("X-0G-Provider-Trust-Mode", p.TrustMode)
		}
	}
	// Bounded by its own budget: past it the request goes on as "general".
	ctx, cancel := context.WithTimeout(r.Context(), classifierTimeout)
	defer cancel()
	status, body, header, err := a.decideOnce(ctx, cred, h, b)
	if err != nil {
		a.logger.Info("auto classification failed", "err", err)
		t := strings.ToLower(strings.TrimSpace(h.Get(openaiproxy.HeaderEncryptedTransit)))
		return autoGeneral, !a.classifierSealed || t == "off" || t == "preferred", nil, autoFailureTTL
	}
	inClear = !a.classifierSealed || header.Get(openaiproxy.HeaderE2EE) == openaiproxy.E2EEValueNone
	if status != http.StatusOK {
		if isAccountRefusal(status, body) {
			return "", inClear, &routerRefusal{status, body, header}, 0
		}
		a.logger.Info("auto classification refused", "status", status, "code", routerErrorCode(body))
		return autoGeneral, inClear, nil, autoFailureTTL
	}
	var resp struct {
		Answers struct {
			Task struct {
				Choice string `json:"choice"`
			} `json:"task"`
		} `json:"answers"`
	}
	if json.Unmarshal(body, &resp) != nil || !isAutoTaskCategory(resp.Answers.Task.Choice) {
		a.logger.Info("auto classification gave no category")
		return autoGeneral, inClear, nil, autoFailureTTL
	}
	return resp.Answers.Task.Choice, inClear, nil, autoCacheTTL
}

func isAutoTaskCategory(t string) bool {
	for _, c := range autoTaskCategories {
		if c.tag == t {
			return true
		}
	}
	return false
}

// autoTaskLabel bounds the task for metrics.AutoRouted: a classifier tag or
// "general" as resolve set it, "none" when it set none (it failed first).
func autoTaskLabel(t string) string {
	if t == autoGeneral || isAutoTaskCategory(t) {
		return t
	}
	return "none"
}

// isAutoTier reports whether t is a tier this build knows.
func isAutoTier(t string) bool {
	switch t {
	case "eco", "balanced", "performance":
		return true
	}
	return false
}

// autoTierLabel bounds the tier the router answered for metrics.AutoRouted: a
// known tier, "none" when it named none, "other" for anything else.
func autoTierLabel(tier any) string {
	if tier == nil || tier == "" {
		return "none"
	}
	if t, ok := tier.(string); ok && isAutoTier(t) {
		return t
	}
	return "other"
}

// requestedTierLabel is the tier the caller's model name asks for, for
// metrics.AutoRouted on a request that fails before the model-choice preview
// names one (the precheck's is not read: a cached task skips it). Without it, a
// tier with no model to offer would not show as failing. A name this build does
// not know is "other", so a caller cannot add label values.
func requestedTierLabel(model string) string {
	switch autoModelName(model) {
	case autoModel:
		return "balanced"
	case autoTierPrefix + "eco":
		return "eco"
	case autoTierPrefix + "perf":
		return "performance"
	}
	return "other"
}

// autoOutcome records, for metrics.AutoRouted, the status written for an auto
// request, its tier (requestedTierLabel until the model-choice preview
// answers, then autoTierLabel) and the model it was dispatched as. It passes
// Flush through for streams, and Unwrap for http.ResponseController.
type autoOutcome struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
	tier        string
	model       string
}

func (o *autoOutcome) WriteHeader(code int) {
	if !o.wroteHeader && code >= 200 {
		o.status, o.wroteHeader = code, true
	}
	o.ResponseWriter.WriteHeader(code)
}

func (o *autoOutcome) Write(b []byte) (int, error) {
	o.wroteHeader = true
	return o.ResponseWriter.Write(b)
}

func (o *autoOutcome) Flush() {
	o.wroteHeader = true
	if f, ok := o.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// FlushError is Flush, with the wrapped writer's error: what
// http.ResponseController.Flush calls, so the tool loop sees a flush that
// failed through this wrapper (design v3 P2a).
func (o *autoOutcome) FlushError() error {
	o.wroteHeader = true
	return openaiproxy.FlushError(o.ResponseWriter)
}

func (o *autoOutcome) Unwrap() http.ResponseWriter { return o.ResponseWriter }

// isAccountRefusal reports whether the router refused the account rather
// than the classifier: by error code where the status alone does not say.
func isAccountRefusal(status int, body []byte) bool {
	switch status {
	case http.StatusUnauthorized, http.StatusPaymentRequired, http.StatusLocked:
		return true
	}
	code := routerErrorCode(body)
	switch code {
	case "rate_limit_exceeded", "credit_limit_exceeded", "usd_billing_frozen", "vault_unavailable":
		return true
	}
	// 0G Pay's balance gate (pay_no_balance, pay_account_cap, …).
	return strings.HasPrefix(code, "pay_")
}

func routerErrorCode(body []byte) string {
	var e struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal(body, &e)
	return e.Error.Code
}

// decideOnce serves one classification through a.decide, in process. The
// request carries ctx, so it keeps what the caller's request context holds
// (its client address) and is cut off at the classifier's budget.
func (a *autoRouter) decideOnce(ctx context.Context, cred string, h http.Header, body []byte) (int, []byte, http.Header, error) {
	// Its own router call is not the auto request's: keep what the handlers note
	// about it off the request's access-log line.
	req, err := http.NewRequestWithContext(openaiproxy.WithoutRequestLog(ctx), http.MethodPost, endpoint.Decisions.Path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, nil, err
	}
	for k, vs := range h {
		req.Header[k] = vs
	}
	req.Header.Set("Content-Type", "application/json")
	if cred != "" {
		req.Header.Set("Authorization", cred)
	}
	rec := httptest.NewRecorder()
	a.decide.ServeHTTP(rec, req)
	if err := ctx.Err(); err != nil {
		return 0, nil, nil, err
	}
	b := rec.Body.Bytes()
	if len(b) > maxAutoControlBody {
		return 0, nil, nil, fmt.Errorf("classification answer over %d bytes", maxAutoControlBody)
	}
	return rec.Code, b, rec.Header(), nil
}

func (a *autoRouter) post(ctx context.Context, url, cred string, h http.Header, body []byte) (int, []byte, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return 0, nil, nil, err
	}
	for k, vs := range h {
		req.Header[k] = vs
	}
	req.Header.Set("Content-Type", "application/json")
	if cred != "" {
		req.Header.Set("Authorization", cred)
	}
	clientip.Stamp(req) // router-bound: sign the client address
	resp, err := a.client.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxAutoControlBody))
	if err != nil {
		return 0, nil, nil, err
	}
	return resp.StatusCode, b, resp.Header, nil
}

// relayRouterError writes a router error as the router gave it: status and
// body, and of its headers only the ones the sealed path surfaces (never its
// CORS headers, which would duplicate this gateway's own).
func relayRouterError(w http.ResponseWriter, status int, body []byte, h http.Header) {
	openaiproxy.CopyPassthroughHeaders(w, h)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// setModel rewrites the body's `model`, leaving every other field's bytes as
// they were.
func setModel(body []byte, model string) ([]byte, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, err
	}
	if m == nil {
		return nil, errors.New("body is not a JSON object")
	}
	v, _ := json.Marshal(model)
	m["model"] = v
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(m); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// cacheKey keys a task by credential and opening, so one caller's cache entry
// is not another's: a hit's speed must not tell anyone that some other caller
// sent this opening.
func (a *autoRouter) cacheKey(cred, input string) string {
	c := sha256.Sum256([]byte(cred))
	k := sha256.Sum256(append(c[:], input...))
	return hex.EncodeToString(k[:])
}

// autoTaskCache is a small LRU with per-entry expiry.
type autoTaskCache struct {
	mu    sync.Mutex
	max   int
	ll    *list.List
	items map[string]*list.Element
	now   func() time.Time
}

type autoTaskEntry struct {
	key, task string
	inClear   bool // the opening went to the router in the clear
	expires   time.Time
}

func newAutoTaskCache(max int) *autoTaskCache {
	return &autoTaskCache{max: max, ll: list.New(), items: map[string]*list.Element{}, now: time.Now}
}

func (c *autoTaskCache) get(key string) (task string, inClear, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.items[key]
	if !ok {
		return "", false, false
	}
	e := el.Value.(*autoTaskEntry)
	if c.now().After(e.expires) {
		c.ll.Remove(el)
		delete(c.items, key)
		return "", false, false
	}
	c.ll.MoveToFront(el)
	return e.task, e.inClear, true
}

func (c *autoTaskCache) put(key, task string, inClear bool, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[key]; ok {
		c.ll.Remove(el)
	}
	c.items[key] = c.ll.PushFront(&autoTaskEntry{key: key, task: task, inClear: inClear, expires: c.now().Add(ttl)})
	for c.ll.Len() > c.max {
		last := c.ll.Back()
		c.ll.Remove(last)
		delete(c.items, last.Value.(*autoTaskEntry).key)
	}
}

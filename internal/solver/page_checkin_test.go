package solver

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/browser"
	"github.com/5iFish/auto-checkin-hub/internal/browser/agentbrowser"
	"github.com/5iFish/auto-checkin-hub/internal/llm"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

type pageCheckInSession struct {
	*fakeSession
	initialDOM     *browser.DOMSnapshot
	afterDOM       *browser.DOMSnapshot
	snapErr        error
	execErr        error
	navHistory     []string
	domCaptures    int
	clickedRef     string
	stateAfterExec *browser.State
	execStates     []browser.State
}

func (p *pageCheckInSession) Navigate(ctx context.Context, u string) error {
	p.navHistory = append(p.navHistory, u)
	return p.fakeSession.Navigate(ctx, u)
}

func (p *pageCheckInSession) Snapshot(ctx context.Context) (browser.Snapshot, error) {
	if p.snapErr != nil {
		return browser.Snapshot{}, p.snapErr
	}
	dom := p.initialDOM
	if p.clickedRef != "" && p.afterDOM != nil {
		dom = p.afterDOM
	}
	var refs []llm.SnapshotRef
	if dom != nil {
		for _, r := range dom.Refs {
			refs = append(refs, llm.SnapshotRef{ID: r.ID, Role: r.Role, Name: r.Name, Disabled: r.Disabled, Checked: r.Checked})
		}
	}
	return browser.Snapshot{
		Image:          []byte("sanitized-png"),
		MIMEType:       "image/png",
		Engine:         agentbrowser.EngineName,
		Refs:           refs,
		UntrustedBlock: "<<<UNTRUSTED_PAGE_SNAPSHOT nonce=test>>>\n- button \"立即签到\" [ref=e1]\n<<<END_UNTRUSTED_PAGE_SNAPSHOT nonce=test>>>",
		DOMState:       dom,
		Width:          1280,
		Height:         900,
	}, nil
}

func (p *pageCheckInSession) Execute(ctx context.Context, d llm.Decision) error {
	if p.execErr != nil {
		return p.execErr
	}
	p.actions = append(p.actions, d)
	if d.Action == llm.ActionClickRef {
		p.clickedRef = d.Ref
	}
	if p.stateAfterExec != nil {
		p.state = *p.stateAfterExec
	}
	if len(p.execStates) > len(p.actions)-1 {
		p.state = p.execStates[len(p.actions)-1]
	}
	return nil
}

func (p *pageCheckInSession) CaptureDOMState(ctx context.Context, goal browser.Goal) (*browser.DOMSnapshot, error) {
	p.domCaptures++
	if p.clickedRef != "" && p.afterDOM != nil {
		return p.afterDOM, nil
	}
	return p.initialDOM, nil
}

func TestPageCheckInMinimalConfigTier1NetworkSuccess(t *testing.T) {
	store, id := testStore(t)
	sess := &pageCheckInSession{
		fakeSession: &fakeSession{state: browser.State{URL: "https://site.test/console"}},
		initialDOM: &browser.DOMSnapshot{
			URL:      "https://site.test/console",
			Refs:     []agentbrowser.Ref{{ID: "e1", Role: "button", Name: "立即签到"}},
			BodyText: "控制台\n立即签到",
		},
		stateAfterExec: &browser.State{
			URL:             "https://site.test/console",
			Completed:       true,
			Outcome:         provider.CheckInOutcomeSucceeded,
			EvidenceLevel:   provider.EvidenceNetwork,
			EvidenceSummary: "network POST /api/user/checkin (200) confirmed check-in success",
		},
	}
	vision := &scriptedVision{fn: func(int) (llm.Decision, string, error) {
		return llm.Decision{Action: llm.ActionClickRef, Ref: "@e1"}, "deepseek", nil
	}}
	// Minimal config: NO ResponseURL, NO ResponseSuccessKey, NO selectors!
	access := baseAccess(id, "browser_action")
	s := makeSolver(t, &fakeFactory{make: func(int) (browser.Session, error) { return sess, nil }}, vision, store, access, nil)

	res, err := s.SolveDetailed(context.Background(), provider.ChallengeRequest{
		AccountID: id, Site: provider.SiteNewAPI, URL: "https://site.test/console",
		Metadata: map[string]string{"action": "browser_action"},
	})
	if err != nil {
		t.Fatalf("SolveDetailed failed: %v", err)
	}
	if !res.Solution.ActionCompleted || res.Solution.ActionOutcome != provider.CheckInOutcomeSucceeded ||
		res.Solution.EvidenceLevel != provider.EvidenceNetwork || res.Solution.Engine != agentbrowser.EngineName {
		t.Fatalf("unexpected solution: %+v", res.Solution)
	}
	traces, err := store.ListChallengeTraces(context.Background(), id, time.Time{}, 100)
	if err != nil {
		t.Fatal(err)
	}
	foundEvidence := false
	for _, tr := range traces {
		if tr.Metadata["engine"] == agentbrowser.EngineName && tr.Metadata["evidence_level"] == string(provider.EvidenceNetwork) {
			foundEvidence = true
		}
	}
	if !foundEvidence {
		t.Fatalf("missing engine/evidence_level in audit traces: %+v", traces)
	}
}

func TestPageCheckInClickThenDoneWaitsForDelayedEvidence(t *testing.T) {
	store, id := testStore(t)
	var observations atomic.Int32
	sess := &pageCheckInSession{
		fakeSession: &fakeSession{state: browser.State{URL: "https://site.test/console"}},
		initialDOM:  &browser.DOMSnapshot{URL: "https://site.test/console", Refs: []agentbrowser.Ref{{ID: "e1", Role: "button", Name: "立即签到"}}, BodyText: "控制台"},
	}
	sess.afterDOM = sess.initialDOM
	sess.observe = func(*fakeSession) browser.State {
		if observations.Add(1) >= 8 {
			return browser.State{URL: "https://site.test/console", Ready: true, DocumentStatus: 200, Completed: true, Outcome: provider.CheckInOutcomeSucceeded, EvidenceLevel: provider.EvidenceNetwork, EvidenceSummary: "delayed check-in response confirmed success"}
		}
		return browser.State{URL: "https://site.test/console", Ready: true, DocumentStatus: 200}
	}
	vision := &scriptedVision{fn: func(call int) (llm.Decision, string, error) {
		if call == 1 {
			return llm.Decision{Action: llm.ActionClickRef, Ref: "@e1"}, "deepseek", nil
		}
		return llm.Decision{Action: llm.ActionDone}, "deepseek", nil
	}}
	s := makeSolver(t, &fakeFactory{make: func(int) (browser.Session, error) { return sess, nil }}, vision, store, baseAccess(id, "browser_action"), func(o *Options) { o.MaxSteps = 3 })
	result, err := s.SolveDetailed(context.Background(), provider.ChallengeRequest{AccountID: id, URL: "https://site.test/console"})
	if err != nil {
		t.Fatalf("delayed site evidence should be observed after click then Done: %v", err)
	}
	if result.Solution.ActionOutcome != provider.CheckInOutcomeSucceeded || result.Solution.EvidenceLevel != provider.EvidenceNetwork || !result.Solution.ActionExecuted || len(sess.actions) != 1 || vision.calls != 2 {
		t.Fatalf("expected one click, one Done, and delayed verified result, got solution=%+v actions=%d calls=%d observations=%d", result.Solution, len(sess.actions), vision.calls, observations.Load())
	}
}

func TestPageCheckInTier2DOMTransitionAndPreActionAlreadyCheckedIn(t *testing.T) {
	t.Run("DOM state transition after click_ref confirms success without ResponseURL", func(t *testing.T) {
		store, id := testStore(t)
		sess := &pageCheckInSession{
			fakeSession: &fakeSession{state: browser.State{URL: "https://site.test/console"}},
			initialDOM: &browser.DOMSnapshot{
				CapturedAt: time.Unix(100, 0),
				URL:        "https://site.test/console",
				Refs:       []agentbrowser.Ref{{ID: "e1", Role: "button", Name: "立即签到", Disabled: false}},
				BodyText:   "每日签到",
			},
			afterDOM: &browser.DOMSnapshot{
				CapturedAt: time.Unix(101, 0),
				URL:        "https://site.test/console",
				Refs:       []agentbrowser.Ref{{ID: "e1", Role: "button", Name: "今日已签到", Disabled: true}},
				BodyText:   "每日签到\n今日已签到",
			},
		}
		vision := &scriptedVision{fn: func(int) (llm.Decision, string, error) {
			return llm.Decision{Action: llm.ActionClickRef, Ref: "@e1"}, "deepseek", nil
		}}
		s := makeSolver(t, &fakeFactory{make: func(int) (browser.Session, error) { return sess, nil }}, vision, store, baseAccess(id, "browser_action"), nil)
		res, err := s.SolveDetailed(context.Background(), provider.ChallengeRequest{URL: "https://site.test/console"})
		if err != nil {
			t.Fatalf("SolveDetailed failed: %v", err)
		}
		if res.Solution.ActionOutcome != provider.CheckInOutcomeSucceeded || res.Solution.EvidenceLevel != provider.EvidenceDOMState || vision.calls != 1 {
			t.Fatalf("unexpected DOM transition result: %+v calls=%d", res.Solution, vision.calls)
		}
	})

	t.Run("initial page already checked in skips VLM completely", func(t *testing.T) {
		store, id := testStore(t)
		sess := &pageCheckInSession{
			fakeSession: &fakeSession{state: browser.State{URL: "https://site.test/console"}},
			initialDOM: &browser.DOMSnapshot{
				URL:      "https://site.test/console",
				Refs:     []agentbrowser.Ref{{ID: "e1", Role: "button", Name: "今日已签到", Disabled: true}},
				BodyText: "控制台\n今日已签到\n明日再来",
			},
		}
		var vlmCalls atomic.Int32
		vision := &scriptedVision{fn: func(int) (llm.Decision, string, error) {
			vlmCalls.Add(1)
			return llm.Decision{Action: llm.ActionFailed}, "deepseek", nil
		}}
		s := makeSolver(t, &fakeFactory{make: func(int) (browser.Session, error) { return sess, nil }}, vision, store, baseAccess(id, "browser_action"), nil)
		res, err := s.SolveDetailed(context.Background(), provider.ChallengeRequest{URL: "https://site.test/console"})
		if err != nil {
			t.Fatalf("SolveDetailed failed: %v", err)
		}
		if res.Solution.ActionOutcome != provider.CheckInOutcomeAlreadyCheckedIn || res.Solution.EvidenceLevel != provider.EvidenceDOMState || res.Solution.ActionExecuted || vlmCalls.Load() != 0 {
			t.Fatalf("expected pre-action already_checked_in with 0 VLM calls, got %+v calls=%d", res.Solution, vlmCalls.Load())
		}
	})
}

func TestPageCheckInFinalActionPreservesOriginServerError(t *testing.T) {
	store, id := testStore(t)
	sess := &pageCheckInSession{
		fakeSession: &fakeSession{state: browser.State{URL: "https://site.test/console"}},
		initialDOM: &browser.DOMSnapshot{
			URL:      "https://site.test/console",
			Refs:     []agentbrowser.Ref{{ID: "e1", Role: "button", Name: "立即签到"}},
			BodyText: "控制台",
		},
		stateAfterExec: &browser.State{URL: "https://site.test/console", DocumentStatus: 520},
	}
	vision := &scriptedVision{fn: func(int) (llm.Decision, string, error) {
		return llm.Decision{Action: llm.ActionClickRef, Ref: "@e1"}, "deepseek", nil
	}}
	s := makeSolver(t, &fakeFactory{make: func(int) (browser.Session, error) { return sess, nil }}, vision, store, baseAccess(id, "browser_action"), func(o *Options) {
		o.MaxSteps = 1
	})
	_, err := s.SolveDetailed(context.Background(), provider.ChallengeRequest{AccountID: id, URL: "https://site.test/console"})
	var classified *ClassifiedError
	if !errors.As(err, &classified) || classified.Category != "origin_http_520" {
		t.Fatalf("final action 520 must remain an origin server error, got %v", err)
	}
	traces, traceErr := store.ListChallengeTraces(context.Background(), id, time.Time{}, 100)
	if traceErr != nil {
		t.Fatal(traceErr)
	}
	found := false
	for _, trace := range traces {
		if trace.Metadata["action"] == "http_5xx" && trace.Status == "failed" && trace.Metadata["error_category"] == "origin_http_520" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected a failed origin_http_520 audit trace, got %+v", traces)
	}
}

func TestPageCheckInRejectsModelDoneWithoutLocalEvidence(t *testing.T) {
	t.Run("model claims done without clicking any control never succeeds", func(t *testing.T) {
		sess := &pageCheckInSession{
			fakeSession: &fakeSession{state: browser.State{URL: "https://site.test/console"}},
			initialDOM: &browser.DOMSnapshot{
				URL:      "https://site.test/console",
				Refs:     []agentbrowser.Ref{{ID: "e1", Role: "button", Name: "立即签到"}},
				BodyText: "点击立即签到领取奖励",
			},
		}
		vision := &scriptedVision{fn: func(int) (llm.Decision, string, error) {
			return llm.Decision{Action: llm.ActionDone, Reason: "looks done"}, "deepseek", nil
		}}
		s := makeSolver(t, &fakeFactory{make: func(int) (browser.Session, error) { return sess, nil }}, vision, nil, baseAccess(0, "browser_action"), func(o *Options) { o.MaxSteps = 2 })
		if _, err := s.SolveDetailed(context.Background(), provider.ChallengeRequest{URL: "https://site.test/console"}); err == nil {
			t.Fatal("model verbal done without any action or evidence must fail")
		}
	})

	for _, next := range []llm.Action{llm.ActionDone, llm.ActionRetry} {
		t.Run("check-in click then "+string(next)+" without Tier 1/2 returns unknown for Tier 3 check", func(t *testing.T) {
			sess := &pageCheckInSession{
				fakeSession: &fakeSession{state: browser.State{URL: "https://site.test/console"}},
				initialDOM: &browser.DOMSnapshot{
					URL:      "https://site.test/console",
					Refs:     []agentbrowser.Ref{{ID: "e1", Role: "button", Name: "立即签到"}},
					BodyText: "控制台",
				},
				afterDOM: &browser.DOMSnapshot{
					URL:      "https://site.test/console",
					Refs:     []agentbrowser.Ref{{ID: "e1", Role: "button", Name: "立即签到"}},
					BodyText: "控制台",
				},
			}
			vision := &scriptedVision{fn: func(step int) (llm.Decision, string, error) {
				if step == 1 {
					return llm.Decision{Action: llm.ActionClickRef, Ref: "@e1"}, "deepseek", nil
				}
				return llm.Decision{Action: next}, "deepseek", nil
			}}
			s := makeSolver(t, &fakeFactory{make: func(int) (browser.Session, error) { return sess, nil }}, vision, nil, baseAccess(0, "browser_action"), func(o *Options) { o.MaxSteps = 6 })
			res, err := s.SolveDetailed(context.Background(), provider.ChallengeRequest{URL: "https://site.test/console"})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if next == llm.ActionRetry && vision.calls != 1+maxConsecutiveStaticRetries {
				t.Fatalf("expected early stop after click, got %d model calls", vision.calls)
			}
			if res.Solution.ActionCompleted || !res.Solution.ActionExecuted || res.Solution.ActionOutcome != provider.CheckInOutcomeUnknown || res.Solution.EvidenceLevel != provider.EvidenceNone {
				t.Fatalf("expected unknown outcome awaiting Tier 3, got %+v", res.Solution)
			}
		})
	}
}

func TestPageCheckInContinuesAfterFirstClickUntilConfirmationEvidence(t *testing.T) {
	initial := &browser.DOMSnapshot{URL: "https://site.test/console", Refs: []agentbrowser.Ref{{ID: "e1", Role: "button", Name: "立即签到"}}, BodyText: "控制台"}
	success := browser.State{URL: "https://site.test/console", Completed: true, Outcome: provider.CheckInOutcomeSucceeded, EvidenceLevel: provider.EvidenceNetwork, EvidenceSummary: "check-in response confirmed"}
	sess := &pageCheckInSession{fakeSession: &fakeSession{state: browser.State{URL: "https://site.test/console", Ready: true, DocumentStatus: 200}}, initialDOM: initial, afterDOM: initial, execStates: []browser.State{{URL: "https://site.test/console"}, success}}
	vision := &scriptedVision{fn: func(step int) (llm.Decision, string, error) {
		return llm.Decision{Action: llm.ActionClickRef, Ref: "@e1"}, "deepseek", nil
	}}
	s := makeSolver(t, &fakeFactory{make: func(int) (browser.Session, error) { return sess, nil }}, vision, nil, baseAccess(0, "browser_action"), func(o *Options) { o.MaxSteps = 4 })
	result, err := s.SolveDetailed(context.Background(), provider.ChallengeRequest{URL: "https://site.test/console"})
	if err != nil {
		t.Fatal(err)
	}
	if !result.Solution.ActionCompleted || !result.Solution.ActionExecuted || result.Solution.EvidenceLevel != provider.EvidenceNetwork || len(sess.actions) != 2 {
		t.Fatalf("solver should continue past first click and finish on actual confirmation, result=%+v actions=%v", result.Solution, sess.actions)
	}
}

func TestPageCheckInChallengeAfterClickIsTracedAtActualStep(t *testing.T) {
	store, id := testStore(t)
	initial := &browser.DOMSnapshot{URL: "https://site.test/console", Refs: []agentbrowser.Ref{{ID: "e1", Role: "button", Name: "立即签到"}}, BodyText: "控制台"}
	sess := &pageCheckInSession{fakeSession: &fakeSession{state: browser.State{URL: "https://site.test/console", Ready: true, DocumentStatus: 200}}, initialDOM: initial, afterDOM: initial, stateAfterExec: &browser.State{URL: "https://site.test/console", Challenge: true, DocumentStatus: 200}}
	vision := &scriptedVision{fn: func(int) (llm.Decision, string, error) {
		return llm.Decision{Action: llm.ActionClickRef, Ref: "@e1"}, "deepseek", nil
	}}
	s := makeSolver(t, &fakeFactory{make: func(int) (browser.Session, error) { return sess, nil }}, vision, store, baseAccess(id, "browser_action"), nil)
	_, err := s.Solve(context.Background(), provider.ChallengeRequest{Site: provider.SiteNewAPI, Type: provider.ChallengeUnknown, URL: "https://site.test/console", Metadata: map[string]string{"action": "browser_action"}})
	if !errors.Is(err, provider.ErrManualVerificationRequired) {
		t.Fatalf("expected manual verification after post-click challenge, got %v", err)
	}
	if !sess.promoted {
		t.Fatal("post-action challenge did not promote the exact active session")
	}
	traces, err := store.ListChallengeTraces(context.Background(), id, time.Time{}, 100)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, trace := range traces {
		if trace.Status == "manual_verification_required" {
			found = true
			if trace.Metadata["phase"] != "post_action_observation" || trace.Metadata["step"] != float64(1) {
				t.Fatalf("trace should record actual action step and phase, got %+v", trace.Metadata)
			}
		}
	}
	if !found {
		t.Fatal("post-click challenge was not audited")
	}
}

func TestPageCheckInFatalAgentBrowserErrorsFailClosedImmediately(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		cat  string
	}{
		{"missing binary", agentbrowser.ErrUnavailable, string(agentbrowser.CategoryUnavailable)},
		{"shared remote CDP", agentbrowser.ErrSharedCDPUnsupported, string(agentbrowser.CategorySharedCDPUnsupported)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sess := &pageCheckInSession{
				fakeSession: &fakeSession{state: browser.State{URL: "https://site.test/console"}},
				snapErr:     tc.err,
			}
			vision := &scriptedVision{fn: func(int) (llm.Decision, string, error) {
				t.Error("VLM must not run when agent-browser fails closed")
				return llm.Decision{Action: llm.ActionFailed}, "deepseek", nil
			}}
			s := makeSolver(t, &fakeFactory{make: func(int) (browser.Session, error) { return sess, nil }}, vision, nil, baseAccess(0, "browser_action"), func(o *Options) { o.MaxSteps = 5 })
			_, err := s.SolveDetailed(context.Background(), provider.ChallengeRequest{URL: "https://site.test/console"})
			var classified *ClassifiedError
			if !errors.As(err, &classified) || classified.Category != tc.cat {
				t.Fatalf("expected ClassifiedError(%s), got %v", tc.cat, err)
			}
		})
	}
}

func TestPageCheckInRelocatesAfterLocalLogin(t *testing.T) {
	sess := &pageCheckInSession{
		fakeSession: &fakeSession{
			state: browser.State{URL: "https://site.test/login", LoginRequired: true},
		},
		initialDOM: &browser.DOMSnapshot{
			URL:      "https://site.test/checkin",
			Refs:     []agentbrowser.Ref{{ID: "e1", Role: "button", Name: "今日已签到", Disabled: true}},
			BodyText: "今日已签到",
		},
	}
	sess.fill = func(f *fakeSession, in browser.LoginInput) {
		f.state.LoginRequired = false
		f.state.URL = "https://site.test/home"
	}
	access := baseAccess(0, "browser_action")
	access.Logins = []Login{{Input: browser.LoginInput{Origin: "https://site.test", Username: "u", Password: "p"}}}
	vision := &scriptedVision{fn: func(int) (llm.Decision, string, error) {
		return llm.Decision{Action: llm.ActionFailed}, "deepseek", nil
	}}
	s := makeSolver(t, &fakeFactory{make: func(int) (browser.Session, error) { return sess, nil }}, vision, nil, access, nil)
	res, err := s.SolveDetailed(context.Background(), provider.ChallengeRequest{URL: "https://site.test/checkin"})
	if err != nil {
		t.Fatalf("expected post-login relocation to succeed, got %v", err)
	}
	if res.Solution.ActionOutcome != provider.CheckInOutcomeAlreadyCheckedIn {
		t.Fatalf("unexpected outcome: %+v", res.Solution)
	}
	if len(sess.navHistory) < 2 || sess.navHistory[len(sess.navHistory)-1] != "https://site.test/checkin" {
		t.Fatalf("expected relocation back to /checkin after login, navHistory=%v", sess.navHistory)
	}
}

func TestPageCheckInDismissClickDoesNotMarkActionExecuted(t *testing.T) {
	sess := &pageCheckInSession{
		fakeSession: &fakeSession{state: browser.State{URL: "https://site.test/console"}},
		initialDOM: &browser.DOMSnapshot{
			URL: "https://site.test/console",
			Refs: []agentbrowser.Ref{
				{ID: "e1", Role: "button", Name: "关闭"},
				{ID: "e2", Role: "button", Name: "立即签到"},
			},
			BodyText: "公告弹窗\n关闭\n立即签到",
		},
		afterDOM: &browser.DOMSnapshot{
			URL: "https://site.test/console",
			Refs: []agentbrowser.Ref{
				{ID: "e2", Role: "button", Name: "立即签到"},
			},
			BodyText: "立即签到",
		},
	}
	step := 0
	vision := &scriptedVision{fn: func(int) (llm.Decision, string, error) {
		step++
		if step == 1 {
			return llm.Decision{Action: llm.ActionClickRef, Ref: "@e1"}, "deepseek", nil
		}
		return llm.Decision{Action: llm.ActionDone}, "deepseek", nil
	}}
	s := makeSolver(t, &fakeFactory{make: func(int) (browser.Session, error) { return sess, nil }}, vision, nil, baseAccess(0, "browser_action"), func(o *Options) { o.MaxSteps = 3 })
	res, err := s.SolveDetailed(context.Background(), provider.ChallengeRequest{URL: "https://site.test/console"})
	if err == nil {
		t.Fatalf("clicking only a dismiss/close button must fail instead of returning ActionExecuted=true for Tier 3 promotion: %+v", res.Solution)
	}
	if res.Solution.ActionExecuted || res.Solution.ActionCompleted {
		t.Fatalf("dismiss click must never set ActionExecuted or ActionCompleted: %+v", res.Solution)
	}
}

func TestBrowserActionEscapeAndTabAreNotCheckInActions(t *testing.T) {
	for _, key := range []string{"Escape", "Tab", "ArrowDown"} {
		t.Run(key, func(t *testing.T) {
			sess := &pageCheckInSession{fakeSession: &fakeSession{state: browser.State{URL: "https://site.test/console"}}}
			vision := &scriptedVision{fn: func(step int) (llm.Decision, string, error) {
				if step == 1 {
					return llm.Decision{Action: llm.ActionPress, Key: key}, "deepseek", nil
				}
				return llm.Decision{Action: llm.ActionDone}, "deepseek", nil
			}}
			s := makeSolver(t, &fakeFactory{make: func(int) (browser.Session, error) { return sess, nil }}, vision, nil, baseAccess(0, "browser_action"), func(o *Options) { o.MaxSteps = 2 })
			res, err := s.SolveDetailed(context.Background(), provider.ChallengeRequest{URL: "https://site.test/console"})
			if len(sess.actions) == 0 || sess.actions[0].Key != key || err == nil || res.Solution.ActionExecuted || res.Solution.ActionCompleted {
				t.Fatalf("%s permitted Tier 3 promotion or was not exercised: actions=%v solution=%+v err=%v", key, sess.actions, res.Solution, err)
			}
		})
	}
}

func TestOnlyIdentifiableCheckInControlsQualifyForQuotaDelta(t *testing.T) {
	snap := browser.Snapshot{Refs: []llm.SnapshotRef{
		{ID: "e1", Role: "button", Name: "Check in"},
		{ID: "e2", Role: "button", Name: "Show profile"},
		{ID: "e3", Role: "button", Name: "立即签到", Disabled: true},
		{ID: "e4", Role: "button", Name: "今日已签到"},
		{ID: "e5", Role: "tab", Name: "Daily check-in"},
	}}
	for _, tc := range []struct {
		decision llm.Decision
		want     bool
	}{
		{llm.Decision{Action: llm.ActionClickRef, Ref: "@e1"}, true},
		{llm.Decision{Action: llm.ActionClickRef, Ref: "@e2"}, false},
		{llm.Decision{Action: llm.ActionClickRef, Ref: "@e3"}, false},
		{llm.Decision{Action: llm.ActionClickRef, Ref: "@e4"}, false},
		{llm.Decision{Action: llm.ActionClickRef, Ref: "@e5"}, false},
		{llm.Decision{Action: llm.ActionPress, Key: "Enter"}, false},
		{llm.Decision{Action: llm.ActionClick, X: 12, Y: 8}, false},
	} {
		if got := isCheckInAction("browser_action", tc.decision, snap); got != tc.want {
			t.Errorf("%+v: got %v", tc.decision, got)
		}
	}
}

func TestPageCheckInSPADelayedRedirectHitsLocalLoginWithoutWastingVLM(t *testing.T) {
	store, id := testStore(t)
	observeCalls := 0
	var vlmCalls atomic.Int32
	sess := &pageCheckInSession{
		fakeSession: &fakeSession{
			state: browser.State{URL: "https://site.test/dashboard", Ready: true},
		},
		initialDOM: &browser.DOMSnapshot{
			URL:      "https://site.test/dashboard",
			Refs:     []agentbrowser.Ref{{ID: "e1", Role: "button", Name: "今日已签到", Disabled: true}},
			BodyText: "控制台\n今日已签到",
		},
	}
	sess.observe = func(f *fakeSession) browser.State {
		observeCalls++
		// Simulate SPA auth check redirecting /dashboard -> /login after the first passive poll.
		if observeCalls == 1 {
			return browser.State{URL: "https://site.test/dashboard", Ready: true}
		}
		if len(f.fills) == 0 {
			f.state = browser.State{URL: "https://site.test/login", Ready: true, LoginRequired: true}
			return f.state
		}
		return f.state
	}
	sess.fill = func(f *fakeSession, in browser.LoginInput) {
		f.state = browser.State{URL: "https://site.test/dashboard", Ready: true, LoginRequired: false}
	}

	access := baseAccess(id, "browser_action")
	access.Logins = []Login{{Input: browser.LoginInput{Origin: "https://site.test", Username: "u", Password: "p"}}}
	vision := &scriptedVision{fn: func(int) (llm.Decision, string, error) {
		vlmCalls.Add(1)
		return llm.Decision{Action: llm.ActionFailed}, "deepseek", nil
	}}
	// Use default PassiveChecks (5) to mirror production behavior where browser_action caps settle checks at 3.
	s := makeSolver(t, &fakeFactory{make: func(int) (browser.Session, error) { return sess, nil }}, vision, store, access, func(o *Options) {
		o.PassiveChecks = 5
	})
	res, err := s.SolveDetailed(context.Background(), provider.ChallengeRequest{
		AccountID: id, Site: provider.SiteSub2API, URL: "https://site.test/dashboard",
		Metadata: map[string]string{"action": "browser_action"},
	})
	if err != nil {
		t.Fatalf("expected SPA delayed login + pre-action verify to succeed, got %v", err)
	}
	if res.Solution.ActionOutcome != provider.CheckInOutcomeAlreadyCheckedIn {
		t.Fatalf("unexpected outcome: %+v", res.Solution)
	}
	if len(sess.fills) != 1 {
		t.Fatalf("expected exactly 1 local_login submission, got %d", len(sess.fills))
	}
	if vlmCalls.Load() != 0 {
		t.Fatalf("expected 0 wasted VLM calls on transitional SPA page, got %d", vlmCalls.Load())
	}
}

func TestPageCheckInPostLoginWaitPreventsDuplicateLocalLoginSubmissions(t *testing.T) {
	store, id := testStore(t)
	postFillObserves := 0
	sess := &pageCheckInSession{
		fakeSession: &fakeSession{
			state: browser.State{URL: "https://site.test/login", Ready: true, LoginRequired: true},
		},
		initialDOM: &browser.DOMSnapshot{
			URL:      "https://site.test/dashboard",
			Refs:     []agentbrowser.Ref{{ID: "e1", Role: "button", Name: "立即签到"}},
			BodyText: "控制台\n立即签到",
		},
		stateAfterExec: &browser.State{
			URL:             "https://site.test/dashboard",
			Completed:       true,
			Outcome:         provider.CheckInOutcomeSucceeded,
			EvidenceLevel:   provider.EvidenceNetwork,
			EvidenceSummary: "network POST /api/v1/redeem/checkin (200) confirmed check-in success",
		},
	}
	sess.observe = func(f *fakeSession) browser.State {
		if len(f.fills) > 0 {
			postFillObserves++
			// Login API takes 2 poll intervals before SPA navigates away from /login.
			if postFillObserves < 3 {
				return browser.State{URL: "https://site.test/login", Ready: true, LoginRequired: true}
			}
			f.state = browser.State{URL: "https://site.test/dashboard", Ready: true, LoginRequired: false}
			if sess.clickedRef != "" && sess.stateAfterExec != nil {
				f.state = *sess.stateAfterExec
			}
			return f.state
		}
		return f.state
	}
	access := baseAccess(id, "browser_action")
	access.Logins = []Login{{Input: browser.LoginInput{Origin: "https://site.test", Username: "u", Password: "p"}}}
	vision := &scriptedVision{fn: func(int) (llm.Decision, string, error) {
		return llm.Decision{Action: llm.ActionClickRef, Ref: "@e1"}, "deepseek", nil
	}}
	s := makeSolver(t, &fakeFactory{make: func(int) (browser.Session, error) { return sess, nil }}, vision, store, access, func(o *Options) {
		o.PassiveChecks = 5
		o.MaxSteps = 6
	})
	res, err := s.SolveDetailed(context.Background(), provider.ChallengeRequest{
		AccountID: id, Site: provider.SiteSub2API, URL: "https://site.test/dashboard",
		Metadata: map[string]string{"action": "browser_action"},
	})
	if err != nil {
		t.Fatalf("expected post-login transition wait to succeed, got %v", err)
	}
	if res.Solution.ActionOutcome != provider.CheckInOutcomeSucceeded {
		t.Fatalf("unexpected outcome: %+v", res.Solution)
	}
	if len(sess.fills) != 1 {
		t.Fatalf("expected post-login wait to prevent duplicate login submissions, got %d fills", len(sess.fills))
	}
}

func TestPageCheckInSameOriginIframeAlreadyCheckedInSkipsVLM(t *testing.T) {
	store, id := testStore(t)
	sess := &pageCheckInSession{
		fakeSession: &fakeSession{state: browser.State{URL: "https://site.test/custom/daily-checkin", Ready: true, DocumentStatus: 200}},
		initialDOM: &browser.DOMSnapshot{
			URL: "https://site.test/custom/daily-checkin",
			Refs: []agentbrowser.Ref{
				{ID: "e14", Role: "link", Name: "每日签到"},
				{ID: "e22", Role: "button", Name: "已领取，等待下次 12:00", Disabled: true},
			},
			BodyText:   "每日签到\n状态\n本轮已签到\n已领取，等待下次 12:00",
			Timezone:   "Asia/Shanghai",
			CapturedAt: time.Date(2026, 12, 16, 0, 18, 0, 0, time.UTC),
		},
	}
	var vlmCalls atomic.Int32
	vision := &scriptedVision{fn: func(int) (llm.Decision, string, error) {
		vlmCalls.Add(1)
		return llm.Decision{Action: llm.ActionDone}, "deepseek", nil
	}}
	s := makeSolver(t, &fakeFactory{make: func(int) (browser.Session, error) { return sess, nil }}, vision, store, baseAccess(id, "browser_action"), nil)
	res, err := s.SolveDetailed(context.Background(), provider.ChallengeRequest{
		AccountID: id, Site: provider.SiteSub2API, URL: "https://site.test/custom/daily-checkin",
		Metadata: map[string]string{"action": "browser_action"},
	})
	if err != nil {
		t.Fatalf("expected same-origin iframe already_checked_in to succeed without step limit, got %v", err)
	}
	if res.Solution.ActionOutcome != provider.CheckInOutcomeAlreadyCheckedIn || res.Solution.EvidenceLevel != provider.EvidenceDOMState || res.Solution.ActionExecuted {
		t.Fatalf("unexpected solution: %+v", res.Solution)
	}
	if vlmCalls.Load() != 0 {
		t.Fatalf("expected 0 VLM calls when same-origin iframe DOM confirms already_checked_in, got %d", vlmCalls.Load())
	}
}

func TestPageCheckInRepeatedModelDoneWithoutEvidenceFailsBounded(t *testing.T) {
	store, id := testStore(t)
	sess := &pageCheckInSession{
		fakeSession: &fakeSession{state: browser.State{URL: "https://site.test/console", Ready: true, DocumentStatus: 200}},
		initialDOM: &browser.DOMSnapshot{
			URL:      "https://site.test/console",
			Refs:     []agentbrowser.Ref{{ID: "e1", Role: "button", Name: "立即签到"}},
			BodyText: "控制台\n点击下方按钮签到",
		},
	}
	var vlmCalls atomic.Int32
	vision := &scriptedVision{fn: func(int) (llm.Decision, string, error) {
		vlmCalls.Add(1)
		return llm.Decision{Action: llm.ActionDone, Confidence: 0.95}, "deepseek", nil
	}}
	s := makeSolver(t, &fakeFactory{make: func(int) (browser.Session, error) { return sess, nil }}, vision, store, baseAccess(id, "browser_action"), func(o *Options) {
		o.MaxSteps = 10
	})
	_, err := s.SolveDetailed(context.Background(), provider.ChallengeRequest{
		AccountID: id, Site: provider.SiteSub2API, URL: "https://site.test/console",
		Metadata: map[string]string{"action": "browser_action"},
	})
	var classified *ClassifiedError
	if !errors.As(err, &classified) || classified.Category != "unverified_done_loop" {
		t.Fatalf("expected ClassifiedError(unverified_done_loop), got %v", err)
	}
	if vlmCalls.Load() != maxConsecutiveUnverifiedDone {
		t.Fatalf("expected bounded %d VLM calls instead of burning all 10 steps, got %d", maxConsecutiveUnverifiedDone, vlmCalls.Load())
	}
}

func TestPageCheckInUnverifiedDoneCounterResetsOnReloadAndLoginRelocation(t *testing.T) {
	t.Run("http_5xx reload resets consecutiveUnverifiedDone", func(t *testing.T) {
		store, id := testStore(t)
		var vlmCalls atomic.Int32
		sess := &pageCheckInSession{
			fakeSession: &fakeSession{state: browser.State{URL: "https://site.test/console", Ready: true, DocumentStatus: 200}},
			initialDOM: &browser.DOMSnapshot{
				URL:      "https://site.test/console",
				Refs:     []agentbrowser.Ref{{ID: "e1", Role: "button", Name: "立即签到"}},
				BodyText: "控制台\n点击下方按钮签到",
			},
		}
		sess.observe = func(f *fakeSession) browser.State {
			// After 2 unverified done calls, return 502 until the solver triggers a reload Navigate.
			if vlmCalls.Load() == 2 && len(sess.navHistory) < 2 {
				return browser.State{URL: "https://site.test/console", Ready: true, DocumentStatus: 502}
			}
			return browser.State{URL: "https://site.test/console", Ready: true, DocumentStatus: 200}
		}
		vision := &scriptedVision{fn: func(int) (llm.Decision, string, error) {
			vlmCalls.Add(1)
			return llm.Decision{Action: llm.ActionDone, Confidence: 0.9}, "deepseek", nil
		}}
		s := makeSolver(t, &fakeFactory{make: func(int) (browser.Session, error) { return sess, nil }}, vision, store, baseAccess(id, "browser_action"), func(o *Options) {
			o.MaxSteps = 10
		})
		_, err := s.SolveDetailed(context.Background(), provider.ChallengeRequest{
			AccountID: id, Site: provider.SiteSub2API, URL: "https://site.test/console",
			Metadata: map[string]string{"action": "browser_action"},
		})
		var classified *ClassifiedError
		if !errors.As(err, &classified) || classified.Category != "unverified_done_loop" {
			t.Fatalf("expected ClassifiedError(unverified_done_loop), got %v", err)
		}
		// 2 before reload (reset to 0) + 3 after reload = 5 total VLM calls.
		if vlmCalls.Load() != 2+maxConsecutiveUnverifiedDone {
			t.Fatalf("expected reload to reset unverified done counter (want %d VLM calls), got %d", 2+maxConsecutiveUnverifiedDone, vlmCalls.Load())
		}
	})

	t.Run("localLogin and relocation reset consecutiveUnverifiedDone", func(t *testing.T) {
		store, id := testStore(t)
		var vlmCalls atomic.Int32
		loginTriggered := false
		sess := &pageCheckInSession{
			fakeSession: &fakeSession{state: browser.State{URL: "https://site.test/checkin", Ready: true, DocumentStatus: 200}},
			initialDOM: &browser.DOMSnapshot{
				URL:      "https://site.test/checkin",
				Refs:     []agentbrowser.Ref{{ID: "e1", Role: "button", Name: "立即签到"}},
				BodyText: "控制台\n点击下方按钮签到",
			},
		}
		sess.observe = func(f *fakeSession) browser.State {
			if vlmCalls.Load() == 2 && !loginTriggered {
				loginTriggered = true
				f.state = browser.State{URL: "https://site.test/login", Ready: true, LoginRequired: true, DocumentStatus: 200}
			}
			return f.state
		}
		sess.fill = func(f *fakeSession, _ browser.LoginInput) {
			// Lands on /home after login so solver must relocate back to /checkin.
			f.state = browser.State{URL: "https://site.test/home", Ready: true, LoginRequired: false, DocumentStatus: 200}
		}
		access := baseAccess(id, "browser_action")
		access.Logins = []Login{{Input: browser.LoginInput{Origin: "https://site.test", Username: "u", Password: "p"}}}
		vision := &scriptedVision{fn: func(int) (llm.Decision, string, error) {
			vlmCalls.Add(1)
			return llm.Decision{Action: llm.ActionDone, Confidence: 0.9}, "deepseek", nil
		}}
		s := makeSolver(t, &fakeFactory{make: func(int) (browser.Session, error) { return sess, nil }}, vision, store, access, func(o *Options) {
			o.MaxSteps = 10
		})
		_, err := s.SolveDetailed(context.Background(), provider.ChallengeRequest{
			AccountID: id, Site: provider.SiteSub2API, URL: "https://site.test/checkin",
			Metadata: map[string]string{"action": "browser_action"},
		})
		var classified *ClassifiedError
		if !errors.As(err, &classified) || classified.Category != "unverified_done_loop" {
			t.Fatalf("expected ClassifiedError(unverified_done_loop), got %v", err)
		}
		// 2 before login/relocation (reset to 0) + 3 after relocation = 5 total VLM calls.
		if vlmCalls.Load() != 2+maxConsecutiveUnverifiedDone {
			t.Fatalf("expected localLogin/relocation to reset unverified done counter (want %d VLM calls), got %d", 2+maxConsecutiveUnverifiedDone, vlmCalls.Load())
		}
	})
}

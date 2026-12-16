package browser

import (
	"testing"
	"time"

	"github.com/go-rod/rod/lib/proto"

	"github.com/5iFish/auto-checkin-hub/internal/browser/agentbrowser"
	"github.com/5iFish/auto-checkin-hub/internal/llm"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

func TestP0_5_And_P0_6_Tier1NetworkEvidenceHardening(t *testing.T) {
	origins := []string{"https://site.test"}
	cases := []struct {
		name        string
		goal        Goal
		method      string
		url         string
		status      int
		body        string
		wantMatched bool
		wantOutcome provider.CheckInOutcome
	}{
		{
			name:        "P0-5 Mode 1A rejects GET by default even when response_url matches",
			goal:        Goal{Kind: "browser_action", ResponseURL: "https://site.test/api/user/checkin", ResponseSuccessKey: "success"},
			method:      "GET",
			url:         "https://site.test/api/user/checkin",
			status:      200,
			body:        `{"success":true,"data":{"enabled":true,"stats":{"checked_in_today":false}}}`,
			wantMatched: false,
		},
		{
			name:        "P0-5 Mode 1A AllowGETResponse still rejects checked_in_today=false",
			goal:        Goal{Kind: "browser_action", ResponseURL: "https://site.test/api/user/checkin", ResponseSuccessKey: "success", AllowGETResponse: true},
			method:      "GET",
			url:         "https://site.test/api/user/checkin",
			status:      200,
			body:        `{"success":true,"data":{"enabled":true,"stats":{"checked_in_today":false}}}`,
			wantMatched: false,
		},
		{
			name:        "P0-5 Mode 1A AllowGETResponse matches checked_in_today=true as already_checked_in",
			goal:        Goal{Kind: "browser_action", ResponseURL: "https://site.test/api/user/checkin", ResponseSuccessKey: "success", AllowGETResponse: true},
			method:      "GET",
			url:         "https://site.test/api/user/checkin",
			status:      200,
			body:        `{"success":true,"data":{"enabled":true,"stats":{"checked_in_today":true}}}`,
			wantMatched: true,
			wantOutcome: provider.CheckInOutcomeAlreadyCheckedIn,
		},
		{
			name:        "P0-5 Mode 1A AllowGETResponse rejects explicit failure before checking checked_in_today",
			goal:        Goal{Kind: "browser_action", ResponseURL: "https://site.test/api/user/checkin", ResponseSuccessKey: "success", AllowGETResponse: true},
			method:      "GET",
			url:         "https://site.test/api/user/checkin",
			status:      200,
			body:        `{"success":false,"data":{"stats":{"checked_in_today":true}}}`,
			wantMatched: false,
		},
		{
			name:        "P0-6 rejects negated not checked in today with success=false",
			goal:        Goal{Kind: "browser_action"},
			method:      "POST",
			url:         "https://site.test/api/user/checkin",
			status:      200,
			body:        `{"success":false,"message":"You have not checked in today"}`,
			wantMatched: false,
		},
		{
			name:        "P0-6 rejects negated not checked in today even with success=true",
			goal:        Goal{Kind: "browser_action"},
			method:      "POST",
			url:         "https://site.test/api/user/checkin",
			status:      200,
			body:        `{"success":true,"message":"You have not checked in today"}`,
			wantMatched: false,
		},
		{
			name:        "P0-6 rejects string non-zero code 500 with status ok",
			goal:        Goal{Kind: "browser_action"},
			method:      "POST",
			url:         "https://site.test/api/user/checkin",
			status:      200,
			body:        `{"code":"500","status":"ok"}`,
			wantMatched: false,
		},
		{
			name:        "P0-6 rejects string error code ERR_AUTH even with success=true",
			goal:        Goal{Kind: "browser_action"},
			method:      "POST",
			url:         "https://site.test/api/user/checkin",
			status:      200,
			body:        `{"code":"ERR_AUTH","success":true}`,
			wantMatched: false,
		},
		{
			name:        "P0-6 rejects object error with positive reward",
			goal:        Goal{Kind: "browser_action"},
			method:      "POST",
			url:         "https://site.test/api/user/checkin",
			status:      200,
			body:        `{"error":{"msg":"fail"},"reward":25}`,
			wantMatched: false,
		},
		{
			name:        "P0-6 rejects array error with ok=true",
			goal:        Goal{Kind: "browser_action"},
			method:      "POST",
			url:         "https://site.test/api/user/checkin",
			status:      200,
			body:        `{"error":["denied"],"ok":true}`,
			wantMatched: false,
		},
		{
			name:        "P0-6 rejects code 0 with bind-phone prompt and reward",
			goal:        Goal{Kind: "browser_action"},
			method:      "POST",
			url:         "https://site.test/api/user/checkin",
			status:      200,
			body:        `{"code":0,"message":"请先绑定手机号，可领奖励","reward":50}`,
			wantMatched: false,
		},
		{
			name:        "P0-6 rejects bare code 0 without positive checkin proof",
			goal:        Goal{Kind: "browser_action"},
			method:      "POST",
			url:         "https://site.test/api/user/checkin",
			status:      200,
			body:        `{"code":0}`,
			wantMatched: false,
		},
		{
			name:        "P0-6 rejects POST /api/presign",
			goal:        Goal{Kind: "browser_action"},
			method:      "POST",
			url:         "https://site.test/api/presign",
			status:      200,
			body:        `{"code":0,"success":true}`,
			wantMatched: false,
		},
		{
			name:        "P0-6 rejects POST /api/assign",
			goal:        Goal{Kind: "browser_action"},
			method:      "POST",
			url:         "https://site.test/api/assign",
			status:      200,
			body:        `{"code":0,"success":true}`,
			wantMatched: false,
		},
		{
			name:        "P0-6 rejects POST /api/user/signature",
			goal:        Goal{Kind: "browser_action"},
			method:      "POST",
			url:         "https://site.test/api/user/signature",
			status:      200,
			body:        `{"code":0,"success":true}`,
			wantMatched: false,
		},
		{
			name:        "P0-6 allows explicit POST /api/user/signin with positive proof",
			goal:        Goal{Kind: "browser_action"},
			method:      "POST",
			url:         "https://site.test/api/user/signin",
			status:      200,
			body:        `{"code":0,"success":true,"data":{"quota_awarded":100}}`,
			wantMatched: true,
			wantOutcome: provider.CheckInOutcomeSucceeded,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ev := EvaluateNetworkResponse(tc.goal, origins, tc.method, tc.url, tc.status, []byte(tc.body))
			if ev.Matched != tc.wantMatched {
				t.Fatalf("matched=%v want=%v ev=%+v", ev.Matched, tc.wantMatched, ev)
			}
			if tc.wantMatched && ev.Outcome != tc.wantOutcome {
				t.Fatalf("outcome=%q want=%q ev=%+v", ev.Outcome, tc.wantOutcome, ev)
			}
		})
	}
}

func TestP1_1_Tier2DOMFalsePositiveHardening(t *testing.T) {
	origins := []string{"https://site.test"}
	now := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)

	t.Run("Mode 2A rejects already-visible SuccessSelector", func(t *testing.T) {
		before := &DOMSnapshot{URL: "https://site.test/console", SuccessSelectorMatched: true, CapturedAt: now}
		after := &DOMSnapshot{URL: "https://site.test/console", SuccessSelectorMatched: true, CapturedAt: now.Add(time.Second)}
		if outcome, summary, ok := EvaluateDOMTransition(before, after, true, origins); ok {
			t.Fatalf("pre-existing SuccessSelector must not trigger success: %q (%s)", outcome, summary)
		}
	})

	t.Run("Mode 2B rejects negated failure toasts", func(t *testing.T) {
		for _, toast := range []string{
			"未能签到成功，请重试",
			"签到失败，请先完成验证",
			"领取失败，请稍后再试",
			"无法领取今日奖励",
			"今日名额已满，明天再来",
			"活动维护中，明日再来",
		} {
			t.Run(toast, func(t *testing.T) {
				before := &DOMSnapshot{URL: "https://site.test/console", BodyText: "每日福利", CapturedAt: now}
				after := &DOMSnapshot{URL: "https://site.test/console", BodyText: "每日福利\n" + toast, CapturedAt: now.Add(time.Second)}
				if outcome, summary, ok := EvaluateDOMTransition(before, after, true, origins); ok {
					t.Fatalf("negative/maintenance toast %q falsely matched %q (%s)", toast, outcome, summary)
				}
			})
		}
	})

	t.Run("Mode 2B rejects newly expanded historical date row", func(t *testing.T) {
		before := &DOMSnapshot{URL: "https://site.test/console", BodyText: "签到记录", CapturedAt: now}
		after := &DOMSnapshot{URL: "https://site.test/console", BodyText: "签到记录\n2026-12-10 签到成功 +100", CapturedAt: now.Add(time.Second)}
		if outcome, summary, ok := EvaluateDOMTransition(before, after, true, origins); ok {
			t.Fatalf("historical date row falsely matched %q (%s)", outcome, summary)
		}
	})

	t.Run("Mode 2B accepts today's date row", func(t *testing.T) {
		before := &DOMSnapshot{URL: "https://site.test/console", BodyText: "签到记录", CapturedAt: now}
		after := &DOMSnapshot{URL: "https://site.test/console", BodyText: "签到记录\n2026-12-15 签到成功 +100", CapturedAt: now.Add(time.Second)}
		outcome, _, ok := EvaluateDOMTransition(before, after, true, origins)
		if !ok || outcome != provider.CheckInOutcomeSucceeded {
			t.Fatalf("today's date row should match succeeded, got %q %v", outcome, ok)
		}
	})

	t.Run("Mode 2B rejects unrelated disabled button when modal closes or path changes", func(t *testing.T) {
		before := &DOMSnapshot{
			URL: "https://site.test/console",
			Refs: []agentbrowser.Ref{
				{ID: "e1", Role: "button", Name: "立即签到", Disabled: false},
				{ID: "e2", Role: "button", Name: "已领取", Disabled: true},
			},
			BodyText:   "新手礼包\n立即签到",
			CapturedAt: now,
		}
		afterSamePage := &DOMSnapshot{
			URL: "https://site.test/console",
			Refs: []agentbrowser.Ref{
				{ID: "e2", Role: "button", Name: "已领取", Disabled: true},
			},
			BodyText:   "新手礼包",
			CapturedAt: now.Add(time.Second),
		}
		if outcome, summary, ok := EvaluateDOMTransition(before, afterSamePage, true, origins); ok {
			t.Fatalf("pre-existing unrelated disabled button falsely matched %q (%s)", outcome, summary)
		}

		afterPathDrift := &DOMSnapshot{
			URL: "https://site.test/login",
			Refs: []agentbrowser.Ref{
				{ID: "e9", Role: "button", Name: "今日已签到", Disabled: true},
			},
			BodyText:   "登录",
			CapturedAt: now.Add(time.Second),
		}
		if outcome, summary, ok := EvaluateDOMTransition(before, afterPathDrift, true, origins); ok {
			t.Fatalf("path drift to /login must not trigger button-transition success: %q (%s)", outcome, summary)
		}
	})
}

func TestP2_3_PageObservationIsNotBusinessCompletion(t *testing.T) {
	okState := State{DocumentStatus: 200, Ready: true, Challenge: false}
	if !isPageObserved(okState, "Console", "Welcome") {
		t.Fatal("a visible 200 application page should be recorded as a page observation")
	}
	if okState.Completed {
		t.Fatal("page observation must not become business completion")
	}
	for name, state := range map[string]State{
		"WAF challenge":      {DocumentStatus: 200, Ready: true, Challenge: true},
		"empty response":     {DocumentStatus: 200, Ready: false},
		"non-success status": {DocumentStatus: 403, Ready: true},
		"login required":     {DocumentStatus: 200, Ready: true, LoginRequired: true},
		"TOTP required":      {DocumentStatus: 200, Ready: true, TOTPRequired: true},
	} {
		t.Run(name, func(t *testing.T) {
			if isPageObserved(state, "Console", "Welcome") {
				t.Fatalf("state should not count as a clean page observation: %+v", state)
			}
		})
	}
}

func TestWAFPassiveObservationRejectsInterstitialEmptyAndChallengePages(t *testing.T) {
	clean := State{DocumentStatus: 200, Ready: true}
	if !isPageObserved(clean, "Console", "Dashboard") {
		t.Fatal("clean application page should remain a passive page observation")
	}
	for _, tc := range []struct {
		name        string
		state       State
		title, body string
	}{
		{"English interstitial", clean, "Just a moment...", "Checking your browser before accessing the site"},
		{"Chinese interstitial", clean, "网站", "请完成人机验证后再继续访问"},
		{"empty HTTP 200", clean, "", "   "},
		{"known challenge", State{DocumentStatus: 200, Ready: true, Challenge: true}, "Console", "Welcome"},
		{"non-2xx", State{DocumentStatus: 403, Ready: true}, "Console", "Welcome"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := tc.state
			if looksLikeWAFInterstitial(tc.title, tc.body) {
				state.Challenge = true
			}
			if isPageObserved(state, tc.title, tc.body) {
				t.Fatalf("must reject page as verified observation: %+v", state)
			}
		})
	}
}

func TestWAFInterstitialAndEmpty200AreNotPageObservations(t *testing.T) {
	for _, tc := range []struct{ name, title, body string }{
		{"English interstitial", "Just a moment...", "Checking your browser before accessing the site"},
		{"Chinese interstitial", "网站", "请完成人机验证后继续访问"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !looksLikeWAFInterstitial(tc.title, tc.body) {
				t.Fatal("known WAF interstitial should be detected")
			}
		})
	}
	if isPageObserved(State{Ready: true, DocumentStatus: 200}, "  ", "\n") {
		t.Fatal("empty HTTP 200 bootstrap must not be observed as an application page")
	}
	if !isPageObserved(State{Ready: true, DocumentStatus: 200}, "Console", "Dashboard") {
		t.Fatal("visible application page should be observed")
	}
}

func TestNavigateClearsPriorNetworkEvidence(t *testing.T) {
	s := &rodSession{networkEvidence: &NetworkEvidence{Matched: true, Outcome: provider.CheckInOutcomeSucceeded}, responses: map[proto.NetworkRequestID]responseRecord{"old": {URL: "https://site.test/checkin"}}, requestMethods: map[proto.NetworkRequestID]string{"old": "POST"}, documentStatus: 200}
	s.resetObservedPageEvidence()
	if s.networkEvidence != nil || s.documentStatus != 0 || len(s.responses) != 0 || len(s.requestMethods) != 0 {
		t.Fatalf("stale evidence survived navigation: %+v", s)
	}

}

func TestLoginAndTOTPGoalsCompleteOnAuthenticatedPageWithoutOptionalSelector(t *testing.T) {
	const origin = "https://site.test"
	base := State{URL: origin + "/home", Ready: true, PageObserved: true, DocumentStatus: 200}
	for _, kind := range []string{"login", "totp"} {
		goal := Goal{Kind: kind, SessionOrigin: origin, AuthSubmittedURL: origin + "/login"}
		if got := MarkAuthenticationComplete(base, goal); !got.Completed {
			t.Fatalf("%s lost authenticated transition", kind)
		}
		if got := MarkAuthenticationComplete(base, Goal{Kind: kind, SessionOrigin: origin}); got.Completed {
			t.Fatalf("%s accepted a page before submission", kind)
		}
		for name, change := range map[string]func(*State){
			"login":                   func(s *State) { s.LoginRequired = true },
			"totp":                    func(s *State) { s.TOTPRequired = true },
			"challenge":               func(s *State) { s.Challenge = true },
			"error":                   func(s *State) { s.DocumentStatus = 502 },
			"not ready":               func(s *State) { s.Ready = false },
			"empty":                   func(s *State) { s.PageObserved = false },
			"form temporarily hidden": func(s *State) { s.URL = origin + "/login/?pending=1" },
			"foreign redirect":        func(s *State) { s.URL = "https://other.test/home" },
		} {
			state := base
			change(&state)
			if got := MarkAuthenticationComplete(state, goal); got.Completed {
				t.Fatalf("%s accepted %s: %+v", kind, name, got)
			}
		}
		goal.SuccessSelector = "#signedIn"
		if MarkAuthenticationComplete(base, goal).Completed {
			t.Fatalf("%s skipped configured selector", kind)
		}
	}
}

func TestTier1RejectsContradictoryNestedFailureAndTier2RequiresAffirmativeTimedState(t *testing.T) {
	for _, mode := range []struct {
		name string
		goal Goal
	}{
		{"configured", Goal{ResponseURL: "https://site.test/api/checkin", ResponseSuccessKey: "success"}},
		{"automatic", Goal{}},
	} {
		t.Run(mode.name, func(t *testing.T) {
			for _, body := range []string{
				`{"success":true,"data":{"success":false}}`,
				`{"success":true,"data":{"error":{"message":"failed"}}}`,
				`{"success":true,"code":0,"data":{"code":"500"}}`,
				`{"success":true,"message":"OK","data":{"message":"签到失败"}}`,
				`{"success":true,"checked_in_today":true,"data":{"stats":{"checked_in_today":false}}}`,
			} {
				e := EvaluateNetworkResponse(mode.goal, []string{"https://site.test"}, "POST", "https://site.test/api/checkin", 200, []byte(body))
				if e.Matched {
					t.Fatalf("contradictory nested failure was accepted: %s %+v", body, e)
				}
			}
		})
	}
	now := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	t.Run("failure toast outranks newly disabled CTA", func(t *testing.T) {
		before := &DOMSnapshot{URL: "https://site.test/console", Refs: []agentbrowser.Ref{{ID: "e1", Role: "button", Name: "Check in"}}, CapturedAt: now}
		after := &DOMSnapshot{URL: before.URL, Refs: []agentbrowser.Ref{{ID: "e1", Role: "button", Name: "Check in", Disabled: true}}, BodyText: "签到失败，请重试", CapturedAt: now.Add(time.Second)}
		if got, _, ok := EvaluateDOMTransition(before, after, true, []string{"https://site.test"}); ok {
			t.Fatalf("failure toast outranked by disabled CTA: %q", got)
		}
	})
	t.Run("not checked in label is not affirmative prior state", func(t *testing.T) {
		initial := &DOMSnapshot{URL: "https://site.test/console", Refs: []agentbrowser.Ref{{ID: "e1", Role: "button", Name: "Not checked in", Disabled: true}}, CapturedAt: now}
		if got, _, ok := EvaluateDOMTransition(nil, initial, false, []string{"https://site.test"}); ok {
			t.Fatalf("negative label falsely confirms already checked in: %q", got)
		}
	})
	t.Run("disabled alone and contradictory affirmative evidence fail closed", func(t *testing.T) {
		before := &DOMSnapshot{URL: "https://site.test/console", CapturedAt: now, Refs: []agentbrowser.Ref{{Role: "button", Name: "Check in"}}}
		for _, after := range []*DOMSnapshot{
			{URL: before.URL, CapturedAt: now.Add(time.Second), Refs: []agentbrowser.Ref{{Role: "button", Name: "Check in", Disabled: true}}},
			{URL: before.URL, CapturedAt: now.Add(time.Second), SuccessSelectorMatched: true, BodyText: "check-in failed", Refs: []agentbrowser.Ref{{Role: "button", Name: "Checked in", Disabled: true}}},
			{URL: before.URL, CapturedAt: now, BodyText: "签到成功"},
			{URL: before.URL, CapturedAt: now.Add(-time.Second), SuccessSelectorMatched: true},
		} {
			if got, _, ok := EvaluateDOMTransition(before, after, true, []string{"https://site.test"}); ok {
				t.Fatalf("invalid transition accepted as %q: %+v", got, after)
			}
		}
	})
}

func TestDOMHistoricalDatesUseCapturedAccountTimezone(t *testing.T) {
	captured := time.Date(2026, 12, 14, 16, 30, 0, 0, time.UTC) // Dec 15 in Shanghai
	for _, tc := range []struct {
		zone, date string
		want       bool
	}{
		{"Asia/Shanghai", "2026-12-14", false}, {"Asia/Shanghai", "2026-12-15", true}, {"UTC", "2026-12-14", true}, {"UTC", "2026-12-15", false},
	} {
		before := &DOMSnapshot{URL: "https://site.test/console", CapturedAt: captured.Add(-time.Second), Timezone: tc.zone}
		after := &DOMSnapshot{URL: before.URL, CapturedAt: captured, Timezone: tc.zone, BodyText: tc.date + " 签到成功"}
		if _, _, ok := EvaluateDOMTransition(before, after, true, []string{"https://site.test"}); ok != tc.want {
			t.Errorf("%s %s accepted=%v", tc.zone, tc.date, ok)
		}
	}
}

func TestCheckInResponseCaptureNotArmedByDismissOrFocusKeys(t *testing.T) {
	for _, key := range []string{"Escape", "Tab"} {
		if shouldArmNetworkCapture(llm.Decision{Action: llm.ActionPress, Key: key}) {
			t.Fatalf("%s alone must not arm check-in response evidence", key)
		}
	}
	if !shouldArmNetworkCapture(llm.Decision{Action: llm.ActionPress, Key: "Enter"}) {
		t.Fatal("Enter can activate the focused check-in action")
	}
}

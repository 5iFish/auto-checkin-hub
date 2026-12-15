package browser

import (
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/browser/agentbrowser"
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
		after := &DOMSnapshot{URL: "https://site.test/console", SuccessSelectorMatched: true, CapturedAt: now}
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
				after := &DOMSnapshot{URL: "https://site.test/console", BodyText: "每日福利\n" + toast, CapturedAt: now}
				if outcome, summary, ok := EvaluateDOMTransition(before, after, true, origins); ok {
					t.Fatalf("negative/maintenance toast %q falsely matched %q (%s)", toast, outcome, summary)
				}
			})
		}
	})

	t.Run("Mode 2B rejects newly expanded historical date row", func(t *testing.T) {
		before := &DOMSnapshot{URL: "https://site.test/console", BodyText: "签到记录", CapturedAt: now}
		after := &DOMSnapshot{URL: "https://site.test/console", BodyText: "签到记录\n2026-12-10 签到成功 +100", CapturedAt: now}
		if outcome, summary, ok := EvaluateDOMTransition(before, after, true, origins); ok {
			t.Fatalf("historical date row falsely matched %q (%s)", outcome, summary)
		}
	})

	t.Run("Mode 2B accepts today's date row", func(t *testing.T) {
		before := &DOMSnapshot{URL: "https://site.test/console", BodyText: "签到记录", CapturedAt: now}
		after := &DOMSnapshot{URL: "https://site.test/console", BodyText: "签到记录\n2026-12-15 签到成功 +100", CapturedAt: now}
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
			CapturedAt: now,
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
			CapturedAt: now,
		}
		if outcome, summary, ok := EvaluateDOMTransition(before, afterPathDrift, true, origins); ok {
			t.Fatalf("path drift to /login must not trigger button-transition success: %q (%s)", outcome, summary)
		}
	})
}

func TestP2_3_WAFPassiveObservationRejectsUnknownInterstitialAndEmptyPage(t *testing.T) {
	okState := State{DocumentStatus: 200, Ready: true, Challenge: false}
	if isWAFPassiveComplete(okState, "Just a moment... Checking your browser before accessing site", "Verify you are human") {
		t.Fatal("must reject unknown-selector human verification 200 page")
	}
	if isWAFPassiveComplete(okState, "Site", "请完成人机验证后再继续访问") {
		t.Fatal("must reject Chinese human verification interstitial")
	}
	if isWAFPassiveComplete(okState, "", "   ") {
		t.Fatal("must reject empty 200 stub page")
	}
	if isWAFPassiveComplete(State{DocumentStatus: 200, Ready: true, Challenge: true}, "App", "Welcome to Dashboard") {
		t.Fatal("must reject when known challenge selector is present")
	}
	if isWAFPassiveComplete(State{DocumentStatus: 403, Ready: true, Challenge: false}, "App", "Welcome to Dashboard") {
		t.Fatal("must reject non-2xx document status")
	}
	if !isWAFPassiveComplete(okState, "NewAPI Console", "Welcome to Dashboard, Balance $10.00") {
		t.Fatal("should accept clean loaded application page")
	}
}

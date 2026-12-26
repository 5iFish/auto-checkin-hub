package browser

import (
	"strings"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

func TestEvaluateNetworkResponseMatrix(t *testing.T) {
	origins := []string{"https://site.test"}

	tests := []struct {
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
			name:        "configured response url matches boolean success",
			goal:        Goal{Kind: "browser_action", ResponseURL: "https://site.test/api/custom/sign", ResponseSuccessKey: "ok"},
			method:      "POST",
			url:         "https://site.test/api/custom/sign",
			status:      200,
			body:        `{"ok":true}`,
			wantMatched: true,
			wantOutcome: provider.CheckInOutcomeSucceeded,
		},
		{
			name:        "configured response url detects already checked in",
			goal:        Goal{Kind: "browser_action", ResponseURL: "https://site.test/api/user/checkin", ResponseSuccessKey: "success"},
			method:      "POST",
			url:         "https://site.test/api/user/checkin",
			status:      200,
			body:        `{"success":true,"message":"今日已签到"}`,
			wantMatched: true,
			wantOutcome: provider.CheckInOutcomeAlreadyCheckedIn,
		},
		{
			name:        "unconfigured auto detects POST checkin success",
			goal:        Goal{Kind: "browser_action"},
			method:      "POST",
			url:         "https://site.test/api/user/checkin",
			status:      200,
			body:        `{"success":true,"data":{"quota_awarded":500}}`,
			wantMatched: true,
			wantOutcome: provider.CheckInOutcomeSucceeded,
		},
		{
			name:        "unconfigured auto detects PUT welfare reward",
			goal:        Goal{Kind: "browser_action"},
			method:      "PUT",
			url:         "https://site.test/api/welfare/claim",
			status:      200,
			body:        `{"code":0,"msg":"领取成功","reward":20}`,
			wantMatched: true,
			wantOutcome: provider.CheckInOutcomeSucceeded,
		},
		{
			name:        "unconfigured auto detects already checked in payload",
			goal:        Goal{Kind: "browser_action"},
			method:      "POST",
			url:         "https://site.test/api/user/checkin",
			status:      200,
			body:        `{"success":true,"message":"already checked in today"}`,
			wantMatched: true,
			wantOutcome: provider.CheckInOutcomeAlreadyCheckedIn,
		},
		{
			name:        "unconfigured rejects success=false even when message says already checked in",
			goal:        Goal{Kind: "browser_action"},
			method:      "POST",
			url:         "https://site.test/api/user/checkin",
			status:      200,
			body:        `{"success":false,"message":"already checked in today"}`,
			wantMatched: false,
		},
		{
			name:        "unconfigured ignores GET request",
			goal:        Goal{Kind: "browser_action"},
			method:      "GET",
			url:         "https://site.test/api/user/checkin",
			status:      200,
			body:        `{"success":true,"data":{"enabled":true}}`,
			wantMatched: false,
		},
		{
			name:        "unconfigured ignores analytics telemetry noise",
			goal:        Goal{Kind: "browser_action"},
			method:      "POST",
			url:         "https://site.test/api/analytics/track",
			status:      200,
			body:        `{"ok":true,"success":true}`,
			wantMatched: false,
		},
		{
			name:        "unconfigured ignores unrelated profile endpoint",
			goal:        Goal{Kind: "browser_action"},
			method:      "POST",
			url:         "https://site.test/api/user/profile",
			status:      200,
			body:        `{"success":true}`,
			wantMatched: false,
		},
		{
			name:        "unconfigured rejects explicit failure payload",
			goal:        Goal{Kind: "browser_action"},
			method:      "POST",
			url:         "https://site.test/api/user/checkin",
			status:      200,
			body:        `{"success":false,"message":"verification failed"}`,
			wantMatched: false,
		},
		{
			name:        "rejects cross-origin response",
			goal:        Goal{Kind: "browser_action"},
			method:      "POST",
			url:         "https://evil.test/api/user/checkin",
			status:      200,
			body:        `{"success":true}`,
			wantMatched: false,
		},
		{
			name:        "rejects non-2xx response",
			goal:        Goal{Kind: "browser_action"},
			method:      "POST",
			url:         "https://site.test/api/user/checkin",
			status:      500,
			body:        `{"success":true}`,
			wantMatched: false,
		},
		{
			name:        "ChatFlowsAI POST /api/checkin 200 success JSON with reward",
			goal:        Goal{Kind: "browser_action"},
			method:      "POST",
			url:         "https://site.test/api/checkin",
			status:      200,
			body:        `{"success":true,"message":"签到成功","reward":1.5}`,
			wantMatched: true,
			wantOutcome: provider.CheckInOutcomeSucceeded,
		},
		{
			name:        "POST /api/checkin 200 with checked_in_today=true and explicit success message",
			goal:        Goal{Kind: "browser_action"},
			method:      "POST",
			url:         "https://site.test/api/checkin",
			status:      200,
			body:        `{"success":true,"checked_in_today":true,"message":"签到成功"}`,
			wantMatched: true,
			wantOutcome: provider.CheckInOutcomeSucceeded,
		},
		{
			name:        "ChatFlowsAI cycle already checked in message classifies as already_checked_in",
			goal:        Goal{Kind: "browser_action"},
			method:      "POST",
			url:         "https://site.test/api/checkin",
			status:      200,
			body:        `{"success":true,"message":"本轮已签到，下次重置 12:00"}`,
			wantMatched: true,
			wantOutcome: provider.CheckInOutcomeAlreadyCheckedIn,
		},
		{
			name:        "negated cycle not-checked-in message is rejected",
			goal:        Goal{Kind: "browser_action"},
			method:      "POST",
			url:         "https://site.test/api/checkin",
			status:      200,
			body:        `{"success":true,"message":"本轮未签到"}`,
			wantMatched: false,
		},
	}

	for _, tc := range tests {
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

func TestIsCheckInControlRequiresActionLabel(t *testing.T) {
	for _, role := range []string{"button", ""} {
		for _, label := range []string{
			"Check-in rules", "Check-in history", "Check-in guide", "How to check in",
			" CHECK  IN  RULES ", "View check in History", "Daily Check - In Guide", "how-to CHECK-IN",
		} {
			if IsCheckInControl(role, label) {
				t.Errorf("role %q: informational label %q qualified as a check-in", role, label)
			}
		}
		for _, label := range []string{"Check in", "CHECK-IN", "Daily check-in", "Check in now", "Claim reward", "立即签到"} {
			if !IsCheckInControl(role, label) {
				t.Errorf("role %q: check-in action %q was rejected", role, label)
			}
		}
	}
}

func TestEvaluateDOMTransitionMatrix(t *testing.T) {
	origins := []string{"https://site.test"}
	now := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)

	t.Run("configured already_selector wins before click", func(t *testing.T) {
		after := &DOMSnapshot{URL: "https://site.test/console", AlreadySelectorMatched: true}
		outcome, _, ok := EvaluateDOMTransition(nil, after, false, origins)
		if !ok || outcome != provider.CheckInOutcomeAlreadyCheckedIn {
			t.Fatalf("got %q %v", outcome, ok)
		}
	})

	t.Run("configured success_selector requires a timed transition", func(t *testing.T) {
		before := &DOMSnapshot{URL: "https://site.test/console", CapturedAt: now}
		after := &DOMSnapshot{URL: before.URL, SuccessSelectorMatched: true, CapturedAt: now.Add(time.Second)}
		if _, _, ok := EvaluateDOMTransition(before, after, false, origins); ok {
			t.Fatal("success_selector matched without action")
		}
		outcome, _, ok := EvaluateDOMTransition(before, after, true, origins)
		if !ok || outcome != provider.CheckInOutcomeSucceeded {
			t.Fatalf("got %q %v", outcome, ok)
		}
	})

	t.Run("initial page already checked in without active button", func(t *testing.T) {
		initial := &DOMSnapshot{
			URL:      "https://site.test/console",
			Refs:     []Ref{{ID: "e1", Role: "button", Name: "今日已签到", Disabled: true}},
			BodyText: "控制台\n今日已签到\n明日再来",
		}
		outcome, _, ok := EvaluateDOMTransition(nil, initial, false, origins)
		if !ok || outcome != provider.CheckInOutcomeAlreadyCheckedIn {
			t.Fatalf("expected already_checked_in, got %q %v", outcome, ok)
		}
	})

	t.Run("static nav text and rules must NOT false-positive as already checked in", func(t *testing.T) {
		initial := &DOMSnapshot{
			URL: "https://site.test/console",
			Refs: []Ref{
				{ID: "e1", Role: "link", Name: "每日签到"},
				{ID: "e2", Role: "button", Name: "立即签到"},
			},
			BodyText: "导航: 每日签到\n每日签到可获得免费额度\n已签到天数: 5\n您今日尚未签到",
		}
		if outcome, summary, ok := EvaluateDOMTransition(nil, initial, false, origins); ok {
			t.Fatalf("static nav/rules falsely triggered %q (%s)", outcome, summary)
		}
	})

	t.Run("active button transitioning to disabled checked-in confirms success", func(t *testing.T) {
		before := &DOMSnapshot{
			URL:        "https://site.test/console",
			Refs:       []Ref{{ID: "e1", Role: "button", Name: "立即签到", Disabled: false}},
			BodyText:   "每日福利\n立即签到",
			CapturedAt: now,
		}
		after := &DOMSnapshot{
			URL:        "https://site.test/console",
			Refs:       []Ref{{ID: "e1", Role: "button", Name: "今日已签到", Disabled: true}},
			BodyText:   "每日福利\n今日已签到",
			CapturedAt: now.Add(time.Second),
		}
		outcome, _, ok := EvaluateDOMTransition(before, after, true, origins)
		if !ok || outcome != provider.CheckInOutcomeSucceeded {
			t.Fatalf("expected succeeded on button transition, got %q %v", outcome, ok)
		}
	})

	t.Run("post-action toast confirms success", func(t *testing.T) {
		before := &DOMSnapshot{
			URL:        "https://site.test/console",
			Refs:       []Ref{{ID: "e1", Role: "button", Name: "Check in"}},
			BodyText:   "Dashboard",
			CapturedAt: now,
		}
		after := &DOMSnapshot{
			URL:        "https://site.test/console",
			Refs:       []Ref{{ID: "e1", Role: "button", Name: "Check in"}},
			BodyText:   "Dashboard\n签到成功，获得 100 配额",
			CapturedAt: now.Add(time.Second),
		}
		outcome, _, ok := EvaluateDOMTransition(before, after, true, origins)
		if !ok || outcome != provider.CheckInOutcomeSucceeded {
			t.Fatalf("expected succeeded on toast, got %q %v", outcome, ok)
		}
	})

	t.Run("post-action duplicate toast confirms already checked in", func(t *testing.T) {
		before := &DOMSnapshot{
			URL:        "https://site.test/console",
			Refs:       []Ref{{ID: "e1", Role: "button", Name: "立即签到"}},
			BodyText:   "欢迎回来",
			CapturedAt: now,
		}
		after := &DOMSnapshot{
			URL:        "https://site.test/console",
			Refs:       []Ref{{ID: "e1", Role: "button", Name: "立即签到"}},
			BodyText:   "欢迎回来\n今日已签到，请勿重复签到",
			CapturedAt: now.Add(time.Second),
		}
		outcome, _, ok := EvaluateDOMTransition(before, after, true, origins)
		if !ok || outcome != provider.CheckInOutcomeAlreadyCheckedIn {
			t.Fatalf("expected already_checked_in, got %q %v", outcome, ok)
		}
	})

	t.Run("no DOM change after click is NOT treated as success", func(t *testing.T) {
		before := &DOMSnapshot{
			URL:      "https://site.test/console",
			Refs:     []Ref{{ID: "e1", Role: "button", Name: "立即签到"}},
			BodyText: "欢迎回来",
		}
		after := &DOMSnapshot{
			URL:      "https://site.test/console",
			Refs:     []Ref{{ID: "e1", Role: "button", Name: "立即签到"}},
			BodyText: "欢迎回来",
		}
		before.CapturedAt, after.CapturedAt = now, now.Add(time.Second)
		if outcome, summary, ok := EvaluateDOMTransition(before, after, true, origins); ok {
			t.Fatalf("unchanged DOM falsely matched %q (%s)", outcome, summary)
		}
	})

	t.Run("cross-origin drift rejected", func(t *testing.T) {
		before := &DOMSnapshot{URL: "https://site.test/console"}
		after := &DOMSnapshot{URL: "https://evil.test/console", BodyText: "签到成功"}
		if _, _, ok := EvaluateDOMTransition(before, after, true, origins); ok {
			t.Fatal("cross-origin DOM must be rejected")
		}
	})

	t.Run("ChatFlowsAI morning cycle already checked in returns already_checked_in", func(t *testing.T) {
		initial := &DOMSnapshot{
			URL:        "https://site.test/custom/daily-checkin",
			BodyText:   "每日签到\n本轮已签到\n下次重置 12:00",
			Timezone:   "Asia/Shanghai",
			CapturedAt: now,
		}
		outcome, _, ok := EvaluateDOMTransition(nil, initial, false, origins)
		if !ok || outcome != provider.CheckInOutcomeAlreadyCheckedIn {
			t.Fatalf("expected already_checked_in for cycle already text, got %q %v", outcome, ok)
		}
	})

	t.Run("loading SPA/iframe or negated cycle text must NOT prematurely return already_checked_in", func(t *testing.T) {
		for _, body := range []string{
			"每日签到\n加载中...\n下次重置 12:00",
			"每日签到\n本轮未签到\n下次重置 12:00",
			"每日签到\n本轮签到规则：每天 12:00 重置",
		} {
			initial := &DOMSnapshot{
				URL:        "https://site.test/custom/daily-checkin",
				BodyText:   body,
				Timezone:   "Asia/Shanghai",
				CapturedAt: now,
			}
			if outcome, summary, ok := EvaluateDOMTransition(nil, initial, false, origins); ok {
				t.Fatalf("body %q falsely triggered %q (%s)", body, outcome, summary)
			}
		}
	})
}

func TestAlreadyPayloadPrefersExplicitAlreadyClaimedOverGenericCurrentStatus(t *testing.T) {
	for _, payload := range []map[string]any{
		{"checked_in_today": true, "already_claimed": true},
		{"already_claimed": true, "checked_in_today": true},
		{"signed_today": true, "already_checked_in": true},
		{"checked_in_today": true, "already_claimed": true, "quota_awarded": 100},
	} {
		if !hasAlreadyCheckedInPayload(payload) {
			t.Errorf("expected already-claimed evidence to win regardless of key order: %#v", payload)
		}
	}
}

func TestNegatedClaimMessagesAreNotSuccess(t *testing.T) {
	for _, message := range []string{"未领取", "尚未领取", "还未领取", "未能领取", "not claimed", "not yet claimed"} {
		t.Run(message, func(t *testing.T) {
			body := []byte(`{"success":true,"message":"` + message + `"}`)
			ev := EvaluateNetworkResponse(Goal{Kind: "browser_action"}, []string{"https://site.test"}, "POST", "https://site.test/api/checkin", 200, body)
			if ev.Outcome == provider.CheckInOutcomeSucceeded || ev.Outcome == provider.CheckInOutcomeAlreadyCheckedIn {
				t.Fatalf("negated claim message became success: %+v", ev)
			}
		})
	}
}

func TestInstructionalDOMTextIsNotAlreadyCheckedIn(t *testing.T) {
	for _, phrase := range []string{"不可重复签到", "禁止重复签到", "领取规则", "领取说明", "活动说明", "还未领取"} {
		dom := &DOMSnapshot{CapturedAt: time.Date(2026, 12, 15, 8, 0, 0, 0, time.UTC), BodyText: "活动\n" + phrase}
		if outcome, summary, ok := EvaluateDOMTransition(nil, dom, false, []string{"https://site.test"}); ok {
			t.Errorf("instructional text %q falsely yielded %q (%s)", phrase, outcome, summary)
		}
	}
	confirmed := &DOMSnapshot{URL: "https://site.test/checkin", CapturedAt: time.Date(2026, 12, 15, 8, 0, 0, 0, time.UTC), BodyText: "今日已签到"}
	if outcome, _, ok := EvaluateDOMTransition(nil, confirmed, false, []string{"https://site.test"}); !ok || outcome != provider.CheckInOutcomeAlreadyCheckedIn {
		t.Fatalf("real already-checked-in state no longer recognized: %q %v", outcome, ok)
	}
}

func TestConditionalCheckInEvidence(t *testing.T) {
	for _, message := range []string{"领取成功后可使用积分", "如果本轮已签到，请等待明天", "若本轮已领取不再发放", "签到成功后奖励到账", "满足条件即可签到", "If you already claimed today, come back tomorrow", "After a successful check-in, rewards appear here", "不可重复签到", "请勿重复签到"} {
		body := []byte(`{"success":true,"message":"` + message + `"}`)
		ev := EvaluateNetworkResponse(Goal{Kind: "browser_action"}, []string{"https://site.test"}, "POST", "https://site.test/api/checkin", 200, body)
		if ev.Outcome == provider.CheckInOutcomeSucceeded || ev.Outcome == provider.CheckInOutcomeAlreadyCheckedIn {
			t.Errorf("%q => %+v", message, ev)
		}
		dom := &DOMSnapshot{URL: "https://site.test/checkin", BodyText: message}
		if _, _, ok := EvaluateDOMTransition(nil, dom, false, []string{"https://site.test"}); ok {
			t.Errorf("instruction counted as DOM evidence: %q", message)
		}
	}
	for _, msg := range []string{"今日已领取，请勿重复领取", "already claimed"} {
		if !hasAlreadyCheckedInPayload(map[string]any{"message": msg, "reward": 3}) {
			t.Errorf("lost duplicate: %q", msg)
		}
	}
}

func TestChatFlowsAISameOriginIframeAlreadyAndTransitionEvidence(t *testing.T) {
	origins := []string{"https://ai.chatflowsai.com"}
	now := time.Date(2026, 12, 16, 0, 18, 0, 0, time.UTC) // 08:18 CST before 12:00 reset

	t.Run("exact ChatFlowsAI top+iframe already-checked-in page matches pre-action", func(t *testing.T) {
		dom := &DOMSnapshot{
			URL: "https://ai.chatflowsai.com/custom/daily-checkin",
			Refs: []Ref{
				{ID: "e14", Role: "link", Name: "每日签到"},
				{ID: "e20", Role: "iframe", Name: ""},
				{ID: "e21", Role: "heading", Name: "每日签到"},
				{ID: "e22", Role: "button", Name: "已领取，等待下次 12:00", Disabled: true},
				{ID: "e23", Role: "link", Name: "← 返回控制台"},
			},
			BodyText: strings.Join([]string{
				"ChatflowsAI",
				"v0.2.18",
				"每日签到",
				"Open in new tab",
				"每天北京时间 12:00 可签到一次，免费领取 50 额度。",
				"当前余额",
				"692.95",
				"本轮周期",
				"2026-12-15",
				"状态",
				"本轮已签到",
				"下次重置",
				"2026/12/16 12:00:00",
				"已领取，等待下次 12:00",
				"签到时间：2026/12/15 18:27:21",
				"← 返回控制台",
			}, "\n"),
			Timezone:   "Asia/Shanghai",
			CapturedAt: now,
		}
		outcome, _, ok := EvaluateDOMTransition(nil, dom, false, origins)
		if !ok || outcome != provider.CheckInOutcomeAlreadyCheckedIn {
			t.Fatalf("expected pre-action already_checked_in for real ChatFlowsAI DOM, got %q %v", outcome, ok)
		}
	})

	t.Run("disabled cycle-claimed button alone confirms already_checked_in when top body lacks iframe text", func(t *testing.T) {
		dom := &DOMSnapshot{
			URL: "https://ai.chatflowsai.com/custom/daily-checkin",
			Refs: []Ref{
				{ID: "e14", Role: "link", Name: "每日签到"},
				{ID: "e22", Role: "button", Name: "已领取，等待下次 12:00", Disabled: true},
			},
			BodyText:   "ChatflowsAI\n每日签到\nOpen in new tab",
			Timezone:   "Asia/Shanghai",
			CapturedAt: now,
		}
		outcome, _, ok := EvaluateDOMTransition(nil, dom, false, origins)
		if !ok || outcome != provider.CheckInOutcomeAlreadyCheckedIn {
			t.Fatalf("expected disabled cycle-claimed button to confirm already_checked_in, got %q %v", outcome, ok)
		}
	})

	t.Run("generic or negated claimed button labels must NOT false-positive", func(t *testing.T) {
		for _, ref := range []Ref{
			{ID: "e1", Role: "button", Name: "已领取", Disabled: false},
			{ID: "e2", Role: "button", Name: "尚未领取，等待下次 12:00", Disabled: true},
			{ID: "e3", Role: "button", Name: "未领取，等待下次 12:00", Disabled: true},
			{ID: "e4", Role: "button", Name: "立即领取", Disabled: false},
		} {
			dom := &DOMSnapshot{
				URL:        "https://ai.chatflowsai.com/custom/daily-checkin",
				Refs:       []Ref{ref},
				BodyText:   "ChatflowsAI\n每日签到",
				Timezone:   "Asia/Shanghai",
				CapturedAt: now,
			}
			if outcome, summary, ok := EvaluateDOMTransition(nil, dom, false, origins); ok {
				t.Fatalf("ref %+v falsely triggered %q (%s)", ref, outcome, summary)
			}
		}
	})

	t.Run("post-12:00 click transitions active claim button to disabled wait button and confirms succeeded", func(t *testing.T) {
		before := &DOMSnapshot{
			URL: "https://ai.chatflowsai.com/custom/daily-checkin",
			Refs: []Ref{
				{ID: "e14", Role: "link", Name: "每日签到"},
				{ID: "e22", Role: "button", Name: "立即领取", Disabled: false},
			},
			BodyText:   "ChatflowsAI\n状态\n本轮未签到\n立即领取",
			Timezone:   "Asia/Shanghai",
			CapturedAt: now,
		}
		after := &DOMSnapshot{
			URL: "https://ai.chatflowsai.com/custom/daily-checkin",
			Refs: []Ref{
				{ID: "e14", Role: "link", Name: "每日签到"},
				{ID: "e22", Role: "button", Name: "已领取，等待下次 12:00", Disabled: true},
			},
			BodyText:   "ChatflowsAI\n状态\n本轮已签到\n已领取，等待下次 12:00",
			Timezone:   "Asia/Shanghai",
			CapturedAt: now.Add(2 * time.Second),
		}
		outcome, _, ok := EvaluateDOMTransition(before, after, true, origins)
		if !ok || outcome != provider.CheckInOutcomeSucceeded {
			t.Fatalf("expected succeeded after post-12:00 iframe claim transition, got %q %v", outcome, ok)
		}
	})
}

func TestTier2ButtonDoneAndCTAAntiFalsePositives(t *testing.T) {
	origins := []string{"https://site.test"}
	now := time.Date(2026, 12, 16, 0, 18, 0, 0, time.UTC)

	t.Run("negated, instructional, enabled-cycle, and promo buttons never trigger already_checked_in", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			ref  Ref
			body string
		}{
			{
				name: "unclaimed with next reset",
				ref:  Ref{ID: "e1", Role: "button", Name: "Unclaimed, next reset 12:00", Disabled: true},
				body: "Daily Check-in\nUnclaimed, next reset 12:00",
			},
			{
				name: "haven't claimed wait until tomorrow",
				ref:  Ref{ID: "e1", Role: "button", Name: "Haven't claimed, wait until tomorrow", Disabled: true},
				body: "Daily Check-in\nHaven't claimed, wait until tomorrow",
			},
			{
				name: "have not claimed",
				ref:  Ref{ID: "e1", Role: "button", Name: "Have not claimed, next reset 12:00", Disabled: true},
				body: "Daily Check-in",
			},
			{
				name: "didn't claim / did not claim / cannot be claimed",
				ref:  Ref{ID: "e1", Role: "button", Name: "Cannot be claimed, next reset", Disabled: true},
				body: "Daily Check-in\nDidn't claim today\nDid not claim",
			},
			{
				name: "unclaimed today disabled button and text",
				ref:  Ref{ID: "e1", Role: "button", Name: "Unclaimed today", Disabled: true},
				body: "Daily Check-in\nUnclaimed today",
			},
			{
				name: "unclaimed today enabled button",
				ref:  Ref{ID: "e1", Role: "button", Name: "Unclaimed today", Disabled: false},
				body: "Daily Check-in",
			},
			{
				name: "check-in history button",
				ref:  Ref{ID: "e1", Role: "button", Name: "已签到记录", Disabled: false},
				body: "每日签到\n已签到记录",
			},
			{
				name: "check-in history disabled button",
				ref:  Ref{ID: "e1", Role: "button", Name: "已签到记录", Disabled: true},
				body: "每日签到",
			},
			{
				name: "check-in rule button mentioning already checked in",
				ref:  Ref{ID: "e1", Role: "button", Name: "签到规则：本轮已签到", Disabled: false},
				body: "每日签到\n签到规则：本轮已签到",
			},
			{
				name: "enabled cycle wait button must require Disabled=true",
				ref:  Ref{ID: "e1", Role: "button", Name: "已领取，等待下次 12:00", Disabled: false},
				body: "每日签到",
			},
			{
				name: "coupon promo disabled button",
				ref:  Ref{ID: "e1", Role: "button", Name: "优惠券已领取，等待下次活动", Disabled: true},
				body: "活动中心",
			},
			{
				name: "english coupon/promo disabled button",
				ref:  Ref{ID: "e1", Role: "button", Name: "Coupon claimed, next promo tomorrow", Disabled: true},
				body: "Promotions",
			},
			{
				name: "word boundary rejects preset/context for wait cue",
				ref:  Ref{ID: "e1", Role: "button", Name: "Claimed, preset context 12:00", Disabled: true},
				body: "Daily Check-in",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dom := &DOMSnapshot{
					URL:        "https://site.test/checkin",
					Refs:       []Ref{tc.ref},
					BodyText:   tc.body,
					Timezone:   "Asia/Shanghai",
					CapturedAt: now,
				}
				if outcome, summary, ok := EvaluateDOMTransition(nil, dom, false, origins); ok {
					t.Fatalf("case %q falsely yielded %q (%s)", tc.name, outcome, summary)
				}
			})
		}
	})

	t.Run("promo CTAs and uncontextualized claim links are rejected while real CTAs pass", func(t *testing.T) {
		for _, bad := range []struct {
			role, label string
		}{
			{"link", "立即领取新人优惠券"},
			{"button", "立即领取新人优惠券"},
			{"link", "点击领取红包"},
			{"button", "立即领取邀请返利"},
			{"button", "Claim promo voucher"},
			{"link", "立即领取新人大礼包"},
			{"link", "点击领取会员好礼"},
			{"button", "Check-in rules"},
			{"button", "签到规则"},
			{"button", "已签到记录"},
		} {
			if IsCheckInControl(bad.role, bad.label) {
				t.Errorf("IsCheckInControl(%q, %q) must be false", bad.role, bad.label)
			}
		}
		for _, good := range []struct {
			role, label string
		}{
			{"button", "立即领取"},
			{"button", "点击领取"},
			{"button", "立即领取 50 额度"},
			{"link", "立即领取"},
			{"link", "点击领取"},
			{"link", "立即领取今日签到奖励"},
			{"link", "点击领取 50 额度"},
		} {
			if !IsCheckInControl(good.role, good.label) {
				t.Errorf("IsCheckInControl(%q, %q) must be true", good.role, good.label)
			}
		}
	})

	t.Run("informational Check-in rules button is excluded from actionableButtons", func(t *testing.T) {
		// Presence of "Check-in rules" button must not count as an actionable check-in button
		// or block pre-action already_checked_in.
		alreadyDOM := &DOMSnapshot{
			URL: "https://site.test/checkin",
			Refs: []Ref{
				{ID: "e1", Role: "button", Name: "Check-in rules", Disabled: false},
				{ID: "e2", Role: "button", Name: "已领取，等待下次 12:00", Disabled: true},
			},
			BodyText:   "Daily Check-in",
			Timezone:   "Asia/Shanghai",
			CapturedAt: now,
		}
		analyzed := analyzeDOMCheckInState(alreadyDOM)
		if len(analyzed.actionableButtons) != 0 {
			t.Fatalf("Check-in rules button must not appear in actionableButtons: %+v", analyzed.actionableButtons)
		}
		outcome, _, ok := EvaluateDOMTransition(nil, alreadyDOM, false, origins)
		if !ok || outcome != provider.CheckInOutcomeAlreadyCheckedIn {
			t.Fatalf("Check-in rules button blocked valid already_checked_in: got %q %v", outcome, ok)
		}

		// Disappearance of "Check-in rules" button must not count as an actionable check-in transition.
		before := &DOMSnapshot{
			URL:        "https://site.test/checkin",
			Refs:       []Ref{{ID: "e1", Role: "button", Name: "Check-in rules", Disabled: false}},
			BodyText:   "Daily Check-in",
			CapturedAt: now,
		}
		after := &DOMSnapshot{
			URL:        "https://site.test/checkin",
			Refs:       []Ref{{ID: "e2", Role: "button", Name: "Claimed today", Disabled: true}},
			BodyText:   "Daily Check-in\nClaimed today",
			CapturedAt: now.Add(time.Second),
		}
		if outcome, summary, ok := EvaluateDOMTransition(before, after, true, origins); ok && outcome == provider.CheckInOutcomeSucceeded {
			t.Fatalf("Check-in rules button disappearance falsely promoted to succeeded (%s)", summary)
		}
	})

	t.Run("real disabled English and Chinese cycle-claimed buttons still match", func(t *testing.T) {
		for _, label := range []string{"已领取，等待下次 12:00", "Claimed, next reset 12:00", "Claimed today"} {
			dom := &DOMSnapshot{
				URL:        "https://site.test/checkin",
				Refs:       []Ref{{ID: "e1", Role: "button", Name: label, Disabled: true}},
				BodyText:   "Daily Check-in",
				Timezone:   "Asia/Shanghai",
				CapturedAt: now,
			}
			outcome, _, ok := EvaluateDOMTransition(nil, dom, false, origins)
			if !ok || outcome != provider.CheckInOutcomeAlreadyCheckedIn {
				t.Fatalf("expected valid disabled button %q to yield already_checked_in, got %q %v", label, outcome, ok)
			}
		}
	})
}

func TestEvaluateDOMTransitionApikeyCasaRedeemAlreadyCheckedIn(t *testing.T) {
	origins := []string{"https://apikey.casa"}
	now := time.Date(2026, 12, 26, 5, 10, 0, 0, time.UTC)

	dom := &DOMSnapshot{
		URL: "https://apikey.casa/redeem",
		Refs: []Ref{
			{ID: "e1", Role: "button", Name: "今日已签到", Disabled: true},
			{ID: "e2", Role: "button", Name: "立即兑换", Disabled: false},
		},
		BodyText: strings.Join([]string{
			"每日签到",
			"按北京时间每天可签到一次，奖励计入余额。今日奖励：$20",
			"今日已签到",
			"兑换码充值",
			"请先输入有效兑换码，如果兑换码无效或已过期请联系管理员。",
		}, "\n"),
		Timezone:   "Asia/Shanghai",
		CapturedAt: now,
	}
	outcome, summary, ok := EvaluateDOMTransition(nil, dom, false, origins)
	if !ok || outcome != provider.CheckInOutcomeAlreadyCheckedIn {
		t.Fatalf("expected apikey.casa /redeem disabled 今日已签到 to resolve already_checked_in despite redeem helper text, got outcome=%q summary=%q ok=%v", outcome, summary, ok)
	}
}

func TestEvaluateDOMPausedOmniaiAndAntiFalsePositives(t *testing.T) {
	origins := []string{"https://sub.omniai.cc"}
	now := time.Date(2026, 12, 26, 5, 30, 0, 0, time.UTC)

	t.Run("omniai calendar card Check-in is paused", func(t *testing.T) {
		dom := &DOMSnapshot{
			URL: "https://sub.omniai.cc/custom/daily-checkin",
			BodyText: strings.Join([]string{
				"Daily Check-in",
				"December 2026",
				"26 Today",
				"Check-in is paused",
				"Claimed",
			}, "\n"),
			Timezone:   "Asia/Shanghai",
			CapturedAt: now,
		}
		if outcome, summary, ok := EvaluateDOMTransition(nil, dom, false, origins); ok {
			t.Fatalf("paused omniai calendar with Claimed legend must not match EvaluateDOMTransition: %q (%s)", outcome, summary)
		}
		summary, paused := EvaluateDOMPaused(dom, origins)
		if !paused || summary == "" {
			t.Fatalf("expected EvaluateDOMPaused=true for omniai Check-in is paused, got paused=%v summary=%q", paused, summary)
		}
	})

	t.Run("Chinese paused text and disabled paused button", func(t *testing.T) {
		for _, dom := range []*DOMSnapshot{
			{
				URL:        "https://sub.omniai.cc/checkin",
				BodyText:   "每日签到\n今日签到已暂停，恢复时间另行通知",
				Timezone:   "Asia/Shanghai",
				CapturedAt: now,
			},
			{
				URL:        "https://sub.omniai.cc/checkin",
				Refs:       []Ref{{Role: "button", Name: "暂停签到", Disabled: true}},
				BodyText:   "每日签到",
				Timezone:   "Asia/Shanghai",
				CapturedAt: now,
			},
		} {
			if _, paused := EvaluateDOMPaused(dom, origins); !paused {
				t.Fatalf("expected EvaluateDOMPaused=true for %+v", dom)
			}
		}
	})

	t.Run("anti-false-positives for conditional, actionable, and already states", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			dom  *DOMSnapshot
		}{
			{
				name: "conditional rule mentioning paused",
				dom: &DOMSnapshot{
					URL:        "https://sub.omniai.cc/checkin",
					BodyText:   "活动规则：如果签到已暂停请联系管理员",
					CapturedAt: now,
				},
			},
			{
				name: "active checkin CTA present",
				dom: &DOMSnapshot{
					URL:        "https://sub.omniai.cc/checkin",
					Refs:       []Ref{{ID: "e1", Role: "button", Name: "立即签到", Disabled: false}},
					BodyText:   "Check-in is paused",
					CapturedAt: now,
				},
			},
			{
				name: "already checked in present",
				dom: &DOMSnapshot{
					URL:        "https://sub.omniai.cc/checkin",
					Refs:       []Ref{{ID: "e1", Role: "button", Name: "今日已签到", Disabled: true}},
					BodyText:   "今日已签到\nCheck-in is paused",
					CapturedAt: now,
				},
			},
		} {
			if summary, paused := EvaluateDOMPaused(tc.dom, origins); paused {
				t.Fatalf("%s falsely matched EvaluateDOMPaused (%s)", tc.name, summary)
			}
		}
	})
}

func TestEvaluateDOMAntiFalsePositivesHistoricalStatsAndCalendarLegend(t *testing.T) {
	origins := []string{"https://site.test"}
	now := time.Date(2026, 12, 26, 5, 30, 0, 0, time.UTC)

	for _, tc := range []struct {
		name string
		dom  *DOMSnapshot
	}{
		{
			name: "Chinese historical check-in count",
			dom: &DOMSnapshot{
				URL:        "https://site.test/checkin",
				BodyText:   "签到统计\n已签到 10 天\n累计签到 15 天\n连续签到 3 天",
				CapturedAt: now,
			},
		},
		{
			name: "English historical check-in count",
			dom: &DOMSnapshot{
				URL:        "https://site.test/checkin",
				BodyText:   "Check-in Stats\nChecked in 10 days\nTotal check-ins: 12",
				CapturedAt: now,
			},
		},
		{
			name: "calendar legend Claimed alone",
			dom: &DOMSnapshot{
				URL:        "https://site.test/checkin",
				BodyText:   "Calendar\nClaimed\nMissed\nToday",
				CapturedAt: now,
			},
		},
		{
			name: "enabled bare 已签到 tab button",
			dom: &DOMSnapshot{
				URL:        "https://site.test/checkin",
				Refs:       []Ref{{ID: "e1", Role: "button", Name: "已签到", Disabled: false}},
				BodyText:   "签到记录筛选",
				CapturedAt: now,
			},
		},
		{
			name: "enabled bare Checked in tab button",
			dom: &DOMSnapshot{
				URL:        "https://site.test/checkin",
				Refs:       []Ref{{ID: "e1", Role: "button", Name: "Checked in", Disabled: false}},
				BodyText:   "Check-in history filter",
				CapturedAt: now,
			},
		},
	} {
		if outcome, summary, ok := EvaluateDOMTransition(nil, tc.dom, false, origins); ok {
			t.Fatalf("%s falsely triggered EvaluateDOMTransition outcome=%q summary=%q", tc.name, outcome, summary)
		}
	}
}

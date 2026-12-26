package common

import (
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

func TestCheckInMessagePredicates(t *testing.T) {
	already := []string{
		"already checked in",
		"Already Checked In Today",
		"今日已签到",
		"今天已签到",
		"今天已经签到",
		"今日已领取，请勿重复领取",
		"本轮已领取",
		"本轮已完成签到",
		"already claimed today",
	}
	for _, msg := range already {
		if !IsAlreadyCheckedInMessage(msg) {
			t.Errorf("IsAlreadyCheckedInMessage(%q) = false, want true", msg)
		}
	}

	notAlready := []string{
		"",
		"not checked in today",
		"You have not checked in today",
		"尚未签到",
		"未签到",
		"未领取",
		"not yet claimed",
		"session already revoked",
		"token already expired",
		"turnstile token already used",
		"领取成功后可使用积分",
		"若本轮已领取不再发放",
		"If you already claimed today, come back tomorrow",
		"不可重复签到",
		"请勿重复签到",
	}
	for _, msg := range notAlready {
		if IsAlreadyCheckedInMessage(msg) {
			t.Errorf("IsAlreadyCheckedInMessage(%q) = true, want false", msg)
		}
	}

	success := []string{
		"签到成功",
		"打卡成功",
		"领取成功",
		"check-in succeeded",
		"reward claimed",
	}
	for _, msg := range success {
		if !HasCheckInSuccessMessage(msg) {
			t.Errorf("HasCheckInSuccessMessage(%q) = false, want true", msg)
		}
	}

	notSuccess := []string{
		"签到成功后奖励到账",
		"领取成功后可使用积分",
		"签到失败",
		"未领取",
		"check-in rules",
	}
	for _, msg := range notSuccess {
		if HasCheckInSuccessMessage(msg) {
			t.Errorf("HasCheckInSuccessMessage(%q) = true, want false", msg)
		}
	}
}

func TestCanReloginInBrowser(t *testing.T) {
	cases := []struct {
		name    string
		session provider.Session
		want    bool
	}{
		{
			name: "password complete",
			session: provider.Session{
				Account:     provider.SiteAccount{AuthMode: "password"},
				Credentials: provider.Credentials{"username": []byte("u"), "password": []byte("p")},
			},
			want: true,
		},
		{
			name: "password missing",
			session: provider.Session{
				Account:     provider.SiteAccount{AuthMode: "password"},
				Credentials: provider.Credentials{"username": []byte("u")},
			},
			want: false,
		},
		{
			name: "oauth cookie",
			session: provider.Session{
				Account:     provider.SiteAccount{AuthMode: "oauth", Config: provider.AccountConfig{OAuthProvider: "github"}},
				Credentials: provider.Credentials{"oauth_cookie": []byte("c=1")},
			},
			want: true,
		},
		{
			name: "oauth missing provider",
			session: provider.Session{
				Account:     provider.SiteAccount{AuthMode: "oauth"},
				Credentials: provider.Credentials{"oauth_cookie": []byte("c=1")},
			},
			want: false,
		},
		{
			name: "cookie mode with refresh_cookie",
			session: provider.Session{
				Account:     provider.SiteAccount{AuthMode: "cookie"},
				Credentials: provider.Credentials{"refresh_cookie": []byte("r=1")},
			},
			want: true,
		},
		{
			name: "token mode cannot relogin in browser",
			session: provider.Session{
				Account:     provider.SiteAccount{AuthMode: "token"},
				Credentials: provider.Credentials{"access_token": []byte("t")},
			},
			want: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := CanReloginInBrowser(tc.session); got != tc.want {
				t.Fatalf("CanReloginInBrowser = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestWAFDetectionAndPaths(t *testing.T) {
	if !IsWAFChallengePage([]byte("<html><script>aliyun_waf</script></html>")) {
		t.Fatal("expected aliyun_waf marker match")
	}
	if got := FirstWAFMarker([]byte("<html>cf-chl challenge</html>")); got != "cf-chl" {
		t.Fatalf("FirstWAFMarker = %q, want cf-chl", got)
	}
	if ChallengeKind("Cloudflare Turnstile required") != provider.ChallengeTurnstile {
		t.Fatal("expected turnstile classification")
	}
	if !ValidRelativePath("/console/checkin?tab=daily") {
		t.Fatal("expected valid relative path")
	}
	for _, bad := range []string{"", "https://evil.test/x", "//evil.test/x", "/../etc/passwd", "/a//b", "/a#frag", "/#", "/#/dashboard", "/a\\b", "/a\x00b", "/a\nb"} {
		if ValidRelativePath(bad) {
			t.Errorf("ValidRelativePath(%q) = true, want false", bad)
		}
	}
}

func TestValidPagePath(t *testing.T) {
	valid := []string{
		"/",
		"/console",
		"/console/topup",
		"/console/checkin?tab=daily",
		"/#/dashboard",
		"/#/custom/claim?tab=1",
		"/app/#/checkin",
		"/app/?from=home#/welfare?tab=daily",
		"/custom/daily-checkin",
	}
	for _, p := range valid {
		if !ValidPagePath(p) {
			t.Errorf("ValidPagePath(%q) = false, want true", p)
		}
	}

	invalid := []string{
		"",
		"console",
		"https://example.com/#/dashboard",
		"//evil.com/dashboard",
		"//evil.com/#/dashboard",
		"/a//b",
		"/../secret",
		"/a/../b",
		"/a\\b",
		"/a\nb",
		"/a\x00b",
		"/a\x7fb",
		"/#",
		"/#section",
		"/#javascript:alert(1)",
		"/#//evil.com",
		"/#//evil.com/path",
		"/#/../secret",
		"/#/a//b",
		"/#/a\\b",
		"/#/a\nb",
		"/#/%2e%2e/secret",
		"/#%2f/evil.com",
	}
	for _, p := range invalid {
		if ValidPagePath(p) {
			t.Errorf("ValidPagePath(%q) = true, want false", p)
		}
	}
}

func TestReconcileBrowserAction(t *testing.T) {
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	base := &provider.BrowserActionBaseline{Total: 100, QuotaBefore: 100, CapturedAt: now.Add(-time.Minute), Valid: true}
	after := int64(150)
	res := ReconcileBrowserAction(ReconcileInput{
		Solution: provider.ChallengeSolution{
			ActionExecuted: true,
			ActionOutcome:  provider.CheckInOutcomeUnknown,
		},
		Baseline:     base,
		AfterQuota:   &after,
		Delta:        50,
		DeltaKnown:   true,
		Now:          now,
		FormatReward: func(d int64) string { return "$0.50" },
	})
	if !res.Succeeded || res.Outcome != provider.CheckInOutcomeSucceeded || res.EvidenceLevel != provider.EvidenceQuotaDelta || res.Reward != "$0.50" {
		t.Fatalf("unexpected Tier-3 reconcile result: %+v", res)
	}
	if res.QuotaBefore == nil || *res.QuotaBefore != 100 || res.QuotaAfter == nil || *res.QuotaAfter != 150 {
		t.Fatalf("unexpected quota before/after: %+v", res)
	}
}

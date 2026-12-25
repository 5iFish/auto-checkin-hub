package newapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

func TestP0_1_ErrorClassificationAndSecondaryAlreadyVerify(t *testing.T) {
	t.Run("auth challenge and server errors containing already or 已签 never classify as already checked in", func(t *testing.T) {
		cases := []struct {
			name   string
			status int
			body   string
		}{
			{"401 session already revoked", http.StatusUnauthorized, `{"success":false,"code":"SESSION_ALREADY_REVOKED","message":"session already revoked"}`},
			{"401 token already expired", http.StatusUnauthorized, `{"success":false,"message":"token already expired"}`},
			{"400 turnstile token already used", http.StatusBadRequest, `{"success":false,"message":"turnstile token already used"}`},
			{"403 已签发的会话已失效", http.StatusForbidden, `{"success":false,"message":"已签发的会话已失效"}`},
			{"429 already rate limited", http.StatusTooManyRequests, `{"success":false,"message":"already rate limited"}`},
			{"500 already failed", http.StatusInternalServerError, `{"success":false,"message":"already failed internally"}`},
			{"200 negated checked in today", http.StatusOK, `{"success":false,"message":"You have not checked in today"}`},
			{"200 refusal with quota", http.StatusOK, `{"success":true,"message":"签到失败","data":{"quota_awarded":0}}`},
			{"200 nested refusal", http.StatusOK, `{"success":true,"data":{"success":false,"quota_awarded":100}}`},
			{"200 generic already", http.StatusOK, `{"success":false,"message":"request already processed"}`},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch {
					case r.Method == http.MethodGet && r.URL.Path == "/api/user/checkin":
						fmt.Fprint(w, envelopeJSON(map[string]any{"enabled": true, "stats": map[string]any{"checked_in_today": false}}))
					case r.Method == http.MethodPost && r.URL.Path == "/api/user/checkin":
						w.WriteHeader(tc.status)
						fmt.Fprint(w, tc.body)
					default:
						http.NotFound(w, r)
					}
				}))
				defer server.Close()

				p := New(server.Client())
				session := testSession(server.URL, provider.Credentials{
					"access_token": []byte("tok"),
				})
				session.Account.Config.UserID = "5"
				session.Account.CheckInMode = "api"
				res, err := p.CheckIn(context.Background(), session)
				if err == nil || res.Succeeded || res.Outcome == provider.CheckInOutcomeAlreadyCheckedIn {
					t.Fatalf("expected failure for %s, got res=%+v err=%v", tc.name, res, err)
				}
			})
		}
	})

	t.Run("POST already requires secondary GET verification", func(t *testing.T) {
		for _, secondCheckedIn := range []bool{false, true} {
			t.Run(fmt.Sprintf("second_get_checked_in=%v", secondCheckedIn), func(t *testing.T) {
				getCalls := 0
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch {
					case r.Method == http.MethodGet && r.URL.Path == "/api/user/checkin":
						getCalls++
						checked := false
						if getCalls >= 2 {
							checked = secondCheckedIn
						}
						fmt.Fprint(w, envelopeJSON(map[string]any{"enabled": true, "stats": map[string]any{"checked_in_today": checked}}))
					case r.Method == http.MethodPost && r.URL.Path == "/api/user/checkin":
						fmt.Fprint(w, `{"success":false,"message":"今日已签到"}`)
					default:
						http.NotFound(w, r)
					}
				}))
				defer server.Close()

				p := New(server.Client())
				session := testSession(server.URL, provider.Credentials{
					"access_token": []byte("tok"),
				})
				session.Account.Config.UserID = "5"
				session.Account.CheckInMode = "api"
				res, err := p.CheckIn(context.Background(), session)
				if getCalls != 2 {
					t.Fatalf("expected 2 GET /api/user/checkin calls (pre-check + verify), got %d", getCalls)
				}
				if secondCheckedIn {
					if err != nil || !res.Succeeded || res.Outcome != provider.CheckInOutcomeAlreadyCheckedIn {
						t.Fatalf("expected confirmed already_checked_in, got res=%+v err=%v", res, err)
					}
				} else {
					if err == nil || res.Succeeded {
						t.Fatalf("must fail when secondary GET says checked_in_today=false, got res=%+v err=%v", res, err)
					}
				}
			})
		}
	})
}

func TestNewAPICheckInStatusMessagesDescribeCurrentState(t *testing.T) {
	posts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/user/checkin" {
			http.NotFound(w, r)
			return
		}
		switch {
		case r.Method == http.MethodPost:
			posts++
			fmt.Fprint(w, `{"success":false,"message":"already checked in"}`)
		case posts == 0:
			fmt.Fprint(w, `{"success":true,"message":"not checked in today","data":{"enabled":true,"message":"not checked in today","stats":{"checked_in_today":false}}}`)
		default:
			fmt.Fprint(w, `{"success":true,"message":"already checked in","data":{"enabled":true,"stats":{"checked_in_today":true}}}`)
		}
	}))
	defer server.Close()
	session := testSession(server.URL, provider.Credentials{"access_token": []byte("token")})
	session.Account.Config.UserID = "5"
	res, err := New(server.Client()).CheckIn(context.Background(), session)
	if err != nil || !res.Succeeded || res.Outcome != provider.CheckInOutcomeAlreadyCheckedIn || posts != 1 || res.Reward != "" {
		t.Fatalf("expected confirmed duplicate after POST: result=%+v posts=%d err=%v", res, posts, err)
	}
}

func TestNewAPICheckInStatusRejectsContradictoryData(t *testing.T) {
	for _, tc := range []struct {
		key   string
		value any
	}{
		{"success", false},
		{"code", 500},
		{"error", "rejected"},
		{"status", "failed"},
		{"status", " DENIED "},
	} {
		for _, failOnGET := range []int{1, 2} {
			t.Run(fmt.Sprintf("%s=%v/get%d", tc.key, tc.value, failOnGET), func(t *testing.T) {
				gets, posts := 0, 0
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path != "/api/user/checkin" {
						http.NotFound(w, r)
						return
					}
					if r.Method == http.MethodPost {
						posts++
						fmt.Fprint(w, `{"success":false,"message":"already checked in"}`)
						return
					}
					gets++
					data := map[string]any{"enabled": true, "stats": map[string]any{"checked_in_today": gets == failOnGET}}
					if gets == failOnGET {
						data[tc.key] = tc.value
					}
					fmt.Fprint(w, envelopeJSON(data))
				}))
				defer server.Close()
				session := testSession(server.URL, provider.Credentials{"access_token": []byte("token")})
				session.Account.Config.UserID = "5"
				res, err := New(server.Client()).CheckIn(context.Background(), session)
				if err == nil || res.Succeeded || res.Outcome == provider.CheckInOutcomeAlreadyCheckedIn || res.Reward != "" || gets != failOnGET || posts != failOnGET-1 {
					t.Fatalf("contradictory status: result=%+v gets=%d posts=%d err=%v", res, gets, posts, err)
				}
			})
		}
	}
}

func TestP0_3_NewAPIStandardCheckInRequiresStructuredProof(t *testing.T) {
	cases := []struct {
		name string
		data map[string]any
	}{
		{"empty data object", map[string]any{}},
		{"failure message without quota or date", map[string]any{"message": "签到失败，请联系管理员"}},
		{"failure message even with date", map[string]any{"checkin_date": "2026-12-15", "message": "签到失败，请重试"}},
		{"failed status with reward and date", map[string]any{"status": "failed", "checkin_date": "2026-12-15", "quota_awarded": 100}},
		{"negative quota", map[string]any{"checkin_date": "2026-12-15", "quota_awarded": -100}},
		{"invalid date format", map[string]any{"checkin_date": "not-a-date", "quota_awarded": 100}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/api/user/checkin":
					fmt.Fprint(w, envelopeJSON(map[string]any{"enabled": true, "stats": map[string]any{"checked_in_today": false}}))
				case r.Method == http.MethodPost && r.URL.Path == "/api/user/checkin":
					fmt.Fprint(w, envelopeJSON(tc.data))
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()

			p := New(server.Client())
			session := testSession(server.URL, provider.Credentials{
				"access_token": []byte("tok"),
				"user_id":      []byte("5"),
				"checkin_mode": []byte("api"),
			})
			res, err := p.CheckIn(context.Background(), session)
			if err == nil || res.Succeeded || res.Reward != "" {
				t.Fatalf("case %q must fail, got res=%+v err=%v", tc.name, res, err)
			}
		})
	}
}

func TestP0_4_LoginModeInvariants(t *testing.T) {
	loc := mustTimezone(t, "Asia/Shanghai")
	now := time.Now().In(loc)
	today := now.Format("2006-01-02")
	yesterday := now.AddDate(0, 0, -1).Format("2006-01-02")

	cases := []struct {
		name          string
		hasBaseline   bool
		beforeQuota   int64
		afterQuota    int64
		afterAllow    string
		afterLoginAt  int64
		wantSucceeded bool
		wantOutcome   provider.CheckInOutcome
		wantReward    string
	}{
		{
			name:          "no baseline even with same-day allowance returns unknown",
			hasBaseline:   false,
			afterQuota:    500000,
			afterAllow:    today,
			afterLoginAt:  now.Unix(),
			wantSucceeded: false,
			wantOutcome:   provider.CheckInOutcomeUnknown,
		},
		{
			name:          "baseline with zero delta and newer login timestamp returns unknown",
			hasBaseline:   true,
			beforeQuota:   500000,
			afterQuota:    500000,
			afterAllow:    today,
			afterLoginAt:  now.Unix(),
			wantSucceeded: false,
			wantOutcome:   provider.CheckInOutcomeUnknown,
		},
		{
			name:          "baseline with negative delta returns unknown",
			hasBaseline:   true,
			beforeQuota:   500000,
			afterQuota:    400000,
			afterAllow:    today,
			afterLoginAt:  now.Unix(),
			wantSucceeded: false,
			wantOutcome:   provider.CheckInOutcomeUnknown,
		},
		{
			name:          "baseline with positive delta but no same-day login signal returns unknown",
			hasBaseline:   true,
			beforeQuota:   500000,
			afterQuota:    1000000,
			afterAllow:    yesterday,
			afterLoginAt:  now.Add(-48 * time.Hour).Unix(),
			wantSucceeded: false,
			wantOutcome:   provider.CheckInOutcomeUnknown,
		},
		{
			name:          "baseline with positive delta and same-day signal succeeds with converted reward",
			hasBaseline:   true,
			beforeQuota:   500000,
			afterQuota:    1000000,
			afterAllow:    today,
			afterLoginAt:  now.Unix(),
			wantSucceeded: true,
			wantOutcome:   provider.CheckInOutcomeSucceeded,
			wantReward:    "$1.00",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			loggedIn := false
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/status":
					fmt.Fprint(w, envelopeJSON(map[string]any{"quota_per_unit": 500000}))
				case "/api/user/login/encryption-key":
					fmt.Fprint(w, envelopeJSON(map[string]any{"enabled": false}))
				case "/api/user/login":
					loggedIn = true
					fmt.Fprint(w, envelopeJSON(map[string]any{
						"access_token":      "fresh",
						"access_expires_at": time.Now().Add(time.Hour).Unix(),
						"session":           map[string]any{"sid": "s", "expires_at": time.Now().Add(time.Hour).Unix()},
						"user":              map[string]any{"id": 9, "username": "alice"},
					}))
				case "/api/user/self":
					if !loggedIn {
						fmt.Fprint(w, envelopeJSON(map[string]any{
							"id": 9, "username": "alice", "quota": tc.beforeQuota, "used_quota": 0,
							"last_login_time": now.Add(-48 * time.Hour).Unix(),
							"setting":         map[string]any{"allowance_date": yesterday},
						}))
						return
					}
					fmt.Fprint(w, envelopeJSON(map[string]any{
						"id": 9, "username": "alice", "quota": tc.afterQuota, "used_quota": 0,
						"last_login_time": tc.afterLoginAt,
						"setting":         map[string]any{"allowance_date": tc.afterAllow},
					}))
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()

			creds := provider.Credentials{
				"username": []byte("alice"),
				"password": []byte("pw"),
			}
			session := testSession(server.URL, creds)
			session.Account.AuthMode = "password"
			session.Account.CheckInMode = "login"
			if tc.hasBaseline {
				creds["access_token"] = []byte("old")
				session.Account.Config.UserID = "9"
			}
			session.Account.Timezone = "Asia/Shanghai"

			res, err := New(server.Client()).CheckIn(context.Background(), session)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if res.Succeeded != tc.wantSucceeded || res.Outcome != tc.wantOutcome || res.Reward != tc.wantReward {
				t.Fatalf("got %+v, want succeeded=%v outcome=%q reward=%q", res, tc.wantSucceeded, tc.wantOutcome, tc.wantReward)
			}
		})
	}
}

func TestNewAPIAlreadyMessageWithPositiveQuotaIsVerifiedAsPriorCredit(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"outer", `{"success":true,"message":"already checked in today","data":{"quota_awarded":999999}}`},
		{"inner", `{"success":true,"data":{"message":"今日已签到","quota_awarded":999999}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gets := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/user/checkin" {
					http.NotFound(w, r)
					return
				}
				if r.Method == http.MethodPost {
					fmt.Fprint(w, tc.body)
					return
				}
				gets++
				fmt.Fprintf(w, `{"success":true,"data":{"enabled":true,"stats":{"checked_in_today":%t}}}`, gets >= 2)
			}))
			defer server.Close()
			s := testSession(server.URL, provider.Credentials{"access_token": []byte("token")})
			s.Account.Config.UserID = "5"
			res, err := New(server.Client()).CheckIn(context.Background(), s)
			if err != nil || !res.Succeeded || res.Outcome != provider.CheckInOutcomeAlreadyCheckedIn || res.Reward != "" || gets != 2 {
				t.Fatalf("duplicate positive quota must be verified, not credited: %+v gets=%d err=%v", res, gets, err)
			}
		})
	}
}

func TestP0_4_And_P2_3_DailyCheckInLogMillisecondTimestampAndAmount(t *testing.T) {
	loc := mustTimezone(t, "Asia/Shanghai")
	now := time.Now().In(loc)
	creditedAt := time.Date(now.Year(), now.Month(), now.Day(), 0, 12, 53, 0, loc)
	if creditedAt.After(now) {
		creditedAt = now.Truncate(time.Second)
	}
	wantClock := creditedAt.Format("15:04:05")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/user/self":
			fmt.Fprint(w, envelopeJSON(map[string]any{"id": 4, "username": "acct4", "quota": 0, "used_quota": 12500000, "setting": ""}))
		case "/api/log/self":
			fmt.Fprint(w, envelopeJSON(map[string]any{
				"items": []any{
					map[string]any{
						"id":         560,
						"type":       4,
						"user_id":    4,
						"username":   "acct4",
						"created_at": creditedAt.UnixMilli(), // millisecond timestamp (> 1e12)
						"content":    "每日签到成功，增加额度：25.000000 额度",
					},
				},
				"total": 1,
			}))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	_, s := oauthBrowserSession(server.URL)
	s.Account.Timezone = "Asia/Shanghai"
	s.Account.Config.UserID = "4"
	// Use json.Marshal(oauthSession{...}) so field names match the struct tags (including expires).
	encodedSession, err := json.Marshal(oauthSession{
		AccountID: s.Account.ID,
		BaseURL:   server.URL,
		Provider:  "github",
		UserID:    "4",
		Username:  "acct4",
		Cookie:    "session=ok",
		Expires:   time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	s.Runtime.OAuthSession = encodedSession

	res, err := New(server.Client()).CheckIn(context.Background(), s)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if !res.Succeeded || res.Outcome != provider.CheckInOutcomeAlreadyCheckedIn {
		t.Fatalf("expected already_checked_in, got %+v", res)
	}
	if res.Reward != "$25.00" {
		t.Fatalf("expected reward $25.00, got %q", res.Reward)
	}
	if !strings.Contains(res.Message, wantClock) || !strings.Contains(res.Message, "+$25.00") {
		t.Fatalf("message must include credited clock %s and +$25.00, got %q", wantClock, res.Message)
	}
}

func TestP1_2_AllowanceTodayTimezones(t *testing.T) {
	la := mustTimezone(t, "America/Los_Angeles")
	sh := mustTimezone(t, "Asia/Shanghai")

	laAcct := provider.SiteAccount{Timezone: "America/Los_Angeles"}
	shAcct := provider.SiteAccount{Timezone: "Asia/Shanghai"}

	// 2026-12-15 01:00:00 PST == 2026-12-15 09:00:00 UTC.
	// Old UTC parsing converted "2026-12-15" -> 2026-12-15 00:00 UTC -> 2026-12-14 16:00 PST (mismatch!).
	atLAEarly := time.Date(2026, 12, 15, 1, 0, 0, 0, la)
	if !allowanceToday(wireUser{Setting: wireSetting{AllowanceDate: "2026-12-15"}}, atLAEarly, laAcct) {
		t.Fatal("YYYY-MM-DD in America/Los_Angeles must match local date")
	}
	if !allowanceToday(wireUser{Setting: wireSetting{AllowanceDate: "2026-12-15 00:30:00"}}, atLAEarly, laAcct) {
		t.Fatal("local datetime string in America/Los_Angeles must match local date")
	}

	// 2026-12-15 20:00:00 PST == 2026-12-16 04:00:00 UTC.
	// Tomorrow's date "2026-12-16" must NOT match Dec 15 PST!
	atLALate := time.Date(2026, 12, 15, 20, 0, 0, 0, la)
	if allowanceToday(wireUser{Setting: wireSetting{AllowanceDate: "2026-12-16"}}, atLALate, laAcct) {
		t.Fatal("tomorrow YYYY-MM-DD in America/Los_Angeles must NOT match today")
	}

	// Asia/Shanghai RFC3339 and YYYY-MM-DD checks
	atSH := time.Date(2026, 12, 15, 9, 0, 0, 0, sh)
	if !allowanceToday(wireUser{Setting: wireSetting{AllowanceDate: "2026-12-15T00:12:53+08:00"}}, atSH, shAcct) {
		t.Fatal("RFC3339 in Asia/Shanghai must match same local day")
	}
	if allowanceToday(wireUser{Setting: wireSetting{AllowanceDate: "2026-12-14T23:59:59+08:00"}}, atSH, shAcct) {
		t.Fatal("yesterday RFC3339 in Asia/Shanghai must not match today")
	}
}

func TestP2_1_QuotaPerUnitFallbackWithoutHardcodedMillion(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/status":
			// Deliberately omit quota_per_unit
			fmt.Fprint(w, envelopeJSON(map[string]any{"checkin_enabled": true}))
		case "/api/user/self":
			fmt.Fprint(w, envelopeJSON(map[string]any{"id": 42, "username": "alice", "quota": 2500000, "used_quota": 0}))
		case "/api/user/checkin":
			if r.Method == http.MethodGet {
				fmt.Fprint(w, envelopeJSON(map[string]any{"enabled": true, "stats": map[string]any{"checked_in_today": false}}))
				return
			}
			fmt.Fprint(w, envelopeJSON(map[string]any{"checkin_date": "2026-12-15", "quota_awarded": int64(2500000)}))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	p := New(server.Client())
	session := testSession(server.URL, provider.Credentials{"access_token": []byte("tok")})
	session.Account.Config.UserID = "42"
	session.Account.CheckInMode = "api"
	profile, err := p.GetProfile(context.Background(), session)
	if err != nil {
		t.Fatal(err)
	}
	if profile.Balance != "2500000 quota" {
		t.Fatalf("missing quota_per_unit must format raw quota instead of /1e6, got %q", profile.Balance)
	}
	res, err := p.CheckIn(context.Background(), session)
	if err != nil || !res.Succeeded {
		t.Fatalf("checkin failed: res=%+v err=%v", res, err)
	}
	if res.Reward != "2500000 quota" {
		t.Fatalf("missing quota_per_unit reward must format raw quota instead of /1e6, got %q", res.Reward)
	}
}

func TestP2_3_FetchLogsRejectsUnfilteredTypeZeroAndOutOfWindow(t *testing.T) {
	now := time.Now().UTC()
	cases := []struct {
		name  string
		entry map[string]any
	}{
		{
			name:  "type 0 ignored filter",
			entry: map[string]any{"type": 0, "created_at": now.Add(-5 * time.Minute).Unix(), "quota": 10},
		},
		{
			name:  "entry outside start/end window",
			entry: map[string]any{"type": 2, "created_at": now.Add(-48 * time.Hour).Unix(), "quota": 10},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/log/self" {
					http.NotFound(w, r)
					return
				}
				fmt.Fprint(w, envelopeJSON(map[string]any{"items": []any{tc.entry}, "total": 1}))
			}))
			defer server.Close()

			p := New(server.Client())
			session := testSession(server.URL, provider.Credentials{"access_token": []byte("tok")})
			session.Account.Config.UserID = "1"
			_, _, err := p.fetchLogs(context.Background(), session, "1", 2, now.Add(-time.Hour), now, 5)
			if err == nil {
				t.Fatalf("expected fetchLogs to reject %s", tc.name)
			}
		})
	}
}

func TestNewAPIDuplicateVerificationPreservesRetryAndChallenge(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusTooManyRequests} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			gets := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/user/checkin" {
					http.NotFound(w, r)
					return
				}
				if r.Method == http.MethodPost {
					fmt.Fprint(w, `{"success":true,"message":"今日已签到","data":{"quota_awarded":123}}`)
					return
				}
				gets++
				if gets == 1 {
					fmt.Fprint(w, `{"success":true,"data":{"enabled":true,"stats":{"checked_in_today":false}}}`)
					return
				}
				w.Header().Set("Retry-After", "180")
				w.WriteHeader(status)
				if status == http.StatusForbidden {
					fmt.Fprint(w, `{"success":false,"message":"turnstile challenge"}`)
				} else {
					fmt.Fprint(w, `{"success":false,"message":"rate limited"}`)
				}
			}))
			defer server.Close()
			s := testSession(server.URL, provider.Credentials{"access_token": []byte("token")})
			s.Account.Config.UserID = "5"
			res, err := New(server.Client()).CheckIn(context.Background(), s)
			var retry interface{ RetryAfterDuration() time.Duration }
			if res.Succeeded || gets != 2 || !errors.As(err, &retry) || retry.RetryAfterDuration() != 180*time.Second || errors.Is(err, provider.ErrChallengeRequired) != (status == http.StatusForbidden) {
				t.Fatalf("lost verification error: result=%+v gets=%d err=%v", res, gets, err)
			}
		})
	}
}

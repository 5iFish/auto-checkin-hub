package sub2api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

func TestP0_1_And_P0_2_Sub2APIFailurePayloadsNeverSucceedOrLock(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
	}{
		// P0-1: auth / challenge / server errors containing "already" or "已签"
		{"401 token already expired", http.StatusUnauthorized, `{"code":401,"message":"token already expired"}`},
		{"403 已签发令牌过期", http.StatusForbidden, `{"code":403,"message":"已签发令牌过期"}`},
		{"400 turnstile token already used", http.StatusBadRequest, `{"code":400,"message":"turnstile token already used"}`},
		{"429 already rate limited", http.StatusTooManyRequests, `{"message":"already rate limited"}`},
		{"500 already failed", http.StatusInternalServerError, `{"message":"already failed"}`},

		// P0-2: HTTP 200 failure/empty/null/scalar payloads
		{"nested failure code with outer success", http.StatusOK, `{"code":0,"data":{"code":"500","success":true,"reward":10}}`},
		{"nested nonzero errcode", http.StatusOK, `{"code":0,"data":{"errcode":400,"checked_in_today":true}}`},
		{"stale date only", http.StatusOK, `{"code":0,"data":{"checkin_date":"2001-01-01"}}`},
		{"200 empty object", http.StatusOK, `{}`},
		{"200 null", http.StatusOK, `null`},
		{"200 string scalar", http.StatusOK, `"ok"`},
		{"200 number scalar", http.StatusOK, `123`},
		{"200 empty body", http.StatusOK, ``},
		{"200 html page", http.StatusOK, `<!doctype html><html><body>OK</body></html>`},
		{"200 error string", http.StatusOK, `{"error":"daily checkin disabled"}`},
		{"200 error object", http.StatusOK, `{"error":{"code":"DENIED","message":"disabled"}}`},
		{"200 err array", http.StatusOK, `{"err":["not allowed"]}`},
		{"200 ok false", http.StatusOK, `{"ok":false,"status":"failed","msg":"未满足签到条件"}`},
		{"200 string success false", http.StatusOK, `{"success":"false","message":"denied"}`},
		{"200 string succeeded false", http.StatusOK, `{"succeeded":"false","message":"denied"}`},
		{"200 string non-zero code", http.StatusOK, `{"code":"500","message":"internal error"}`},
		{"200 status error", http.StatusOK, `{"status":"error","message":"failed"}`},
		{"200 code 0 data null failure message", http.StatusOK, `{"code":0,"data":null,"message":"签到失败"}`},
		{"200 code 0 empty data no positive proof", http.StatusOK, `{"code":0,"data":{}}`},
		{"200 negated checked in message", http.StatusOK, `{"code":0,"message":"You have not checked in today"}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/custom/checkin" {
					http.NotFound(w, r)
					return
				}
				if r.Method == http.MethodGet {
					http.NotFound(w, r)
					return
				}
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			}))
			defer server.Close()

			session := testSession(server.URL, provider.Credentials{
				"access_token": []byte("token"),
			})
			session.Account.Config.CheckIn.APIPath = "/custom/checkin"
			res, err := New(server.Client()).CheckIn(context.Background(), session)
			if err == nil || res.Succeeded || res.Outcome == provider.CheckInOutcomeAlreadyCheckedIn {
				t.Fatalf("case %q must fail without claiming success/already: res=%+v err=%v", tc.name, res, err)
			}
			if got := session.Runtime.LastCheckInDate; got != "" {
				t.Fatalf("case %q must NOT write last_checkin_date, got %q", tc.name, got)
			}
		})
	}
}

func TestP0_7_HistoryArrayAndLocalLastCheckInDateDoNotShortCircuit(t *testing.T) {
	t.Run("history array checked_in true must not be treated as checked in today", func(t *testing.T) {
		posts := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/custom/checkin" {
				http.NotFound(w, r)
				return
			}
			if r.Method == http.MethodGet {
				reply(w, map[string]any{
					"enabled": true,
					"history": []any{
						map[string]any{"date": "2026-12-10", "checked_in": true},
					},
				})
				return
			}
			posts++
			reply(w, map[string]any{"checked_in": true, "reward_amount": "0.25"})
		}))
		defer server.Close()

		session := testSession(server.URL, provider.Credentials{
			"access_token": []byte("token"),
		})
		session.Account.Config.CheckIn.APIPath = "/custom/checkin"
		res, err := New(server.Client()).CheckIn(context.Background(), session)
		if err != nil || !res.Succeeded || res.Outcome != provider.CheckInOutcomeSucceeded || posts != 1 {
			t.Fatalf("history checked_in=true must not block today POST: res=%+v posts=%d err=%v", res, posts, err)
		}
	})

	t.Run("local last_checkin_date does not short-circuit when GET status endpoint exists", func(t *testing.T) {
		gets, posts := 0, 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/custom/checkin" {
				http.NotFound(w, r)
				return
			}
			if r.Method == http.MethodGet {
				gets++
				reply(w, map[string]any{"checked_in_today": false})
				return
			}
			posts++
			reply(w, map[string]any{"checked_in": true, "reward_amount": "0.50"})
		}))
		defer server.Close()

		today := time.Now().UTC().Format("2006-01-02")
		session := testSession(server.URL, provider.Credentials{
			"access_token": []byte("token"),
		})
		session.Account.Config.CheckIn.APIPath = "/custom/checkin"
		session.Runtime.LastCheckInDate = today
		session.Runtime.LastCheckInPath = "/custom/checkin"
		res, err := New(server.Client()).CheckIn(context.Background(), session)
		if err != nil || !res.Succeeded || gets != 1 || posts != 1 {
			t.Fatalf("server GET status must override stale local last_checkin_date: res=%+v gets=%d posts=%d err=%v", res, gets, posts, err)
		}
	})

	t.Run("manual checkin bypasses POST-only local last_checkin_date fallback", func(t *testing.T) {
		posts := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/custom/checkin" {
				http.NotFound(w, r)
				return
			}
			if r.Method == http.MethodGet {
				http.NotFound(w, r)
				return
			}
			posts++
			reply(w, map[string]any{"checked_in": true, "reward_amount": "0.10"})
		}))
		defer server.Close()

		today := time.Now().UTC().Format("2006-01-02")
		session := testSession(server.URL, provider.Credentials{
			"access_token": []byte("token"),
		})
		session.Account.Config.CheckIn.APIPath = "/custom/checkin"
		session.Runtime.LastCheckInDate = today
		session.Runtime.LastCheckInPath = "/custom/checkin"
		ctx := provider.ContextWithManualCheckIn(context.Background())
		res, err := New(server.Client()).CheckIn(ctx, session)
		if err != nil || !res.Succeeded || posts != 1 {
			t.Fatalf("manual check-in must bypass POST-only local date cache: res=%+v posts=%d err=%v", res, posts, err)
		}
	})
}

func TestP1_1_Sub2APIBrowserActionTier3RequiresActionExecuted(t *testing.T) {
	credited := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/auth/me" {
			balance := 1.0
			if credited {
				balance = 2.5
			}
			reply(w, map[string]any{"id": 1, "username": "u", "balance": balance})
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	p := New(server.Client())
	session := testSession(server.URL, provider.Credentials{
		"access_token": []byte("tok"),
	})
	session.Account.CheckInMode = "browser_action"
	session.Account.Config.CheckIn.PagePath = "/checkin"
	baseline, err := p.CaptureBrowserBaseline(context.Background(), session)
	if err != nil {
		t.Fatalf("CaptureBrowserBaseline failed: %v", err)
	}
	if _, err := p.BuildBrowserCheckInRequest(context.Background(), session, baseline); err != nil {
		t.Fatalf("BuildBrowserCheckInRequest failed: %v", err)
	}

	credited = true
	res, err := p.ReconcileBrowserCheckIn(context.Background(), session, baseline, provider.ChallengeSolution{
		ActionCompleted: false,
		ActionExecuted:  false,
		ActionOutcome:   provider.CheckInOutcomeUnknown,
		EvidenceLevel:   provider.EvidenceNone,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Succeeded || res.Outcome != provider.CheckInOutcomeUnknown {
		t.Fatalf("Tier 3 must NOT promote balance increase to success when no action executed: %+v", res)
	}
}

func TestP1_5_Sub2APIProbeLegacyGetProfileAndGetModelsHardening(t *testing.T) {
	t.Run("probeLegacy rejects arbitrary 200 HTML page", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/" {
				w.Header().Set("Content-Type", "text/html")
				fmt.Fprint(w, "<!doctype html><html><body><h1>Generic Website</h1></body></html>")
				return
			}
			http.NotFound(w, r)
		}))
		defer server.Close()

		if _, err := New(server.Client()).Probe(context.Background(), server.URL); err == nil {
			t.Fatal("probeLegacy must reject generic 200 HTML page without Sub2API signature")
		}
	})

	t.Run("GetProfile rejects unrelated nested meta.id object", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/v1/auth/me" || r.URL.Path == "/api/v1/user/profile" {
				reply(w, map[string]any{"meta": map[string]any{"id": "req-1"}})
				return
			}
			http.NotFound(w, r)
		}))
		defer server.Close()

		session := testSession(server.URL, provider.Credentials{"access_token": []byte("tok")})
		if _, err := New(server.Client()).GetProfile(context.Background(), session); err == nil {
			t.Fatal("GetProfile must reject response with only nested meta.id")
		}
	})

	t.Run("GetModels returns error when all candidate endpoints return 404", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.NotFound(w, r)
		}))
		defer server.Close()

		session := testSession(server.URL, provider.Credentials{"access_token": []byte("tok")})
		if _, err := New(server.Client()).GetModels(context.Background(), session); err == nil {
			t.Fatal("GetModels should return an error instead of silently returning empty slice when all endpoints 404")
		}
	})
}

func TestSub2APIAlreadyCheckInErrorsCannotBecomeSuccess(t *testing.T) {
	t.Run("failed verification text does not short circuit GET", func(t *testing.T) {
		gets, posts := 0, 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/custom/checkin" {
				http.NotFound(w, r)
				return
			}
			if r.Method == http.MethodPost {
				posts++
				fmt.Fprint(w, `{"success":true,"reward":1}`)
				return
			}
			gets++
			fmt.Fprint(w, `{"success":false,"message":"failed to verify whether already checked in today"}`)
		}))
		defer server.Close()
		s := testSession(server.URL, provider.Credentials{"access_token": []byte("token")})
		s.Account.Config.CheckIn.APIPath = "/custom/checkin"
		res, err := New(server.Client()).CheckIn(context.Background(), s)
		if err == nil || res.Succeeded || res.Outcome == provider.CheckInOutcomeAlreadyCheckedIn || gets != 1 || posts != 0 || s.Runtime.LastCheckInDate != "" {
			t.Fatalf("failed GET cannot imply prior success: %+v gets=%d posts=%d err=%v", res, gets, posts, err)
		}
	})
	for _, tc := range []struct {
		name   string
		status int
		header string
	}{{"rate limit", http.StatusTooManyRequests, "180"}, {"challenge", http.StatusForbidden, "180"}} {
		t.Run("verification preserves "+tc.name, func(t *testing.T) {
			statusGets, posts := 0, 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/custom/checkin" && r.Method == http.MethodPost {
					posts++
					if tc.name == "challenge" {
						fmt.Fprint(w, `{"code":0,"data":{"message":"already checked in today","reward":123}}`)
					} else {
						w.WriteHeader(http.StatusConflict)
						fmt.Fprint(w, `{"message":"already checked in today"}`)
					}
					return
				}
				if r.URL.Path == "/custom/checkin" && r.Method == http.MethodGet {
					w.WriteHeader(http.StatusMethodNotAllowed)
					return
				}
				if r.URL.Path != "/custom/checkin/status" {
					http.NotFound(w, r)
					return
				}
				if r.Method == http.MethodGet {
					statusGets++
					if statusGets == 1 {
						fmt.Fprint(w, `{"enabled":true,"checked_in_today":false}`)
						return
					}
					w.Header().Set("Retry-After", tc.header)
					if tc.name == "challenge" {
						w.Header().Set("Cf-Mitigated", "challenge")
						w.WriteHeader(tc.status)
						fmt.Fprint(w, `<html>captcha challenge</html>`)
					} else {
						w.WriteHeader(tc.status)
						fmt.Fprint(w, `{"success":false,"message":"rate limited"}`)
					}
					return
				}
			}))
			defer server.Close()
			s := testSession(server.URL, provider.Credentials{"access_token": []byte("token")})
			s.Account.Config.CheckIn.APIPath = "/custom/checkin"
			res, err := New(server.Client()).CheckIn(context.Background(), s)
			if err == nil || res.Succeeded || posts != 1 || statusGets != 2 {
				t.Fatalf("verification failure lost: %+v statusGET=%d post=%d err=%v", res, statusGets, posts, err)
			}
			if tc.name == "challenge" {
				var got *ChallengeError
				if !errors.As(err, &got) || got.RetryAfter != 180*time.Second || !errors.Is(err, provider.ErrChallengeRequired) {
					t.Fatalf("wrapped challenge/Retry-After lost: %T %v", err, err)
				}
			} else {
				var got interface{ RetryAfterDuration() time.Duration }
				if !errors.As(err, &got) || got.RetryAfterDuration() != 180*time.Second {
					t.Fatalf("Retry-After lost: %T %v", err, err)
				}
			}
		})
	}
}

package sub2api

import (
	"context"
	"encoding/base64"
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

var _ provider.SiteProvider = (*Provider)(nil)
var _ provider.Refresher = (*Provider)(nil)
var _ provider.ModelProvider = (*Provider)(nil)
var _ provider.UsageStatsProvider = (*Provider)(nil)

func reply(w http.ResponseWriter, data any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": data})
}
func testSession(base string, creds provider.Credentials) provider.Session {
	return provider.Session{
		Account:     provider.SiteAccount{ID: 1, Name: "test", SiteType: provider.SiteSub2API, BaseURL: base, Timezone: "UTC"},
		Credentials: creds,
		Runtime:     &provider.AccountRuntimeState{},
	}
}

func TestProbeNewAndLegacyFallbacks(t *testing.T) {
	for _, endpoint := range []string{"/api/v1/settings/public", "/health", "/setup/status", "/"} {
		t.Run(endpoint, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != endpoint {
					http.NotFound(w, r)
					return
				}
				if endpoint == "/" {
					fmt.Fprint(w, "<!doctype html><html>Sub2API</html>")
					return
				}
				reply(w, map[string]any{"version": "v2", "github_oauth_enabled": true, "linuxdo_oauth_enabled": true, "turnstile_enabled": true, "checkin_enabled": true})
			}))
			defer server.Close()
			caps, err := New(server.Client()).Probe(context.Background(), server.URL)
			if err != nil || !caps.TokenAuth || !caps.AutomaticRefresh {
				t.Fatalf("probe: %+v %v", caps, err)
			}
			if endpoint == "/api/v1/settings/public" {
				if caps.Legacy || caps.Version != "v2" || !caps.Turnstile || len(caps.OAuthProviders) != 2 {
					t.Fatalf("new capabilities: %+v", caps)
				}
			} else if !caps.Legacy || caps.Version != "legacy" {
				t.Fatalf("legacy capabilities: %+v", caps)
			}
		})
	}
}

func TestNewProfileRefreshAndSubscriptions(t *testing.T) {
	refreshes, profiles := 0, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/auth/refresh":
			refreshes++
			var input map[string]string
			_ = json.NewDecoder(r.Body).Decode(&input)
			if r.Method != "POST" || input["refresh_token"] != "refresh-old" {
				t.Error("wrong refresh request")
			}
			reply(w, map[string]any{"access_token": "access-new", "refresh_token": "refresh-new", "expires_in": 3600})
		case "/api/v1/auth/me":
			profiles++
			if r.Header.Get("Authorization") != "Bearer access-new" {
				w.WriteHeader(401)
				return
			}
			reply(w, map[string]any{"id": 7, "username": "user", "email": "user@example.test", "balance": "0.125"})
		case "/api/v1/subscriptions/active":
			reply(w, []any{map[string]any{"expires_at": "2030-01-01T00:00:00Z", "group": map[string]any{"daily_limit_usd": 10}, "daily_usage_usd": 2}})
		case "/api/v1/subscriptions/summary":
			reply(w, map[string]any{"active_count": 2, "subscriptions": []any{map[string]any{"daily_limit_usd": 10, "daily_used_usd": 2}, map[string]any{"daily_limit_usd": 5, "daily_used_usd": 1}}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	session := testSession(server.URL, provider.Credentials{"access_token": []byte("access-old"), "refresh_token": []byte("refresh-old")})
	profile, err := New(server.Client()).GetProfile(context.Background(), session)
	if err != nil || profile.Quota != 125000 || profile.Balance != "0.125" || profile.UserID != "7" {
		t.Fatalf("profile=%+v err=%v", profile, err)
	}
	if refreshes != 1 || profiles != 2 || string(session.Credentials["refresh_token"]) != "refresh-new" {
		t.Fatalf("rotation %d/%d", refreshes, profiles)
	}
	if profile.Metadata["subscription_quota"] != "15" || profile.Metadata["subscription_used_quota"] != "3" || profile.Metadata["subscription_expires_at"] == "" {
		t.Fatalf("metadata: %v", profile.Metadata)
	}
}

func TestJWTExpiryTriggersRefreshBeforeRequest(t *testing.T) {
	payload := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"exp":%d}`, time.Now().Add(10*time.Second).Unix())))
	calls := []string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.URL.Path)
		switch r.URL.Path {
		case "/api/v1/auth/refresh":
			reply(w, map[string]any{"access_token": "new", "refresh_token": "new-refresh", "expires_in": 3600})
		case "/api/v1/auth/me":
			reply(w, map[string]any{"id": 1, "balance": 1})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	_, err := New(server.Client()).GetProfile(context.Background(), testSession(server.URL, provider.Credentials{"access_token": []byte("header." + payload + ".signature"), "refresh_token": []byte("old")}))
	if err != nil || calls[0] != "/api/v1/auth/refresh" {
		t.Fatalf("proactive refresh: %v %v", calls, err)
	}
}

func TestLegacyJWTReLoginAndProfileFallback(t *testing.T) {
	for _, haveRefresh := range []bool{false, true} {
		t.Run(fmt.Sprint(haveRefresh), func(t *testing.T) {
			logins, refreshes := 0, 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/v1/auth/refresh":
					refreshes++
					http.NotFound(w, r)
				case "/api/v1/auth/login":
					logins++
					var body map[string]string
					_ = json.NewDecoder(r.Body).Decode(&body)
					if body["email"] != "user@example.test" || body["password"] != "secret" {
						t.Error("wrong login body")
					}
					reply(w, map[string]any{"token": "legacy-new"})
				case "/api/v1/user/profile":
					if r.Header.Get("Authorization") != "Bearer legacy-new" {
						w.WriteHeader(401)
						return
					}
					reply(w, map[string]any{"user": map[string]any{"user_id": "u1", "name": "legacy", "balance": 2.5}})
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			creds := provider.Credentials{"access_token": []byte("expired"), "username": []byte("user@example.test"), "password": []byte("secret")}
			if haveRefresh {
				creds["refresh_token"] = []byte("unused")
			}
			session := testSession(server.URL, creds)
			session.Account.AuthMode = "password"
			profile, err := New(server.Client()).GetProfile(context.Background(), session)
			if err != nil || profile.Username != "legacy" || logins != 1 || (haveRefresh && refreshes != 1) {
				t.Fatalf("profile=%+v login=%d refresh=%d err=%v", profile, logins, refreshes, err)
			}
		})
	}
}

func TestPasswordTOTPAndTurnstileSolution(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch r.URL.Path {
		case "/api/v1/auth/login":
			if body["turnstile_token"] != "solved-token" {
				t.Error("solution not applied to login JSON")
			}
			reply(w, map[string]any{"requires_2fa": true, "temp_token": "temporary"})
		case "/api/v1/auth/login/2fa":
			if body["temp_token"] != "temporary" || body["totp_code"] != "123456" {
				t.Error("invalid 2FA body")
			}
			reply(w, map[string]any{"access_token": "new", "refresh_token": "refresh"})
		case "/api/v1/auth/me":
			reply(w, map[string]any{"id": 1, "balance": 1})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	ctx := provider.ContextWithChallenge(context.Background(), provider.ChallengeSolution{Token: "solved-token"})
	session := testSession(server.URL, provider.Credentials{"username": []byte("user@example.test"), "password": []byte("secret")})
	session.Account.AuthMode = "password"
	session.TOTPCode = "123456"
	_, err := New(server.Client()).GetProfile(ctx, session)
	if err != nil {
		t.Fatal(err)
	}
	code, err := totpCode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", time.Unix(59, 0))
	if err != nil || code != "287082" {
		t.Fatalf("RFC6238: %s %v", code, err)
	}
}

func TestWAFAndRefreshChallengesPropagate(t *testing.T) {
	for _, at := range []string{"probe", "refresh", "subscriptions"} {
		t.Run(at, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if at == "refresh" && r.URL.Path == "/api/v1/auth/me" {
					w.WriteHeader(401)
					return
				}
				if at == "subscriptions" && r.URL.Path == "/api/v1/auth/me" {
					reply(w, map[string]any{"id": 1, "balance": 1})
					return
				}
				w.Header().Set("Cf-Mitigated", "challenge")
				w.Header().Set("Retry-After", "17")
				w.WriteHeader(403)
				fmt.Fprint(w, "<html>cf-chl challenge-platform</html>")
			}))
			defer server.Close()
			p := New(server.Client())
			var err error
			if at == "probe" {
				_, err = p.Probe(context.Background(), server.URL)
			} else {
				_, err = p.GetProfile(context.Background(), testSession(server.URL, provider.Credentials{"access_token": []byte("old"), "refresh_token": []byte("refresh")}))
			}
			var challenge *ChallengeError
			if !errors.Is(err, provider.ErrChallengeRequired) || !errors.As(err, &challenge) || challenge.Challenge.Site != provider.SiteSub2API || challenge.RetryAfter != 17*time.Second {
				t.Fatalf("challenge: %v", err)
			}
		})
	}
}

func TestAPIcheckinCustomPathAndDuplicate(t *testing.T) {
	posts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/custom/checkin" {
			http.NotFound(w, r)
			return
		}
		if r.Method == "GET" {
			reply(w, map[string]any{"checked_in_today": posts > 0})
			return
		}
		posts++
		reply(w, map[string]any{"reward_amount": "0.125"})
	}))
	defer server.Close()
	p := New(server.Client())
	session := testSession(server.URL, provider.Credentials{"access_token": []byte("token")})
	session.Account.Config.CheckIn.APIPath = "/custom/checkin"
	result, err := p.CheckIn(context.Background(), session)
	if err != nil || !result.Succeeded || result.Reward != "0.125" {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	session.Runtime.LastCheckInDate = ""
	result, err = p.CheckIn(context.Background(), session)
	if err != nil || !result.Succeeded || posts != 1 || !strings.Contains(result.Message, "already") {
		t.Fatalf("duplicate=%+v %v", result, err)
	}
}

func TestAPIcheckinRecognizesClaimedToday(t *testing.T) {
	posts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/user/checkin" {
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodGet {
			reply(w, map[string]any{"enabled": true, "claimed_today": true, "today": "2026-12-23"})
			return
		}
		posts++
		http.Error(w, "unexpected POST", http.StatusInternalServerError)
	}))
	defer server.Close()
	session := testSession(server.URL, provider.Credentials{"access_token": []byte("token")})
	result, err := New(server.Client()).CheckIn(context.Background(), session)
	if err != nil || !result.Succeeded || result.Message != "already checked in today" || posts != 0 {
		t.Fatalf("claimed_today result=%+v err=%v posts=%d", result, err, posts)
	}
}

func TestCheckedInRecognizesClaimedTodayNested(t *testing.T) {
	if !checkedIn(map[string]any{"status": map[string]any{"claimed_today": true}}) {
		t.Fatal("nested claimed_today=true was not recognized")
	}
	if checkedIn(map[string]any{"status": map[string]any{"claimed_today": false}}) {
		t.Fatal("nested claimed_today=false was treated as checked in")
	}
}

func TestLoginAndBrowserActionVerifyAllowance(t *testing.T) {
	for _, mode := range []string{"login", "browser_action"} {
		for _, kind := range []string{"balance", "subscription", "no_change"} {
			t.Run(mode+"/"+kind, func(t *testing.T) {
				credited := false
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case "/api/v1/auth/me":
						balance := 0.0
						if credited && kind == "balance" {
							balance = 0.125
						}
						reply(w, map[string]any{"id": 1, "balance": balance})
					case "/api/v1/auth/login":
						credited = true
						reply(w, map[string]any{"access_token": "new"})
					case "/api/v1/subscriptions/summary":
						used := 5
						if credited && kind == "subscription" {
							used = 0
						}
						reply(w, map[string]any{"subscriptions": []any{map[string]any{"daily_limit_usd": 10, "daily_used_usd": used}}})
					default:
						http.NotFound(w, r)
					}
				}))
				defer server.Close()
				session := testSession(server.URL, provider.Credentials{"access_token": []byte("old"), "username": []byte("user@example.test"), "password": []byte("secret")})
				session.Account.AuthMode = "password"
				session.Account.CheckInMode = mode
				p := New(server.Client())
				ctx := context.Background()
				if mode == "browser_action" {
					baseline, err := p.CaptureBrowserBaseline(ctx, session)
					if err != nil || baseline == nil || !baseline.Valid {
						t.Fatalf("expected valid baseline: baseline=%+v err=%v", baseline, err)
					}
					req, err := p.BuildBrowserCheckInRequest(ctx, session, baseline)
					if err != nil || req.Metadata["action"] != "browser_action" {
						t.Fatalf("expected browser action request: req=%+v err=%v", req, err)
					}
					credited = true
					sol := provider.ChallengeSolution{ActionExecuted: true, ActionOutcome: provider.CheckInOutcomeUnknown}
					result, err := p.ReconcileBrowserCheckIn(provider.ContextWithChallenge(ctx, sol), session, baseline, sol)
					if err != nil || result.Succeeded != (kind != "no_change") {
						t.Fatalf("result=%+v err=%v", result, err)
					}
					return
				}
				result, err := p.CheckIn(ctx, session)
				if err != nil || result.Succeeded != (kind != "no_change") {
					t.Fatalf("result=%+v err=%v", result, err)
				}
			})
		}
	}
}

func TestInvalidPathsAndErrorEnvelope(t *testing.T) {
	for _, path := range []string{"https://evil.test/", "//evil.test/", "/%2e%2e/login", "/%5cevil", "/x#fragment"} {
		if validCheckinPath(path) {
			t.Errorf("accepted path %q", path)
		}
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"code":400,"message":"not enabled"}`) }))
	defer server.Close()
	_, err := New(server.Client()).CheckIn(context.Background(), testSession(server.URL, provider.Credentials{"access_token": []byte("token")}))
	if err == nil {
		t.Fatal("failure envelope treated as success")
	}
}

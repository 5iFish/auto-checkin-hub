package newapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

func oauthBrowserSession(base string) (context.Context, provider.Session) {
	ctx := provider.ContextWithChallenge(context.Background(), provider.ChallengeSolution{Code: "once", Cookies: map[string]string{"session": "pending"}})
	s := testSession(base, provider.Credentials{"cookie": []byte("session=pending")})
	s.Account.AuthMode = "oauth"
	s.Account.CheckInMode = "login"
	s.Account.Config.OAuthProvider = "github"
	s.Runtime.OAuthState = "saved"
	s.Runtime.OAuthSiteCookie = "session=pending"
	return ctx, s
}

func TestOAuthCookieLoginChecksLiveAllowanceAndReusesSession(t *testing.T) {
	for _, today := range []bool{false, true} {
		t.Run(fmt.Sprint(today), func(t *testing.T) {
			calls, self := 0, 0
			site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/status":
					fmt.Fprint(w, envelopeJSON(map[string]any{"github_oauth": true, "github_client_id": "client", "quota_per_unit": 500000}))
				case "/api/oauth/github":
					calls++
					if r.URL.Query().Get("state") != "saved" || r.URL.Query().Get("code") != "once" || r.Header.Get("Cookie") != "session=pending" {
						t.Error("callback lost its state or sent duplicate cookies")
					}
					http.SetCookie(w, &http.Cookie{Name: "session", Value: "site", Path: "/", HttpOnly: true})
					fmt.Fprint(w, envelopeJSON(map[string]any{"access_token": nil, "id": 31, "username": "site-user", "quota": 100, "setting": fmt.Sprintf(`{"allowance_date":%q}`, time.Now().UTC().Format(time.DateOnly))}))
				case "/api/user/self":
					self++
					if r.Header.Get("New-Api-User") != "31" || r.Header.Get("Cookie") != "session=site" || r.Header.Get("Authorization") != "" {
						t.Error("expected only verified site credentials")
						http.Error(w, "unexpected", http.StatusUnauthorized)
						return
					}
					date := time.Now().UTC()
					if !today {
						date = date.AddDate(0, 0, -1)
					}
					fmt.Fprint(w, envelopeJSON(map[string]any{"id": 31, "username": "site-user", "quota": 0, "used_quota": 40, "last_login_time": time.Now().Unix(), "setting": fmt.Sprintf(`{"allowance_date":%q}`, date.Format(time.DateOnly))}))
				default:
					t.Error("unexpected endpoint")
					http.NotFound(w, r)
				}
			}))
			defer site.Close()
			p := New(site.Client())
			ctx, s := oauthBrowserSession(site.URL)
			result, err := p.CheckIn(ctx, s)
			if err != nil || result.Succeeded || result.Outcome != provider.CheckInOutcomeUnknown || calls != 1 || self != 1 {
				t.Fatalf("first login without baseline must return unknown instead of claiming success, result=%+v callbacks=%d self=%d err=%v", result, calls, self, err)
			}
			if s.EffectiveUserID() != "31" || len(s.Credentials["access_token"]) != 0 {
				t.Fatal("missing verified cookie identity")
			}
			// The runner may still have the original browser solution in context.
			if s.Runtime.OAuthState != "" {
				t.Fatal("callback state was not consumed")
			}
			profile, err := New(site.Client()).GetProfile(ctx, s)
			if err != nil || profile.UserID != "31" || profile.Balance != "0.00" || self != 2 || calls != 1 {
				t.Fatalf("session reuse failed, profile=%+v callbacks=%d self=%d err=%v", profile, calls, self, err)
			}
			encoded, err := json.Marshal(profile)
			if err != nil || !strings.Contains(string(encoded), `"quota":0`) {
				t.Fatalf("zero quota missing from cached profile: %s err=%v", encoded, err)
			}
			if today {
				result, err = p.CheckIn(context.Background(), s)
				if err != nil || !result.Succeeded || result.Outcome != provider.CheckInOutcomeAlreadyCheckedIn || result.Message != "already checked in today" || self != 3 || calls != 1 {
					t.Fatalf("must not repeat same-day OAuth, result=%+v self=%d calls=%d err=%v", result, self, calls, err)
				}
			}
		})
	}
}

func TestOAuthWAFJarSurvivesStatusCallbackAndSelfNavigation(t *testing.T) {
	seen := map[string]string{}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen[r.URL.Path] = r.Header.Get("Cookie")
		switch r.URL.Path {
		case "/api/status":
			fmt.Fprint(w, envelopeJSON(map[string]any{"github_oauth": true, "github_client_id": "client"}))
		case "/api/oauth/github":
			if r.URL.Query().Get("state") != "saved" || r.URL.Query().Get("code") != "once" {
				t.Fatalf("OAuth callback lost state: %s", r.URL.RawQuery)
			}
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "site", Path: "/", HttpOnly: true})
			fmt.Fprint(w, envelopeJSON(map[string]any{"id": 31, "username": "site-user", "quota": 100}))
		case "/api/user/self":
			fmt.Fprint(w, envelopeJSON(map[string]any{"id": 31, "username": "site-user", "quota": 100}))
		default:
			http.NotFound(w, r)
		}
	}))
	defer site.Close()

	ctx, session := oauthBrowserSession(site.URL)
	session.Credentials = provider.Credentials{}
	ctx = provider.ContextWithChallenge(ctx, provider.ChallengeSolution{
		Code: "once", Cookies: map[string]string{"session": "pending"},
		CookieJar: []provider.ChallengeCookie{{Name: "cf_clearance", Value: "clear", Domain: "127.0.0.1", Path: "/"}},
	})
	profile, err := New(site.Client()).oauthProfile(ctx, session)
	if err != nil || profile.ID != 31 {
		t.Fatalf("OAuth profile failed after WAF clearance, profile=%+v err=%v", profile, err)
	}
	for _, path := range []string{"/api/status", "/api/oauth/github", "/api/user/self"} {
		if !strings.Contains(seen[path], "cf_clearance=clear") {
			t.Fatalf("WAF clearance missing from %s: %q", path, seen[path])
		}
	}
	if strings.Contains(seen["/api/user/self"], "pending") || !strings.Contains(seen["/api/user/self"], "session=site") {
		t.Fatalf("/self mixed untrusted OAuth cookies: %q", seen["/api/user/self"])
	}
}

func TestOAuthCookieLoginRejectsUnverifiedSession(t *testing.T) {
	const user = `{"id":31,"username":"user","quota":100}`
	const valid = `session=auth; Path=/`
	for _, tc := range []struct{ name, cookie, callback, profile, pinned, category string }{
		{"malformed data", valid, `"private-text"`, user, "", "invalid NewAPI login"},
		{"verification", valid, `{"require_verification":true,"id":31,"username":"user"}`, user, "", "verification"},
		{"no cookie", "", user, user, "", "session"},
		{"unrelated cookie", "tracking=a; Path=/", user, user, "", "session"},
		{"expired cookie", valid + "; Max-Age=0", user, user, "", "session"},
		{"other host", valid + "; Domain=other.invalid", user, user, "", "session"},
		{"restricted path", "session=auth; Path=/api/oauth", user, user, "", "session"},
		{"missing id", valid, `{"username":"user"}`, user, "", "identity"},
		{"pinned mismatch", valid, user, user, "42", "identity"},
		{"wrong username", valid, user, `{"id":31,"username":"other","quota":100}`, "", "identity"},
		{"verification with invalid flag", valid, `{"id":31,"username":"user","require_verification":null}`, user, "", "invalid NewAPI login"},
		{"wrong profile", valid, user, `{"id":42,"username":"user","quota":100}`, "", "identity"},
		{"missing balance", valid, user, `{"id":31,"username":"user"}`, "", "profile"},
		{"null balance", valid, user, `{"id":31,"username":"user","quota":null}`, "", "profile"},
		{"html", valid, user, "<html>private-text</html>", "", "unsupported"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/status":
					fmt.Fprint(w, envelopeJSON(map[string]any{"github_oauth": true, "github_client_id": "client", "quota_per_unit": 500000}))
				case "/api/oauth/github":
					if tc.cookie != "" {
						w.Header().Set("Set-Cookie", tc.cookie)
					}
					fmt.Fprintf(w, `{"success":true,"data":%s}`, tc.callback)
				case "/api/user/self":
					if tc.profile == user {
						t.Error("untrusted callback used for self")
					}
					fmt.Fprintf(w, `{"success":true,"data":%s}`, tc.profile)
				default:
					http.NotFound(w, r)
				}
			}))
			defer site.Close()
			ctx, s := oauthBrowserSession(site.URL)
			s.Account.Config.UserID = tc.pinned
			_, err := New(site.Client()).GetProfile(ctx, s)
			if err == nil || !strings.Contains(err.Error(), tc.category) || strings.Contains(err.Error(), "private-text") || strings.Contains(err.Error(), "once") {
				t.Fatalf("expected safe %s failure, got %v", tc.category, err)
			}
			if s.EffectiveUserID() != tc.pinned || len(s.Runtime.OAuthSession) != 0 || string(s.Credentials["cookie"]) != "session=pending" {
				t.Error("persisted unverified site credentials")
			}
		})
	}
}

func TestLoginCheckInRejectsWrongIdentityBeforeAllowance(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, envelopeJSON(map[string]any{"id": 7, "username": "other", "quota": 100, "setting": map[string]string{"allowance_date": time.Now().UTC().Format(time.DateOnly)}}))
	}))
	defer site.Close()
	s := testSession(site.URL, provider.Credentials{"access_token": []byte("old")})
	s.Account.AuthMode = "oauth"
	s.Account.CheckInMode = "login"
	s.Account.Config.UserID = "8"
	result, err := New(site.Client()).CheckIn(context.Background(), s)
	if err == nil || result.Succeeded || !strings.Contains(err.Error(), "identity") {
		t.Fatal("trusted another account's allowance")
	}
}

func TestOAuthCookieBindingAndExpiry(t *testing.T) {
	_, s := oauthBrowserSession("https://site.example")
	s.Account.Config.UserID = "31"
	saved := oauthSession{AccountID: s.Account.ID, BaseURL: s.Account.BaseURL, Provider: "github", UserID: "31", Username: "first", Cookie: "session=authenticated", Expires: time.Now().Add(time.Hour)}
	setSaved := func(value oauthSession) {
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		s.Runtime.OAuthSession = encoded
	}
	setSaved(saved)
	if got, ok := savedOAuthSession(s); !ok || got.Cookie != saved.Cookie {
		t.Fatal("valid bound session missing")
	}
	for name, change := range map[string]func(*oauthSession){
		"wrong account":  func(v *oauthSession) { v.AccountID++ },
		"wrong provider": func(v *oauthSession) { v.Provider = "linuxdo" },
		"wrong user":     func(v *oauthSession) { v.UserID = "30" },
		"other site":     func(v *oauthSession) { v.BaseURL = "https://other.example" },
		"expired":        func(v *oauthSession) { v.Expires = time.Now().Add(-time.Minute) },
	} {
		t.Run(name, func(t *testing.T) {
			v := saved
			change(&v)
			setSaved(v)
			if _, ok := savedOAuthSession(s); ok {
				t.Fatal("unsafe reuse")
			}
		})
	}
}

func TestOAuthLoginCallbackRequiresTrustedRedirect(t *testing.T) {
	for _, redirect := range []string{"/oauth/github?code=private&state=wrong", "/oauth/github?code=private&state=saved&error=denied", "/oauth/github?code=private&state=saved&state=other", "https://other.invalid/oauth/github?code=private&state=saved"} {
		t.Run(redirect, func(t *testing.T) {
			site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/status":
					fmt.Fprint(w, envelopeJSON(map[string]any{"github_oauth": true, "github_client_id": "client", "quota_per_unit": 500000}))
				case "/api/oauth/state":
					fmt.Fprint(w, envelopeJSON(map[string]string{"flow_token": "saved"}))
				default:
					t.Error("untrusted redirect reached site callback")
					http.NotFound(w, r)
				}
			}))
			defer site.Close()
			idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				target := redirect
				if strings.HasPrefix(target, "/") {
					target = site.URL + target
				}
				http.Redirect(w, r, target, http.StatusFound)
			}))
			defer idp.Close()
			p := New(site.Client())
			p.OAuthEndpoints["github"] = OAuthEndpoint{AuthorizeURL: idp.URL + "/authorize"}
			s := testSession(site.URL, provider.Credentials{"oauth_cookie": []byte("provider=first")})
			s.Account.AuthMode = "oauth"
			s.Account.Config.OAuthProvider = "github"
			_, err := p.GetProfile(context.Background(), s)
			if err == nil || strings.Contains(err.Error(), "private") {
				t.Fatal("callback accepted or error revealed authorization details")
			}
		})
	}
}

func TestOAuthWAFHandoffIsSameSiteAndAllowlisted(t *testing.T) {
	solution := provider.ChallengeSolution{CookieJar: []provider.ChallengeCookie{
		{Name: "cf_clearance", Value: "clear", Domain: ".site.example", Path: "/", Secure: true},
		{Name: "session", Value: "auth-cookie", Domain: "site.example", Path: "/", Secure: true},
		{Name: "acw_tc", Value: "aliyun", Domain: "other.example", Path: "/", Secure: true},
		{Name: "acw_tc", Value: "wrong-path", Domain: "site.example", Path: "/other", Secure: true},
	}}
	got := oauthWAFCookies(solution, "https://site.example/api/user/self")
	if len(got) != 1 || got["cf_clearance"] != "clear" {
		t.Fatalf("OAuth WAF handoff was not narrowly scoped: %#v", got)
	}
	merged := mergeCookieStrings("session=verified", got)
	if !strings.Contains(merged, "session=verified") || !strings.Contains(merged, "cf_clearance=clear") {
		t.Fatalf("verified OAuth session and WAF cookie should coexist: %q", merged)
	}
}

func TestOAuthSolutionStripsOneShotFieldsButKeepsWAFJar(t *testing.T) {
	cookie := provider.ChallengeCookie{Name: "cf_clearance", Value: "clear", Domain: "site.example", Path: "/"}
	ctx := provider.ContextWithChallenge(context.Background(), provider.ChallengeSolution{
		Code: "one-time-code", Cookies: map[string]string{"session": "unsafe"}, Headers: map[string]string{"X-Other": "unsafe"},
		Token: "turnstile-token", CookieJar: []provider.ChallengeCookie{cookie},
	})
	solution, ok := provider.ChallengeFromContext(withoutOAuthSolution(ctx))
	if !ok || solution.Code != "" || len(solution.Cookies) != 0 || len(solution.Headers) != 0 || solution.Token != "" || len(solution.CookieJar) != 1 || solution.CookieJar[0] != cookie {
		t.Fatalf("one-shot OAuth fields leaked or WAF CookieJar handoff lost: %+v", solution)
	}
}

func TestOAuthAuthorizedRequestCarriesOnlyScopedWAFCookies(t *testing.T) {
	var gotCookie string
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCookie = r.Header.Get("Cookie")
		fmt.Fprint(w, envelopeJSON(map[string]any{"id": 31, "username": "user", "quota": 9}))
	}))
	defer site.Close()
	s := testSession(site.URL, provider.Credentials{"access_token": nil})
	s.Account.AuthMode = "oauth"
	s.Account.Config.OAuthProvider = "github"
	s.Account.Config.UserID = "31"
	s.Runtime.OAuthSession, _ = json.Marshal(oauthSession{AccountID: s.Account.ID, BaseURL: site.URL, Provider: "github", UserID: "31", Username: "user", Cookie: "session=verified"})
	ctx := provider.ContextWithChallenge(context.Background(), provider.ChallengeSolution{Code: "one-time-code", Cookies: map[string]string{"session": "untrusted"}, CookieJar: []provider.ChallengeCookie{
		{Name: "cf_clearance", Value: "clear", Domain: "127.0.0.1", Path: "/"},
		{Name: "session", Value: "untrusted", Domain: "127.0.0.1", Path: "/"},
		{Name: "cf_clearance", Value: "foreign", Domain: "other.example", Path: "/"},
	}})
	if _, err := New(site.Client()).readSelf(ctx, s); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(gotCookie, "session=verified") || !strings.Contains(gotCookie, "cf_clearance=clear") || strings.Contains(gotCookie, "untrusted") || strings.Contains(gotCookie, "foreign") || strings.Contains(gotCookie, "one-time-code") {
		t.Fatalf("OAuth request cookie boundary failed: %q", gotCookie)
	}
}

func TestOAuthCookieLoginChecksBoundDailySystemRecord(t *testing.T) {
	const proof = "每日签到成功，增加额度：1.50 额度"
	for _, tc := range []struct {
		name  string
		field string
		value any
		valid bool
	}{
		{"signed", "content", proof, true},
		{"different user", "user_id", 8, false},
		{"different username", "username", "wrong", false},
		{"different event kind", "type", 2, false},
		{"stale day", "created_at", time.Now().Add(-25 * time.Hour).Unix(), false},
		{"future", "created_at", time.Now().Add(time.Hour).Unix(), false},
		{"unrelated reward", "content", "充值成功，增加额度：1.50 额度", false},
		{"not confirmed", "content", "每日签到成功后发放额度", false},
		{"zero", "content", "每日签到成功，增加额度：0.00 额度", false},
		{"incomplete", "content", "签到成功", false},
		{"fabricated prefix", "content", "未确认" + proof, false},
		{"failed", "content", proof + "失败", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			loc := mustTimezone(t, "Asia/Shanghai")
			callbacks, logs := 0, 0
			site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/status":
					fmt.Fprint(w, envelopeJSON(map[string]any{"github_oauth": true, "github_client_id": "client", "quota_per_unit": 500000}))
				case "/api/oauth/github":
					callbacks++
					http.SetCookie(w, &http.Cookie{Name: "session", Value: "site", Path: "/"})
					fmt.Fprint(w, envelopeJSON(map[string]any{"id": 31, "username": "first", "access_token": nil}))
				case "/api/user/self":
					fmt.Fprint(w, envelopeJSON(map[string]any{"id": 31, "username": "first", "quota": 20, "setting": "", "last_login_time": time.Now().Unix()}))
				case "/api/log/self":
					logs++
					now := time.Now().In(loc)
					midnight := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, loc)
					q := r.URL.Query()
					if r.Method != "GET" || q.Get("type") != "4" || q.Get("start_timestamp") != fmt.Sprint(midnight.Unix()) || r.Header.Get("Cookie") != "session=site" || r.Header.Get("New-Api-User") != "31" {
						t.Error("log lookup not scoped to user and local day")
					}
					entry := map[string]any{"id": 2, "type": 4, "created_at": midnight.Unix(), "user_id": 31, "username": "first", "content": proof, "quota": 0}
					entry[tc.field] = tc.value
					fmt.Fprint(w, envelopeJSON(map[string]any{"items": []any{entry}, "total": 1}))
				default:
					t.Error("unexpected request")
					http.NotFound(w, r)
				}
			}))
			defer site.Close()
			ctx, s := oauthBrowserSession(site.URL)
			s.Account.Timezone = loc.String()
			p := New(site.Client())
			result, err := p.CheckIn(ctx, s)
			if err != nil || result.Succeeded != tc.valid || (tc.valid && result.Outcome != provider.CheckInOutcomeAlreadyCheckedIn) || logs != 1 || callbacks != 1 {
				t.Fatalf("invalid check-in evidence handling, result=%+v callbacks=%d logs=%d err=%v", result, callbacks, logs, err)
			}
			if tc.valid {
				if result.Reward != "$1.50" || !strings.Contains(result.Message, "credited at ") {
					t.Fatalf("same-day type-4 row must preserve prior credited amount and timestamp: %+v", result)
				}
				result, err = p.CheckIn(context.Background(), s)
				if err != nil || !result.Succeeded || result.Outcome != provider.CheckInOutcomeAlreadyCheckedIn || result.Reward != "$1.50" || !strings.Contains(result.Message, "credited at ") || logs != 2 || callbacks != 1 {
					t.Fatalf("same-day system log must preserve prior credited amount without another login: %+v logs=%d err=%v", result, logs, err)
				}
			}
		})
	}
}

func TestExpiredSiteSessionCannotFallBackToBrowserCookie(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("expired session must not fall back to pending browser cookies")
		fmt.Fprint(w, envelopeJSON([]string{"unexpected"}))
	}))
	defer site.Close()
	_, s := oauthBrowserSession(site.URL)
	s.Account.Config.UserID = "31"
	s.Runtime.OAuthSession, _ = json.Marshal(oauthSession{AccountID: s.Account.ID, BaseURL: site.URL, Provider: "github", UserID: "31", Username: "first", Cookie: "session=expired", Expires: time.Now().Add(-time.Hour)})
	if _, err := New(site.Client()).GetModels(context.Background(), s); err == nil {
		t.Fatal("expired session accepted")
	}
}

func TestIncompleteDailyHistoryStopsBeforeAnotherLogin(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Cache-Control"), "no-cache") {
			t.Error("daily evidence must be revalidated upstream")
		}
		switch r.URL.Path {
		case "/api/user/self":
			fmt.Fprint(w, envelopeJSON(map[string]any{"id": 31, "username": "first", "quota": 100}))
		case "/api/log/self":
			fmt.Fprint(w, envelopeJSON(map[string]any{"items": []any{}, "total": 1}))
		default:
			t.Error("unexpected login on incomplete daily log")
			http.NotFound(w, r)
		}
	}))
	defer site.Close()
	_, s := oauthBrowserSession(site.URL)
	s.Account.Config.UserID = "31"
	s.Runtime.OAuthSession, _ = json.Marshal(oauthSession{AccountID: s.Account.ID, BaseURL: site.URL, Provider: "github", UserID: "31", Username: "first", Cookie: "session=authenticated"})
	result, err := New(site.Client()).CheckIn(context.Background(), s)
	if err == nil || !strings.Contains(err.Error(), "incomplete") || result.Succeeded {
		t.Fatal("incomplete history cannot establish today's check-in status")
	}
}

func TestNewDayRenewsCookieOnlyOnceAndChecksTheNewCredit(t *testing.T) {
	for _, tc := range []struct {
		name             string
		baseline, hasRow bool
		afterQuota       int
		want             provider.CheckInOutcome
	}{
		{"new credit", true, true, 150, provider.CheckInOutcomeSucceeded},
		{"unchanged allowance with exact ledger credit", true, true, 50, provider.CheckInOutcomeAlreadyCheckedIn},
		{"no baseline with exact ledger credit", false, true, 50, provider.CheckInOutcomeAlreadyCheckedIn},
		{"no credit and no delta", true, false, 50, provider.CheckInOutcomeUnknown},
		{"unrelated increase without ledger credit", true, false, 150, provider.CheckInOutcomeUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logins atomic.Int32
			var creditedAt atomic.Int64
			site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/status":
					fmt.Fprint(w, envelopeJSON(map[string]any{"github_oauth": true, "github_client_id": "client"}))
				case "/api/oauth/state":
					if r.Header.Get("Cookie") != "" {
						t.Error("previous site session leaked into new authorization")
					}
					http.SetCookie(w, &http.Cookie{Name: "session", Value: "pending", Path: "/"})
					fmt.Fprint(w, envelopeJSON(map[string]string{"flow_token": "renew"}))
				case "/api/oauth/github":
					if logins.Add(1) != 1 || r.Header.Get("Cookie") != "session=pending" {
						t.Error("repeated login or wrong hand-off cookie")
					}
					creditedAt.Store(time.Now().Unix())
					http.SetCookie(w, &http.Cookie{Name: "session", Value: "renewed", Path: "/"})
					fmt.Fprint(w, envelopeJSON(map[string]any{"id": 31, "username": "first"}))
				case "/api/user/self", "/api/log/self":
					renewed := logins.Load() != 0
					expected := "session=old"
					if renewed {
						expected = "session=renewed"
					}
					if r.Header.Get("Cookie") != expected || r.Header.Get("New-Api-User") != "31" {
						t.Error("invalid site identity or session")
					}
					if r.URL.Path == "/api/user/self" {
						quota := 50
						if renewed {
							quota = tc.afterQuota
						}
						fmt.Fprint(w, envelopeJSON(map[string]any{"id": 31, "username": "first", "quota": quota}))
						return
					}
					items := []any{}
					if renewed && tc.hasRow {
						items = append(items, map[string]any{"type": 4, "id": 25, "user_id": 31, "username": "first", "created_at": creditedAt.Load(), "content": "每日签到成功，增加额度：$1.50 额度"})
					}
					fmt.Fprint(w, envelopeJSON(map[string]any{"items": items, "total": len(items)}))
				default:
					t.Error("unexpected site request")
					http.NotFound(w, r)
				}
			}))
			defer site.Close()
			idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Cookie") != "provider=first" || r.URL.Query().Get("state") != "renew" {
					t.Error("invalid hand-off to identity provider")
				}
				http.Redirect(w, r, site.URL+"/oauth/github?code=one&state=renew", http.StatusFound)
			}))
			defer idp.Close()
			p := New(site.Client())
			p.OAuthEndpoints["github"] = OAuthEndpoint{AuthorizeURL: idp.URL + "/authorize"}
			_, s := oauthBrowserSession(site.URL)
			s.Account.Config.UserID = "31"
			s.Credentials["oauth_cookie"] = []byte("provider=first")
			if tc.baseline {
				s.Runtime.OAuthSession, _ = json.Marshal(oauthSession{AccountID: s.Account.ID, BaseURL: site.URL, Provider: "github", UserID: "31", Username: "first", Cookie: "session=old"})
			}
			result, err := p.CheckIn(context.Background(), s)
			if err != nil || result.Outcome != tc.want || result.Succeeded != tc.hasRow || logins.Load() != 1 {
				t.Fatalf("first login: %+v logins=%d err=%v", result, logins.Load(), err)
			}
			if (result.QuotaBefore != nil) != tc.baseline || (tc.baseline && *result.QuotaBefore != 50) || result.QuotaAfter == nil || *result.QuotaAfter != int64(tc.afterQuota) {
				t.Fatalf("unexpected baseline or allowance: %+v", result)
			}
			if !tc.hasRow {
				if result.Reward != "" {
					t.Fatalf("no ledger credit: %+v", result)
				}
				return
			}
			clock := time.Unix(creditedAt.Load(), 0).In(accountLocation(s.Account)).Format("15:04:05")
			for i := 0; i < 2; i++ {
				if i == 1 {
					result, err = p.CheckIn(context.Background(), s)
					if err != nil || result.Outcome != provider.CheckInOutcomeAlreadyCheckedIn || !result.Succeeded || logins.Load() != 1 {
						t.Fatalf("repeated login or prior credit lost: %+v logins=%d err=%v", result, logins.Load(), err)
					}
				}
				if result.Reward != "$1.50" || !strings.Contains(result.Message, "credited at "+clock+", +$1.50") {
					t.Fatalf("ledger evidence lost: %+v", result)
				}
			}
		})
	}
}

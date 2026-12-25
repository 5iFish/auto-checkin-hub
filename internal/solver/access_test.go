package solver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/browser"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

func TestAccountResolverIsolationAndCAS(t *testing.T) {
	ctx := context.Background()
	v, _ := storage.NewVault(bytes.Repeat([]byte{9}, 32))
	s, err := storage.Open(t.TempDir(), v)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	id, _ := s.CreateAccount(ctx, "one", "newapi", "https://site.example")
	s.PutCredential(ctx, id, "cookie", []byte("session=old"), 0)
	resolver := StoreResolver(s)
	request := provider.ChallengeRequest{AccountID: id, Site: provider.SiteNewAPI, Type: provider.ChallengeWAF, URL: "https://site.example"}
	a, err := resolver(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(a.ProfileKey, "1") || len(a.Cookies) != 1 {
		t.Fatal("missing identity or cookie")
	}
	bad := request
	bad.URL = "https://untrusted.example"
	if _, err := resolver(ctx, bad); err == nil {
		t.Fatal("untrusted URL accepted")
	}
	bad = request
	bad.AccountID = 0
	if _, err := resolver(ctx, bad); err == nil {
		t.Fatal("anonymous account accepted")
	}
	result := Result{Cookies: []browser.Cookie{{Name: "session", Value: "new", Domain: "site.example", Path: "/"}, {Name: "restricted", Value: "path-secret", Domain: "site.example", Path: "/private"}, {Name: "oauth", Value: "idp-only", Domain: "untrusted.example", Path: "/"}}}
	if err := StorePersister(s)(ctx, a, result); err != nil {
		t.Fatal(err)
	}
	cookie, _ := s.GetCredential(ctx, id, "cookie")
	if string(cookie.Value) != "session=new" {
		t.Fatalf("path/domain scope leaked: %s", cookie.Value)
	}
	if err := StorePersister(s)(ctx, a, result); !errors.Is(err, storage.ErrVersionConflict) {
		t.Fatalf("stale CAS accepted: %v", err)
	}
	rt, _, err := s.GetAccountRuntimeState(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	jar, _ := json.Marshal(rt.BrowserCookies)
	if !bytes.Contains(jar, []byte("path-secret")) || bytes.Contains(jar, []byte("idp-only")) {
		t.Fatalf("cookie jar not scoped: %s", jar)
	}
}

func TestStoreResolverKeepsSub2APILoginAndTOTPGoals(t *testing.T) {
	ctx := context.Background()
	v, _ := storage.NewVault(bytes.Repeat([]byte{3}, 32))
	s, err := storage.Open(t.TempDir(), v)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	id, err := s.CreateAccountWithOptions(ctx, storage.AccountInput{Name: "login", SiteType: "sub2api", BaseURL: "https://site.example", Enabled: true, AuthMode: "password", CheckInMode: "api"})
	if err != nil {
		t.Fatal(err)
	}
	for k, val := range map[string]string{"username": "user@example.com", "password": "local-secret", "totp_secret": "JBSWY3DPEHPK3PXP"} {
		if _, err := s.PutCredential(ctx, id, k, []byte(val), 0); err != nil {
			t.Fatal(err)
		}
	}
	resolve := StoreResolver(s)
	for _, action := range []string{"login", "totp"} {
		access, err := resolve(ctx, provider.ChallengeRequest{AccountID: id, Site: provider.SiteSub2API, Type: provider.ChallengeUnknown, URL: "https://site.example/login", Metadata: map[string]string{"action": action}})
		if err != nil {
			t.Fatal(err)
		}
		if access.Goal.Kind != action || len(access.Logins) != 1 || access.Logins[0].TOTPSecret == "" {
			t.Fatalf("action %s lost local login configuration: %+v", action, access)
		}
	}
}

func TestStoreResolverBuildsBrowserStorageInjection(t *testing.T) {
	ctx := context.Background()
	v, _ := storage.NewVault(bytes.Repeat([]byte{4}, 32))
	s, err := storage.Open(t.TempDir(), v)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	id, err := s.CreateAccountWithOptions(ctx, storage.AccountInput{
		Name: "claims", SiteType: "sub2api", BaseURL: "https://openminds.one", Enabled: true, AuthMode: "token", CheckInMode: "browser_action",
		Config: storage.AccountConfig{
			UserID:  "42",
			CheckIn: storage.CheckInConfig{PagePath: "/claim/"},
			BrowserSPA: storage.BrowserSPAConfig{
				LocalTokenKey:   "auth_token",
				SessionTokenKey: "gy_tok",
				UserIDKey:       "user_id",
				UserJSONKey:     "auth_user",
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutCredential(ctx, id, "access_token", []byte("jwt-access-token"), 0); err != nil {
		t.Fatal(err)
	}
	access, err := StoreResolver(s)(ctx, provider.ChallengeRequest{
		AccountID: id,
		Site:      provider.SiteSub2API,
		Type:      provider.ChallengeUnknown,
		URL:       "https://openminds.one/claim/",
		Metadata:  map[string]string{"action": "browser_action"},
	})
	if err != nil {
		t.Fatal(err)
	}
	wantLocal := map[string]string{
		"auth_token": "jwt-access-token",
		"user_id":    "42",
		"auth_user":  `{"id":42}`,
	}
	if len(access.LocalStorage) != len(wantLocal) {
		t.Fatalf("localStorage injection = %+v", access.LocalStorage)
	}
	for _, item := range access.LocalStorage {
		if wantLocal[item.Key] != item.Value {
			t.Fatalf("unexpected localStorage item %+v", item)
		}
		delete(wantLocal, item.Key)
	}
	if len(wantLocal) != 0 {
		t.Fatalf("missing localStorage items: %v", wantLocal)
	}
	if len(access.SessionStorage) != 1 || access.SessionStorage[0].Key != "gy_tok" || access.SessionStorage[0].Value != "jwt-access-token" {
		t.Fatalf("sessionStorage injection = %+v", access.SessionStorage)
	}
	if access.Goal.SessionStorageTokenKey != "gy_tok" {
		t.Fatalf("sessionStorage token key = %q", access.Goal.SessionStorageTokenKey)
	}
}

func TestStoreResolverSkipsIncompleteOrInvalidStorageInjection(t *testing.T) {
	ctx := context.Background()
	v, _ := storage.NewVault(bytes.Repeat([]byte{4}, 32))
	s, err := storage.Open(t.TempDir(), v)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	id, err := s.CreateAccountWithOptions(ctx, storage.AccountInput{
		Name: "claims", SiteType: "sub2api", BaseURL: "https://openminds.one", Enabled: true, AuthMode: "token", CheckInMode: "browser_action",
		Config: storage.AccountConfig{
			UserID: "42",
			BrowserSPA: storage.BrowserSPAConfig{
				LocalTokenKey:   "bad\nkey",
				SessionTokenKey: "gy_tok",
				UserIDKey:       "",
				UserJSONKey:     "auth_user",
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutCredential(ctx, id, "access_token", []byte("jwt-access-token"), 0); err != nil {
		t.Fatal(err)
	}
	access, err := StoreResolver(s)(ctx, provider.ChallengeRequest{
		AccountID: id,
		Site:      provider.SiteSub2API,
		Type:      provider.ChallengeUnknown,
		URL:       "https://openminds.one/claim/",
		Metadata:  map[string]string{"action": "browser_action"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range access.LocalStorage {
		if item.Key == "auth_token" {
			t.Fatalf("invalid local token key should not inject the token: %+v", access.LocalStorage)
		}
	}
	if len(access.LocalStorage) != 1 || access.LocalStorage[0].Key != "auth_user" {
		t.Fatalf("expected sessionStorage-only configuration to inject the configured user JSON field: %+v", access.LocalStorage)
	}
	if len(access.SessionStorage) != 1 || access.SessionStorage[0].Key != "gy_tok" {
		t.Fatalf("valid session storage missing: %+v", access.SessionStorage)
	}
}

func TestSessionStorageOnlyInjectionStillIncludesUserFields(t *testing.T) {
	local, session := browserStorageInjection("jwt-access-token", storage.AccountConfig{
		UserID: "42",
		BrowserSPA: storage.BrowserSPAConfig{
			SessionTokenKey: "gy_tok",
			UserIDKey:       "user_id",
			UserJSONKey:     "auth_user",
		},
	}, "")
	if len(session) != 1 || session[0].Key != "gy_tok" {
		t.Fatalf("sessionStorage injection = %+v", session)
	}
	if len(local) != 2 {
		t.Fatalf("expected user fields in localStorage, got %+v", local)
	}
}

func TestStoreResolverRequiresTokenForBrowserStorageInjection(t *testing.T) {
	for _, tc := range []struct {
		name  string
		token string
		cfg   storage.AccountConfig
	}{
		{
			name:  "missing token",
			token: "",
			cfg: storage.AccountConfig{
				UserID: "42",
				BrowserSPA: storage.BrowserSPAConfig{
					LocalTokenKey: "auth_token",
					UserIDKey:     "user_id",
					UserJSONKey:   "auth_user",
				},
			},
		},
		{
			name:  "missing storage key",
			token: "jwt-access-token",
			cfg: storage.AccountConfig{
				UserID: "42",
				BrowserSPA: storage.BrowserSPAConfig{
					UserIDKey:   "user_id",
					UserJSONKey: "auth_user",
				},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			local, session := browserStorageInjection(tc.token, tc.cfg, "")
			if len(local) != 0 || len(session) != 0 {
				t.Fatalf("incomplete config injected storage: local=%+v session=%+v", local, session)
			}
		})
	}
}

// Use the production authentication predicate and expose the configured storage
// value only after the browser has accepted the current document.
type authTransitionSession struct {
	*fakeSession
	delay, checks int
	stay          bool
}

func (s *authTransitionSession) Observe(_ context.Context, goal browser.Goal) (browser.State, error) {
	state := s.state
	if len(s.fills) > 0 {
		s.checks++
		if s.checks > s.delay {
			state.LoginRequired, state.TOTPRequired = false, false
			state.PageObserved = true
			if !s.stay {
				state.URL = "https://site.test/home"
			}
			state.Completed = goal.SuccessSelector == "#signedIn"
		}
	}
	state = browser.MarkAuthenticationComplete(state, goal)
	if state.Completed && goal.SessionTokenKey == "session-token" {
		state.SiteToken = "fresh-session-token"
	}
	return state, nil
}

func TestSub2APILoginGoalPersistsNewSessionCredentials(t *testing.T) {
	for _, tc := range []struct {
		name, kind     string
		delay          int
		selector, stay bool
	}{
		{"login", "login", 0, false, false},
		{"fifth-check login", "login", postLoginWaitChecks - 1, false, false},
		{"later login", "login", postLoginWaitChecks, false, false},
		{"late TOTP", "totp", postLoginWaitChecks, false, false},
		{"TOTP selector on same route", "totp", 1, true, true},
		{"hidden form", "login", 0, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			v, _ := storage.NewVault(bytes.Repeat([]byte{5}, 32))
			s, err := storage.Open(t.TempDir(), v)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			acctCfg := storage.AccountConfig{
				BrowserSPA: storage.BrowserSPAConfig{LocalTokenKey: "session-token"},
			}
			if tc.selector {
				acctCfg.Verification.ChallengeSuccessSelector = "#signedIn"
			}
			id, err := s.CreateAccountWithOptions(ctx, storage.AccountInput{Name: "login", SiteType: "sub2api", BaseURL: "https://site.test", Enabled: true, AuthMode: "password", CheckInMode: "api", Config: acctCfg})
			if err != nil {
				t.Fatal(err)
			}
			for k, val := range map[string]string{"username": "user@example.com", "password": "local-secret", "totp_secret": "JBSWY3DPEHPK3PXP"} {
				if _, err := s.PutCredential(ctx, id, k, []byte(val), 0); err != nil {
					t.Fatal(err)
				}
			}
			session := &authTransitionSession{fakeSession: &fakeSession{state: browser.State{URL: "https://site.test/login", DocumentStatus: 200, Ready: true, LoginRequired: tc.kind == "login", TOTPRequired: tc.kind == "totp"}}, delay: tc.delay, stay: tc.stay}
			factory := &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}
			challengeSolver, err := New(Options{Browser: factory, MaxSteps: 1, Resolve: StoreResolver(s), Persist: StorePersister(s), PassiveChecks: 1, PollInterval: time.Millisecond, Sleep: func(context.Context, time.Duration) error { return nil }})
			if err != nil {
				t.Fatal(err)
			}
			_, err = challengeSolver.SolveDetailed(ctx, provider.ChallengeRequest{AccountID: id, Site: provider.SiteSub2API, Type: provider.ChallengeUnknown, URL: "https://site.test/login", Metadata: map[string]string{"action": tc.kind}})
			if len(session.fills) != 1 || (session.fills[0].OTP != "") != (tc.kind == "totp") {
				t.Fatal("incorrect authentication stage")
			}
			if tc.stay && !tc.selector {
				if err == nil {
					t.Fatal("temporarily hidden form accepted as login")
				}
				for _, key := range []string{"access_token", "cookie"} {
					if _, readErr := s.GetCredential(ctx, id, key); readErr == nil {
						t.Fatalf("persisted %s before login", key)
					}
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if session.checks != tc.delay+1 {
				t.Fatalf("got %d post-login checks, wanted %d", session.checks, tc.delay+1)
			}
			token, err := s.GetCredential(ctx, id, "access_token")
			if err != nil || string(token.Value) != "fresh-session-token" {
				t.Fatalf("fresh login session token was not persisted: value=%q err=%v", token.Value, err)
			}
			cookie, err := s.GetCredential(ctx, id, "cookie")
			if err != nil || !strings.Contains(string(cookie.Value), "session=site-cookie") {
				t.Fatalf("fresh login cookie was not persisted: value=%q err=%v", cookie.Value, err)
			}
		})
	}
}

func TestStoreResolverOAuthLoginsAndPersisterCookieIsolation(t *testing.T) {
	ctx := context.Background()
	v, _ := storage.NewVault(bytes.Repeat([]byte{7}, 32))
	s, err := storage.Open(t.TempDir(), v)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	// 1. GitHub OAuth: 绑定 Login 到 https://github.com 并传递 TOTP
	ghID, err := s.CreateAccountWithOptions(ctx, storage.AccountInput{
		Name: "gh-oauth", SiteType: "newapi", BaseURL: "https://site.example", Enabled: true, AuthMode: "oauth", CheckInMode: "api", CheckInAt: "09:00", Timezone: "Asia/Shanghai",
		Config: storage.AccountConfig{OAuthProvider: "github"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for k, val := range map[string]string{
		"oauth_username":    "octocat",
		"oauth_password":    "gh-pass",
		"oauth_totp_secret": "JBSWY3DPEHPK3PXP",
	} {
		if _, err := s.PutCredential(ctx, ghID, k, []byte(val), 0); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.UpdateAccountRuntimeState(ctx, ghID, func(st *storage.AccountRuntimeState) { st.OAuthState = "gh-state-1" }); err != nil {
		t.Fatal(err)
	}
	resolver := StoreResolver(s)
	ghReq := provider.ChallengeRequest{
		AccountID: ghID,
		Site:      provider.SiteNewAPI,
		Type:      provider.ChallengeOAuth,
		URL:       "https://github.com/login/oauth/authorize?client_id=cid&state=gh-state-1",
		Metadata: map[string]string{
			"action":       "oauth",
			"provider":     "github",
			"state":        "gh-state-1",
			"callback_url": "https://site.example/oauth/github",
		},
	}
	ghAccess, err := resolver(ctx, ghReq)
	if err != nil {
		t.Fatalf("github resolve failed: %v", err)
	}
	if len(ghAccess.Logins) != 1 || ghAccess.Logins[0].Input.Origin != "https://github.com" || ghAccess.Logins[0].Input.Username != "octocat" || ghAccess.Logins[0].Input.Password != "gh-pass" || ghAccess.Logins[0].TOTPSecret != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("unexpected github logins: %+v", ghAccess.Logins)
	}
	if err := StorePersister(s)(ctx, ghAccess, Result{
		Cookies: []browser.Cookie{
			{Name: "site_sess", Value: "s1", Domain: "site.example", Path: "/"},
			{Name: "user_session", Value: "gh-sess", Domain: "github.com", Path: "/"},
			{Name: "evil", Value: "nope", Domain: "evil.example", Path: "/"},
		},
	}); err != nil {
		t.Fatalf("github persist failed: %v", err)
	}
	ghSiteCookie, _ := s.GetCredential(ctx, ghID, "cookie")
	ghOAuthCookie, _ := s.GetCredential(ctx, ghID, "oauth_cookie")
	if string(ghSiteCookie.Value) != "site_sess=s1" {
		t.Fatalf("unexpected site cookie: %q", string(ghSiteCookie.Value))
	}
	if string(ghOAuthCookie.Value) != "user_session=gh-sess" {
		t.Fatalf("unexpected github oauth cookie: %q", string(ghOAuthCookie.Value))
	}

	// 2. LinuxDO OAuth: 同时绑定 Login 到 https://connect.linux.do 和 https://linux.do，且捕获两域 Cookie 到 oauth_cookie
	ldID, err := s.CreateAccountWithOptions(ctx, storage.AccountInput{
		Name: "ld-oauth", SiteType: "newapi", BaseURL: "https://site.example", Enabled: true, AuthMode: "oauth", CheckInMode: "api", CheckInAt: "09:00", Timezone: "Asia/Shanghai",
		Config: storage.AccountConfig{OAuthProvider: "linuxdo"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for k, val := range map[string]string{
		"oauth_username":    "linux-user",
		"oauth_password":    "ld-pass",
		"oauth_totp_secret": "MFRGGZDFMZTWQ2LK",
	} {
		if _, err := s.PutCredential(ctx, ldID, k, []byte(val), 0); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.UpdateAccountRuntimeState(ctx, ldID, func(st *storage.AccountRuntimeState) { st.OAuthState = "ld-state-1" }); err != nil {
		t.Fatal(err)
	}
	ldReq := provider.ChallengeRequest{
		AccountID: ldID,
		Site:      provider.SiteNewAPI,
		Type:      provider.ChallengeOAuth,
		URL:       "https://connect.linux.do/oauth2/authorize?client_id=cid&state=ld-state-1&response_type=code",
		Metadata: map[string]string{
			"action":       "oauth",
			"provider":     "linuxdo",
			"state":        "ld-state-1",
			"callback_url": "https://site.example/oauth/linuxdo",
		},
	}
	ldAccess, err := resolver(ctx, ldReq)
	if err != nil {
		t.Fatalf("linuxdo resolve failed: %v", err)
	}
	if !browser.AllowedURL("https://linux.do/login", ldAccess.AllowedOrigins) || !browser.AllowedURL("https://connect.linux.do/oauth2/authorize", ldAccess.AllowedOrigins) {
		t.Fatalf("linuxdo allowed origins missing expected domains: %v", ldAccess.AllowedOrigins)
	}
	origins := map[string]Login{}
	for _, login := range ldAccess.Logins {
		origins[login.Input.Origin] = login
	}
	for _, wantOrigin := range []string{"https://connect.linux.do", "https://linux.do"} {
		login, ok := origins[wantOrigin]
		if !ok || login.Input.Username != "linux-user" || login.Input.Password != "ld-pass" || login.TOTPSecret != "MFRGGZDFMZTWQ2LK" {
			t.Fatalf("missing or invalid linuxdo login for %s: %+v", wantOrigin, ldAccess.Logins)
		}
	}
	if err := StorePersister(s)(ctx, ldAccess, Result{
		Cookies: []browser.Cookie{
			{Name: "site_sess", Value: "s2", Domain: "site.example", Path: "/"},
			{Name: "connect_sess", Value: "c-token", Domain: "connect.linux.do", Path: "/"},
			{Name: "_t", Value: "ld-token", Domain: "linux.do", Path: "/"},
			{Name: "shared_ld", Value: "shared-val", Domain: ".linux.do", Path: "/"},
		},
	}); err != nil {
		t.Fatalf("linuxdo persist failed: %v", err)
	}
	ldSiteCookie, _ := s.GetCredential(ctx, ldID, "cookie")
	ldRT, _, _ := s.GetAccountRuntimeState(ctx, ldID)
	ldOAuthCookie, _ := s.GetCredential(ctx, ldID, "oauth_cookie")
	if string(ldSiteCookie.Value) != "site_sess=s2" || ldRT.OAuthSiteCookie != "site_sess=s2" {
		t.Fatalf("unexpected linuxdo site cookies: cookie=%q oauth_site_cookie=%q", string(ldSiteCookie.Value), ldRT.OAuthSiteCookie)
	}
	if string(ldOAuthCookie.Value) != "_t=ld-token; connect_sess=c-token; shared_ld=shared-val" {
		t.Fatalf("expected merged deduplicated connect.linux.do and linux.do cookies in oauth_cookie without site cookie: %q", string(ldOAuthCookie.Value))
	}
}

func TestLinuxDOOAuthCookieStrippingDomainIsolationAndReplay(t *testing.T) {
	ctx := context.Background()
	v, _ := storage.NewVault(bytes.Repeat([]byte{5}, 32))
	s, err := storage.Open(t.TempDir(), v)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	id, err := s.CreateAccountWithOptions(ctx, storage.AccountInput{
		Name: "acct4-linuxdo", SiteType: "newapi", BaseURL: "https://site.example", Enabled: true, AuthMode: "oauth", CheckInMode: "login", CheckInAt: "09:00", Timezone: "Asia/Shanghai",
		Config: storage.AccountConfig{OAuthProvider: "linuxdo"},
	})
	if err != nil {
		t.Fatal(err)
	}
	rawOAuthCookie := strings.Join([]string{
		"_t=forum-t-token",
		"_forum_session=forum-sess-token",
		"authentication_data=auth-data-blob",
		"cf_clearance=stale-user-cf-clearance",
		"__cf_ob=stale-ob-payload",
		"__cf_bm=stale-bm-payload",
		"_cfuvid=stale-uvid",
		"cf_chl_rc_ni=2",
		"_ga=GA1.2.123456.789",
		"_ga_XYZ123=GS1.1.123",
	}, "; ")
	if _, err := s.PutCredential(ctx, id, "oauth_cookie", []byte(rawOAuthCookie), 0); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateAccountRuntimeState(ctx, id, func(st *storage.AccountRuntimeState) {
		st.OAuthState = "ld-state-acct4"
		st.BrowserCookies = []provider.ChallengeCookie{
			{Name: "cf_clearance", Value: "valid-dot-cf", Domain: ".linux.do", Path: "/", Secure: true, HTTPOnly: true, Expires: time.Now().Add(24 * time.Hour)},
			{Name: "cf_clearance", Value: "stale-host-cf", Domain: "connect.linux.do", Path: "/", Secure: true, HTTPOnly: false, Expires: time.Now().Add(24 * time.Hour)},
			{Name: "__cf_ob", Value: "stale-saved-ob", Domain: "connect.linux.do", Path: "/", Secure: true, HTTPOnly: false, Expires: time.Now().Add(24 * time.Hour)},
			{Name: "connect_sess", Value: "c-live-session", Domain: "connect.linux.do", Path: "/", Secure: true, HTTPOnly: true, Expires: time.Now().Add(24 * time.Hour)},
		}
	}); err != nil {
		t.Fatal(err)
	}

	req := provider.ChallengeRequest{
		AccountID: id,
		Site:      provider.SiteNewAPI,
		Type:      provider.ChallengeOAuth,
		URL:       "https://connect.linux.do/oauth2/authorize?client_id=cid&state=ld-state-acct4&response_type=code",
		Metadata: map[string]string{
			"action":       "oauth",
			"provider":     "linuxdo",
			"state":        "ld-state-acct4",
			"callback_url": "https://site.example/oauth/linuxdo",
		},
	}
	access, err := StoreResolver(s)(ctx, req)
	if err != nil {
		t.Fatalf("resolve failed: %v", err)
	}

	var sawForumT, sawValidDotCF, sawConnectSess bool
	for _, c := range access.Cookies {
		if c.Domain == "connect.linux.do" && (c.Name == "_t" || c.Name == "_forum_session" || c.Name == "authentication_data" || browser.IsTransientOAuthCookie(c.Name)) {
			t.Fatalf("connect.linux.do must never receive forum or transient cookies: %+v", c)
		}
		if c.Name == "__cf_ob" || c.Name == "__cf_bm" || c.Name == "_cfuvid" || c.Name == "cf_chl_rc_ni" || c.Name == "_ga" || c.Name == "_ga_XYZ123" {
			t.Fatalf("transient cookie was not stripped: %+v", c)
		}
		if c.Name == "cf_clearance" {
			if c.Domain != ".linux.do" || !c.HTTPOnly || c.Value != "valid-dot-cf" {
				t.Fatalf("unexpected cf_clearance cookie injected: %+v", c)
			}
			sawValidDotCF = true
		}
		if c.Name == "_t" && c.Domain == "linux.do" && c.Value == "forum-t-token" {
			sawForumT = true
		}
		if c.Name == "connect_sess" && c.Domain == "connect.linux.do" && c.Value == "c-live-session" {
			sawConnectSess = true
		}
	}
	if !sawForumT || !sawValidDotCF || !sawConnectSess {
		t.Fatalf("missing expected isolated cookies: forumT=%v dotCF=%v connectSess=%v all=%+v", sawForumT, sawValidDotCF, sawConnectSess, access.Cookies)
	}

	// Verify StorePersister strips Cloudflare/tracking cookies from oauth_cookie while keeping
	// genuine .linux.do HttpOnly cf_clearance in browser_cookies.
	if err := StorePersister(s)(ctx, access, Result{
		Cookies: []browser.Cookie{
			{Name: "_t", Value: "new-t", Domain: "linux.do", Path: "/", Secure: true, HTTPOnly: true},
			{Name: "cf_clearance", Value: "fresh-dot-cf", Domain: ".linux.do", Path: "/", Secure: true, HTTPOnly: true, Expires: time.Now().Add(24 * time.Hour)},
			{Name: "cf_clearance", Value: "bad-host-cf", Domain: "connect.linux.do", Path: "/", Secure: true, HTTPOnly: false},
			{Name: "__cf_ob", Value: "drop-me", Domain: ".linux.do", Path: "/"},
			{Name: "cf_chl_rc_ni", Value: "1", Domain: ".linux.do", Path: "/"},
			{Name: "_ga", Value: "GA1.2.999", Domain: ".linux.do", Path: "/"},
		},
	}); err != nil {
		t.Fatalf("persist failed: %v", err)
	}
	oauthCred, err := s.GetCredential(ctx, id, "oauth_cookie")
	if err != nil {
		t.Fatal(err)
	}
	if string(oauthCred.Value) != "_t=new-t" {
		t.Fatalf("persisted oauth_cookie leaked transient cookies: %q", string(oauthCred.Value))
	}
	rtAfter, _, err := s.GetAccountRuntimeState(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	persistedJar := rtAfter.BrowserCookies
	var foundFreshDotCF bool
	for _, c := range persistedJar {
		if c.Name == "bad-host-cf" || c.Value == "bad-host-cf" || c.Name == "__cf_ob" || c.Name == "cf_chl_rc_ni" || c.Name == "_ga" {
			t.Fatalf("polluting cookie persisted into browser_cookies: %+v", c)
		}
		if c.Name == "cf_clearance" && c.Domain == ".linux.do" && c.HTTPOnly && c.Value == "fresh-dot-cf" {
			foundFreshDotCF = true
		}
	}
	if !foundFreshDotCF {
		t.Fatalf("valid .linux.do HttpOnly cf_clearance missing from browser_cookies: %+v", persistedJar)
	}
}

func TestStoreResolverPassesAccountTimezoneIntoBrowserActionGoal(t *testing.T) {
	ctx := context.Background()
	vault, _ := storage.NewVault(bytes.Repeat([]byte{3}, 32))
	store, err := storage.Open(t.TempDir(), vault)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	id, err := store.CreateAccountWithOptions(ctx, storage.AccountInput{
		Name: "browser-action", SiteType: "newapi", BaseURL: "https://site.example", Enabled: true, AuthMode: "oauth", CheckInMode: "browser_action", CheckInAt: "09:00", Timezone: "Asia/Shanghai",
		Config: storage.AccountConfig{OAuthProvider: "github"},
	})
	if err != nil {
		t.Fatal(err)
	}
	access, err := StoreResolver(store)(ctx, provider.ChallengeRequest{AccountID: id, Site: provider.SiteNewAPI, Type: provider.ChallengeWAF, URL: "https://site.example", Metadata: map[string]string{"action": "browser_action"}})
	if err != nil {
		t.Fatal(err)
	}
	if access.Goal.Timezone != "Asia/Shanghai" {
		t.Fatalf("account-day context missing from browser goal: %+v", access.Goal)
	}
}

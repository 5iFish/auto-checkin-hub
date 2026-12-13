package solver

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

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
	jar, _ := s.GetCredential(ctx, id, "browser_cookies")
	if !bytes.Contains(jar.Value, []byte("path-secret")) || bytes.Contains(jar.Value, []byte("idp-only")) {
		t.Fatal("cookie jar not scoped")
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
	})
	if err != nil {
		t.Fatal(err)
	}
	for k, val := range map[string]string{
		"oauth_provider":    "github",
		"oauth_username":    "octocat",
		"oauth_password":    "gh-pass",
		"oauth_totp_secret": "JBSWY3DPEHPK3PXP",
		"oauth_state":       "gh-state-1",
	} {
		if _, err := s.PutCredential(ctx, ghID, k, []byte(val), 0); err != nil {
			t.Fatal(err)
		}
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
	})
	if err != nil {
		t.Fatal(err)
	}
	for k, val := range map[string]string{
		"oauth_provider":    "linuxdo",
		"oauth_username":    "linux-user",
		"oauth_password":    "ld-pass",
		"oauth_totp_secret": "MFRGGZDFMZTWQ2LK",
		"oauth_state":       "ld-state-1",
	} {
		if _, err := s.PutCredential(ctx, ldID, k, []byte(val), 0); err != nil {
			t.Fatal(err)
		}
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
	ldOAuthSiteCookie, _ := s.GetCredential(ctx, ldID, "oauth_site_cookie")
	ldOAuthCookie, _ := s.GetCredential(ctx, ldID, "oauth_cookie")
	if string(ldSiteCookie.Value) != "site_sess=s2" || string(ldOAuthSiteCookie.Value) != "site_sess=s2" {
		t.Fatalf("unexpected linuxdo site cookies: cookie=%q oauth_site_cookie=%q", string(ldSiteCookie.Value), string(ldOAuthSiteCookie.Value))
	}
	if string(ldOAuthCookie.Value) != "_t=ld-token; connect_sess=c-token; shared_ld=shared-val" {
		t.Fatalf("expected merged deduplicated connect.linux.do and linux.do cookies in oauth_cookie without site cookie: %q", string(ldOAuthCookie.Value))
	}
}

package newapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

func TestOAuthChallengeReturnsRotatedProviderCookie(t *testing.T) {
	providerServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Cookie"), "session=old") {
			t.Errorf("old session cookie missing: %q", r.Header.Get("Cookie"))
		}
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "rotated", Path: "/"})
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, "cf-chl challenge-platform")
	}))
	defer providerServer.Close()
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/status":
			fmt.Fprint(w, envelopeJSON(map[string]any{"github_oauth": true, "github_client_id": "client"}))
		case "/api/oauth/state":
			fmt.Fprint(w, envelopeJSON(map[string]any{"flow_token": "state"}))
		default:
			http.NotFound(w, r)
		}
	}))
	defer site.Close()
	p := New(site.Client())
	p.OAuthEndpoints["github"] = OAuthEndpoint{AuthorizeURL: providerServer.URL + "/authorize", CookieDomain: "127.0.0.1"}
	session := testSession(site.URL, provider.Credentials{"oauth_cookie": []byte("session=old")})
	session.Account.AuthMode = "oauth"
	session.Account.Config.OAuthProvider = "github"
	_, err := p.oauthLogin(context.Background(), session)
	var challenge *ChallengeError
	if !errors.Is(err, provider.ErrChallengeRequired) || !errors.As(err, &challenge) {
		t.Fatalf("expected structured challenge: %v", err)
	}
	if string(challenge.Rotated["oauth_cookie"]) != "session=rotated" {
		t.Fatalf("rotated third-party cookie missing: %#v", challenge.Rotated)
	}
}

func TestOAuthWithoutCookieTriggersChallengeWhenCredentialsPresent(t *testing.T) {
	stateCalls := 0
	callbackCalls := 0
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/status":
			fmt.Fprint(w, envelopeJSON(map[string]any{"linuxdo_oauth": true, "linuxdo_client_id": "ld-client"}))
		case "/api/oauth/state":
			stateCalls++
			fmt.Fprint(w, envelopeJSON(map[string]any{"flow_token": "ld-state-123"}))
		case "/api/oauth/linuxdo":
			callbackCalls++
			if r.URL.Query().Get("code") != "browser-code" || r.URL.Query().Get("state") != "ld-state-123" {
				t.Errorf("unexpected callback query: %s", r.URL.RawQuery)
			}
			fmt.Fprint(w, envelopeJSON(map[string]any{
				"access_token": "site-access-token",
				"user":         map[string]any{"id": 7, "username": "ld-user"},
			}))
		default:
			http.NotFound(w, r)
		}
	}))
	defer site.Close()

	p := New(site.Client())
	// 1. 既无 oauth_cookie 也无账密时报错
	emptySession := testSession(site.URL, provider.Credentials{})
	emptySession.Account.AuthMode = "oauth"
	emptySession.Account.Config.OAuthProvider = "linuxdo"
	if _, err := p.oauthLogin(context.Background(), emptySession); err == nil || errors.Is(err, provider.ErrChallengeRequired) {
		t.Fatalf("expected non-challenge error when both cookie and credentials missing, got: %v", err)
	}

	// 2. 无 oauth_cookie 但有账密时先获取 state 并返回 ChallengeOAuth
	session := testSession(site.URL, provider.Credentials{
		"oauth_username": []byte("alice"),
		"oauth_password": []byte("secret"),
	})
	session.Account.AuthMode = "oauth"
	session.Account.Config.OAuthProvider = "linuxdo"
	_, err := p.oauthLogin(context.Background(), session)
	var challenge *ChallengeError
	if !errors.Is(err, provider.ErrChallengeRequired) || !errors.As(err, &challenge) {
		t.Fatalf("expected ChallengeOAuth when cookie missing but credentials present, got: %v", err)
	}
	if stateCalls != 1 {
		t.Fatalf("expected 1 oauth/state call, got %d", stateCalls)
	}
	if challenge.Challenge.Type != provider.ChallengeOAuth {
		t.Fatalf("expected ChallengeOAuth, got %s", challenge.Challenge.Type)
	}
	if challenge.Challenge.Metadata["provider"] != "linuxdo" || challenge.Challenge.Metadata["state"] != "ld-state-123" || challenge.Challenge.Metadata["callback_url"] != site.URL+"/oauth/linuxdo" {
		t.Fatalf("unexpected challenge metadata: %#v", challenge.Challenge.Metadata)
	}
	if !strings.HasPrefix(challenge.Challenge.URL, "https://connect.linux.do/oauth2/authorize?") || !strings.Contains(challenge.Challenge.URL, "client_id=ld-client") || !strings.Contains(challenge.Challenge.URL, "state=ld-state-123") || !strings.Contains(challenge.Challenge.URL, "response_type=code") {
		t.Fatalf("unexpected authorize URL: %s", challenge.Challenge.URL)
	}

	// 3. 浏览器完成求解拿到 code 后，重试完成站点登录
	solvedCtx := provider.ContextWithChallenge(context.Background(), provider.ChallengeSolution{Code: "browser-code"})
	outcome, err := p.oauthLogin(solvedCtx, session)
	if err != nil {
		t.Fatalf("oauthLogin after browser solution failed: %v", err)
	}
	if callbackCalls != 1 || string(outcome.secrets["access_token"]) != "site-access-token" {
		t.Fatalf("unexpected callback result: calls=%d outcome=%#v", callbackCalls, outcome)
	}
}

func TestLinuxDOExpiredCookieRedirectToLinuxDoTriggersChallenge(t *testing.T) {
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://linux.do/login", http.StatusFound)
	}))
	defer idp.Close()
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/status":
			fmt.Fprint(w, envelopeJSON(map[string]any{"linuxdo_oauth": true, "linuxdo_client_id": "ld-client"}))
		case "/api/oauth/state":
			fmt.Fprint(w, envelopeJSON(map[string]any{"flow_token": "ld-state-exp"}))
		default:
			http.NotFound(w, r)
		}
	}))
	defer site.Close()

	p := New(site.Client())
	p.OAuthEndpoints["linuxdo"] = OAuthEndpoint{AuthorizeURL: idp.URL + "/oauth2/authorize", CookieDomain: "127.0.0.1"}
	session := testSession(site.URL, provider.Credentials{
		"oauth_cookie":   []byte("session=expired"),
		"oauth_username": []byte("alice"),
		"oauth_password": []byte("secret"),
	})
	session.Account.AuthMode = "oauth"
	session.Account.Config.OAuthProvider = "linuxdo"
	_, err := p.oauthLogin(context.Background(), session)
	var challenge *ChallengeError
	if !errors.Is(err, provider.ErrChallengeRequired) || !errors.As(err, &challenge) {
		t.Fatalf("expected ChallengeOAuth on linux.do login redirect, got: %v", err)
	}
	if challenge.Challenge.Type != provider.ChallengeOAuth || challenge.Challenge.Metadata["state"] != "ld-state-exp" {
		t.Fatalf("unexpected challenge: %+v", challenge.Challenge)
	}
}

func TestLinuxDOHTTPOAuthStripsCloudflareAndForumCookies(t *testing.T) {
	var seenCookieHeader string
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenCookieHeader = r.Header.Get("Cookie")
		http.SetCookie(w, &http.Cookie{Name: "__cf_bm", Value: "bot-token", Path: "/"})
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, "cf-chl challenge-platform")
	}))
	defer idp.Close()
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/status":
			fmt.Fprint(w, envelopeJSON(map[string]any{"linuxdo_oauth": true, "linuxdo_client_id": "ld-client"}))
		case "/api/oauth/state":
			fmt.Fprint(w, envelopeJSON(map[string]any{"flow_token": "ld-state-clean"}))
		default:
			http.NotFound(w, r)
		}
	}))
	defer site.Close()

	p := New(site.Client())
	p.OAuthEndpoints["linuxdo"] = OAuthEndpoint{AuthorizeURL: idp.URL + "/oauth2/authorize", CookieDomain: "127.0.0.1"}

	// Case 1: Only forum + Cloudflare/tracking cookies -> HTTP request sends NO Cookie header,
	// and challenge.Rotated must NOT overwrite/wipe the stored _t/_forum_session cookies.
	rawForumOnly := "_t=forum-t; _forum_session=forum-sess; authentication_data=auth; cf_clearance=stale-cf; __cf_ob=stale-ob; _cfuvid=stale-uvid; cf_chl_rc_ni=2; _ga=GA1.2.1; _ga_XYZ=GS1"
	session1 := testSession(site.URL, provider.Credentials{
		"oauth_cookie": []byte(rawForumOnly),
	})
	session1.Account.AuthMode = "oauth"
	session1.Account.Config.OAuthProvider = "linuxdo"
	_, err := p.oauthLogin(context.Background(), session1)
	var challenge *ChallengeError
	if !errors.Is(err, provider.ErrChallengeRequired) || !errors.As(err, &challenge) {
		t.Fatalf("expected ChallengeOAuth, got: %v", err)
	}
	if seenCookieHeader != "" {
		t.Fatalf("expected empty Cookie header to connect.linux.do when only forum/CF cookies present, got %q", seenCookieHeader)
	}
	if challenge.Rotated != nil {
		t.Fatalf("expected nil Rotated when only __cf_bm was returned so forum cookies stay intact, got %#v", challenge.Rotated)
	}

	// Case 2: connect_sess present alongside forum + CF cookies -> only connect_sess is sent,
	// and if server rotates connect_sess, Rotated preserves _t/_forum_session while stripping CF cookies.
	idp2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenCookieHeader = r.Header.Get("Cookie")
		http.SetCookie(w, &http.Cookie{Name: "connect_sess", Value: "c-rotated", Path: "/"})
		http.SetCookie(w, &http.Cookie{Name: "__cf_bm", Value: "drop-bm", Path: "/"})
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, "cf-chl challenge-platform")
	}))
	defer idp2.Close()
	p.OAuthEndpoints["linuxdo"] = OAuthEndpoint{AuthorizeURL: idp2.URL + "/oauth2/authorize", CookieDomain: "127.0.0.1"}
	session2 := testSession(site.URL, provider.Credentials{
		"oauth_cookie": []byte(rawForumOnly + "; connect_sess=c-old"),
	})
	session2.Account.AuthMode = "oauth"
	session2.Account.Config.OAuthProvider = "linuxdo"
	_, err = p.oauthLogin(context.Background(), session2)
	if !errors.Is(err, provider.ErrChallengeRequired) || !errors.As(err, &challenge) {
		t.Fatalf("expected ChallengeOAuth, got: %v", err)
	}
	if seenCookieHeader != "connect_sess=c-old" {
		t.Fatalf("expected only connect_sess sent to connect.linux.do, got %q", seenCookieHeader)
	}
	rotated := string(challenge.Rotated["oauth_cookie"])
	if !strings.Contains(rotated, "_t=forum-t") || !strings.Contains(rotated, "_forum_session=forum-sess") || !strings.Contains(rotated, "connect_sess=c-rotated") {
		t.Fatalf("rotated oauth_cookie lost forum or connect session: %q", rotated)
	}
	for _, forbidden := range []string{"cf_clearance", "__cf_ob", "__cf_bm", "_cfuvid", "cf_chl_rc_ni", "_ga"} {
		if strings.Contains(rotated, forbidden) {
			t.Fatalf("rotated oauth_cookie leaked %s: %q", forbidden, rotated)
		}
	}
}

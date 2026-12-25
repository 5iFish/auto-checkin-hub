package sub2api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/provider/proxytest"
)

func TestSub2APIOperationsUseBoundProxy(t *testing.T) {
	proxy := proxytest.NewHTTPProxy(t, "user", "pass")
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Proxy-Used") != "1" {
			t.Errorf("%s %s bypassed the bound proxy", r.Method, r.URL.Path)
		}
		switch r.URL.Path {
		case "/api/v1/settings/public":
			fmt.Fprint(w, `{"code":0,"message":"success","data":{"version":"test","checkin_enabled":true}}`)
		case "/api/v1/auth/me":
			fmt.Fprint(w, `{"code":0,"data":{"id":1,"username":"proxy-user","balance":1.5}}`)
		case "/api/v1/user/checkin":
			if r.Method == http.MethodGet {
				fmt.Fprint(w, `{"code":0,"data":{"checked_in_today":false}}`)
				return
			}
			fmt.Fprint(w, `{"code":0,"data":{"success":true,"reward":0.5}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer site.Close()
	transport, err := provider.NewProxyTransport(provider.ProxyConfig{URL: proxy.URL, Username: "user", Password: "pass"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := provider.ContextWithProxyTransport(context.Background(), transport)
	p := New(nil)
	capabilities, err := p.Probe(ctx, site.URL)
	if err != nil || !capabilities.CheckIn {
		t.Fatalf("probe through proxy failed: %+v %v", capabilities, err)
	}
	session := testSession(site.URL, provider.Credentials{"access_token": []byte("token")})
	profile, err := p.GetProfile(ctx, session)
	if err != nil || profile.Username != "proxy-user" {
		t.Fatalf("profile through proxy failed: %+v %v", profile, err)
	}
	result, err := p.CheckIn(ctx, session)
	if err != nil || !result.Succeeded {
		t.Fatalf("check-in through proxy failed: %+v %v", result, err)
	}
	if proxy.Requests() == 0 {
		t.Fatal("bound HTTP proxy was never used")
	}
}

func TestSub2APIOAuthReplayUsesBoundProxy(t *testing.T) {
	proxy := proxytest.NewHTTPProxy(t, "user", "pass")
	var siteURL string
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Proxy-Used") != "1" {
			t.Error("OAuth provider bypassed the bound proxy")
		}
		if !strings.Contains(r.Header.Get("Cookie"), "session=idp") {
			t.Errorf("third-party cookie missing: %q", r.Header.Get("Cookie"))
		}
		http.Redirect(w, r, siteURL+"/api/v1/auth/oauth/github/callback?code=code&state=state", http.StatusFound)
	}))
	defer idp.Close()
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Proxy-Used") != "1" {
			t.Errorf("%s %s bypassed the bound proxy", r.Method, r.URL.Path)
		}
		switch r.URL.Path {
		case "/api/v1/auth/oauth/github/start":
			fmt.Fprintf(w, `{"code":0,"data":{"authorize_url":%q,"state":"state"}}`, idp.URL+"/authorize?state=state")
		case "/api/v1/auth/oauth/github/callback":
			fmt.Fprint(w, `{"code":0,"data":{"access_token":"new-token","expires_in":3600}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer site.Close()
	siteURL = site.URL
	p := New(nil)
	p.OAuthEndpoints["github"] = OAuthEndpoint{AuthorizeURL: idp.URL + "/authorize"}
	transport, err := provider.NewProxyTransport(provider.ProxyConfig{URL: proxy.URL, Username: "user", Password: "pass"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := provider.ContextWithProxyTransport(context.Background(), transport)
	session := testSession(site.URL, provider.Credentials{"oauth_cookie": []byte("session=idp")})
	session.Account.AuthMode = "oauth"
	session.Account.Config.OAuthProvider = "github"
	credentials, _, err := p.oauthLogin(ctx, session)
	if err != nil {
		t.Fatal(err)
	}
	if string(credentials["access_token"]) != "new-token" {
		t.Fatalf("unexpected OAuth credentials: %#v", credentials)
	}
	if proxy.Requests() == 0 {
		t.Fatal("bound HTTP proxy was never used for OAuth replay")
	}
}

func TestSub2APIOAuthStateAndCallbackUseBoundProxy(t *testing.T) {
	proxy := proxytest.NewHTTPProxy(t, "user", "pass")
	var totalSiteRequests atomic.Int64
	var startPostCalls, startGetCalls, callbackGetCalls, callbackPostCalls atomic.Int64

	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected direct IdP request in challenge mode: %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer idp.Close()

	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		totalSiteRequests.Add(1)
		if r.Header.Get("X-Proxy-Used") != "1" {
			t.Errorf("%s %s bypassed the bound proxy", r.Method, r.URL.Path)
		}
		switch r.URL.Path {
		case "/api/v1/auth/oauth/linuxdo/start":
			if r.Method == http.MethodPost {
				startPostCalls.Add(1)
				w.WriteHeader(http.StatusNotFound)
				fmt.Fprint(w, `{"code":404,"message":"not found"}`)
				return
			}
			startGetCalls.Add(1)
			http.SetCookie(w, &http.Cookie{Name: "oauth_site_sid", Value: "sub2-sid-1", Path: "/"})
			fmt.Fprintf(w, `{"code":0,"data":{"authorize_url":%q,"state":"sub2-state-proxy"}}`, idp.URL+"/authorize?state=sub2-state-proxy")
		case "/api/v1/auth/oauth/linuxdo/callback":
			if !strings.Contains(r.Header.Get("Cookie"), "oauth_site_sid=sub2-sid-1") {
				t.Errorf("site OAuth cookie missing on callback: %q", r.Header.Get("Cookie"))
			}
			if r.Method == http.MethodGet {
				callbackGetCalls.Add(1)
				w.WriteHeader(http.StatusMethodNotAllowed)
				fmt.Fprint(w, `{"code":405,"message":"method not allowed"}`)
				return
			}
			callbackPostCalls.Add(1)
			fmt.Fprint(w, `{"code":0,"data":{"access_token":"sub2-proxy-oauth-token","expires_in":3600}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer site.Close()

	transport, err := provider.NewProxyTransport(provider.ProxyConfig{URL: proxy.URL, Username: "user", Password: "pass"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := provider.ContextWithProxyTransport(context.Background(), transport)
	p := New(nil)
	p.OAuthEndpoints["linuxdo"] = OAuthEndpoint{AuthorizeURL: idp.URL + "/authorize"}
	session := testSession(site.URL, provider.Credentials{})
	session.Account.AuthMode = "oauth"
	session.Account.Config.OAuthProvider = "linuxdo"

	// Phase 1: start OAuth flow (POST -> GET fallback) without third-party cookie -> returns ChallengeOAuth.
	_, _, err = p.oauthLogin(ctx, session)
	var challenge *ChallengeError
	if !errors.Is(err, provider.ErrChallengeRequired) || !errors.As(err, &challenge) {
		t.Fatalf("expected ChallengeOAuth, got: %v", err)
	}
	if challenge.Challenge.Type != provider.ChallengeOAuth {
		t.Fatalf("expected ChallengeOAuth, got %s", challenge.Challenge.Type)
	}
	if startPostCalls.Load() != 1 || startGetCalls.Load() != 1 {
		t.Fatalf("expected POST+GET oauth start calls through proxy, got post=%d get=%d", startPostCalls.Load(), startGetCalls.Load())
	}

	// Phase 2: exchange browser-solved code via callback (GET -> POST fallback) through the bound proxy.
	solvedCtx := provider.ContextWithChallenge(ctx, provider.ChallengeSolution{Code: "browser-code"})
	credentials, _, err := p.oauthLogin(solvedCtx, session)
	if err != nil {
		t.Fatalf("OAuth callback exchange through proxy failed: %v", err)
	}
	if string(credentials["access_token"]) != "sub2-proxy-oauth-token" {
		t.Fatalf("unexpected OAuth credentials: %#v", credentials)
	}
	if callbackGetCalls.Load() != 1 || callbackPostCalls.Load() != 1 {
		t.Fatalf("expected GET+POST oauth callback calls through proxy, got get=%d post=%d", callbackGetCalls.Load(), callbackPostCalls.Load())
	}
	if got, want := proxy.Requests(), totalSiteRequests.Load(); got != want || want == 0 {
		t.Fatalf("proxy request count mismatch: proxy=%d site=%d", got, want)
	}
}

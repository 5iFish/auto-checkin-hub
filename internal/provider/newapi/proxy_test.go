package newapi

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/provider/proxytest"
)

func mustProxyTransport(t *testing.T, config provider.ProxyConfig) *http.Transport {
	t.Helper()
	transport, err := provider.NewProxyTransport(config)
	if err != nil {
		t.Fatal(err)
	}
	transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	return transport
}

func TestProxyTransportHTTPAndSOCKS5Authentication(t *testing.T) {
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer target.Close()

	t.Run("http without auth", func(t *testing.T) {
		proxy := proxytest.NewHTTPProxy(t, "", "")
		transport := mustProxyTransport(t, provider.ProxyConfig{URL: proxy.URL})
		ctx := provider.ContextWithProxyTransport(context.Background(), transport)
		client := provider.ApplyProxyTransport(ctx, &http.Client{Timeout: 10 * time.Second})
		response, err := client.Get(target.URL)
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
		if proxy.Connects() == 0 {
			t.Fatal("HTTP proxy was not used")
		}
	})

	t.Run("http with auth", func(t *testing.T) {
		proxy := proxytest.NewHTTPProxy(t, "user", "pass")
		transport := mustProxyTransport(t, provider.ProxyConfig{URL: proxy.URL, Username: "user", Password: "pass"})
		ctx := provider.ContextWithProxyTransport(context.Background(), transport)
		client := provider.ApplyProxyTransport(ctx, &http.Client{Timeout: 10 * time.Second})
		response, err := client.Get(target.URL)
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
		if proxy.Connects() == 0 {
			t.Fatal("authenticated HTTP proxy was not used")
		}
	})

	t.Run("socks5 without auth", func(t *testing.T) {
		listener := proxytest.SOCKS5Proxy(t, "", "")
		transport := mustProxyTransport(t, provider.ProxyConfig{URL: "socks5://" + listener.Addr().String()})
		ctx := provider.ContextWithProxyTransport(context.Background(), transport)
		client := provider.ApplyProxyTransport(ctx, &http.Client{Timeout: 10 * time.Second})
		response, err := client.Get(target.URL)
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
	})

	t.Run("socks5 with auth", func(t *testing.T) {
		listener := proxytest.SOCKS5Proxy(t, "user", "pass")
		transport := mustProxyTransport(t, provider.ProxyConfig{URL: "socks5://" + listener.Addr().String(), Username: "user", Password: "pass"})
		ctx := provider.ContextWithProxyTransport(context.Background(), transport)
		client := provider.ApplyProxyTransport(ctx, &http.Client{Timeout: 10 * time.Second})
		response, err := client.Get(target.URL)
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
	})

	t.Run("socks5h with auth", func(t *testing.T) {
		listener := proxytest.SOCKS5Proxy(t, "user", "pass")
		transport := mustProxyTransport(t, provider.ProxyConfig{URL: "socks5h://" + listener.Addr().String(), Username: "user", Password: "pass"})
		ctx := provider.ContextWithProxyTransport(context.Background(), transport)
		client := provider.ApplyProxyTransport(ctx, &http.Client{Timeout: 10 * time.Second})
		response, err := client.Get(target.URL)
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
	})

	t.Run("socks5 wrong password", func(t *testing.T) {
		listener := proxytest.SOCKS5Proxy(t, "user", "pass")
		transport := mustProxyTransport(t, provider.ProxyConfig{URL: "socks5://" + listener.Addr().String(), Username: "user", Password: "wrong"})
		ctx := provider.ContextWithProxyTransport(context.Background(), transport)
		client := provider.ApplyProxyTransport(ctx, &http.Client{Timeout: 10 * time.Second})
		if response, err := client.Get(target.URL); err == nil {
			_ = response.Body.Close()
			t.Fatal("wrong SOCKS5 password must fail")
		}
	})
}

func TestNewAPIOperationsUseBoundProxy(t *testing.T) {
	proxy := proxytest.NewHTTPProxy(t, "user", "pass")
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Proxy-Used") != "1" {
			t.Errorf("%s %s bypassed the bound proxy", r.Method, r.URL.Path)
		}
		switch r.URL.Path {
		case "/api/status":
			fmt.Fprint(w, envelopeJSON(map[string]any{"checkin_enabled": true}))
		case "/api/user/self":
			fmt.Fprint(w, envelopeJSON(map[string]any{"id": 1, "username": "proxy-user", "quota": 1000000, "used_quota": 250000}))
		case "/api/user/checkin":
			if r.Method == http.MethodGet {
				fmt.Fprint(w, envelopeJSON(map[string]any{"enabled": true, "stats": map[string]any{"checked_in_today": false}}))
				return
			}
			fmt.Fprint(w, envelopeJSON(map[string]any{"checkin_date": time.Now().Format("2006-01-02"), "quota_awarded": 500000}))
		default:
			http.NotFound(w, r)
		}
	}))
	defer site.Close()
	transport := mustProxyTransport(t, provider.ProxyConfig{URL: proxy.URL, Username: "user", Password: "pass"})
	ctx := provider.ContextWithProxyTransport(context.Background(), transport)
	p := New(nil)
	capabilities, err := p.Probe(ctx, site.URL)
	if err != nil || !capabilities.CheckIn {
		t.Fatalf("probe through proxy failed: %+v %v", capabilities, err)
	}
	session := testSession(site.URL, provider.Credentials{"access_token": []byte("token")})
	session.Account.Config.UserID = "1"
	session.Account.CheckInMode = "api"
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

func TestNewAPIOAuthReplayUsesBoundProxy(t *testing.T) {
	proxy := proxytest.NewHTTPProxy(t, "user", "pass")
	var siteURL string
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Proxy-Used") != "1" {
			t.Error("OAuth provider bypassed the bound proxy")
		}
		if !strings.Contains(r.Header.Get("Cookie"), "session=idp") {
			t.Errorf("third-party cookie missing: %q", r.Header.Get("Cookie"))
		}
		http.Redirect(w, r, siteURL+"/oauth/github?code=code&state=state", http.StatusFound)
	}))
	defer idp.Close()
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Proxy-Used") != "1" {
			t.Errorf("%s %s bypassed the bound proxy", r.Method, r.URL.Path)
		}
		switch r.URL.Path {
		case "/api/status":
			fmt.Fprint(w, envelopeJSON(map[string]any{"github_oauth": true, "github_client_id": "client"}))
		case "/api/oauth/state":
			fmt.Fprint(w, envelopeJSON(map[string]any{"flow_token": "state"}))
		case "/api/oauth/github":
			fmt.Fprint(w, envelopeJSON(map[string]any{
				"access_token": "new-token", "access_expires_at": time.Now().Add(time.Hour).Unix(),
				"session": map[string]any{"sid": "sid", "expires_at": time.Now().Add(time.Hour).Unix()},
				"user":    map[string]any{"id": 1, "username": "proxy-user"},
			}))
		default:
			http.NotFound(w, r)
		}
	}))
	defer site.Close()
	siteURL = site.URL
	p := New(nil)
	p.OAuthEndpoints["github"] = OAuthEndpoint{AuthorizeURL: idp.URL + "/authorize", CookieDomain: "127.0.0.1"}
	transport := mustProxyTransport(t, provider.ProxyConfig{URL: proxy.URL, Username: "user", Password: "pass"})
	ctx := provider.ContextWithProxyTransport(context.Background(), transport)
	session := testSession(site.URL, provider.Credentials{"oauth_cookie": []byte("session=idp")})
	session.Account.AuthMode = "oauth"
	session.Account.Config.OAuthProvider = "github"
	outcome, err := p.oauthLogin(ctx, session)
	if err != nil {
		t.Fatal(err)
	}
	if string(outcome.secrets["access_token"]) != "new-token" {
		t.Fatalf("unexpected OAuth credentials: %#v", outcome)
	}
	if proxy.Requests() == 0 {
		t.Fatal("bound HTTP proxy was never used for OAuth replay")
	}
}

func TestNewAPIOAuthStateAndCallbackUseBoundProxy(t *testing.T) {
	proxy := proxytest.NewHTTPProxy(t, "user", "pass")
	var totalSiteRequests atomic.Int64
	var statePostCalls, stateGetCalls, callbackCalls atomic.Int64

	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		totalSiteRequests.Add(1)
		if r.Header.Get("X-Proxy-Used") != "1" {
			t.Errorf("%s %s bypassed the bound proxy", r.Method, r.URL.Path)
		}
		switch r.URL.Path {
		case "/api/status":
			fmt.Fprint(w, envelopeJSON(map[string]any{
				"linuxdo_oauth":     true,
				"linuxdo_client_id": "ld-client",
			}))
		case "/api/oauth/state":
			if r.Method == http.MethodPost {
				statePostCalls.Add(1)
				w.WriteHeader(http.StatusNotFound)
				fmt.Fprint(w, `{"success":false,"message":"not found"}`)
				return
			}
			stateGetCalls.Add(1)
			http.SetCookie(w, &http.Cookie{Name: "oauth_site_sid", Value: "site-sid-1", Path: "/"})
			fmt.Fprint(w, envelopeJSON("ld-state-proxy"))
		case "/api/oauth/linuxdo":
			callbackCalls.Add(1)
			if r.URL.Query().Get("code") != "browser-code" || r.URL.Query().Get("state") != "ld-state-proxy" {
				t.Errorf("unexpected callback query: %s", r.URL.RawQuery)
			}
			if !strings.Contains(r.Header.Get("Cookie"), "oauth_site_sid=site-sid-1") {
				t.Errorf("site OAuth cookie missing on callback: %q", r.Header.Get("Cookie"))
			}
			fmt.Fprint(w, envelopeJSON(map[string]any{
				"access_token":      "proxy-oauth-token",
				"access_expires_at": time.Now().Add(time.Hour).Unix(),
				"session":           map[string]any{"sid": "sid-proxy", "expires_at": time.Now().Add(time.Hour).Unix()},
				"user":              map[string]any{"id": 9, "username": "proxy-oauth-user"},
			}))
		default:
			http.NotFound(w, r)
		}
	}))
	defer site.Close()

	transport := mustProxyTransport(t, provider.ProxyConfig{URL: proxy.URL, Username: "user", Password: "pass"})
	ctx := provider.ContextWithProxyTransport(context.Background(), transport)
	p := New(nil)
	session := testSession(site.URL, provider.Credentials{
		"oauth_username": []byte("alice"),
		"oauth_password": []byte("secret"),
	})
	session.Account.AuthMode = "oauth"
	session.Account.Config.OAuthProvider = "linuxdo"

	// Phase 1: fetch /api/status and /api/oauth/state (POST -> GET fallback), then emit ChallengeOAuth.
	_, err := p.oauthLogin(ctx, session)
	var challenge *ChallengeError
	if !errors.Is(err, provider.ErrChallengeRequired) || !errors.As(err, &challenge) {
		t.Fatalf("expected ChallengeOAuth, got: %v", err)
	}
	if challenge.Challenge.Type != provider.ChallengeOAuth {
		t.Fatalf("expected ChallengeOAuth, got %s", challenge.Challenge.Type)
	}
	if statePostCalls.Load() != 1 || stateGetCalls.Load() != 1 {
		t.Fatalf("expected POST+GET /api/oauth/state calls through proxy, got post=%d get=%d", statePostCalls.Load(), stateGetCalls.Load())
	}

	// Phase 2: exchange browser-solved OAuth code via /api/oauth/linuxdo through the same bound proxy.
	solvedCtx := provider.ContextWithChallenge(ctx, provider.ChallengeSolution{Code: "browser-code"})
	outcome, err := p.oauthLogin(solvedCtx, session)
	if err != nil {
		t.Fatalf("OAuth callback exchange through proxy failed: %v", err)
	}
	if string(outcome.secrets["access_token"]) != "proxy-oauth-token" {
		t.Fatalf("unexpected OAuth credentials: %#v", outcome)
	}
	if callbackCalls.Load() != 1 {
		t.Fatalf("expected 1 callback call, got %d", callbackCalls.Load())
	}
	if got, want := proxy.Requests(), totalSiteRequests.Load(); got != want || want == 0 {
		t.Fatalf("proxy request count mismatch: proxy=%d site=%d", got, want)
	}
}

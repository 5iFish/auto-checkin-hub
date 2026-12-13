package sub2api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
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
	session := testSession(site.URL, provider.Credentials{"auth_mode": []byte("oauth"), "oauth_provider": []byte("github"), "oauth_cookie": []byte("session=idp")})
	credentials, err := p.oauthLogin(ctx, session)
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

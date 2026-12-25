package account

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/provider/newapi"
	"github.com/5iFish/auto-checkin-hub/internal/provider/proxytest"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

func TestNewAPIOAuthCookieRefreshIsScopedAndLive(t *testing.T) {
	ctx := context.Background()
	store := testSub2Store(t)
	proxy := proxytest.NewHTTPProxy(t, "", "")
	bound, err := store.CreateProxy(ctx, storage.Proxy{Name: "bound", URL: proxy.URL, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	var logins, reads atomic.Int32
	var quota atomic.Int64
	var mismatch atomic.Bool
	quota.Store(1250000)
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Proxy-Used") != "1" || strings.Contains(r.Header.Get("Cookie"), "provider=") {
			t.Error("site request bypassed proxy or leaked IdP cookies")
		}
		var data any
		switch r.URL.Path {
		case "/api/status":
			data = map[string]any{"github_oauth": true, "github_client_id": "client", "quota_per_unit": 500000}
		case "/api/oauth/state":
			if r.Method == http.MethodPost {
				http.NotFound(w, r)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "handshake", Path: "/"})
			data = "state"
		case "/api/oauth/github":
			logins.Add(1)
			if r.Header.Get("Cookie") != "session=handshake" {
				t.Error("wrong state cookie")
			}
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "site", Path: "/", HttpOnly: true})
			data = map[string]any{"id": 11, "username": "first", "access_token": nil}
		default:
			if r.Header.Get("Cookie") != "session=site" || r.Header.Get("New-Api-User") != "11" {
				t.Error("missing bound site session or identity")
			}
			switch r.URL.Path {
			case "/api/user/self":
				reads.Add(1)
				if mismatch.Load() {
					data = map[string]any{"id": 11, "username": "other", "quota": 42}
					break
				}
				data = map[string]any{"id": 11, "username": "first", "quota": quota.Load(), "used_quota": 4}
			case "/api/user/models":
				data = []string{}
			case "/api/log/self":
				data = map[string]any{"items": []any{}, "total": 0}
			default:
				t.Error("unexpected site endpoint")
				http.NotFound(w, r)
				return
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": data})
	}))
	defer site.Close()
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Proxy-Used") != "1" || r.Header.Get("Cookie") != "provider=first" {
			t.Error("IdP request not scoped to bound proxy and valid cookies")
		}
		http.Redirect(w, r, site.URL+"/oauth/github?code=once&state="+r.URL.Query().Get("state"), http.StatusFound)
	}))
	defer idp.Close()
	newService := func() *Service {
		p := newapi.New(nil)
		p.OAuthEndpoints["github"] = newapi.OAuthEndpoint{AuthorizeURL: idp.URL + "/authorize", CookieDomain: "127.0.0.1"}
		return NewService(store, provider.NewRegistry(p), nil, nil)
	}
	service := newService()
	create := func(name string) int64 {
		a, err := service.Create(ctx, Input{
			Name: name, SiteType: provider.SiteNewAPI, BaseURL: site.URL, ProxyID: bound,
			AuthMode: "oauth", CheckInMode: "login",
			Config:  &storage.AccountConfig{OAuthProvider: "github"},
			Secrets: map[string]string{"oauth_cookie": "provider=" + name + "; pref=中文"},
		})
		if err != nil {
			t.Fatal(err)
		}
		return a.ID
	}
	id, other := create("first"), create("second")
	first, err := service.Refresh(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if first.Profile == nil || first.Profile.Quota != 1250000 || first.Profile.Balance != "2.50" || first.Profile.Metadata["quota_per_unit"] != "500000" {
		t.Fatal("missing live balance or unit")
	}
	rt, _, err := store.GetAccountRuntimeState(ctx, id)
	if err != nil || len(rt.OAuthSession) == 0 {
		t.Fatalf("verified oauth_session was not saved in runtime_state: rt=%+v err=%v", rt, err)
	}
	quota.Store(2500000)
	start := time.Now()
	next, err := newService().Refresh(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if next.Profile == nil || next.Profile.Quota != 2500000 || next.Profile.Balance != "5.00" || next.Usage == nil || next.Usage.Quota != 2500000 || next.RefreshedAt.Before(start) || !next.RefreshedAt.After(first.RefreshedAt) || logins.Load() != 1 || reads.Load() < 2 {
		t.Fatal("refresh should read new balance with stored session and advance timestamp")
	}
	mismatch.Store(true)
	if _, err := newService().Refresh(ctx, id); err == nil {
		t.Fatal("changed identity passed as a fresh balance")
	}
	var cache Cache
	if _, ok, err := store.GetUsageCache(ctx, id, &cache); err != nil || !ok || cache.Profile.Quota != 2500000 || !cache.RefreshedAt.Equal(next.RefreshedAt) {
		t.Fatal("updated cache missing")
	}
	if _, ok, err := store.GetUsageCache(ctx, other, &cache); err != nil || ok {
		t.Fatal("wrote another account's cache")
	}
	records, err := store.ListCredentials(ctx, other)
	if err != nil || len(records) != 1 || string(records["oauth_cookie"].Value) != "provider=second; pref=中文" {
		t.Fatalf("changed another account's credentials: records=%v err=%v", records, err)
	}
}

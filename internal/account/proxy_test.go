package account

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/provider/proxytest"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

type proxyCheckingProvider struct{ target string }

func (proxyCheckingProvider) Type() provider.SiteType { return provider.SiteNewAPI }
func (proxyCheckingProvider) Capabilities() provider.SiteCapabilities {
	return provider.SiteCapabilities{}
}
func (proxyCheckingProvider) Validate(context.Context, provider.SiteAccount) error { return nil }
func (proxyCheckingProvider) TestConnection(context.Context, provider.Session) (provider.ConnectionInfo, error) {
	return provider.ConnectionInfo{}, nil
}
func (p proxyCheckingProvider) hit(ctx context.Context) error {
	client := provider.ApplyProxyTransport(ctx, &http.Client{Timeout: 5 * time.Second})
	response, err := client.Get(p.target)
	if err != nil {
		return err
	}
	return response.Body.Close()
}
func (p proxyCheckingProvider) GetProfile(ctx context.Context, _ provider.Session) (provider.AccountProfile, error) {
	if err := p.hit(ctx); err != nil {
		return provider.AccountProfile{}, err
	}
	return provider.AccountProfile{UserID: "1", Username: "proxied", Quota: 1000, CheckedAt: time.Now()}, nil
}
func (p proxyCheckingProvider) GetUsage(ctx context.Context, _ provider.Session) (provider.UsageSnapshot, error) {
	if err := p.hit(ctx); err != nil {
		return provider.UsageSnapshot{}, err
	}
	return provider.UsageSnapshot{Quota: 1000, FetchedAt: time.Now()}, nil
}
func (p proxyCheckingProvider) GetModels(ctx context.Context, _ provider.Session) ([]string, error) {
	if err := p.hit(ctx); err != nil {
		return nil, err
	}
	return []string{"proxied-model"}, nil
}
func (proxyCheckingProvider) CheckIn(context.Context, provider.Session) (provider.CheckInResult, error) {
	return provider.CheckInResult{}, nil
}

func TestRefreshUsesAccountBoundProxy(t *testing.T) {
	ctx := context.Background()
	store := testSub2Store(t)
	proxy := proxytest.NewHTTPProxy(t, "user", "pass")
	proxyID, err := store.CreateProxy(ctx, storage.Proxy{Name: "bound", URL: proxy.URL, Username: "user", Password: "pass", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Proxy-Used") != "1" {
			t.Error("refresh bypassed the account-bound proxy")
		}
		fmt.Fprint(w, "ok")
	}))
	defer target.Close()
	service := NewService(store, provider.NewRegistry(proxyCheckingProvider{target: target.URL}), nil, nil)
	created, err := service.Create(ctx, Input{
		Name: "proxied", SiteType: provider.SiteNewAPI, BaseURL: "https://site.example", ProxyID: proxyID,
		Credentials: map[string]string{"access_token": "token"},
	})
	if err != nil {
		t.Fatal(err)
	}
	cache, err := service.Refresh(ctx, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if cache.Profile == nil || cache.Profile.Username != "proxied" || len(cache.Models) != 1 {
		t.Fatalf("unexpected refresh cache: %+v", cache)
	}
	if proxy.Requests() == 0 {
		t.Fatal("bound proxy was not used for refresh")
	}
}

func TestRefreshUnboundAccountIgnoresUnboundAndUnhealthyProxies(t *testing.T) {
	ctx := context.Background()
	store := testSub2Store(t)
	healthyProxy := proxytest.NewHTTPProxy(t, "u", "p")
	if _, err := store.CreateProxy(ctx, storage.Proxy{
		Name: "unhealthy-unbound", URL: "http://127.0.0.1:7892", Enabled: true, FailureCount: 3, Healthy: false,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateProxy(ctx, storage.Proxy{
		Name: "healthy-unbound", URL: healthyProxy.URL, Username: "u", Password: "p", Enabled: true, Healthy: true,
	}); err != nil {
		t.Fatal(err)
	}
	disabledID, err := store.CreateProxy(ctx, storage.Proxy{
		Name: "disabled", URL: healthyProxy.URL, Username: "u", Password: "p", Enabled: false,
	})
	if err != nil {
		t.Fatal(err)
	}

	var directHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Proxy-Used") == "1" {
			t.Error("unbound account refresh must not inherit unbound proxy")
		}
		directHits.Add(1)
		fmt.Fprint(w, "ok")
	}))
	defer target.Close()

	service := NewService(store, provider.NewRegistry(proxyCheckingProvider{target: target.URL}), nil, nil)
	unbound, err := service.Create(ctx, Input{
		Name: "direct-acc", SiteType: provider.SiteNewAPI, BaseURL: "https://direct.example",
		Credentials: map[string]string{"access_token": "token"},
	})
	if err != nil {
		t.Fatal(err)
	}
	cache, err := service.Refresh(ctx, unbound.ID)
	if err != nil || cache.Profile == nil || directHits.Load() == 0 || healthyProxy.Requests() != 0 {
		t.Fatalf("unbound account must refresh directly: cache=%+v directHits=%d proxyReqs=%d err=%v", cache, directHits.Load(), healthyProxy.Requests(), err)
	}

	boundDisabled, err := service.Create(ctx, Input{
		Name: "disabled-proxy-acc", SiteType: provider.SiteNewAPI, BaseURL: "https://disabled.example", ProxyID: disabledID,
		Credentials: map[string]string{"access_token": "token"},
	})
	if err != nil {
		t.Fatal(err)
	}
	hitsBefore := directHits.Load()
	if _, err := service.Refresh(ctx, boundDisabled.ID); err == nil || directHits.Load() != hitsBefore {
		t.Fatalf("account bound to disabled proxy must fail without direct fallback: err=%v hits=%d->%d", err, hitsBefore, directHits.Load())
	}
}

package account

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/provider/newapi"
	"github.com/5iFish/auto-checkin-hub/internal/provider/proxytest"
	"github.com/5iFish/auto-checkin-hub/internal/provider/sub2api"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

func TestUsageSummaryCrossProviderCacheAndFailureIsolation(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	newAPICalls := 0

	newAPIServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/status":
			fmt.Fprint(w, `{"success":true,"data":{"quota_per_unit":500000}}`)
		case "/api/log/self":
			newAPICalls++
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data": map[string]any{
					"items": []any{
						map[string]any{
							"model_name": "claude-sonnet-4", "prompt_tokens": 1000, "completion_tokens": 500,
							"quota": 500000, "created_at": now.Add(-30 * time.Minute).Unix(),
							"other": `{"cache_tokens":400}`, "token_name": "SHOULD_NOT_PERSIST", "ip": "198.51.100.7",
						},
					},
					"total": 1,
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer newAPIServer.Close()

	sub2APIServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/usage/dashboard/snapshot-v2" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 0,
				"data": map[string]any{
					"stats": map[string]any{
						"total_requests": 2, "input_tokens": 500, "output_tokens": 200,
						"cache_read_tokens": 300, "total_tokens": 1000, "total_actual_cost": 0.50,
					},
					"models": []any{
						map[string]any{
							"model": "claude-sonnet-4", "requests": 2, "input_tokens": 500, "output_tokens": 200,
							"cache_read_tokens": 300, "total_tokens": 1000, "actual_cost": 0.50,
						},
					},
					"trend": []any{
						map[string]any{
							"timestamp": now.Add(-30 * time.Minute).Format(time.RFC3339),
							"models":    []any{map[string]any{"model": "claude-sonnet-4", "total_tokens": 1000}},
						},
					},
				},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer sub2APIServer.Close()

	brokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer brokenServer.Close()

	store := testSub2Store(t)
	registry := provider.NewRegistry(newapi.New(newAPIServer.Client()), sub2api.New(sub2APIServer.Client()))
	service := NewService(store, registry, nil, nil)

	if _, err := service.Create(ctx, Input{
		Name: "newapi-main", SiteType: provider.SiteNewAPI, BaseURL: newAPIServer.URL,
		Config:  &storage.AccountConfig{UserID: "1"},
		Secrets: map[string]string{"pat": "tok-1"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Create(ctx, Input{
		Name: "sub2-main", SiteType: provider.SiteSub2API, BaseURL: sub2APIServer.URL,
		Secrets: map[string]string{"access_token": "tok-2"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Create(ctx, Input{
		Name: "broken-site", SiteType: provider.SiteNewAPI, BaseURL: brokenServer.URL,
		Config:  &storage.AccountConfig{UserID: "3"},
		Secrets: map[string]string{"pat": "tok-3"},
	}); err != nil {
		t.Fatal(err)
	}

	first, err := service.UsageSummary(ctx, "24h", false)
	if err != nil {
		t.Fatalf("UsageSummary failed: %v", err)
	}
	if first.FromCache || !first.Partial || first.FailedCount != 1 || first.SucceededCount != 2 || first.AccountCount != 3 {
		t.Fatalf("unexpected summary flags: %+v", first)
	}
	if first.Totals.TotalTokens != 2500 || first.Totals.Calls != 3 || first.Totals.CacheTokens != 700 {
		t.Fatalf("unexpected merged totals: %+v", first.Totals)
	}
	if first.Totals.CostUSD < 1.499 || first.Totals.CostUSD > 1.501 {
		t.Fatalf("expected merged cost 1.50, got %.4f", first.Totals.CostUSD)
	}
	if len(first.Models) != 1 || first.Models[0].Model != "claude-sonnet-4" || first.Models[0].TotalTokens != 2500 {
		t.Fatalf("same model across NewAPI and Sub2API should merge: %+v", first.Models)
	}
	if len(first.Series) < 24 {
		t.Fatalf("expected continuous 24h series buckets, got %d", len(first.Series))
	}

	// Verify cached JSON never stores raw request details, token names, or IP addresses.
	var cachedRaw string
	if err := store.DB().QueryRowContext(ctx, `SELECT value_json FROM usage_summary_cache WHERE window='24h'`).Scan(&cachedRaw); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(cachedRaw, "SHOULD_NOT_PERSIST") || strings.Contains(cachedRaw, "198.51.100.7") {
		t.Fatalf("cache leaked raw request metadata: %s", cachedRaw)
	}

	// Second call without forceRefresh must hit cache without querying upstreams.
	callsBefore := newAPICalls
	cached, err := service.UsageSummary(ctx, "24h", false)
	if err != nil || !cached.FromCache || newAPICalls != callsBefore {
		t.Fatalf("expected cache hit: from_cache=%v callsBefore=%d callsAfter=%d err=%v", cached.FromCache, callsBefore, newAPICalls, err)
	}

	// Force refresh must query upstreams again and update cache.
	refreshed, err := service.UsageSummary(ctx, "24h", true)
	if err != nil || refreshed.FromCache || newAPICalls <= callsBefore {
		t.Fatalf("expected live refresh: from_cache=%v callsBefore=%d callsAfter=%d err=%v", refreshed.FromCache, callsBefore, newAPICalls, err)
	}
}

func TestUsageSummaryPreservesAggregateTrendMarkerInCache(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Hour)
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/usage/dashboard/snapshot-v2" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code": 0,
			"data": map[string]any{
				"stats": map[string]any{"total_tokens": 900},
				"models": []any{
					map[string]any{"model": "model-a", "total_tokens": 500},
					map[string]any{"model": "model-b", "total_tokens": 400},
				},
				"trend": []any{
					map[string]any{"timestamp": now.Add(-time.Hour).Format(time.RFC3339), "total_tokens": 900},
				},
			},
		})
	}))
	defer site.Close()

	store := testSub2Store(t)
	service := NewService(store, provider.NewRegistry(sub2api.New(site.Client())), nil, nil)
	if _, err := service.Create(ctx, Input{
		Name: "aggregate-trend", SiteType: provider.SiteSub2API, BaseURL: site.URL,
		Secrets: map[string]string{"access_token": "tok"},
	}); err != nil {
		t.Fatal(err)
	}

	refreshed, err := service.UsageSummary(ctx, "24h", true)
	if err != nil {
		t.Fatalf("forced summary refresh failed: %v", err)
	}
	assertAggregate := func(summary provider.UsageSummary) {
		t.Helper()
		for _, bucket := range summary.Series {
			for _, token := range bucket.Tokens {
				if token.Model == "Sub2API 汇总" && token.Aggregate {
					return
				}
			}
		}
		t.Fatalf("aggregate marker was lost from summary series: %+v", summary.Series)
	}
	assertAggregate(refreshed)

	cached, err := service.UsageSummary(ctx, "24h", false)
	if err != nil || !cached.FromCache {
		t.Fatalf("expected cached summary, from_cache=%v err=%v", cached.FromCache, err)
	}
	assertAggregate(cached)
}

func TestUsageSummaryUsesAccountBoundProxy(t *testing.T) {
	ctx := context.Background()
	store := testSub2Store(t)
	proxy := proxytest.NewHTTPProxy(t, "u", "p")
	proxyID, err := store.CreateProxy(ctx, storage.Proxy{Name: "p1", URL: proxy.URL, Username: "u", Password: "p", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Proxy-Used") != "1" {
			t.Errorf("usage summary bypassed account-bound proxy on %s", r.URL.Path)
		}
		if r.URL.Path == "/api/status" {
			fmt.Fprint(w, `{"success":true,"data":{"quota_per_unit":500000}}`)
			return
		}
		fmt.Fprint(w, `{"success":true,"data":{"items":[],"total":0}}`)
	}))
	defer site.Close()

	service := NewService(store, provider.NewRegistry(newapi.New(site.Client())), nil, nil)
	if _, err := service.Create(ctx, Input{
		Name: "proxied-usage", SiteType: provider.SiteNewAPI, BaseURL: site.URL, ProxyID: proxyID,
		Config:  &storage.AccountConfig{UserID: "1"},
		Secrets: map[string]string{"pat": "tok"},
	}); err != nil {
		t.Fatal(err)
	}
	summary, err := service.UsageSummary(ctx, "7d", true)
	if err != nil || summary.FailedCount != 0 || proxy.Requests() == 0 {
		t.Fatalf("expected proxied usage summary to succeed via proxy: summary=%+v proxyReqs=%d err=%v", summary, proxy.Requests(), err)
	}
}

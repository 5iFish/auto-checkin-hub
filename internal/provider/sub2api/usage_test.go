package sub2api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

func TestNewDashboardTrendErrorsAndModels(t *testing.T) {
	now := time.Now().UTC()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/usage/dashboard/snapshot-v2":
			if r.URL.Query().Get("include_trend") != "true" {
				t.Error("trend not requested")
			}
			reply(w, map[string]any{"trend": []any{
				map[string]any{"date": now.Add(-5 * time.Minute).Format(time.RFC3339), "requests": 3, "total_tokens": 30, "actual_cost": 0.1},
				map[string]any{"date": now.Add(-48 * time.Hour).Format(time.RFC3339), "requests": 2, "total_tokens": 20, "actual_cost": 0.2},
				map[string]any{"date": now.Add(-10 * 24 * time.Hour).Format(time.RFC3339), "requests": 4, "total_tokens": 40, "actual_cost": 0.3},
			}})
		case "/api/v1/usage/dashboard/stats":
			reply(w, map[string]any{"total_requests": 9999, "today_requests": 99})
		case "/api/v1/usage/errors":
			reply(w, map[string]any{"items": []any{map[string]any{"created_at": now.Add(-5 * time.Minute).Format(time.RFC3339)}, map[string]any{"created_at": now.Add(-49 * time.Hour).Format(time.RFC3339)}, map[string]any{"created_at": now.Add(time.Hour).Format(time.RFC3339)}}, "total": 3})
		case "/api/v1/usage/dashboard/models":
			reply(w, map[string]any{"models": []any{map[string]any{"model": "alpha"}, map[string]any{"model": "beta"}, map[string]any{"model": "alpha"}}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	p := New(server.Client())
	session := testSession(server.URL, provider.Credentials{"access_token": []byte("token")})
	stats, err := p.GetUsageStats(context.Background(), session)
	if err != nil || stats.Last24Hours.Requests != 3 || stats.Last7Days.Requests != 5 || stats.Last30Days.Tokens != 90 || stats.Last24Hours.Errors != 1 || stats.Health24Hours[47] != 75 || stats.Health24Hours[0] != 0 {
		t.Fatalf("stats=%+v err=%v", stats, err)
	}
	if stats.Last30Days.Quota != 600000 {
		t.Fatalf("cost lost precision: %+v", stats)
	}
	models, err := p.GetModels(context.Background(), session)
	if err != nil || fmt.Sprint(models) != "[alpha beta]" {
		t.Fatalf("models=%v err=%v", models, err)
	}
}

func TestLegacyUsageStatsAndGroupChannelModels(t *testing.T) {
	for _, modelPath := range []string{"/api/v1/groups/available", "/api/v1/channels/available"} {
		t.Run(modelPath, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/v1/usage/stats" {
					requests := map[string]int{"today": 1, "week": 7, "month": 30}[r.URL.Query().Get("period")]
					reply(w, map[string]any{"total_requests": requests, "total_tokens": requests * 10})
					return
				}
				if r.URL.Path == modelPath {
					reply(w, []any{map[string]any{"id": 123, "name": "not-a-model", "allowed_models": []string{"beta", "alpha", "beta"}}})
					return
				}
				http.NotFound(w, r)
			}))
			defer server.Close()
			p := New(server.Client())
			session := testSession(server.URL, provider.Credentials{"access_token": []byte("token")})
			stats, err := p.GetUsageStats(context.Background(), session)
			if err != nil || stats.Last24Hours.Requests != 1 || stats.Last7Days.Tokens != 70 || stats.Last30Days.Requests != 30 {
				t.Fatalf("legacy stats=%+v %v", stats, err)
			}
			for _, bucket := range stats.Health24Hours {
				if bucket != 0 {
					t.Fatal("invented health buckets from aggregate data")
				}
			}
			models, err := p.GetModels(context.Background(), session)
			if err != nil || fmt.Sprint(models) != "[alpha beta]" {
				t.Fatalf("models=%v err=%v", models, err)
			}
		})
	}
}

func TestLegacyUsageLogsFallbackAndExplicitHealth(t *testing.T) {
	for _, explicit := range []bool{false, true} {
		t.Run(fmt.Sprint(explicit), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if explicit && r.URL.Path == "/api/v1/usage/dashboard/snapshot-v2" {
					buckets := make([]int, 48)
					buckets[47] = 92
					reply(w, map[string]any{"last_24_hours": map[string]int{"requests": 20, "errors": 2}, "health_24_hours": buckets})
					return
				}
				if r.URL.Path == "/api/v1/usage" {
					reply(w, map[string]any{"items": []any{map[string]any{"created_at": time.Now().Add(-time.Minute).Unix(), "input_tokens": 12, "output_tokens": 8}}})
					return
				}
				http.NotFound(w, r)
			}))
			defer server.Close()
			stats, err := New(server.Client()).GetUsageStats(context.Background(), testSession(server.URL, provider.Credentials{"access_token": []byte("token")}))
			if err != nil {
				t.Fatal(err)
			}
			if explicit {
				if stats.Health24Hours[47] != 92 || stats.Last24Hours.Errors != 2 {
					t.Fatalf("explicit stats=%+v", stats)
				}
			} else if stats.Last24Hours.Requests != 1 || stats.Last24Hours.Tokens != 20 || stats.Health24Hours[47] != 100 {
				t.Fatalf("log fallback=%+v", stats)
			}
		})
	}
}

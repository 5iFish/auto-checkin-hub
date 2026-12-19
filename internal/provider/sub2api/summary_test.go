package sub2api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

func TestSub2APIUsageSummarySnapshotV2WithModelBreakdown(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	start := now.Add(-24 * time.Hour)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/usage/dashboard/snapshot-v2":
			reply(w, map[string]any{
				"stats": map[string]any{
					"total_requests":    5,
					"input_tokens":      200,
					"output_tokens":     300,
					"cache_read_tokens": 1000,
					"total_tokens":      1500,
					"total_actual_cost": 0.45,
				},
				"models": []any{
					map[string]any{
						"model": "claude-sonnet-4", "requests": 3,
						"input_tokens": 100, "output_tokens": 200, "cache_read_tokens": 900,
						"total_tokens": 1200, "actual_cost": 0.35,
					},
					map[string]any{
						"model": "gpt-4o", "requests": 2,
						"input_tokens": 100, "output_tokens": 100, "cache_read_tokens": 100,
						"total_tokens": 300, "actual_cost": 0.10,
					},
				},
				"trend": []any{
					map[string]any{
						"timestamp": now.Add(-2 * time.Hour).Format(time.RFC3339),
						"models": []any{
							map[string]any{"model": "claude-sonnet-4", "total_tokens": 1200},
							map[string]any{"model": "gpt-4o", "total_tokens": 300},
						},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	p := New(server.Client())
	summary, err := p.GetUsageSummary(context.Background(), testSession(server.URL, provider.Credentials{"access_token": []byte("tok")}), provider.UsageWindowQuery{
		Window:        "24h",
		Start:         start.Unix(),
		End:           now.Unix(),
		BucketSeconds: 3600,
		Timezone:      "UTC",
		MaxPages:      5,
	})
	if err != nil {
		t.Fatalf("GetUsageSummary failed: %v", err)
	}
	if !summary.CostKnown || summary.Totals.TotalTokens != 1500 || summary.Totals.PromptTokens != 1200 || summary.Totals.CompletionTokens != 300 || summary.Totals.CacheTokens != 1000 {
		t.Fatalf("unexpected totals: %+v", summary.Totals)
	}
	if summary.Totals.CostUSD < 0.449 || summary.Totals.CostUSD > 0.451 {
		t.Fatalf("expected cost 0.45, got %.4f", summary.Totals.CostUSD)
	}
	if len(summary.Models) != 2 || summary.Models[0].Model != "claude-sonnet-4" || summary.Models[0].PromptTokens != 1000 {
		t.Fatalf("unexpected models: %+v", summary.Models)
	}
	if len(summary.Series) != 1 || len(summary.Series[0].Tokens) != 2 {
		t.Fatalf("unexpected series: %+v", summary.Series)
	}
	for _, token := range summary.Series[0].Tokens {
		if token.Aggregate {
			t.Fatalf("real model breakdown must not mark a series as aggregate: %+v", token)
		}
	}
}

func TestSub2APIUsageSummaryLegacyFallback(t *testing.T) {
	now := time.Now().UTC()
	start := now.Add(-7 * 24 * time.Hour)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/usage/stats":
			reply(w, map[string]any{
				"total_requests": 2, "input_tokens": 600, "output_tokens": 400,
				"total_tokens": 1000, "actual_cost": 0.25,
			})
		case "/api/v1/usage":
			reply(w, map[string]any{
				"items": []any{
					map[string]any{
						"created_at": now.Add(-2 * time.Hour).Format(time.RFC3339),
						"model":      "claude-sonnet-4", "input_tokens": 400, "output_tokens": 200,
						"cache_read_tokens": 200, "total_tokens": 800, "actual_cost": 0.20,
					},
					map[string]any{
						"created_at": now.Add(-26 * time.Hour).Format(time.RFC3339),
						"model":      "deepseek-r1", "input_tokens": 100, "output_tokens": 100,
						"total_tokens": 200, "actual_cost": 0.05,
					},
				},
				"total": 2,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	p := New(server.Client())
	summary, err := p.GetUsageSummary(context.Background(), testSession(server.URL, provider.Credentials{"access_token": []byte("tok")}), provider.UsageWindowQuery{
		Window:        "7d",
		Start:         start.Unix(),
		End:           now.Unix(),
		BucketSeconds: 86400,
		Timezone:      "UTC",
		MaxPages:      5,
	})
	if err != nil {
		t.Fatalf("legacy fallback failed: %v", err)
	}
	if summary.Totals.Calls != 2 || summary.Totals.TotalTokens != 1000 {
		t.Fatalf("unexpected totals: %+v", summary.Totals)
	}
	if len(summary.Models) != 2 || summary.Models[0].Model != "claude-sonnet-4" {
		t.Fatalf("unexpected models: %+v", summary.Models)
	}
	if len(summary.Series) != 2 {
		t.Fatalf("expected 2 daily buckets, got %+v", summary.Series)
	}
}

func TestSub2APIUsageSummaryDedicatedEndpointsAndForbiddenErrors(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	start := now.Add(-7 * 24 * time.Hour)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/usage/dashboard/snapshot-v2":
			http.Error(w, "gateway timeout", http.StatusGatewayTimeout)
		case "/api/v1/usage/dashboard/stats":
			// Sub2API /dashboard/stats returns all-time totals; window-scoped /dashboard/models must take precedence.
			reply(w, map[string]any{
				"total_requests":              99999,
				"total_input_tokens":          999999999,
				"total_output_tokens":         99999999,
				"total_cache_creation_tokens": 0,
				"total_cache_read_tokens":     888888888,
				"total_tokens":                1988888886,
				"total_actual_cost":           999.99,
			})
		case "/api/v1/usage/dashboard/models":
			reply(w, map[string]any{
				"models": []any{
					map[string]any{
						"model": "gpt-6-astra", "requests": 2084,
						"input_tokens": 45000000, "output_tokens": 1500000,
						"cache_read_tokens": 340000000, "total_tokens": 386500000, "actual_cost": 12.34,
					},
				},
			})
		case "/api/v1/usage/dashboard/trend":
			reply(w, map[string]any{
				"trend": []any{
					map[string]any{
						"date": now.Format("2006-01-02"), "requests": 100,
						"input_tokens": 1000000, "output_tokens": 50000,
						"cache_read_tokens": 5000000, "total_tokens": 6050000, "actual_cost": 0.5,
					},
				},
			})
		case "/api/v1/usage/errors":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"code":403,"message":"Error requests view is disabled"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	p := New(server.Client())
	session := testSession(server.URL, provider.Credentials{"access_token": []byte("tok")})
	summary, err := p.GetUsageSummary(context.Background(), session, provider.UsageWindowQuery{
		Window: "7d", Start: start.Unix(), End: now.Unix(), BucketSeconds: 86400, Timezone: "UTC", MaxPages: 5,
	})
	if err != nil {
		t.Fatalf("dedicated endpoints fallback failed: %v", err)
	}
	if summary.Totals.Calls != 2084 || summary.Totals.CacheTokens != 340000000 || summary.Totals.PromptTokens != 385000000 || summary.Totals.CompletionTokens != 1500000 {
		t.Fatalf("unexpected totals from total_* fields: %+v", summary.Totals)
	}
	if len(summary.Models) != 1 || summary.Models[0].Model != "gpt-6-astra" || len(summary.Series) != 1 {
		t.Fatalf("unexpected models/series: models=%+v series=%+v", summary.Models, summary.Series)
	}

	// Verify 403 on /api/v1/usage/errors does not break GetUsageStats.
	stats, err := p.GetUsageStats(context.Background(), session)
	if err != nil {
		t.Fatalf("403 on /api/v1/usage/errors must not fail GetUsageStats: %v", err)
	}
	if stats.Health == nil || len(stats.Health.Buckets) != 48 {
		t.Fatalf("expected 48-bucket health struct: %+v", stats.Health)
	}
}

func TestSub2APIUsageSummaryMarksTrendWithoutModelBreakdownAsAggregate(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/usage/dashboard/snapshot-v2" {
			http.NotFound(w, r)
			return
		}
		reply(w, map[string]any{
			"stats": map[string]any{"total_tokens": 900},
			"models": []any{
				map[string]any{"model": "model-a", "total_tokens": 500},
				map[string]any{"model": "model-b", "total_tokens": 400},
			},
			"trend": []any{
				map[string]any{
					"timestamp":    now.Add(-time.Hour).Format(time.RFC3339),
					"total_tokens": 900,
				},
			},
		})
	}))
	defer server.Close()

	summary, err := New(server.Client()).GetUsageSummary(context.Background(), testSession(server.URL, provider.Credentials{"access_token": []byte("tok")}), provider.UsageWindowQuery{
		Window:        "24h",
		Start:         now.Add(-24 * time.Hour).Unix(),
		End:           now.Unix(),
		BucketSeconds: 3600,
		Timezone:      "UTC",
		MaxPages:      5,
	})
	if err != nil {
		t.Fatalf("GetUsageSummary failed: %v", err)
	}
	if len(summary.Series) != 1 || len(summary.Series[0].Tokens) != 1 {
		t.Fatalf("expected one aggregate trend series, got %+v", summary.Series)
	}
	token := summary.Series[0].Tokens[0]
	if token.Model != "Sub2API 汇总" || token.Tokens != 900 || !token.Aggregate {
		t.Fatalf("expected explicit site aggregate marker, got %+v", token)
	}
}

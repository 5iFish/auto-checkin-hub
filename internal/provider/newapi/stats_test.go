package newapi

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

func TestNewAPIUsageSummaryAggregationPaginationAndCost(t *testing.T) {
	loc := time.FixedZone("CST", 8*3600)
	end := time.Date(2026, 12, 13, 15, 0, 0, 0, loc)
	start := end.Add(-24 * time.Hour)
	t1 := end.Add(-2 * time.Hour).Unix()
	t2 := end.Add(-1 * time.Hour).Unix()
	outOfWindow := start.Add(-2 * time.Hour).Unix()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/status":
			fmt.Fprint(w, envelopeJSON(map[string]any{"quota_per_unit": 500000}))
		case "/api/log/self":
			if r.Header.Get("Authorization") != "Bearer pat-secret" || r.Header.Get("New-Api-User") != "42" {
				t.Errorf("missing auth headers: %v", r.Header)
			}
			page, _ := strconv.Atoi(r.URL.Query().Get("p"))
			if page == 1 {
				fmt.Fprint(w, envelopeJSON(map[string]any{
					"items": []any{
						map[string]any{
							"model_name": "claude-sonnet-4", "prompt_tokens": 1000, "completion_tokens": 200,
							"quota": 250000, "created_at": t1, "use_time": 4,
							"other": `{"cache_tokens":600}`, "token_name": "secret-token-name", "ip": "10.0.0.1",
						},
						map[string]any{
							"model_name": "gpt-4o", "prompt_tokens": 500, "completion_tokens": 100,
							"quota": 100000, "created_at": t2, "use_time": 2,
							"other": `{"cache_tokens":100}`,
						},
						map[string]any{
							"model_name": "ignored-old", "prompt_tokens": 9999, "completion_tokens": 1,
							"quota": 999999, "created_at": outOfWindow,
						},
					},
					"total": 3,
				}))
				return
			}
			fmt.Fprint(w, envelopeJSON(map[string]any{"items": []any{}, "total": 3}))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	p := New(server.Client())
	session := testSession(server.URL, provider.Credentials{"access_token": []byte("pat-secret")})
	session.Account.Config.UserID = "42"
	summary, err := p.GetUsageSummary(context.Background(), session, provider.UsageWindowQuery{
		Window:        "24h",
		Start:         start.Unix(),
		End:           end.Unix(),
		BucketSeconds: 3600,
		BucketOffset:  8 * 3600,
		MaxPages:      5,
	})
	if err != nil {
		t.Fatalf("GetUsageSummary failed: %v", err)
	}
	if !summary.CostKnown || summary.PerUnit != 500000 || summary.Truncated {
		t.Fatalf("unexpected cost/truncation flags: %+v", summary)
	}
	if summary.Totals.Calls != 2 || summary.Totals.PromptTokens != 1500 || summary.Totals.CompletionTokens != 300 || summary.Totals.TotalTokens != 1800 || summary.Totals.CacheTokens != 700 {
		t.Fatalf("unexpected totals: %+v", summary.Totals)
	}
	if summary.Totals.CostUSD < 0.699 || summary.Totals.CostUSD > 0.701 {
		t.Fatalf("expected cost 0.70, got %.4f", summary.Totals.CostUSD)
	}
	if len(summary.Models) != 2 || summary.Models[0].Model != "claude-sonnet-4" || summary.Models[0].TotalTokens != 1200 {
		t.Fatalf("unexpected models: %+v", summary.Models)
	}
	if len(summary.Series) != 2 {
		t.Fatalf("expected 2 hourly buckets, got %+v", summary.Series)
	}
	for _, bucket := range summary.Series {
		for _, token := range bucket.Tokens {
			if token.Aggregate {
				t.Fatalf("NewAPI model series must not be marked as aggregate: %+v", token)
			}
		}
	}
}

func TestNewAPIUsageSummaryTruncationAndMissingRatio(t *testing.T) {
	now := time.Now().UTC()
	items := make([]any, 100)
	for i := range items {
		items[i] = map[string]any{
			"model_name": "m1", "prompt_tokens": 10, "completion_tokens": 5,
			"quota": 50, "created_at": now.Add(-time.Minute).Unix(),
		}
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/status":
			fmt.Fprint(w, envelopeJSON(map[string]any{"checkin_enabled": true}))
		case "/api/log/self":
			fmt.Fprint(w, envelopeJSON(map[string]any{"items": items, "total": 250}))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	p := New(server.Client())
	session := testSession(server.URL, provider.Credentials{"access_token": []byte("tok")})
	session.Account.Config.UserID = "7"
	summary, err := p.GetUsageSummary(context.Background(), session, provider.UsageWindowQuery{
		Window:        "24h",
		Start:         now.Add(-24 * time.Hour).Unix(),
		End:           now.Unix(),
		BucketSeconds: 3600,
		MaxPages:      1,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !summary.Truncated {
		t.Fatal("expected truncated=true when total exceeds maxPages")
	}
	if summary.CostKnown || summary.Totals.CostUSD != 0 {
		t.Fatalf("expected unknown cost when quota_per_unit is absent: %+v", summary)
	}
}

func TestNewAPIUsageStatsPopulates48BucketHealth(t *testing.T) {
	now := time.Now().UTC()
	recentOK := now.Add(-10 * time.Minute).Unix()
	recentErr := now.Add(-12 * time.Minute).Unix()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/log/self" {
			http.NotFound(w, r)
			return
		}
		if r.URL.Query().Get("type") == "2" {
			fmt.Fprint(w, envelopeJSON(map[string]any{
				"items": []any{
					map[string]any{"type": 2, "created_at": recentOK, "prompt_tokens": 100, "completion_tokens": 50, "quota": 10},
					map[string]any{"type": 2, "created_at": recentOK, "prompt_tokens": 100, "completion_tokens": 50, "quota": 10},
				},
				"total": 2,
			}))
			return
		}
		fmt.Fprint(w, envelopeJSON(map[string]any{
			"items": []any{
				map[string]any{"type": 5, "created_at": recentErr},
			},
			"total": 1,
		}))
	}))
	defer server.Close()

	p := New(server.Client())
	session := testSession(server.URL, provider.Credentials{"access_token": []byte("tok")})
	session.Account.Config.UserID = "42"
	stats, err := p.GetUsageStats(context.Background(), session)
	if err != nil {
		t.Fatalf("GetUsageStats failed: %v", err)
	}
	if stats.Health == nil || len(stats.Health.Buckets) != 48 || !stats.Health.Complete {
		t.Fatalf("unexpected health struct: %+v", stats.Health)
	}
	if stats.Health.Success != 2 || stats.Health.Failed != 1 {
		t.Fatalf("expected 2 successes and 1 failure, got %+v", stats.Health)
	}
	last := stats.Health.Buckets[47]
	if last.Success != 2 || last.Failed != 1 {
		t.Fatalf("expected counts in bucket 47, got %+v", last)
	}
}

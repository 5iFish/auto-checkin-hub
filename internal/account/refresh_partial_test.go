package account

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/provider/newapi"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

func TestP1_5_RefreshPreservesCachedStatsAndModelsOnPartialFailure(t *testing.T) {
	ctx := context.Background()
	failStatsAndModels := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/status":
			fmt.Fprint(w, `{"success":true,"data":{"quota_per_unit":500000}}`)
		case "/api/user/self":
			quota := 1000000
			if failStatsAndModels {
				quota = 2000000
			}
			fmt.Fprint(w, fmt.Sprintf(`{"success":true,"data":{"id":7,"username":"alice","quota":%d,"used_quota":100000}}`, quota))
		case "/api/user/models":
			if failStatsAndModels {
				w.WriteHeader(http.StatusInternalServerError)
				fmt.Fprint(w, `{"success":false,"message":"models temporarily unavailable"}`)
				return
			}
			fmt.Fprint(w, `{"success":true,"data":["gpt-4o","claude-sonnet-4"]}`)
		case "/api/log/self":
			if failStatsAndModels {
				w.WriteHeader(http.StatusInternalServerError)
				fmt.Fprint(w, `{"success":false,"message":"logs temporarily unavailable"}`)
				return
			}
			fmt.Fprint(w, fmt.Sprintf(`{"success":true,"data":{"items":[{"type":2,"created_at":%d,"prompt_tokens":10,"completion_tokens":5,"quota":100}],"total":1}}`, time.Now().Add(-5*time.Minute).Unix()))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	store := testSub2Store(t)
	registry := provider.NewRegistry(newapi.New(server.Client()))
	service := NewService(store, registry, nil, nil)

	view, err := service.Create(ctx, Input{
		Name:     "partial-refresh",
		SiteType: provider.SiteNewAPI,
		BaseURL:  server.URL,
		Config:   &storage.AccountConfig{UserID: "7"},
		Secrets:  map[string]string{"pat": "tok"},
	})
	if err != nil {
		t.Fatal(err)
	}

	first, err := service.Refresh(ctx, view.ID)
	if err != nil {
		t.Fatalf("first refresh failed: %v", err)
	}
	if len(first.Warnings) != 0 || first.UsageStats == nil || len(first.Models) != 2 || first.Profile.Balance != "2.00" {
		t.Fatalf("unexpected first refresh cache: %+v", first)
	}

	// Now fail models and usage_stats while profile succeeds with updated quota.
	failStatsAndModels = true
	second, err := service.Refresh(ctx, view.ID)
	if err != nil {
		t.Fatalf("second refresh should succeed with partial warnings, got %v", err)
	}
	if second.Profile.Balance != "4.00" {
		t.Fatalf("profile balance did not update on partial refresh: %+v", second.Profile)
	}
	if second.UsageStats == nil || second.UsageStats.Last24Hours.Requests != 1 {
		t.Fatalf("cached usage_stats were wiped on partial failure: %+v", second.UsageStats)
	}
	if len(second.Models) != 2 {
		t.Fatalf("cached models were wiped on partial failure: %+v", second.Models)
	}
	if len(second.Warnings) != 2 {
		t.Fatalf("expected 2 partial warnings (usage_stats + models), got %+v", second.Warnings)
	}

	// Stored cache should preserve stats/models and not persist stale transient warnings.
	var stored Cache
	_, ok, err := store.GetUsageCache(ctx, view.ID, &stored)
	if err != nil || !ok {
		t.Fatalf("stored cache missing: ok=%v err=%v", ok, err)
	}
	if stored.UsageStats == nil || len(stored.Models) != 2 || len(stored.Warnings) != 0 {
		t.Fatalf("unexpected stored cache after partial refresh: %+v", stored)
	}
}

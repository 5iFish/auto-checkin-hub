package web

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/account"
	"github.com/5iFish/auto-checkin-hub/internal/auth"
	"github.com/5iFish/auto-checkin-hub/internal/config"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/provider/newapi"
	"github.com/5iFish/auto-checkin-hub/internal/provider/sub2api"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

func TestUsageSummaryAPIEndpointsAuthCacheAndRefresh(t *testing.T) {
	now := time.Now().UTC()
	siteCalls := 0
	newAPISite := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/status":
			fmt.Fprint(w, wireEnvelope(map[string]any{"quota_per_unit": 500000}))
		case "/api/user/self":
			fmt.Fprint(w, wireEnvelope(map[string]any{"id": 42, "username": "scheduled-user", "quota": 1200000, "used_quota": 200000}))
		case "/api/user/models":
			fmt.Fprint(w, wireEnvelope([]string{"scheduled-model"}))
		case "/api/log/self":
			siteCalls++
			logType := 2
			if r.URL.Query().Get("type") != "" {
				_, _ = fmt.Sscanf(r.URL.Query().Get("type"), "%d", &logType)
			}
			fmt.Fprint(w, wireEnvelope(map[string]any{
				"items": []any{
					map[string]any{
						"model_name": "gpt-4o", "prompt_tokens": 800, "completion_tokens": 200,
						"quota": 250000, "created_at": now.Add(-15 * time.Minute).Unix(), "type": logType,
						"other": `{"cache_tokens":200}`,
					},
				},
				"total": 1,
			}))
		default:
			http.NotFound(w, r)
		}
	}))
	defer newAPISite.Close()

	vault, err := storage.NewVault(bytes.Repeat([]byte{6}, 32))
	if err != nil {
		t.Fatal(err)
	}
	store, err := storage.Open(t.TempDir(), vault)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	cfg := config.Default()
	authenticator, err := auth.New(auth.Config{AdminToken: "usage-admin-token", SessionKey: vault.DeriveKey("session-signing")})
	if err != nil {
		t.Fatal(err)
	}
	registry := provider.NewRegistry(newapi.New(newAPISite.Client()), sub2api.New(nil))
	service := account.NewService(store, registry, nil, nil, cfg.Schedule)
	handler := NewWithAccounts(cfg, store, authenticator, registry.All(), service)

	// Unauthenticated requests must be rejected.
	if res := doRequest(handler, http.MethodGet, "/api/v1/usage/summary?window=24h", "", nil); res.Code != http.StatusUnauthorized {
		t.Fatalf("GET summary should require auth, got %d", res.Code)
	}
	if res := doRequest(handler, http.MethodPost, "/api/v1/usage/summary/refresh?window=24h", "", nil); res.Code != http.StatusUnauthorized {
		t.Fatalf("POST summary refresh should require auth, got %d", res.Code)
	}

	// Authenticate and create one account.
	loginRes := doRequest(handler, http.MethodPost, "/api/v1/auth/login", "", []byte(`{"admin_token":"usage-admin-token"}`))
	if loginRes.Code != http.StatusOK {
		t.Fatalf("login failed: %d", loginRes.Code)
	}
	var login struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(loginRes.Body.Bytes(), &login)
	scheduleBefore := doRequest(handler, http.MethodGet, "/api/v1/settings", login.Token, nil)
	if res := doRequest(handler, http.MethodGet, "/api/v1/preferences", login.Token, nil); res.Code != http.StatusOK || !strings.Contains(res.Body.String(), `"auto_refresh_seconds":0`) || strings.Contains(res.Body.String(), `"retain_redacted_screenshots"`) {
		t.Fatalf("preferences should contain only auto_refresh_seconds: %d %s", res.Code, res.Body.String())
	}
	if res := doRequest(handler, http.MethodGet, "/api/v1/evidence-preferences", login.Token, nil); res.Code != http.StatusOK || !strings.Contains(res.Body.String(), `"retain_redacted_screenshots":false`) {
		t.Fatalf("evidence preferences should default to screenshots disabled: %d %s", res.Code, res.Body.String())
	}
	for _, seconds := range []int{0, 900, 1800, 3600, 7200} {
		preferences := []byte(fmt.Sprintf(`{"auto_refresh_seconds":%d}`, seconds))
		if res := doRequest(handler, http.MethodPut, "/api/v1/preferences", login.Token, preferences); res.Code != http.StatusOK {
			t.Fatalf("save preferences at %d seconds failed: %d %s", seconds, res.Code, res.Body.String())
		}
	}
	if res := doRequest(handler, http.MethodPut, "/api/v1/evidence-preferences", login.Token, []byte(`{"retain_redacted_screenshots":true}`)); res.Code != http.StatusOK {
		t.Fatalf("save evidence preferences failed: %d %s", res.Code, res.Body.String())
	}
	if res := doRequest(handler, http.MethodGet, "/api/v1/preferences", login.Token, nil); res.Code != http.StatusOK || !strings.Contains(res.Body.String(), `"auto_refresh_seconds":7200`) {
		t.Fatalf("preferences did not persist: %d %s", res.Code, res.Body.String())
	}
	if res := doRequest(handler, http.MethodGet, "/api/v1/evidence-preferences", login.Token, nil); res.Code != http.StatusOK || !strings.Contains(res.Body.String(), `"retain_redacted_screenshots":true`) {
		t.Fatalf("evidence preferences did not persist: %d %s", res.Code, res.Body.String())
	}
	if after := doRequest(handler, http.MethodGet, "/api/v1/settings", login.Token, nil); after.Code != http.StatusOK || scheduleBefore.Code != http.StatusOK || after.Body.String() != scheduleBefore.Body.String() {
		t.Fatalf("dashboard preferences overwrote schedule settings: before=%s after=%s", scheduleBefore.Body.String(), after.Body.String())
	}
	for _, seconds := range []int{2, 15, 30, 60, 300, 3601, 7201} {
		if res := doRequest(handler, http.MethodPut, "/api/v1/preferences", login.Token, []byte(fmt.Sprintf(`{"auto_refresh_seconds":%d}`, seconds))); res.Code != http.StatusBadRequest {
			t.Fatalf("invalid refresh interval %d should fail: %d %s", seconds, res.Code, res.Body.String())
		}
	}

	createBody := []byte(fmt.Sprintf(`{"name":"demo-newapi","site_type":"newapi","base_url":%q,"enabled":true,"auth_mode":"token","checkin_mode":"api","checkin_at":"09:00","jitter_minutes":0,"timezone":"Asia/Shanghai","secrets":{"access_token":"secret-pat"},"config":{"user_id":"42"}}`, newAPISite.URL))
	if res := doRequest(handler, http.MethodPost, "/api/v1/accounts", login.Token, createBody); res.Code != http.StatusCreated {
		t.Fatalf("create account failed: %d %s", res.Code, res.Body.String())
	}

	// Invalid window returns 400.
	if res := doRequest(handler, http.MethodGet, "/api/v1/usage/summary?window=90d", login.Token, nil); res.Code != http.StatusBadRequest {
		t.Fatalf("invalid window should return 400, got %d", res.Code)
	}
	// Wrong HTTP method returns 405.
	if res := doRequest(handler, http.MethodGet, "/api/v1/usage/summary/refresh?window=24h", login.Token, nil); res.Code != http.StatusMethodNotAllowed {
		t.Fatalf("wrong method should return 405, got %d", res.Code)
	}

	// First GET fetches live data and caches it.
	res1 := doRequest(handler, http.MethodGet, "/api/v1/usage/summary?window=24h", login.Token, nil)
	if res1.Code != http.StatusOK {
		t.Fatalf("first GET summary failed: %d %s", res1.Code, res1.Body.String())
	}
	var s1 provider.UsageSummary
	if err := json.Unmarshal(res1.Body.Bytes(), &s1); err != nil {
		t.Fatal(err)
	}
	if s1.FromCache || s1.Window != "24h" || s1.Totals.TotalTokens != 1000 || s1.Totals.Calls != 1 {
		t.Fatalf("unexpected first summary: %+v", s1)
	}
	callsAfterFirst := siteCalls

	// Second GET serves cached payload.
	res2 := doRequest(handler, http.MethodGet, "/api/v1/usage/summary?window=24h", login.Token, nil)
	if res2.Code != http.StatusOK {
		t.Fatalf("second GET summary failed: %d", res2.Code)
	}
	var s2 provider.UsageSummary
	_ = json.Unmarshal(res2.Body.Bytes(), &s2)
	if !s2.FromCache || siteCalls != callsAfterFirst {
		t.Fatalf("expected cache hit: from_cache=%v siteCalls=%d/%d", s2.FromCache, siteCalls, callsAfterFirst)
	}

	// POST /refresh forces live refresh.
	res3 := doRequest(handler, http.MethodPost, "/api/v1/usage/summary/refresh?window=24h", login.Token, nil)
	if res3.Code != http.StatusOK {
		t.Fatalf("POST refresh failed: %d %s", res3.Code, res3.Body.String())
	}
	var s3 provider.UsageSummary
	_ = json.Unmarshal(res3.Body.Bytes(), &s3)
	if s3.FromCache || siteCalls <= callsAfterFirst {
		t.Fatalf("expected live refresh: from_cache=%v siteCalls=%d/%d", s3.FromCache, siteCalls, callsAfterFirst)
	}

	if err := store.ClearUsageSummaryCache(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	if err := service.SyncScheduledData(context.Background(), 15*time.Second); err != nil {
		t.Fatalf("scheduled backend sync failed: %v", err)
	}
	scheduledSiteCalls := siteCalls
	accountsResponse := doRequest(handler, http.MethodGet, "/api/v1/accounts", login.Token, nil)
	if accountsResponse.Code != http.StatusOK || !strings.Contains(accountsResponse.Body.String(), `"username":"scheduled-user"`) || !strings.Contains(accountsResponse.Body.String(), `"scheduled-model"`) || !strings.Contains(accountsResponse.Body.String(), `"usage_stats"`) {
		t.Fatalf("GET accounts did not serve scheduled account cache: %d %s", accountsResponse.Code, accountsResponse.Body.String())
	}
	for _, window := range []string{"24h", "7d", "30d"} {
		response := doRequest(handler, http.MethodGet, "/api/v1/usage/summary?window="+window, login.Token, nil)
		var summary provider.UsageSummary
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &summary) != nil || !summary.FromCache {
			t.Fatalf("GET %s summary did not serve scheduled cache: %d %s", window, response.Code, response.Body.String())
		}
	}
	if siteCalls != scheduledSiteCalls {
		t.Fatalf("GET served summary cache but still hit upstream: siteCalls=%d after scheduled sync=%d", siteCalls, scheduledSiteCalls)
	}
}

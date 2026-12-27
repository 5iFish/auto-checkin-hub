package web

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/account"
	"github.com/5iFish/auto-checkin-hub/internal/auth"
	"github.com/5iFish/auto-checkin-hub/internal/browser"
	"github.com/5iFish/auto-checkin-hub/internal/config"
	"github.com/5iFish/auto-checkin-hub/internal/engine"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

type testProvider struct{}

func (testProvider) Type() provider.SiteType { return provider.SiteNewAPI }
func (testProvider) Capabilities() provider.SiteCapabilities {
	return provider.SiteCapabilities{CheckIn: true, Usage: true, TokenAuth: true}
}
func (testProvider) Validate(_ context.Context, _ provider.SiteAccount) error { return nil }
func (testProvider) TestConnection(_ context.Context, _ provider.Session) (provider.ConnectionInfo, error) {
	return provider.ConnectionInfo{}, nil
}
func (testProvider) GetProfile(_ context.Context, _ provider.Session) (provider.AccountProfile, error) {
	return provider.AccountProfile{}, nil
}
func (testProvider) CheckIn(_ context.Context, _ provider.Session) (provider.CheckInResult, error) {
	return provider.CheckInResult{}, nil
}
func (testProvider) GetUsage(_ context.Context, _ provider.Session) (provider.UsageSnapshot, error) {
	return provider.UsageSnapshot{}, nil
}

func newTestHandler(t *testing.T) http.Handler {
	t.Helper()
	vault, err := storage.NewVault(bytes.Repeat([]byte{3}, 32))
	if err != nil {
		t.Fatal(err)
	}
	store, err := storage.Open(t.TempDir(), vault)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	authenticator, err := auth.New(auth.Config{AdminToken: "test-admin-token", AdminPassword: "dev-password", SessionKey: vault.DeriveKey("session-signing")})
	if err != nil {
		t.Fatal(err)
	}
	return New(config.Default(), store, authenticator, []provider.SiteProvider{testProvider{}})
}

func doRequest(handler http.Handler, method, path, token string, body []byte) *httptest.ResponseRecorder {
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(method, path, bytes.NewReader(body))
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	handler.ServeHTTP(recorder, request)
	return recorder
}

func TestHealthAndEmbeddedConsoleArePublic(t *testing.T) {
	handler := newTestHandler(t)
	health := doRequest(handler, http.MethodGet, "/api/v1/health", "", nil)
	if health.Code != http.StatusOK || !strings.Contains(health.Body.String(), `"status":"ok"`) {
		t.Fatalf("unexpected health response: status=%d body=%s", health.Code, health.Body.String())
	}
	if health.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("health response should not be cached")
	}
	if health.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing security headers")
	}
	wantCSP := "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data: blob:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'"
	if got := health.Header().Get("Content-Security-Policy"); got != wantCSP {
		t.Fatalf("unexpected Content-Security-Policy: %q", got)
	}
	page := doRequest(handler, http.MethodGet, "/", "", nil)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "自动签到中心") {
		t.Fatalf("embedded console unavailable: status=%d", page.Code)
	}
	if response := doRequest(handler, http.MethodGet, "/api/v1/settings", "", nil); response.Code != http.StatusUnauthorized {
		t.Fatalf("settings endpoint should require auth, got %d", response.Code)
	}
	if response := doRequest(handler, http.MethodGet, "/api/v1/system/info?token=test-admin-token", "", nil); response.Code != http.StatusUnauthorized {
		t.Fatalf("URL token must not authorize requests, got %d", response.Code)
	}
}

func TestLoginSettingsAndSystemInfo(t *testing.T) {
	handler := newTestHandler(t)
	login := doRequest(handler, http.MethodPost, "/api/v1/auth/login", "", []byte(`{"password":"dev-password"}`))
	if login.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", login.Code, login.Body.String())
	}
	var loginResponse struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(login.Body.Bytes(), &loginResponse); err != nil || loginResponse.Token == "" {
		t.Fatalf("invalid login response: %+v err=%v", loginResponse, err)
	}
	if login.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("login token response must not be cached")
	}
	if response := doRequest(handler, http.MethodPost, "/api/v1/auth/login?token=test-admin-token", "", []byte(`{"password":"wrong"}`)); response.Code != http.StatusUnauthorized {
		t.Fatalf("credentials in URL must not be accepted: %d", response.Code)
	}

	settings := doRequest(handler, http.MethodGet, "/api/v1/settings", loginResponse.Token, nil)
	if settings.Code != http.StatusOK || !strings.Contains(settings.Body.String(), `"timezone":"Asia/Shanghai"`) {
		t.Fatalf("unexpected default settings: %d %s", settings.Code, settings.Body.String())
	}
	updated := doRequest(handler, http.MethodPut, "/api/v1/settings", loginResponse.Token, []byte(`{"checkin_at":"08:30","jitter_minutes":5,"timezone":"UTC"}`))
	if updated.Code != http.StatusOK {
		t.Fatalf("update settings failed: %d %s", updated.Code, updated.Body.String())
	}
	readBack := doRequest(handler, http.MethodGet, "/api/v1/settings", loginResponse.Token, nil)
	if readBack.Code != http.StatusOK || !strings.Contains(readBack.Body.String(), `"checkin_at":"08:30"`) {
		t.Fatalf("updated settings not persisted: %d %s", readBack.Code, readBack.Body.String())
	}
	invalid := doRequest(handler, http.MethodPut, "/api/v1/settings", loginResponse.Token, []byte(`{"checkin_at":"yesterday","jitter_minutes":5,"timezone":"UTC"}`))
	if invalid.Code != http.StatusBadRequest {
		t.Fatalf("invalid schedule should be rejected, got %d", invalid.Code)
	}
	unknownField := doRequest(handler, http.MethodPut, "/api/v1/settings", loginResponse.Token, []byte(`{"checkin_at":"08:30","jitter_minutes":5,"timezone":"UTC","admin_token":"leak"}`))
	if unknownField.Code != http.StatusBadRequest {
		t.Fatalf("unexpected settings fields should be rejected, got %d", unknownField.Code)
	}

	info := doRequest(handler, http.MethodGet, "/api/v1/system/info", loginResponse.Token, nil)
	if info.Code != http.StatusOK || !strings.Contains(info.Body.String(), `"newapi"`) {
		t.Fatalf("provider registry missing from system info: %d %s", info.Code, info.Body.String())
	}
}

func TestScheduleSettingsDefaultPreservesIndividualAccountsAndExplicitApplyOverwrites(t *testing.T) {
	vault, err := storage.NewVault(bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	store, err := storage.Open(t.TempDir(), vault)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	cfg := config.Default()
	authenticator, err := auth.New(auth.Config{AdminToken: "sched-token", SessionKey: vault.DeriveKey("session-signing")})
	if err != nil {
		t.Fatal(err)
	}
	registry := provider.NewRegistry(testProvider{})
	runner := engine.NewRunner(store, registry, engine.RunnerOptions{})
	defer runner.Close()
	scheduler := engine.NewScheduler(store, runner, cfg.Schedule, engine.SchedulerOptions{})
	service := account.NewService(store, registry, runner, scheduler, cfg.Schedule)
	handler := NewWithAccounts(cfg, store, authenticator, registry.All(), service)

	// Create an account with a custom individual schedule.
	custom, err := service.Create(context.Background(), account.Input{
		Name: "custom-acct", SiteType: provider.SiteNewAPI, BaseURL: "https://custom.example",
		AuthMode: "token", CheckInMode: "api", CheckInAt: "11:45", JitterMinutes: 3, Timezone: "UTC",
		Secrets: map[string]string{"access_token": "tok"},
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, ladder := range []string{"[10,20]", "[10,20,30,40]", "[1,0,2]", "[5,6,2147483647]"} {
		body := []byte(`{"checkin_at":"10:00","timezone":"UTC","waf_retry_delays_minutes":` + ladder + `}`)
		if res := doRequest(handler, http.MethodPut, "/api/v1/settings", "sched-token", body); res.Code != http.StatusBadRequest {
			t.Fatalf("accepted invalid ladder %s", ladder)
		}
	}
	limits := doRequest(handler, http.MethodPut, "/api/v1/settings", "sched-token", []byte(`{"checkin_at":"08:00","timezone":"UTC","min_spacing_minutes":21,"waf_retry_delays_minutes":[7,21,30],"waf_max_daily_retries":2}`))
	if limits.Code != http.StatusOK {
		t.Fatalf("save limits: %s", limits.Body.String())
	}
	// Default PUT /api/v1/settings (without apply_to_all_accounts) updates global default only.
	res := doRequest(handler, http.MethodPut, "/api/v1/settings", "sched-token", []byte(`{"checkin_at":"08:00","jitter_minutes":20,"timezone":"Asia/Tokyo"}`))
	if res.Code != http.StatusOK {
		t.Fatalf("PUT settings failed: %d %s", res.Code, res.Body.String())
	}
	readBack := doRequest(handler, http.MethodGet, "/api/v1/settings", "sched-token", nil)
	var saved config.ScheduleConfig
	if err := json.Unmarshal(readBack.Body.Bytes(), &saved); err != nil || saved.MinSpacingMinutes != 21 || saved.WAFMaxDailyRetries != 2 || saved.WAFRetryDelaysMinutes != [3]int{7, 21, 30} {
		t.Fatalf("old client dropped limits: %+v, %v", saved, err)
	}
	afterDefault, err := store.GetAccount(context.Background(), custom.ID)
	if err != nil {
		t.Fatal(err)
	}
	if afterDefault.CheckInAt != "11:45" || afterDefault.JitterMinutes != 3 || afterDefault.Timezone != "UTC" {
		t.Fatalf("default settings update unexpectedly overwrote individual account schedule: %+v", afterDefault)
	}

	// Newly created accounts without explicit schedule inherit the new global default.
	inherited, err := service.Create(context.Background(), account.Input{
		Name: "inherited-acct", SiteType: provider.SiteNewAPI, BaseURL: "https://inherited.example",
		AuthMode: "token", CheckInMode: "api",
		Secrets: map[string]string{"access_token": "tok"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if inherited.CheckInAt != "08:00" || inherited.JitterMinutes != 20 || inherited.Timezone != "Asia/Tokyo" {
		t.Fatalf("new account did not inherit updated global default schedule: %+v", inherited)
	}

	// Explicit apply_to_all_accounts=true overwrites all existing accounts.
	resApply := doRequest(handler, http.MethodPut, "/api/v1/settings", "sched-token", []byte(`{"checkin_at":"07:30","jitter_minutes":15,"timezone":"Asia/Shanghai","apply_to_all_accounts":true}`))
	if resApply.Code != http.StatusOK {
		t.Fatalf("PUT settings with apply_to_all_accounts=true failed: %d %s", resApply.Code, resApply.Body.String())
	}
	afterApply, err := store.GetAccount(context.Background(), custom.ID)
	if err != nil {
		t.Fatal(err)
	}
	if afterApply.CheckInAt != "07:30" || afterApply.JitterMinutes != 15 || afterApply.Timezone != "Asia/Shanghai" {
		t.Fatalf("explicit apply_to_all_accounts=true did not overwrite individual account schedule: %+v", afterApply)
	}
}

func TestLoginRejectsMalformedInputAndMethodMismatch(t *testing.T) {
	handler := newTestHandler(t)
	if response := doRequest(handler, http.MethodPost, "/api/v1/auth/login", "", []byte(`{"password":"dev-password","extra":true}`)); response.Code != http.StatusBadRequest {
		t.Fatalf("unknown login fields should fail: %d", response.Code)
	}
	if response := doRequest(handler, http.MethodGet, "/api/v1/auth/login", "", nil); response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("wrong method should return 405, got %d", response.Code)
	}
	if response := doRequest(handler, http.MethodPut, "/api/v1/settings", "invalid-session", []byte(`{}`)); response.Code != http.StatusUnauthorized {
		t.Fatalf("invalid session should return 401, got %d", response.Code)
	}
}

func TestHealthNeverProbesChromiumAndSystemInfoCachesDiagnostics(t *testing.T) {
	vault, err := storage.NewVault(bytes.Repeat([]byte{5}, 32))
	if err != nil {
		t.Fatal(err)
	}
	store, err := storage.Open(t.TempDir(), vault)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	authenticator, err := auth.New(auth.Config{AdminToken: "health-probe-token", SessionKey: vault.DeriveKey("session-signing")})
	if err != nil {
		t.Fatal(err)
	}

	var clockMu sync.Mutex
	fakeNow := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	advance := func(d time.Duration) {
		clockMu.Lock()
		fakeNow = fakeNow.Add(d)
		clockMu.Unlock()
	}

	var probes atomic.Int32
	var nextDiagMu sync.Mutex
	nextDiag := browser.EngineDiagnostic{
		Engine:    browser.EngineName,
		Available: true,
		Version:   "Chromium 135.0.0.0",
	}

	handler := NewWithOptions(
		config.Default(),
		store,
		authenticator,
		[]provider.SiteProvider{testProvider{}},
		nil,
		nil,
		nil,
		func(s *Server) {
			s.now = func() time.Time {
				clockMu.Lock()
				defer clockMu.Unlock()
				return fakeNow
			}
			s.probeEngine = func(_ context.Context, _ string) browser.EngineDiagnostic {
				probes.Add(1)
				nextDiagMu.Lock()
				defer nextDiagMu.Unlock()
				return nextDiag
			}
		},
	)

	// Repeated /api/v1/health calls must NEVER invoke browser.ProbeEngine.
	for i := 0; i < 5; i++ {
		res := doRequest(handler, http.MethodGet, "/api/v1/health", "", nil)
		if res.Code != http.StatusOK {
			t.Fatalf("health #%d status=%d body=%s", i, res.Code, res.Body.String())
		}
		if !strings.Contains(res.Body.String(), `"status":"ok"`) || !strings.Contains(res.Body.String(), browser.EngineName) {
			t.Fatalf("health #%d missing status/engine: %s", i, res.Body.String())
		}
	}
	if got := probes.Load(); got != 0 {
		t.Fatalf("/api/v1/health must not spawn chromium probes, got %d", got)
	}

	// /api/v1/system/info lazily probes once and caches success for 30m.
	info1 := doRequest(handler, http.MethodGet, "/api/v1/system/info", "health-probe-token", nil)
	if info1.Code != http.StatusOK || !strings.Contains(info1.Body.String(), `"Chromium 135.0.0.0"`) {
		t.Fatalf("system info #1 unexpected: %d %s", info1.Code, info1.Body.String())
	}
	if got := probes.Load(); got != 1 {
		t.Fatalf("expected 1 probe after system/info, got %d", got)
	}

	// Subsequent /api/v1/health reflects cached version while still triggering 0 new probes.
	healthCached := doRequest(handler, http.MethodGet, "/api/v1/health", "", nil)
	if healthCached.Code != http.StatusOK || !strings.Contains(healthCached.Body.String(), `"Chromium 135.0.0.0"`) {
		t.Fatalf("health did not reflect cached diagnostic: %d %s", healthCached.Code, healthCached.Body.String())
	}
	if got := probes.Load(); got != 1 {
		t.Fatalf("health unexpectedly triggered probe: got %d", got)
	}

	// Within 30m success TTL, system/info reuses cached result.
	advance(20 * time.Minute)
	info2 := doRequest(handler, http.MethodGet, "/api/v1/system/info", "health-probe-token", nil)
	if info2.Code != http.StatusOK || probes.Load() != 1 {
		t.Fatalf("expected success cache hit within 30m: code=%d probes=%d", info2.Code, probes.Load())
	}

	// After 30m, system/info re-probes and caches failure for 2m.
	nextDiagMu.Lock()
	nextDiag = browser.EngineDiagnostic{Engine: browser.EngineName, Available: false}
	nextDiagMu.Unlock()
	advance(15 * time.Minute)
	info3 := doRequest(handler, http.MethodGet, "/api/v1/system/info", "health-probe-token", nil)
	if info3.Code != http.StatusOK || !strings.Contains(info3.Body.String(), `"available":false`) || probes.Load() != 2 {
		t.Fatalf("expected re-probe after 30m success TTL: code=%d probes=%d body=%s", info3.Code, probes.Load(), info3.Body.String())
	}

	// Within 2m failure TTL, system/info uses cached failure.
	advance(1 * time.Minute)
	info4 := doRequest(handler, http.MethodGet, "/api/v1/system/info", "health-probe-token", nil)
	if info4.Code != http.StatusOK || probes.Load() != 2 {
		t.Fatalf("expected failure cache hit within 2m: code=%d probes=%d", info4.Code, probes.Load())
	}

	// After 2m failure TTL, system/info re-probes and recovers.
	nextDiagMu.Lock()
	nextDiag = browser.EngineDiagnostic{Engine: browser.EngineName, Available: true, Version: "Chromium 136.0.0.0"}
	nextDiagMu.Unlock()
	advance(2 * time.Minute)
	info5 := doRequest(handler, http.MethodGet, "/api/v1/system/info", "health-probe-token", nil)
	if info5.Code != http.StatusOK || !strings.Contains(info5.Body.String(), `"Chromium 136.0.0.0"`) || probes.Load() != 3 {
		t.Fatalf("expected recovery probe after 2m failure TTL: code=%d probes=%d body=%s", info5.Code, probes.Load(), info5.Body.String())
	}

	// Health still never triggers probes even after TTL expires.
	advance(1 * time.Hour)
	_ = doRequest(handler, http.MethodGet, "/api/v1/health", "", nil)
	if got := probes.Load(); got != 3 {
		t.Fatalf("health triggered probe after cache expiry: got %d", got)
	}
}

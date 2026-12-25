package web

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/5iFish/auto-checkin-hub/internal/account"
	"github.com/5iFish/auto-checkin-hub/internal/auth"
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
		Credentials: map[string]string{"access_token": "tok"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Default PUT /api/v1/settings (without apply_to_all_accounts) updates global default only.
	res := doRequest(handler, http.MethodPut, "/api/v1/settings", "sched-token", []byte(`{"checkin_at":"08:00","jitter_minutes":20,"timezone":"Asia/Tokyo"}`))
	if res.Code != http.StatusOK {
		t.Fatalf("PUT settings failed: %d %s", res.Code, res.Body.String())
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
		Credentials: map[string]string{"access_token": "tok"},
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

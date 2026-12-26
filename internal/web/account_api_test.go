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
	"github.com/5iFish/auto-checkin-hub/internal/browser"
	"github.com/5iFish/auto-checkin-hub/internal/config"
	"github.com/5iFish/auto-checkin-hub/internal/engine"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/provider/newapi"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

func wireEnvelope(data any) string {
	raw, _ := json.Marshal(data)
	return `{"success":true,"data":` + string(raw) + `}`
}

func TestAccountCRUDCheckinProbeAndRefreshAPI(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/status":
			fmt.Fprint(w, wireEnvelope(map[string]any{"checkin_enabled": true, "turnstile_check": false}))
		case "/api/user/self":
			fmt.Fprint(w, wireEnvelope(map[string]any{"id": 42, "username": "api-user", "email": "user@example.test", "quota": 1200000, "used_quota": 200000, "setting": map[string]any{"allowance_date": ""}}))
		case "/api/user/checkin":
			if r.Method == http.MethodGet {
				fmt.Fprint(w, wireEnvelope(map[string]any{"enabled": true, "stats": map[string]any{"checked_in_today": true}}))
			} else {
				fmt.Fprint(w, wireEnvelope(map[string]any{"checkin_date": time.Now().Format("2006-01-02"), "quota_awarded": 10}))
			}
		case "/api/user/models":
			fmt.Fprint(w, wireEnvelope([]string{"alpha", "beta"}))
		case "/api/log/self":
			fmt.Fprint(w, wireEnvelope(map[string]any{"items": []any{}, "total": 0}))
		default:
			http.NotFound(w, r)
		}
	}))
	defer site.Close()
	vault, err := storage.NewVault(bytes.Repeat([]byte{4}, 32))
	if err != nil {
		t.Fatal(err)
	}
	store, err := storage.Open(t.TempDir(), vault)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	cfg := config.Default()
	authenticator, err := auth.New(auth.Config{AdminToken: "integration-token", SessionKey: vault.DeriveKey("session-signing")})
	if err != nil {
		t.Fatal(err)
	}
	newProvider := newapi.New(site.Client())
	registry := provider.NewRegistry(newProvider)
	runner := engine.NewRunner(store, registry, engine.RunnerOptions{Sleeper: func(context.Context, time.Duration) error { return nil }, Random: func(min, max time.Duration) time.Duration { return min }})
	scheduler := engine.NewScheduler(store, runner, cfg.Schedule, engine.SchedulerOptions{Random: func(min, max time.Duration) time.Duration { return min }})
	service := account.NewService(store, registry, runner, scheduler, cfg.Schedule)
	handler := NewWithAccounts(cfg, store, authenticator, registry.All(), service)
	tokenResponse := doRequest(handler, http.MethodPost, "/api/v1/auth/login", "", []byte(`{"admin_token":"integration-token"}`))
	if tokenResponse.Code != http.StatusOK {
		t.Fatalf("login: %d %s", tokenResponse.Code, tokenResponse.Body.String())
	}
	var login struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(tokenResponse.Body.Bytes(), &login); err != nil {
		t.Fatal(err)
	}
	createBody := []byte(fmt.Sprintf(`{"name":"primary","site_type":"newapi","base_url":%q,"enabled":true,"auth_mode":"token","checkin_mode":"api","checkin_at":"09:30","jitter_minutes":0,"timezone":"Asia/Shanghai","secrets":{"access_token":"secret-pat"},"config":{"user_id":"42"}}`, site.URL))
	created := doRequest(handler, http.MethodPost, "/api/v1/accounts", login.Token, createBody)
	if created.Code != http.StatusCreated {
		t.Fatalf("create account: %d %s", created.Code, created.Body.String())
	}
	var accountResult map[string]any
	if err := json.Unmarshal(created.Body.Bytes(), &accountResult); err != nil {
		t.Fatal(err)
	}
	id := int64(accountResult["id"].(float64))
	if accountResult["jitter_minutes"].(float64) != 0 {
		t.Fatalf("explicit zero jitter was not preserved: %v", accountResult)
	}
	listed := doRequest(handler, http.MethodGet, "/api/v1/accounts", login.Token, nil)
	if listed.Code != http.StatusOK || strings.Contains(listed.Body.String(), "secret-pat") {
		t.Fatalf("list should omit plaintext credentials: %d %s", listed.Code, listed.Body.String())
	}
	probe := doRequest(handler, http.MethodPost, "/api/v1/providers/probe", login.Token, []byte(fmt.Sprintf(`{"site_type":"newapi","base_url":%q}`, site.URL)))
	if probe.Code != http.StatusOK || !strings.Contains(probe.Body.String(), `"check_in":true`) || !strings.Contains(probe.Body.String(), `"detected_auto":false`) || !strings.Contains(probe.Body.String(), `"recommendations"`) {
		t.Fatalf("probe failed: %d %s", probe.Code, probe.Body.String())
	}
	autoProbe := doRequest(handler, http.MethodPost, "/api/v1/providers/probe", login.Token, []byte(fmt.Sprintf(`{"site_type":"auto","base_url":%q}`, site.URL)))
	if autoProbe.Code != http.StatusOK || !strings.Contains(autoProbe.Body.String(), `"site_type":"newapi"`) || !strings.Contains(autoProbe.Body.String(), `"detected_auto":true`) || !strings.Contains(autoProbe.Body.String(), `"/console/topup"`) {
		t.Fatalf("auto probe failed: %d %s", autoProbe.Code, autoProbe.Body.String())
	}
	badProbe := doRequest(handler, http.MethodPost, "/api/v1/providers/probe", login.Token, []byte(fmt.Sprintf(`{"site_type":"newapi","base_url":%q,"proxy_id":-1}`, site.URL)))
	if badProbe.Code != http.StatusBadRequest {
		t.Fatalf("probe with negative proxy_id should fail with 400: %d %s", badProbe.Code, badProbe.Body.String())
	}
	checkin := doRequest(handler, http.MethodPost, fmt.Sprintf("/api/v1/accounts/%d/checkin", id), login.Token, nil)
	if checkin.Code != http.StatusAccepted {
		t.Fatalf("checkin enqueue: %d %s", checkin.Code, checkin.Body.String())
	}
	var job engine.Job
	if err := json.Unmarshal(checkin.Body.Bytes(), &job); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		status := doRequest(handler, http.MethodGet, "/api/v1/jobs/"+job.ID, login.Token, nil)
		if status.Code == http.StatusOK {
			_ = json.Unmarshal(status.Body.Bytes(), &job)
			if job.Status == engine.JobSucceeded || job.Status == engine.JobAlreadyCheckedIn {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if job.Status != engine.JobAlreadyCheckedIn {
		t.Fatalf("check-in job expected already_checked_in: %+v", job)
	}
	logs := doRequest(handler, http.MethodGet, fmt.Sprintf("/api/v1/accounts/%d/logs", id), login.Token, nil)
	if logs.Code != http.StatusOK || !strings.Contains(logs.Body.String(), `"status":"already_checked_in"`) || !strings.Contains(logs.Body.String(), `"outcome":"already_checked_in"`) {
		t.Fatalf("check-in logs missing rich already_checked_in fields: %d %s", logs.Code, logs.Body.String())
	}
	// Verify post-check-in auto-refresh populated usage_cache before manual refresh endpoint is called.
	afterCheckInList := doRequest(handler, http.MethodGet, "/api/v1/accounts", login.Token, nil)
	if afterCheckInList.Code != http.StatusOK || !strings.Contains(afterCheckInList.Body.String(), `"status":"already_checked_in"`) || !strings.Contains(afterCheckInList.Body.String(), `"username":"api-user"`) {
		t.Fatalf("accounts list should expose already_checked_in and auto-refreshed profile: %d %s", afterCheckInList.Code, afterCheckInList.Body.String())
	}
	refreshed := doRequest(handler, http.MethodPost, fmt.Sprintf("/api/v1/accounts/%d/refresh", id), login.Token, nil)
	if refreshed.Code != http.StatusOK || !strings.Contains(refreshed.Body.String(), "api-user") {
		t.Fatalf("refresh API failed: %d %s", refreshed.Code, refreshed.Body.String())
	}
	updateBody := []byte(fmt.Sprintf(`{"name":"renamed","site_type":"newapi","base_url":%q,"enabled":true,"auth_mode":"token","checkin_mode":"api","checkin_at":"09:30","jitter_minutes":0,"timezone":"Asia/Shanghai"}`, site.URL))
	updated := doRequest(handler, http.MethodPut, fmt.Sprintf("/api/v1/accounts/%d", id), login.Token, updateBody)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), "renamed") {
		t.Fatalf("update should retain vaulted credentials: %d %s", updated.Code, updated.Body.String())
	}
	deleted := doRequest(handler, http.MethodDelete, fmt.Sprintf("/api/v1/accounts/%d", id), login.Token, nil)
	if deleted.Code != http.StatusNoContent {
		t.Fatalf("delete account: %d %s", deleted.Code, deleted.Body.String())
	}
}

type stubBrowserSessions struct {
	resetIDs []int64
}

func (s *stubBrowserSessions) PersistentStatuses() []browser.PersistentStatus { return nil }
func (s *stubBrowserSessions) ResetPersistent(accountID int64) error {
	s.resetIDs = append(s.resetIDs, accountID)
	return nil
}
func (s *stubBrowserSessions) PersistentConfigured(int64) bool { return true }
func (s *stubBrowserSessions) AcquirePersistentTakeover(int64) (browser.Takeover, error) {
	return nil, fmt.Errorf("not implemented")
}

func TestPhase2CapabilitiesMatrixTripartiteDTOAndBrowserSessionReset(t *testing.T) {
	ctx := context.Background()
	vault, err := storage.NewVault(bytes.Repeat([]byte{8}, 32))
	if err != nil {
		t.Fatal(err)
	}
	store, err := storage.Open(t.TempDir(), vault)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	cfg := config.Default()
	authenticator, err := auth.New(auth.Config{AdminToken: "phase2-token", SessionKey: vault.DeriveKey("session-signing")})
	if err != nil {
		t.Fatal(err)
	}
	registry := provider.NewRegistry(newapi.New(nil))
	service := account.NewService(store, registry, nil, nil, cfg.Schedule)
	bm := &stubBrowserSessions{}
	handler := NewWithBrowserSessions(cfg, store, authenticator, registry.All(), service, bm)

	// 1. Capabilities endpoint returns authoritative matrix.
	capsResp := doRequest(handler, http.MethodGet, "/api/v1/system/capabilities", "phase2-token", nil)
	if capsResp.Code != http.StatusOK ||
		!strings.Contains(capsResp.Body.String(), `"default_page_path":"/console"`) ||
		!strings.Contains(capsResp.Body.String(), `"default_page_path":"/dashboard"`) ||
		!strings.Contains(capsResp.Body.String(), `"page_path_presets":["/console","/console/topup"]`) ||
		!strings.Contains(capsResp.Body.String(), `"builtin_api_paths":["/api/v1/user/checkin","/api/v1/checkin","/api/v1/users/checkin","/api/user/checkin"]`) {
		t.Fatalf("unexpected capabilities response: %d %s", capsResp.Code, capsResp.Body.String())
	}

	// 2. Reject invalid capability matrix combination (newapi + token + login).
	invalidCombo := []byte(`{
		"name":"bad-combo",
		"site_type":"newapi",
		"base_url":"https://bad.example.test",
		"enabled":true,
		"auth_mode":"token",
		"checkin_mode":"login",
		"secrets":{"access_token":"tok"}
	}`)
	if res := doRequest(handler, http.MethodPost, "/api/v1/accounts", "phase2-token", invalidCombo); res.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid newapi+token+login combination, got %d %s", res.Code, res.Body.String())
	}

	// 3. Create valid account with tripartite secrets + config and verify configured_secrets & runtime_summary.
	createBody := []byte(`{
		"name":"tripartite",
		"site_type":"newapi",
		"base_url":"https://tri.example.test",
		"enabled":true,
		"auth_mode":"token",
		"checkin_mode":"browser_action",
		"secrets":{"access_token":"super-secret-value"},
		"config":{
			"user_id":"42",
			"checkin":{"page_path":"/welfare"},
			"verification":{"auto_verify":true,"success_selector":".done"},
			"login_selectors":{"username":"#u","submit":"#s"}
		}
	}`)
	created := doRequest(handler, http.MethodPost, "/api/v1/accounts", "phase2-token", createBody)
	if created.Code != http.StatusCreated {
		t.Fatalf("create tripartite account failed: %d %s", created.Code, created.Body.String())
	}
	if strings.Contains(created.Body.String(), "super-secret-value") {
		t.Fatalf("create response leaked plaintext secret: %s", created.Body.String())
	}
	var summary account.Summary
	if err := json.Unmarshal(created.Body.Bytes(), &summary); err != nil {
		t.Fatal(err)
	}
	if !summary.ConfiguredSecrets["access_token"] || summary.Config.UserID != "42" || !summary.Config.Verification.AutoVerify || summary.Config.LoginSelectors.Submit != "#s" {
		t.Fatalf("unexpected tripartite summary: %+v", summary)
	}

	// Seed runtime state (ResidentState + BrowserCookies + non-browser UpstreamUserID).
	if err := store.UpdateAccountRuntimeState(ctx, summary.ID, func(st *storage.AccountRuntimeState) {
		st.ResidentState = json.RawMessage(`{"cookies":[{"name":"sid","value":"res","domain":"tri.example.test","path":"/"}]}`)
		st.BrowserCookies = []provider.ChallengeCookie{{Name: "cf_clearance", Value: "cf1", Domain: ".tri.example.test", Path: "/"}}
		st.UpstreamUserID = "9001"
	}); err != nil {
		t.Fatal(err)
	}

	// Verify runtime_summary reports browser session presence without leaking values.
	listed := doRequest(handler, http.MethodGet, "/api/v1/accounts", "phase2-token", nil)
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), `"has_resident_state":true`) || !strings.Contains(listed.Body.String(), `"has_browser_cookies":true`) || !strings.Contains(listed.Body.String(), `"upstream_user_id":"9001"`) || strings.Contains(listed.Body.String(), "cf1") {
		t.Fatalf("unexpected runtime_summary in list: %d %s", listed.Code, listed.Body.String())
	}

	// 4. DELETE /api/v1/browser/sessions/{id} clears ResidentState + BrowserCookies while preserving secrets & config.
	reset := doRequest(handler, http.MethodDelete, fmt.Sprintf("/api/v1/browser/sessions/%d", summary.ID), "phase2-token", nil)
	if reset.Code != http.StatusNoContent || len(bm.resetIDs) != 1 || bm.resetIDs[0] != summary.ID {
		t.Fatalf("browser session reset failed: code=%d body=%s resetIDs=%v", reset.Code, reset.Body.String(), bm.resetIDs)
	}
	rt, _, err := store.GetAccountRuntimeState(ctx, summary.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rt.ResidentState) != 0 || len(rt.BrowserCookies) != 0 {
		t.Fatalf("browser runtime state was not cleared: %+v", rt)
	}
	if rt.UpstreamUserID != "9001" {
		t.Fatalf("non-browser runtime state was lost: %+v", rt)
	}
	sec, err := store.GetCredential(ctx, summary.ID, "access_token")
	if err != nil || string(sec.Value) != "super-secret-value" {
		t.Fatalf("auth_secrets lost after browser session reset: err=%v val=%q", err, string(sec.Value))
	}
	acctAfter, err := store.GetAccount(ctx, summary.ID)
	if err != nil || acctAfter.Config.UserID != "42" || !acctAfter.Config.Verification.AutoVerify {
		t.Fatalf("account_config lost after browser session reset: err=%v cfg=%+v", err, acctAfter.Config)
	}
}

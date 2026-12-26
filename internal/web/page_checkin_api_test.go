package web

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/account"
	"github.com/5iFish/auto-checkin-hub/internal/auth"
	"github.com/5iFish/auto-checkin-hub/internal/browser"
	"github.com/5iFish/auto-checkin-hub/internal/config"
	"github.com/5iFish/auto-checkin-hub/internal/engine"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/provider/newapi"
	"github.com/5iFish/auto-checkin-hub/internal/provider/sub2api"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

func TestPageCheckInAccountAPIAndDiagnostics(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"success":true,"data":{}}`)
	}))
	defer site.Close()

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
	cfg.Evidence = config.EvidenceConfig{SaveScreenshots: true, ChallengeTraceRetentionDays: 3, ChallengeTraceMaxRows: 42}
	authenticator, err := auth.New(auth.Config{AdminToken: "diag-token", SessionKey: vault.DeriveKey("session-signing")})
	if err != nil {
		t.Fatal(err)
	}
	registry := provider.NewRegistry(newapi.New(site.Client()), sub2api.New(site.Client()))
	runner := engine.NewRunner(store, registry, engine.RunnerOptions{})
	defer runner.Close()
	service := account.NewService(store, registry, runner, nil, cfg.Schedule)
	handler := NewWithAccounts(cfg, store, authenticator, registry.All(), service)

	// 1. Health & System Info include native go-rod CDP browser_engine diagnostic.
	health := doRequest(handler, http.MethodGet, "/api/v1/health", "", nil)
	if health.Code != http.StatusOK || !strings.Contains(health.Body.String(), `"browser_engine"`) || !strings.Contains(health.Body.String(), browser.EngineName) {
		t.Fatalf("health missing browser_engine diagnostic: %d %s", health.Code, health.Body.String())
	}

	loginResp := doRequest(handler, http.MethodPost, "/api/v1/auth/login", "", []byte(`{"admin_token":"diag-token"}`))
	if loginResp.Code != http.StatusOK {
		t.Fatalf("login failed: %d", loginResp.Code)
	}
	var login struct{ Token string }
	_ = json.Unmarshal(loginResp.Body.Bytes(), &login)

	info := doRequest(handler, http.MethodGet, "/api/v1/system/info", login.Token, nil)
	if info.Code != http.StatusOK || !strings.Contains(info.Body.String(), `"browser_engine"`) || !strings.Contains(info.Body.String(), browser.EngineName) {
		t.Fatalf("system info missing browser_engine diagnostic: %d %s", info.Code, info.Body.String())
	}

	for _, want := range []string{`"screenshots_enabled":true`, `"challenge_trace_retention_days":3`, `"challenge_trace_max_rows":42`} {
		if !strings.Contains(info.Body.String(), want) {
			t.Fatalf("system info must report %s, got %s", want, info.Body.String())
		}
	}
	prefs := doRequest(handler, http.MethodGet, "/api/v1/evidence-preferences", login.Token, nil)
	if prefs.Code != http.StatusOK || !strings.Contains(prefs.Body.String(), `"retain_redacted_screenshots":true`) {
		t.Fatal("missing configured screenshot default")
	}

	// 2. Create NewAPI page check-in account with ONLY config.checkin.page_path (minimal config).
	createBody := []byte(fmt.Sprintf(`{
		"name":"page-newapi",
		"site_type":"newapi",
		"base_url":%q,
		"enabled":true,
		"auth_mode":"token",
		"checkin_mode":"browser_action",
		"checkin_at":"09:00",
		"jitter_minutes":5,
		"timezone":"Asia/Shanghai",
		"secrets":{"access_token":"secret-token"},
		"config":{"checkin":{"page_path":"/welfare"}}
	}`, site.URL))
	created := doRequest(handler, http.MethodPost, "/api/v1/accounts", login.Token, createBody)
	if created.Code != http.StatusCreated {
		t.Fatalf("create minimal page check-in account failed: %d %s", created.Code, created.Body.String())
	}
	var acc struct{ ID int64 }
	_ = json.Unmarshal(created.Body.Bytes(), &acc)

	// 3. List accounts returns structured config.checkin.page_path and configured_secrets while omitting secrets.
	listed := doRequest(handler, http.MethodGet, "/api/v1/accounts", login.Token, nil)
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), `"/welfare"`) || !strings.Contains(listed.Body.String(), `"access_token":true`) || strings.Contains(listed.Body.String(), "secret-token") {
		t.Fatalf("unexpected account list: %d %s", listed.Code, listed.Body.String())
	}

	// 4. Update with optional advanced fields, then clear them directly via config without losing secret token or custom path.
	updateBody := []byte(fmt.Sprintf(`{
		"name":"page-newapi",
		"site_type":"newapi",
		"base_url":%q,
		"enabled":true,
		"auth_mode":"token",
		"checkin_mode":"browser_action",
		"checkin_at":"09:00",
		"jitter_minutes":5,
		"timezone":"Asia/Shanghai",
		"config":{
			"checkin":{"page_path":"/welfare"},
			"verification":{
				"auto_verify":true,
				"response_url":"/api/welfare/claim",
				"response_success_key":"ok",
				"challenge_success_selector":".verified",
				"success_selector":".done",
				"already_selector":".already"
			},
			"browser_spa":{
				"local_token_key":"auth_token",
				"session_token_key":"gy_tok",
				"user_id_key":"user_id",
				"user_json_key":"auth_user"
			}
		}
	}`, site.URL))
	updated := doRequest(handler, http.MethodPut, fmt.Sprintf("/api/v1/accounts/%d", acc.ID), login.Token, updateBody)
	if updated.Code != http.StatusOK {
		t.Fatalf("update with advanced fields failed: %d %s", updated.Code, updated.Body.String())
	}
	listed2 := doRequest(handler, http.MethodGet, "/api/v1/accounts", login.Token, nil)
	for _, want := range []string{`"/welfare"`, `"auto_verify":true`, `"/api/welfare/claim"`, `"ok"`, `"challenge_success_selector":".verified"`, `"success_selector":".done"`, `".already"`, `"auth_token"`, `"gy_tok"`, `"user_id"`, `"auth_user"`} {
		if !strings.Contains(listed2.Body.String(), want) {
			t.Fatalf("expected %s in account summary: %s", want, listed2.Body.String())
		}
	}

	clearBody := []byte(fmt.Sprintf(`{
		"name":"page-newapi",
		"site_type":"newapi",
		"base_url":%q,
		"enabled":true,
		"auth_mode":"token",
		"checkin_mode":"browser_action",
		"checkin_at":"09:00",
		"jitter_minutes":5,
		"timezone":"Asia/Shanghai",
		"config":{
			"checkin":{"page_path":"/welfare"},
			"verification":{
				"auto_verify":false,
				"success_selector":".done"
			},
			"browser_spa":{}
		}
	}`, site.URL))
	cleared := doRequest(handler, http.MethodPut, fmt.Sprintf("/api/v1/accounts/%d", acc.ID), login.Token, clearBody)
	if cleared.Code != http.StatusOK {
		t.Fatalf("clear optional fields failed: %d %s", cleared.Code, cleared.Body.String())
	}
	listed3 := doRequest(handler, http.MethodGet, "/api/v1/accounts", login.Token, nil)
	if strings.Contains(listed3.Body.String(), "/api/welfare/claim") || strings.Contains(listed3.Body.String(), ".already") || strings.Contains(listed3.Body.String(), `"local_token_key"`) || strings.Contains(listed3.Body.String(), `"session_token_key"`) || strings.Contains(listed3.Body.String(), `"user_id_key"`) || strings.Contains(listed3.Body.String(), `"user_json_key"`) || !strings.Contains(listed3.Body.String(), `"/welfare"`) {
		t.Fatalf("expected cleared fields removed while keeping /welfare: %s", listed3.Body.String())
	}
	if strings.Contains(listed3.Body.String(), ".verified") || strings.Contains(listed3.Body.String(), `"auto_verify":true`) || !strings.Contains(listed3.Body.String(), `"success_selector":".done"`) {
		t.Fatalf("clearing challenge selector and auto_verify must preserve explicit check-in selector: %s", listed3.Body.String())
	}
	// Secret token must still be preserved!
	tok, err := store.GetCredential(context.Background(), acc.ID, "access_token")
	if err != nil || string(tok.Value) != "secret-token" {
		t.Fatalf("secret access_token lost after clearing optional fields: %v", err)
	}

	// 5. Challenge traces expose engine + evidence_level + evidence_summary.
	_, err = store.SaveChallengeTrace(context.Background(), storage.ChallengeTrace{
		AccountID:     acc.ID,
		ChallengeType: "browser_action",
		Status:        "succeeded",
		Metadata: map[string]any{
			"engine":           browser.EngineName,
			"evidence_level":   "dom_state",
			"evidence_summary": "check-in button transitioned to disabled",
		},
		CreatedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	traces := doRequest(handler, http.MethodGet, fmt.Sprintf("/api/v1/challenge-traces?account_id=%d", acc.ID), login.Token, nil)
	if traces.Code != http.StatusOK || !strings.Contains(traces.Body.String(), `"dom_state"`) || !strings.Contains(traces.Body.String(), browser.EngineName) {
		t.Fatalf("challenge traces missing engine/evidence metadata: %d %s", traces.Code, traces.Body.String())
	}

	// 6. Concurrent /api/v1/health probes coalesce cleanly without racing.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res := doRequest(handler, http.MethodGet, "/api/v1/health", "", nil)
			if res.Code != http.StatusOK {
				t.Errorf("concurrent health returned %d", res.Code)
			}
		}()
	}
	wg.Wait()
}

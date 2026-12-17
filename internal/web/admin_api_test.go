package web

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/auth"
	"github.com/5iFish/auto-checkin-hub/internal/config"
	"github.com/5iFish/auto-checkin-hub/internal/notify"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

func adminHandler(t *testing.T) (http.Handler, *storage.Store) {
	t.Helper()
	v, _ := storage.NewVault(bytes.Repeat([]byte{5}, 32))
	s, e := storage.Open(t.TempDir(), v)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { s.Close() })
	a, e := auth.New(auth.Config{AdminToken: "test-administrator", SessionKey: v.DeriveKey("session")})
	if e != nil {
		t.Fatal(e)
	}
	return NewWithAccounts(config.Default(), s, a, nil, nil, notify.New(s, nil)), s
}
func TestAdminAPICRUDAndAuthentication(t *testing.T) {
	handler, store := adminHandler(t)
	ctx := context.Background()
	modelServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models" || r.Header.Get("Authorization") != "Bearer llm-private-secret" {
			t.Errorf("unexpected model request: %s %s", r.URL.Path, r.Header.Get("Authorization"))
		}
		fmt.Fprint(w, `{"data":[{"id":"vision"},{"id":"vision2"}]}`)
	}))
	defer modelServer.Close()
	for _, path := range []string{"llm-providers", "proxies", "notify-channels", "challenge-traces"} {
		if got := doRequest(handler, "GET", "/api/v1/"+path, "", nil); got.Code != 401 {
			t.Fatalf("%s not protected: %d", path, got.Code)
		}
	}
	if got := doRequest(handler, "POST", "/api/v1/llm-models", "", []byte(`{"base_url":"https://example.com/v1","api_key":"secret"}`)); got.Code != 401 {
		t.Fatalf("model list endpoint is not protected: %d", got.Code)
	}
	modelList := doRequest(handler, "POST", "/api/v1/llm-models", "test-administrator", []byte(fmt.Sprintf(`{"base_url":%q,"api_key":"llm-private-secret"}`, modelServer.URL+"/v1")))
	if modelList.Code != 200 || !strings.Contains(modelList.Body.String(), `"vision"`) || strings.Contains(modelList.Body.String(), "llm-private-secret") {
		t.Fatalf("model list response: %d %s", modelList.Code, modelList.Body.String())
	}
	for _, tc := range []struct{ path, create, update string }{
		{"llm-providers", fmt.Sprintf(`{"name":"vision","provider_type":"openai","config":{"base_url":%q,"model":"vision"},"api_key":"llm-private-secret","enabled":true}`, modelServer.URL+"/v1"), fmt.Sprintf(`{"name":"vision2","provider_type":"openai","config":{"base_url":%q,"model":"vision2"},"enabled":true}`, modelServer.URL+"/v1")},
		{"proxies", `{"name":"proxy","url":"http://user:proxy-private-secret@localhost:9090","enabled":true}`, `{"name":"proxy2","url":"http://localhost:9090","enabled":true}`},
		{"notify-channels", `{"name":"notify","type":"webhook","secrets":{"webhook_url":"https://example.com/notify-private-secret"},"enabled":true}`, `{"name":"notify2","type":"webhook","enabled":true}`},
	} {
		t.Run(tc.path, func(t *testing.T) {
			res := doRequest(handler, "POST", "/api/v1/"+tc.path, "test-administrator", []byte(tc.create))
			if res.Code != 201 {
				t.Fatalf("create: %d %s", res.Code, res.Body.String())
			}
			var item struct {
				ID int64 `json:"id"`
			}
			json.Unmarshal(res.Body.Bytes(), &item)
			list := doRequest(handler, "GET", "/api/v1/"+tc.path, "test-administrator", nil)
			if list.Code != 200 || strings.Contains(list.Body.String(), "private-secret") || strings.Contains(res.Body.String(), "private-secret") {
				t.Fatal("list/create leaked secret")
			}
			path := fmt.Sprintf("/api/v1/%s/%d", tc.path, item.ID)
			res = doRequest(handler, "PUT", path, "test-administrator", []byte(tc.update))
			if res.Code != 200 {
				t.Fatalf("update: %d %s", res.Code, res.Body.String())
			}
			switch tc.path {
			case "llm-providers":
				record, _ := store.GetLLMProvider(ctx, item.ID, true)
				if record.APIKey != "llm-private-secret" {
					t.Fatal("lost LLM secret")
				}
			case "proxies":
				record, _ := store.GetProxy(ctx, item.ID)
				if record.Password != "proxy-private-secret" {
					t.Fatal("lost proxy password")
				}
			case "notify-channels":
				record, _ := store.GetNotifyChannel(ctx, item.ID, true)
				if record.Secrets["webhook_url"] != "https://example.com/notify-private-secret" {
					t.Fatal("lost webhook secret")
				}
			}
			if res := doRequest(handler, "DELETE", path, "test-administrator", nil); res.Code != 204 {
				t.Fatalf("delete: %d", res.Code)
			}
			if res := doRequest(handler, "DELETE", path, "test-administrator", nil); res.Code != 404 {
				t.Fatalf("missing: %d", res.Code)
			}
		})
	}
	id, _ := store.CreateAccount(ctx, "account", "newapi", "https://example.com")
	_, err := store.SaveChallengeTrace(ctx, storage.ChallengeTrace{AccountID: id, ChallengeType: "waf", Status: "done", Metadata: map[string]any{"step": 1, "action": "passive"}, Evidence: []byte("redacted screenshot")})
	if err != nil {
		t.Fatal(err)
	}
	trace := doRequest(handler, "GET", fmt.Sprintf("/api/v1/challenge-traces?account_id=%d", id), "test-administrator", nil)
	if trace.Code != 200 || strings.Contains(trace.Body.String(), "screenshot_data_url") || !strings.Contains(trace.Body.String(), "has_screenshot") {
		t.Fatalf("trace: %s", trace.Body.String())
	}
	screenshot := doRequest(handler, "GET", fmt.Sprintf("/api/v1/challenge-traces/%d/screenshot", 1), "test-administrator", nil)
	if screenshot.Code != 200 || !strings.Contains(screenshot.Body.String(), "screenshot_data_url") {
		t.Fatalf("screenshot: %d %s", screenshot.Code, screenshot.Body.String())
	}
	if got := doRequest(handler, "GET", "/api/v1/challenge-traces/1/screenshot", "", nil); got.Code != 401 {
		t.Fatalf("screenshot endpoint is not protected: %d", got.Code)
	}
	if got := doRequest(handler, "GET", "/api/v1/challenge-traces?account_id=bad", "test-administrator", nil); got.Code != 400 {
		t.Fatal("invalid filter")
	}
}

func TestAdminVisualAndNotificationTests(t *testing.T) {
	handler, store := adminHandler(t)
	ctx := context.Background()
	vlm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		messages := body["messages"].([]any)
		blocks := messages[1].(map[string]any)["content"].([]any)
		raw := blocks[1].(map[string]any)["image_url"].(map[string]any)["url"].(string)
		data, _ := base64.StdEncoding.DecodeString(strings.SplitN(raw, ",", 2)[1])
		img, err := png.Decode(bytes.NewReader(data))
		if err != nil {
			t.Error(err)
			return
		}
		red, _, blue, _ := img.At(15, 15).RGBA()
		mark := 2
		if red > blue {
			mark = 1
		}
		answer := fmt.Sprintf(`{"action":"click_mark","mark_id":%d}`, mark)
		json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]any{"content": answer}}}})
	}))
	defer vlm.Close()
	id, err := store.CreateLLMProvider(ctx, storage.LLMProvider{Name: "visual-test", ProviderType: "openai", Enabled: true, Config: map[string]any{"base_url": vlm.URL, "model": "test"}})
	if err != nil {
		t.Fatal(err)
	}
	got := doRequest(handler, "POST", fmt.Sprintf("/api/v1/llm-providers/%d/test", id), "test-administrator", nil)
	if got.Code != 200 {
		t.Fatalf("visual: %s", got.Body.String())
	}
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, `{}`) }))
	defer sink.Close()
	nid, err := store.CreateNotifyChannel(ctx, storage.NotifyChannel{Name: "test", Type: "webhook", Enabled: true, Secrets: map[string]string{"webhook_url": sink.URL}})
	if err != nil {
		t.Fatal(err)
	}
	got = doRequest(handler, "POST", fmt.Sprintf("/api/v1/notify-channels/%d/test", nid), "test-administrator", nil)
	if got.Code != 200 {
		t.Fatalf("notify: %s", got.Body.String())
	}
	_, err = store.SaveChallengeTrace(ctx, storage.ChallengeTrace{ChallengeType: "old", Status: "done", CreatedAt: time.Now().Add(-8 * 24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if removed, err := store.CleanupChallengeTraces(ctx, time.Now()); err != nil || removed != 1 {
		t.Fatalf("cleanup=%d %v", removed, err)
	}
}

func TestProxyAPIScopeAndLegacyAccountIDCompatibility(t *testing.T) {
	handler, store := adminHandler(t)
	ctx := context.Background()

	// Creating a proxy without account_id stores AccountID==0 (unbound, never global).
	created := doRequest(handler, http.MethodPost, "/api/v1/proxies", "test-administrator", []byte(`{"name":"pool-a","url":"http://127.0.0.1:7892","enabled":true}`))
	if created.Code != http.StatusCreated {
		t.Fatalf("create unbound proxy: %d %s", created.Code, created.Body.String())
	}
	var poolProxy storage.Proxy
	if err := json.Unmarshal(created.Body.Bytes(), &poolProxy); err != nil {
		t.Fatal(err)
	}
	if poolProxy.AccountID != 0 {
		t.Fatalf("expected unbound AccountID=0, got %+v", poolProxy)
	}

	// Negative account_id must be rejected on create and update.
	if bad := doRequest(handler, http.MethodPost, "/api/v1/proxies", "test-administrator", []byte(`{"name":"neg","url":"http://127.0.0.1:7892","account_id":-1,"enabled":true}`)); bad.Code != http.StatusBadRequest {
		t.Fatalf("negative account_id create should return 400, got %d %s", bad.Code, bad.Body.String())
	}

	// Legacy per-account proxy keeps AccountID when omitted on update, and clears when explicitly set to 0.
	legacyRes := doRequest(handler, http.MethodPost, "/api/v1/proxies", "test-administrator", []byte(`{"name":"legacy","url":"http://127.0.0.1:7893","account_id":7,"enabled":true}`))
	if legacyRes.Code != http.StatusCreated {
		t.Fatalf("create legacy proxy: %d %s", legacyRes.Code, legacyRes.Body.String())
	}
	var legacyProxy storage.Proxy
	if err := json.Unmarshal(legacyRes.Body.Bytes(), &legacyProxy); err != nil {
		t.Fatal(err)
	}
	if legacyProxy.AccountID != 7 {
		t.Fatalf("expected legacy AccountID=7, got %+v", legacyProxy)
	}

	if badUpd := doRequest(handler, http.MethodPut, fmt.Sprintf("/api/v1/proxies/%d", legacyProxy.ID), "test-administrator", []byte(`{"name":"legacy","url":"http://127.0.0.1:7893","account_id":-1,"enabled":true}`)); badUpd.Code != http.StatusBadRequest {
		t.Fatalf("negative account_id update should return 400, got %d %s", badUpd.Code, badUpd.Body.String())
	}

	keepRes := doRequest(handler, http.MethodPut, fmt.Sprintf("/api/v1/proxies/%d", legacyProxy.ID), "test-administrator", []byte(`{"name":"legacy-renamed","url":"http://127.0.0.1:7893","enabled":true}`))
	if keepRes.Code != http.StatusOK {
		t.Fatalf("update legacy proxy without account_id: %d %s", keepRes.Code, keepRes.Body.String())
	}
	stored, err := store.GetProxy(ctx, legacyProxy.ID)
	if err != nil || stored.AccountID != 7 || stored.Name != "legacy-renamed" {
		t.Fatalf("omitting account_id on update must preserve legacy AccountID=7: %+v err=%v", stored, err)
	}

	clearRes := doRequest(handler, http.MethodPut, fmt.Sprintf("/api/v1/proxies/%d", legacyProxy.ID), "test-administrator", []byte(`{"name":"legacy-unbound","url":"http://127.0.0.1:7893","account_id":0,"enabled":true}`))
	if clearRes.Code != http.StatusOK {
		t.Fatalf("clear legacy account_id: %d %s", clearRes.Code, clearRes.Body.String())
	}
	stored, err = store.GetProxy(ctx, legacyProxy.ID)
	if err != nil || stored.AccountID != 0 {
		t.Fatalf("explicit account_id=0 must clear legacy binding: %+v err=%v", stored, err)
	}

	// List endpoint reports bound_accounts strictly from accounts.proxy_id.
	if _, err := store.CreateAccountWithOptions(ctx, storage.AccountInput{
		Name: "bound-acc", SiteType: "newapi", BaseURL: "https://bound.example", Enabled: true,
		AuthMode: "token", CheckInMode: "api", CheckInAt: "09:00", Timezone: "Asia/Shanghai", ProxyID: poolProxy.ID,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateAccount(ctx, "direct-acc", "sub2api", "https://direct.example"); err != nil {
		t.Fatal(err)
	}
	listed := doRequest(handler, http.MethodGet, "/api/v1/proxies", "test-administrator", nil)
	if listed.Code != http.StatusOK {
		t.Fatalf("list proxies: %d %s", listed.Code, listed.Body.String())
	}
	var payload struct {
		Proxies []storage.Proxy `json:"proxies"`
	}
	if err := json.Unmarshal(listed.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	var foundPool *storage.Proxy
	for i := range payload.Proxies {
		if payload.Proxies[i].ID == poolProxy.ID {
			foundPool = &payload.Proxies[i]
		}
	}
	if foundPool == nil || len(foundPool.BoundAccounts) != 1 || foundPool.BoundAccounts[0] != "bound-acc" {
		t.Fatalf("unexpected bound_accounts for pool proxy: %+v", foundPool)
	}
}

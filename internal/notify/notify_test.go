package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

func TestChannelsAndSignatures(t *testing.T) {
	for _, kind := range []string{"telegram", "feishu", "wecom", "webhook"} {
		t.Run(kind, func(t *testing.T) {
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if r.Method != "POST" {
					t.Error("not POST")
				}
				body, _ := io.ReadAll(r.Body)
				var payload map[string]any
				if err := json.Unmarshal(body, &payload); err != nil {
					t.Fatal(err)
				}
				switch kind {
				case "telegram":
					if r.URL.Path != "/botsecret/sendMessage" || payload["chat_id"] != "123" || payload["text"] != "通知" {
						t.Errorf("invalid Telegram request: %s", body)
					}
				case "feishu":
					mac := hmac.New(sha256.New, []byte("12345\nsecret"))
					if payload["sign"] != base64.StdEncoding.EncodeToString(mac.Sum(nil)) || payload["msg_type"] != "text" {
						t.Errorf("invalid Feishu signature: %s", body)
					}
				case "wecom":
					if payload["msgtype"] != "text" {
						t.Errorf("invalid WeCom request: %s", body)
					}
				case "webhook":
					mac := hmac.New(sha256.New, []byte("secret"))
					mac.Write(body)
					if r.Header.Get("X-Ach-Signature") != "sha256="+hex.EncodeToString(mac.Sum(nil)) || r.Header.Get("X-Custom") != "custom-secret" {
						t.Error("invalid webhook headers")
					}
				}
				io.WriteString(w, `{"ok":true,"errcode":0}`)
			}))
			defer server.Close()
			engine := New(nil, server.Client())
			engine.now = func() time.Time { return time.Unix(12345, 0) }
			channel := storage.NotifyChannel{Type: kind, Enabled: true, Config: map[string]any{"chat_id": "123", "api_base_url": server.URL}, Secrets: map[string]string{"bot_token": "secret", "webhook_url": server.URL, "signing_secret": "secret", "hmac_secret": "secret", "headers_json": `{"X-Custom":"custom-secret"}`}}
			if err := engine.sendChannel(context.Background(), channel, "通知"); err != nil {
				t.Fatal(err)
			}
			if calls != 1 {
				t.Fatalf("calls=%d", calls)
			}
		})
	}
}

func TestDeliveryFailureAndRedirect(t *testing.T) {
	leaked := false
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { leaked = true }))
	defer target.Close()
	for _, body := range []string{
		`{"ok":false}`,
		`{"ok":"false"}`,
		`{"success":false}`,
		`{"success":"false"}`,
		`{"succeeded":false}`,
		`{"status":"failed"}`,
		`{"errcode":400}`,
		`{"errcode":"40001"}`,
		`{"code":100}`,
		`{"code":"40001"}`,
		`{"StatusCode":500}`,
		`{"error":"invalid webhook token"}`,
		`<!doctype html><html><body>502 Bad Gateway</body></html>`,
		`<html><head><title>Blocked</title></head><body>Denied</body></html>`,
		`<h1>Bad Gateway</h1>`,
		`{"ok":`,
		`Bad Gateway`,
		`null`,
		"redirect",
	} {
		t.Run(body, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if body == "redirect" {
					http.Redirect(w, r, target.URL, 307)
					return
				}
				io.WriteString(w, body)
			}))
			defer server.Close()
			err := New(nil, server.Client()).sendChannel(context.Background(), storage.NotifyChannel{Type: "webhook", Enabled: true, Secrets: map[string]string{"webhook_url": server.URL}}, "test")
			if err == nil {
				t.Fatalf("expected delivery failure for body %q", body)
			}
		})
	}
	if leaked {
		t.Fatal("redirect leaked notification")
	}

	// Plain-text webhook acknowledgements like "ok" / "success" / "" must still be accepted.
	for _, okBody := range []string{"", "ok", "OK", "success", `{"code":"0","success":true}`, `{"code":200,"status":"ok"}`} {
		t.Run("accept/"+okBody, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				io.WriteString(w, okBody)
			}))
			defer server.Close()
			if err := New(nil, server.Client()).sendChannel(context.Background(), storage.NotifyChannel{Type: "webhook", Enabled: true, Secrets: map[string]string{"webhook_url": server.URL}}, "test"); err != nil {
				t.Fatalf("unexpected delivery failure for %q: %v", okBody, err)
			}
		})
	}
}

func TestNotificationResponseContracts(t *testing.T) {
	for _, tc := range []struct{ kind, contentType, body string }{
		{"webhook", "application/json", "ok"},
		{"webhook", "text/html", "success"},
		{"webhook", "text/plain", "<h1>Bad Gateway</h1>"},
		{"feishu", "text/plain", "ok"},
		{"wecom", "application/json", ""},
		{"telegram", "application/json", `{"ok":`},
	} {
		t.Run(tc.kind+"/"+tc.contentType, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", tc.contentType)
				io.WriteString(w, tc.body)
			}))
			defer server.Close()
			channel := storage.NotifyChannel{Type: tc.kind, Enabled: true, Config: map[string]any{"chat_id": "123", "api_base_url": server.URL}, Secrets: map[string]string{"bot_token": "secret", "webhook_url": server.URL}}
			if err := New(nil, server.Client()).sendChannel(context.Background(), channel, "test"); err == nil {
				t.Fatalf("accepted %q", tc.body)
			}
		})
	}
}

func TestStoreEncryptedCRUDAndTest(t *testing.T) {
	vault, _ := storage.NewVault(bytes.Repeat([]byte{7}, 32))
	store, err := storage.Open(t.TempDir(), vault)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	count := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { count++; io.WriteString(w, `{}`) }))
	defer server.Close()
	secret := server.URL + "/sensitive-webhook-token"
	id, err := store.CreateNotifyChannel(ctx, storage.NotifyChannel{Name: "webhook", Type: "webhook", Enabled: true, Secrets: map[string]string{"webhook_url": secret}})
	if err != nil {
		t.Fatal(err)
	}
	var cipher []byte
	var config string
	if err := store.DB().QueryRow(`SELECT secret_ciphertext, config_json FROM notify_channels WHERE id=?`, id).Scan(&cipher, &config); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(cipher, []byte(secret)) || strings.Contains(config, secret) {
		t.Fatal("plaintext persisted")
	}
	items, err := store.ListNotifyChannels(ctx)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(items)
	if bytes.Contains(raw, []byte(secret)) || len(items[0].Secrets) > 0 {
		t.Fatal("secret leaked in list")
	}
	item := items[0]
	item.Name = "updated"
	item.Secrets = map[string]string{"webhook_url": ""}
	if err := store.UpdateNotifyChannel(ctx, item); err != nil {
		t.Fatal(err)
	}
	updated, err := store.GetNotifyChannel(ctx, id, true)
	if err != nil || updated.Secrets["webhook_url"] != secret {
		t.Fatalf("secret not preserved: %v", err)
	}
	if err := New(store, server.Client()).TestChannel(ctx, id); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatal("test not delivered")
	}
	if err := store.DeleteNotifyChannel(ctx, id); err != nil {
		t.Fatal(err)
	}
}

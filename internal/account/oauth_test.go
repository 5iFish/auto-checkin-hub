package account

import (
	"context"
	"testing"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/provider/newapi"
	"github.com/5iFish/auto-checkin-hub/internal/provider/sub2api"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

func TestOAuthAccountValidationAndUpdatePreservesSecrets(t *testing.T) {
	ctx := context.Background()
	store := testSub2Store(t)
	service := NewService(store, provider.NewRegistry(newapi.New(nil), sub2api.New(nil)), nil, nil)

	// 1. 仅填 oauth_username + oauth_password（无 oauth_cookie）校验通过
	created, err := service.Create(ctx, Input{
		Name:     "oauth-linuxdo",
		SiteType: provider.SiteNewAPI,
		BaseURL:  "https://newapi.example",
		AuthMode: "oauth",
		Config:   &storage.AccountConfig{OAuthProvider: "linuxdo"},
		Secrets: map[string]string{
			"oauth_username":    "alice@example.com",
			"oauth_password":    "s3cr3t-pass",
			"oauth_totp_secret": "JBSWY3DPEHPK3PXP",
		},
	})
	if err != nil {
		t.Fatalf("expected oauth username/password without cookie to pass: %v", err)
	}

	// List 返回明文 config.oauth_provider 与 configured_secrets 布尔态，不回显密钥
	list, err := service.List(ctx)
	if err != nil || len(list) != 1 || list[0].Config.OAuthProvider != "linuxdo" {
		t.Fatalf("expected config.oauth_provider=linuxdo in summary, got %+v err=%v", list, err)
	}
	if !list[0].ConfiguredSecrets["oauth_username"] || !list[0].ConfiguredSecrets["oauth_password"] || !list[0].ConfiguredSecrets["oauth_totp_secret"] {
		t.Fatalf("expected configured_secrets flags, got %+v", list[0].ConfiguredSecrets)
	}

	// 2. 仅填 oauth_cookie（向后兼容）校验通过
	if _, err := service.Create(ctx, Input{
		Name:     "oauth-cookie-only",
		SiteType: provider.SiteSub2API,
		BaseURL:  "https://sub2.example",
		AuthMode: "oauth",
		Config:   &storage.AccountConfig{OAuthProvider: "github"},
		Secrets: map[string]string{
			"oauth_cookie": "user_session=abc",
		},
	}); err != nil {
		t.Fatalf("expected oauth cookie only to pass: %v", err)
	}

	// 3. 全空或缺少密码时报错
	for _, tc := range []struct {
		name     string
		provider string
		secrets  map[string]string
	}{
		{"all-empty", "", map[string]string{}},
		{"provider-only", "github", map[string]string{}},
		{"username-only", "github", map[string]string{"oauth_username": "alice"}},
		{"password-only", "github", map[string]string{"oauth_password": "secret"}},
		{"invalid-provider", "google", map[string]string{"oauth_username": "alice", "oauth_password": "secret"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := service.Create(ctx, Input{
				Name:     "bad-" + tc.name,
				SiteType: provider.SiteNewAPI,
				BaseURL:  "https://newapi.example",
				AuthMode: "oauth",
				Config:   &storage.AccountConfig{OAuthProvider: tc.provider},
				Secrets:  tc.secrets,
			}); err == nil {
				t.Fatalf("expected error for case %s", tc.name)
			}
		})
	}

	// 4. 编辑账号时留空敏感字段，保留已加密保存的旧凭据；非敏感配置保存在 accounts.config_json
	updated, err := service.Update(ctx, created.ID, Input{
		Name:     "oauth-linuxdo-renamed",
		SiteType: provider.SiteNewAPI,
		BaseURL:  "https://newapi.example",
		AuthMode: "oauth",
		Config:   &storage.AccountConfig{OAuthProvider: "linuxdo"},
	})
	if err != nil {
		t.Fatalf("update without re-entering secrets failed: %v", err)
	}
	if updated.Config.OAuthProvider != "linuxdo" {
		t.Fatalf("config.oauth_provider not preserved: %+v", updated.Config)
	}
	for key, want := range map[string]string{
		"oauth_username":    "alice@example.com",
		"oauth_password":    "s3cr3t-pass",
		"oauth_totp_secret": "JBSWY3DPEHPK3PXP",
	} {
		rec, err := store.GetCredential(ctx, created.ID, key)
		if err != nil || string(rec.Value) != want {
			t.Fatalf("credential %s not preserved: got %q err=%v", key, string(rec.Value), err)
		}
	}
	if _, err := store.GetCredential(ctx, created.ID, "oauth_provider"); err == nil {
		t.Fatal("oauth_provider must not be stored in encrypted credentials table")
	}
}

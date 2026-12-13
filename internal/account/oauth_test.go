package account

import (
	"context"
	"testing"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/provider/newapi"
	"github.com/5iFish/auto-checkin-hub/internal/provider/sub2api"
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
		Credentials: map[string]string{
			"oauth_provider":    "linuxdo",
			"oauth_username":    "alice@example.com",
			"oauth_password":    "s3cr3t-pass",
			"oauth_totp_secret": "JBSWY3DPEHPK3PXP",
		},
	})
	if err != nil {
		t.Fatalf("expected oauth username/password without cookie to pass: %v", err)
	}

	// List 返回非敏感 oauth_provider 供前端回填
	list, err := service.List(ctx)
	if err != nil || len(list) != 1 || list[0].OAuthProvider != "linuxdo" {
		t.Fatalf("expected oauth_provider=linuxdo in summary, got %+v err=%v", list, err)
	}

	// 2. 仅填 oauth_cookie（向后兼容）校验通过
	if _, err := service.Create(ctx, Input{
		Name:     "oauth-cookie-only",
		SiteType: provider.SiteSub2API,
		BaseURL:  "https://sub2.example",
		AuthMode: "oauth",
		Credentials: map[string]string{
			"oauth_provider": "github",
			"oauth_cookie":   "user_session=abc",
		},
	}); err != nil {
		t.Fatalf("expected oauth cookie only to pass: %v", err)
	}

	// 3. 全空或缺少密码时报错
	for _, tc := range []struct {
		name  string
		creds map[string]string
	}{
		{"all-empty", map[string]string{}},
		{"provider-only", map[string]string{"oauth_provider": "github"}},
		{"username-only", map[string]string{"oauth_provider": "github", "oauth_username": "alice"}},
		{"password-only", map[string]string{"oauth_provider": "github", "oauth_password": "secret"}},
		{"invalid-provider", map[string]string{"oauth_provider": "google", "oauth_username": "alice", "oauth_password": "secret"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := service.Create(ctx, Input{
				Name:        "bad-" + tc.name,
				SiteType:    provider.SiteNewAPI,
				BaseURL:     "https://newapi.example",
				AuthMode:    "oauth",
				Credentials: tc.creds,
			}); err == nil {
				t.Fatalf("expected error for case %s", tc.name)
			}
		})
	}

	// 4. 编辑账号时留空敏感字段，保留已加密保存的旧凭据
	if _, err := service.Update(ctx, created.ID, Input{
		Name:     "oauth-linuxdo-renamed",
		SiteType: provider.SiteNewAPI,
		BaseURL:  "https://newapi.example",
		AuthMode: "oauth",
		Credentials: map[string]string{
			"oauth_provider": "linuxdo",
		},
	}); err != nil {
		t.Fatalf("update without re-entering secrets failed: %v", err)
	}
	for key, want := range map[string]string{
		"oauth_provider":    "linuxdo",
		"oauth_username":    "alice@example.com",
		"oauth_password":    "s3cr3t-pass",
		"oauth_totp_secret": "JBSWY3DPEHPK3PXP",
	} {
		rec, err := store.GetCredential(ctx, created.ID, key)
		if err != nil || string(rec.Value) != want {
			t.Fatalf("credential %s not preserved: got %q err=%v", key, string(rec.Value), err)
		}
	}
}

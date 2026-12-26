package account

import (
	"context"
	"testing"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/provider/newapi"
	"github.com/5iFish/auto-checkin-hub/internal/provider/sub2api"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

func TestCapabilityMatrixRejectsInvalidCombinationsAndSecrets(t *testing.T) {
	ctx := context.Background()
	store := testSub2Store(t)
	service := NewService(store, provider.NewRegistry(newapi.New(nil), sub2api.New(nil)), nil, nil)

	invalidCases := []struct {
		name  string
		input Input
	}{
		{
			name: "newapi token login unsupported",
			input: Input{
				Name: "bad-1", SiteType: provider.SiteNewAPI, BaseURL: "https://newapi.example",
				AuthMode: "token", CheckInMode: "login",
				Secrets: map[string]string{"access_token": "tok"},
			},
		},
		{
			name: "sub2api token login unsupported",
			input: Input{
				Name: "bad-2", SiteType: provider.SiteSub2API, BaseURL: "https://sub2.example",
				AuthMode: "token", CheckInMode: "login",
				Secrets: map[string]string{"access_token": "tok"},
			},
		},
		{
			name: "sub2api cookie login unsupported",
			input: Input{
				Name: "bad-3", SiteType: provider.SiteSub2API, BaseURL: "https://sub2.example",
				AuthMode: "cookie", CheckInMode: "login",
				Secrets: map[string]string{"cookie": "session=1"},
			},
		},
		{
			name: "newapi cookie login requires refresh_cookie",
			input: Input{
				Name: "bad-4", SiteType: provider.SiteNewAPI, BaseURL: "https://newapi.example",
				AuthMode: "cookie", CheckInMode: "login",
				Secrets: map[string]string{"cookie": "session=1"},
			},
		},
		{
			name: "newapi rejects custom api_path",
			input: Input{
				Name: "bad-5", SiteType: provider.SiteNewAPI, BaseURL: "https://newapi.example",
				AuthMode: "token", CheckInMode: "api",
				Config:  &storage.AccountConfig{CheckIn: storage.CheckInConfig{APIPath: "/api/custom"}},
				Secrets: map[string]string{"access_token": "tok"},
			},
		},
		{
			name: "rejects non-secret keys inside secrets map",
			input: Input{
				Name: "bad-6", SiteType: provider.SiteNewAPI, BaseURL: "https://newapi.example",
				AuthMode: "token", CheckInMode: "api",
				Secrets: map[string]string{"access_token": "tok", "challenge_auto_verify": "true"},
			},
		},
		{
			name: "newapi user_id must be numeric",
			input: Input{
				Name: "bad-7", SiteType: provider.SiteNewAPI, BaseURL: "https://newapi.example",
				AuthMode: "token", CheckInMode: "api",
				Config:  &storage.AccountConfig{UserID: "abc"},
				Secrets: map[string]string{"access_token": "tok"},
			},
		},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := service.Create(ctx, tc.input); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestAccountConfigDirectClearAndAliasCanonicalization(t *testing.T) {
	ctx := context.Background()
	store := testSub2Store(t)
	service := NewService(store, provider.NewRegistry(newapi.New(nil), sub2api.New(nil)), nil, nil)

	created, err := service.Create(ctx, Input{
		Name: "alias-and-config", SiteType: provider.SiteNewAPI, BaseURL: "https://newapi.example",
		AuthMode: "cookie", CheckInMode: "browser_action",
		Config: &storage.AccountConfig{
			UserID: "88",
			CheckIn: storage.CheckInConfig{
				PagePath: "/welfare",
			},
			Verification: storage.VerificationConfig{
				AutoVerify:               true,
				ResponseURL:              "/api/user/checkin",
				ResponseSuccessKey:       "success",
				SuccessSelector:          ".ok",
				AlreadySelector:          ".already",
				ChallengeSelector:        ".cf",
				ChallengeSuccessSelector: ".profile",
				ChallengeTokenSelector:   "input[name=token]",
			},
			BrowserSPA: storage.BrowserSPAConfig{
				LocalTokenKey:   "tok",
				SessionTokenKey: "stok",
				UserIDKey:       "uid",
				UserJSONKey:     "user",
			},
			LoginSelectors: storage.LoginSelectorsConfig{
				Username: "#u",
				Password: "#p",
				OTP:      "#o",
				Submit:   "#s",
			},
		},
		Secrets: map[string]string{
			"new_api_refresh": "sid.refresh",
			"totp_code":       "123456",
		},
	})
	if err != nil {
		t.Fatalf("create failed: %v", err)
	}
	if !created.ConfiguredSecrets["refresh_cookie"] || created.ConfiguredSecrets["new_api_refresh"] || created.ConfiguredSecrets["totp_code"] {
		t.Fatalf("expected canonical refresh_cookie only, got %+v", created.ConfiguredSecrets)
	}
	if !created.Config.Verification.AutoVerify || created.Config.UserID != "88" || created.Config.LoginSelectors.Submit != "#s" {
		t.Fatalf("config round-trip mismatch: %+v", created.Config)
	}

	// Clearing fields via Update with an empty Config directly wipes them (no clear_page_checkin_fields patch).
	updated, err := service.Update(ctx, created.ID, Input{
		Name: "alias-and-config", SiteType: provider.SiteNewAPI, BaseURL: "https://newapi.example",
		AuthMode: "cookie", CheckInMode: "browser_action",
		Config: &storage.AccountConfig{
			CheckIn: storage.CheckInConfig{PagePath: "/console"},
		},
	})
	if err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if updated.Config.Verification.AutoVerify || updated.Config.Verification.ResponseURL != "" || updated.Config.BrowserSPA.LocalTokenKey != "" || updated.Config.LoginSelectors.Submit != "" || updated.Config.UserID != "" {
		t.Fatalf("config fields should be cleared directly on update: %+v", updated.Config)
	}
	if !updated.ConfiguredSecrets["refresh_cookie"] {
		t.Fatalf("existing secret must be preserved when omitted on update: %+v", updated.ConfiguredSecrets)
	}
}

func TestAccountConfigNormalizationOnCreateAndUpdate(t *testing.T) {
	ctx := context.Background()
	store := testSub2Store(t)
	service := NewService(store, provider.NewRegistry(newapi.New(nil), sub2api.New(nil)), nil, nil)

	created, err := service.Create(ctx, Input{
		Name: "norm-test", SiteType: provider.SiteNewAPI, BaseURL: "https://newapi.example",
		AuthMode: "oauth", CheckInMode: "browser_action",
		Config: &storage.AccountConfig{
			UserID:        " 42 ",
			OAuthProvider: "  GitHub ",
			CheckIn: storage.CheckInConfig{
				PagePath: " /welfare ",
			},
		},
		Secrets: map[string]string{
			"oauth_cookie": "user_session=abc",
		},
	})
	if err != nil {
		t.Fatalf("create with unnormalized config should succeed after Normalize(): %v", err)
	}
	if created.Config.OAuthProvider != "github" || created.Config.UserID != "42" || created.Config.CheckIn.PagePath != "/welfare" {
		t.Fatalf("expected normalized config on create, got %+v", created.Config)
	}

	updated, err := service.Update(ctx, created.ID, Input{
		Name: "norm-test", SiteType: provider.SiteNewAPI, BaseURL: "https://newapi.example",
		AuthMode: "oauth", CheckInMode: "browser_action",
		Config: &storage.AccountConfig{
			UserID:        " 99 ",
			OAuthProvider: "  LinuxDo ",
			CheckIn: storage.CheckInConfig{
				PagePath: " /console ",
			},
		},
	})
	if err != nil {
		t.Fatalf("update with unnormalized config should succeed after Normalize(): %v", err)
	}
	if updated.Config.OAuthProvider != "linuxdo" || updated.Config.UserID != "99" || updated.Config.CheckIn.PagePath != "/console" {
		t.Fatalf("expected normalized config on update, got %+v", updated.Config)
	}
}

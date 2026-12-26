package account

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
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

func TestCapabilitiesIncludePathPresetsAndBuiltinAPIPaths(t *testing.T) {
	matrix := Capabilities()
	newSpec := matrix.Sites[provider.SiteNewAPI]
	if !slices.Equal(newSpec.PagePathPresets, []string{"/console", "/console/topup"}) {
		t.Fatalf("unexpected newapi page_path_presets: %v", newSpec.PagePathPresets)
	}
	if !slices.Equal(newSpec.BuiltinAPIPaths, []string{"/api/user/checkin"}) {
		t.Fatalf("unexpected newapi builtin_api_paths: %v", newSpec.BuiltinAPIPaths)
	}
	subSpec := matrix.Sites[provider.SiteSub2API]
	if !slices.Equal(subSpec.PagePathPresets, []string{"/dashboard", "/redeem", "/custom/claim", "/custom/daily-checkin"}) {
		t.Fatalf("unexpected sub2api page_path_presets: %v", subSpec.PagePathPresets)
	}
	if !slices.Equal(subSpec.BuiltinAPIPaths, []string{"/api/v1/user/checkin", "/api/v1/checkin", "/api/v1/users/checkin", "/api/user/checkin"}) {
		t.Fatalf("unexpected sub2api builtin_api_paths: %v", subSpec.BuiltinAPIPaths)
	}
}

func TestPagePathHashRoutesAndAPIPathStrictValidation(t *testing.T) {
	ctx := context.Background()
	store := testSub2Store(t)
	service := NewService(store, provider.NewRegistry(newapi.New(nil), sub2api.New(nil)), nil, nil)

	// Valid SPA hash routes succeed for config.checkin.page_path.
	for i, path := range []string{"/#/dashboard", "/#/custom/claim?tab=1", "/app/#/checkin"} {
		created, err := service.Create(ctx, Input{
			Name: fmt.Sprintf("hash-ok-%d", i), SiteType: provider.SiteSub2API, BaseURL: "https://sub2.example",
			AuthMode: "token", CheckInMode: "browser_action",
			Config:  &storage.AccountConfig{CheckIn: storage.CheckInConfig{PagePath: path}},
			Secrets: map[string]string{"access_token": "tok"},
		})
		if err != nil {
			t.Fatalf("expected valid hash page_path %q to succeed, got %v", path, err)
		}
		if created.Config.CheckIn.PagePath != path {
			t.Fatalf("page_path mismatch: got %q want %q", created.Config.CheckIn.PagePath, path)
		}
	}

	// Invalid hash routes are rejected for config.checkin.page_path.
	for _, bad := range []string{"/#", "/#//evil.com", "/#javascript:alert(1)", "/#/../secret"} {
		if _, err := service.Create(ctx, Input{
			Name: "hash-bad", SiteType: provider.SiteSub2API, BaseURL: "https://sub2.example",
			AuthMode: "token", CheckInMode: "browser_action",
			Config:  &storage.AccountConfig{CheckIn: storage.CheckInConfig{PagePath: bad}},
			Secrets: map[string]string{"access_token": "tok"},
		}); err == nil {
			t.Fatalf("expected invalid hash page_path %q to fail", bad)
		}
	}

	// api_path and verification.response_url continue to strictly forbid #.
	if _, err := service.Create(ctx, Input{
		Name: "api-hash-bad", SiteType: provider.SiteSub2API, BaseURL: "https://sub2.example",
		AuthMode: "token", CheckInMode: "api",
		Config:  &storage.AccountConfig{CheckIn: storage.CheckInConfig{APIPath: "/api/v1/checkin#/x"}},
		Secrets: map[string]string{"access_token": "tok"},
	}); err == nil {
		t.Fatal("expected api_path with # to be rejected")
	}
	if _, err := service.Create(ctx, Input{
		Name: "resp-hash-bad", SiteType: provider.SiteSub2API, BaseURL: "https://sub2.example",
		AuthMode: "token", CheckInMode: "browser_action",
		Config: &storage.AccountConfig{
			CheckIn:      storage.CheckInConfig{PagePath: "/#/dashboard"},
			Verification: storage.VerificationConfig{ResponseURL: "/api/checkin#/x"},
		},
		Secrets: map[string]string{"access_token": "tok"},
	}); err == nil {
		t.Fatal("expected verification.response_url with # to be rejected")
	}
}

func TestValidateBrowserSPAKeysAntiFootgun(t *testing.T) {
	ctx := context.Background()
	store := testSub2Store(t)
	service := NewService(store, provider.NewRegistry(newapi.New(nil), sub2api.New(nil)), nil, nil)

	// Valid key names succeed.
	if _, err := service.Create(ctx, Input{
		Name: "spa-keys-ok", SiteType: provider.SiteSub2API, BaseURL: "https://sub2.example",
		AuthMode: "token", CheckInMode: "browser_action",
		Config: &storage.AccountConfig{
			BrowserSPA: storage.BrowserSPAConfig{
				LocalTokenKey:   "auth_token",
				SessionTokenKey: "gy_tok",
				UserIDKey:       "user_id",
				UserJSONKey:     "auth.user",
			},
		},
		Secrets: map[string]string{"access_token": "tok"},
	}); err != nil {
		t.Fatalf("expected valid SPA key names to succeed, got %v", err)
	}

	longJWT := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." + strings.Repeat("a", 80) + "." + strings.Repeat("b", 60)
	badValues := []struct {
		name string
		val  string
	}{
		{name: "jwt", val: "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig"},
		{name: "long_jwt", val: longJWT},
		{name: "bearer_prefix", val: "Bearer my-secret-token"},
		{name: "json_object", val: `{"id":1,"token":"abc"}`},
		{name: "sk_key", val: "sk-1234567890abcdef"},
		{name: "whitespace", val: "auth token"},
	}
	for _, tc := range badValues {
		t.Run(tc.name, func(t *testing.T) {
			_, err := service.Create(ctx, Input{
				Name: "spa-bad-" + tc.name, SiteType: provider.SiteSub2API, BaseURL: "https://sub2.example",
				AuthMode: "token", CheckInMode: "browser_action",
				Config: &storage.AccountConfig{
					BrowserSPA: storage.BrowserSPAConfig{LocalTokenKey: tc.val},
				},
				Secrets: map[string]string{"access_token": "tok"},
			})
			if err == nil || !strings.Contains(err.Error(), "config.browser_spa.local_token_key") {
				t.Fatalf("expected SPA key validation error for %s, got %v", tc.name, err)
			}
		})
	}
}

func TestProbeSiteAutoDetectionAndRecommendations(t *testing.T) {
	ctx := context.Background()
	store := testSub2Store(t)

	t.Run("auto detects NewAPI and beats Sub2API legacy /health", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/status":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": true,
					"data": map[string]any{
						"version":         "v0.9.1",
						"checkin_enabled": false,
						"turnstile_check": true,
						"github_oauth":    true,
						"linuxdo_oauth":   true,
					},
				})
			case "/health":
				// A generic /health endpoint that Sub2API legacy fallback would accept.
				_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok"})
			default:
				http.NotFound(w, r)
			}
		}))
		defer server.Close()

		service := NewService(store, provider.NewRegistry(newapi.New(server.Client()), sub2api.New(server.Client())), nil, nil)
		res, err := service.ProbeSite(ctx, "auto", server.URL)
		if err != nil {
			t.Fatalf("ProbeSite auto failed: %v", err)
		}
		if res.SiteType != provider.SiteNewAPI || !res.DetectedAuto {
			t.Fatalf("expected auto-detected newapi, got %+v", res)
		}
		if res.Capabilities.Version != "v0.9.1" || !res.Capabilities.Turnstile || res.Capabilities.CheckIn {
			t.Fatalf("unexpected capabilities: %+v", res.Capabilities)
		}
		if res.Recommendations.CheckInMode != "browser_action" || !res.Recommendations.AutoVerify || res.Recommendations.OAuthProvider != "github" || res.Recommendations.DefaultPagePath != "/console" {
			t.Fatalf("unexpected recommendations: %+v", res.Recommendations)
		}
		if !slices.Equal(res.Recommendations.PagePathPresets, []string{"/console", "/console/topup"}) {
			t.Fatalf("unexpected presets: %v", res.Recommendations.PagePathPresets)
		}
		if !slices.Equal(res.Recommendations.BuiltinAPIPaths, []string{"/api/user/checkin"}) {
			t.Fatalf("unexpected builtin api paths: %v", res.Recommendations.BuiltinAPIPaths)
		}
		if len(res.Recommendations.Notes) == 0 {
			t.Fatal("expected non-empty recommendations.notes")
		}
	})

	t.Run("auto detects modern Sub2API", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/v1/settings/public" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"code": 0,
					"data": map[string]any{
						"version":               "v2.4.0",
						"checkin_enabled":       true,
						"turnstile_enabled":     false,
						"linuxdo_oauth_enabled": true,
					},
				})
				return
			}
			http.NotFound(w, r)
		}))
		defer server.Close()

		service := NewService(store, provider.NewRegistry(newapi.New(server.Client()), sub2api.New(server.Client())), nil, nil)
		res, err := service.ProbeSite(ctx, "", server.URL)
		if err != nil {
			t.Fatalf("ProbeSite empty site_type failed: %v", err)
		}
		if res.SiteType != provider.SiteSub2API || !res.DetectedAuto || res.Capabilities.Legacy {
			t.Fatalf("expected auto-detected modern sub2api, got %+v", res)
		}
		if res.Recommendations.CheckInMode != "api" || res.Recommendations.AutoVerify || res.Recommendations.OAuthProvider != "linuxdo" || res.Recommendations.DefaultPagePath != "/dashboard" {
			t.Fatalf("unexpected recommendations: %+v", res.Recommendations)
		}
		if !slices.Equal(res.Recommendations.PagePathPresets, []string{"/dashboard", "/redeem", "/custom/claim", "/custom/daily-checkin"}) {
			t.Fatalf("unexpected presets: %v", res.Recommendations.PagePathPresets)
		}
		if len(res.Recommendations.BuiltinAPIPaths) != 4 {
			t.Fatalf("unexpected builtin api paths: %v", res.Recommendations.BuiltinAPIPaths)
		}
	})

	t.Run("auto detects legacy Sub2API when no authoritative endpoint exists", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/health" {
				_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok"})
				return
			}
			http.NotFound(w, r)
		}))
		defer server.Close()

		service := NewService(store, provider.NewRegistry(newapi.New(server.Client()), sub2api.New(server.Client())), nil, nil)
		res, err := service.ProbeSite(ctx, "auto", server.URL)
		if err != nil {
			t.Fatalf("ProbeSite legacy sub2api failed: %v", err)
		}
		if res.SiteType != provider.SiteSub2API || !res.DetectedAuto || !res.Capabilities.Legacy {
			t.Fatalf("expected legacy sub2api, got %+v", res)
		}
	})

	t.Run("explicit site_type preserves backward compatibility", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/status" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": true,
					"data":    map[string]any{"checkin_enabled": true, "turnstile_check": false},
				})
				return
			}
			http.NotFound(w, r)
		}))
		defer server.Close()

		service := NewService(store, provider.NewRegistry(newapi.New(server.Client()), sub2api.New(server.Client())), nil, nil)
		res, err := service.ProbeSite(ctx, provider.SiteNewAPI, server.URL)
		if err != nil {
			t.Fatalf("explicit ProbeSite failed: %v", err)
		}
		if res.SiteType != provider.SiteNewAPI || res.DetectedAuto {
			t.Fatalf("expected explicit newapi with detected_auto=false, got %+v", res)
		}
		if res.Recommendations.CheckInMode != "api" {
			t.Fatalf("unexpected recommendations: %+v", res.Recommendations)
		}
	})

	t.Run("WAF/Cloudflare block returns actionable hint", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, "<html><title>Just a moment...</title><div>cf-chl challenge</div></html>")
		}))
		defer server.Close()

		service := NewService(store, provider.NewRegistry(newapi.New(server.Client()), sub2api.New(server.Client())), nil, nil)
		_, err := service.ProbeSite(ctx, "auto", server.URL)
		if err == nil || !strings.Contains(err.Error(), "专属代理") || !strings.Contains(err.Error(), "允许自动过检") {
			t.Fatalf("expected actionable WAF/proxy/auto-verify hint, got %v", err)
		}
	})
}

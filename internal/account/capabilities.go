package account

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/5iFish/auto-checkin-hub/internal/config"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

// AuthModeCapability describes the check-in modes, secret fields, and required
// secret combinations for a single (site_type, auth_mode) pair.
type AuthModeCapability struct {
	Mode          string     `json:"mode"`
	CheckInModes  []string   `json:"checkin_modes"`
	SecretFields  []string   `json:"secret_fields"`
	RequiredAnyOf [][]string `json:"required_any_of"`
	ConfigFields  []string   `json:"config_fields,omitempty"`
}

// SiteCapabilitySpec is the authoritative capability definition for one site type.
type SiteCapabilitySpec struct {
	SiteType              provider.SiteType             `json:"site_type"`
	DefaultPagePath       string                        `json:"default_page_path"`
	PagePathPresets       []string                      `json:"page_path_presets"`
	BuiltinAPIPaths       []string                      `json:"builtin_api_paths"`
	DefaultAuthMode       string                        `json:"default_auth_mode"`
	DefaultCheckInMode    string                        `json:"default_checkin_mode"`
	DefaultJitterMinutes  int                           `json:"default_jitter_minutes"`
	OAuthProviders        []string                      `json:"oauth_providers"`
	SupportsCustomAPIPath bool                          `json:"supports_custom_api_path"`
	SupportsRefreshToken  bool                          `json:"supports_refresh_token"`
	SupportsTOTP          bool                          `json:"supports_totp"`
	SupportsUserID        bool                          `json:"supports_user_id"`
	AuthModeOrder         []string                      `json:"auth_mode_order"`
	AuthModes             map[string]AuthModeCapability `json:"auth_modes"`
}

// CapabilitiesMatrix is the single source of truth shared between backend
// validation and frontend account editor forms.
type CapabilitiesMatrix struct {
	DefaultSchedule     config.ScheduleConfig                    `json:"default_schedule"`
	CanonicalSecretKeys []string                                 `json:"canonical_secret_keys"`
	Sites               map[provider.SiteType]SiteCapabilitySpec `json:"sites"`
}

// Capabilities returns a fresh copy of the authoritative account capability matrix.
func Capabilities() CapabilitiesMatrix {
	defSchedule := config.Default().Schedule
	return CapabilitiesMatrix{
		DefaultSchedule:     defSchedule,
		CanonicalSecretKeys: slices.Clone(storage.CanonicalSecretKeys),
		Sites: map[provider.SiteType]SiteCapabilitySpec{
			provider.SiteNewAPI: {
				SiteType:              provider.SiteNewAPI,
				DefaultPagePath:       provider.DefaultCheckInPagePath(provider.SiteNewAPI),
				PagePathPresets:       []string{"/console", "/console/topup"},
				BuiltinAPIPaths:       []string{"/api/user/checkin"},
				DefaultAuthMode:       "token",
				DefaultCheckInMode:    "api",
				DefaultJitterMinutes:  defSchedule.JitterMinutes,
				OAuthProviders:        []string{"github", "linuxdo"},
				SupportsCustomAPIPath: false,
				SupportsRefreshToken:  false,
				SupportsTOTP:          false,
				SupportsUserID:        true,
				AuthModeOrder:         []string{"token", "password", "cookie", "oauth"},
				AuthModes: map[string]AuthModeCapability{
					"token": {
						Mode:          "token",
						CheckInModes:  []string{"api", "browser_action"},
						SecretFields:  []string{"access_token"},
						RequiredAnyOf: [][]string{{"access_token"}},
					},
					"password": {
						Mode:          "password",
						CheckInModes:  []string{"api", "login", "browser_action"},
						SecretFields:  []string{"username", "password"},
						RequiredAnyOf: [][]string{{"username", "password"}},
					},
					"cookie": {
						Mode:          "cookie",
						CheckInModes:  []string{"api", "login", "browser_action"},
						SecretFields:  []string{"cookie", "refresh_cookie"},
						RequiredAnyOf: [][]string{{"cookie"}, {"refresh_cookie"}},
					},
					"oauth": {
						Mode:          "oauth",
						CheckInModes:  []string{"api", "login", "browser_action"},
						SecretFields:  []string{"oauth_cookie", "oauth_username", "oauth_password", "oauth_totp_secret"},
						RequiredAnyOf: [][]string{{"oauth_cookie"}, {"oauth_username", "oauth_password"}},
						ConfigFields:  []string{"oauth_provider"},
					},
				},
			},
			provider.SiteSub2API: {
				SiteType:              provider.SiteSub2API,
				DefaultPagePath:       provider.DefaultCheckInPagePath(provider.SiteSub2API),
				PagePathPresets:       []string{"/dashboard", "/redeem", "/custom/claim", "/custom/daily-checkin"},
				BuiltinAPIPaths:       []string{"/api/v1/user/checkin", "/api/v1/checkin", "/api/v1/users/checkin", "/api/user/checkin"},
				DefaultAuthMode:       "token",
				DefaultCheckInMode:    "api",
				DefaultJitterMinutes:  defSchedule.JitterMinutes,
				OAuthProviders:        []string{"github", "linuxdo"},
				SupportsCustomAPIPath: true,
				SupportsRefreshToken:  true,
				SupportsTOTP:          true,
				SupportsUserID:        false,
				AuthModeOrder:         []string{"token", "password", "cookie", "oauth"},
				AuthModes: map[string]AuthModeCapability{
					"token": {
						Mode:          "token",
						CheckInModes:  []string{"api", "browser_action"},
						SecretFields:  []string{"access_token", "refresh_token"},
						RequiredAnyOf: [][]string{{"access_token"}, {"refresh_token"}},
					},
					"password": {
						Mode:          "password",
						CheckInModes:  []string{"api", "login", "browser_action"},
						SecretFields:  []string{"username", "password", "totp_secret"},
						RequiredAnyOf: [][]string{{"username", "password"}},
					},
					"cookie": {
						Mode:          "cookie",
						CheckInModes:  []string{"api", "browser_action"},
						SecretFields:  []string{"cookie"},
						RequiredAnyOf: [][]string{{"cookie"}},
					},
					"oauth": {
						Mode:          "oauth",
						CheckInModes:  []string{"api", "login", "browser_action"},
						SecretFields:  []string{"oauth_cookie", "oauth_username", "oauth_password", "oauth_totp_secret"},
						RequiredAnyOf: [][]string{{"oauth_cookie"}, {"oauth_username", "oauth_password"}},
						ConfigFields:  []string{"oauth_provider"},
					},
				},
			},
		},
	}
}

// SiteCapability returns the capability specification for site.
func SiteCapability(site provider.SiteType) (SiteCapabilitySpec, bool) {
	spec, ok := Capabilities().Sites[site]
	return spec, ok
}

// DefaultPagePath returns the canonical default browser_action page path for site.
func DefaultPagePath(site provider.SiteType) string {
	if spec, ok := SiteCapability(site); ok && spec.DefaultPagePath != "" {
		return spec.DefaultPagePath
	}
	return provider.DefaultCheckInPagePath(site)
}

// ValidateCombination enforces the authoritative (site_type, auth_mode, checkin_mode) matrix.
func ValidateCombination(site provider.SiteType, authMode, checkinMode string) error {
	spec, ok := SiteCapability(site)
	if !ok {
		return fmt.Errorf("unsupported site_type %q", site)
	}
	authSpec, ok := spec.AuthModes[authMode]
	if !ok {
		return fmt.Errorf("auth_mode %q is not supported for %s", authMode, site)
	}
	if !slices.Contains(authSpec.CheckInModes, checkinMode) {
		return fmt.Errorf("checkin_mode %q is not supported for %s with auth_mode %q", checkinMode, site, authMode)
	}
	return nil
}

// NormalizeSecretInputs canonicalizes legacy secret aliases at the API input
// boundary ("pat"/"token" -> "access_token", "new_api_refresh" -> "refresh_cookie",
// "email" -> "username"), drops submission-only "totp_code", and rejects any
// unknown or non-secret keys so they can never enter the encrypted credentials table.
func NormalizeSecretInputs(raw map[string]string) (map[string]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(raw))
	// Process canonical keys first so explicit canonical values always beat aliases.
	for name, val := range raw {
		trimmed := strings.TrimSpace(val)
		if name == "totp_code" {
			// Submission-only; never persisted in credentials.
			continue
		}
		if storage.IsSecretKey(name) {
			if trimmed != "" {
				out[name] = val
			}
			continue
		}
		if _, ok := storage.NormalizeSecretKey(name); !ok {
			return nil, fmt.Errorf("unsupported secret key %q; non-secret configuration belongs under config", name)
		}
	}
	for name, val := range raw {
		if name == "totp_code" || storage.IsSecretKey(name) {
			continue
		}
		canonical, ok := storage.NormalizeSecretKey(name)
		if !ok {
			continue
		}
		if strings.TrimSpace(val) == "" {
			continue
		}
		if strings.TrimSpace(out[canonical]) == "" {
			out[canonical] = val
		}
	}
	return out, nil
}

// ValidateSecretsForMode validates that the merged canonical secrets and config
// satisfy all requirements defined by the capability matrix for (site, authMode, checkinMode).
func ValidateSecretsForMode(site provider.SiteType, authMode, checkinMode string, cfg storage.AccountConfig, secrets map[string]string) error {
	spec, ok := SiteCapability(site)
	if !ok {
		return fmt.Errorf("unsupported site_type %q", site)
	}
	authSpec, ok := spec.AuthModes[authMode]
	if !ok {
		return fmt.Errorf("auth_mode %q is not supported for %s", authMode, site)
	}
	if authMode == "oauth" {
		if !slices.Contains(spec.OAuthProviders, cfg.OAuthProvider) {
			return errors.New("OAuth provider must be github or linuxdo")
		}
	}
	if site == provider.SiteNewAPI && authMode == "cookie" && checkinMode == "login" {
		if strings.TrimSpace(secrets["refresh_cookie"]) == "" {
			return errors.New("newapi cookie login check-in requires refresh_cookie")
		}
	}
	if len(authSpec.RequiredAnyOf) == 0 {
		return nil
	}
	for _, group := range authSpec.RequiredAnyOf {
		satisfied := true
		for _, key := range group {
			if strings.TrimSpace(secrets[key]) == "" {
				satisfied = false
				break
			}
		}
		if satisfied {
			return nil
		}
	}
	switch authMode {
	case "token":
		if spec.SupportsRefreshToken {
			return errors.New("access_token or refresh_token is required")
		}
		return errors.New("access_token is required")
	case "password":
		return errors.New("username and password are required")
	case "cookie":
		if site == provider.SiteNewAPI {
			return errors.New("cookie or refresh_cookie is required")
		}
		return errors.New("cookie is required")
	case "oauth":
		return errors.New("oauth_cookie or oauth_username and oauth_password are required")
	default:
		return ErrInvalidAccount
	}
}

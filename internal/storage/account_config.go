package storage

import (
	"errors"
	"strings"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

// UsageCache holds the structured cached account profile, usage snapshot,
// usage stats, and available models persisted in usage_cache.
type UsageCache struct {
	Profile     *provider.AccountProfile `json:"profile,omitempty"`
	Usage       *provider.UsageSnapshot  `json:"usage,omitempty"`
	UsageStats  *provider.UsageStats     `json:"usage_stats,omitempty"`
	Models      []string                 `json:"models,omitempty"`
	Warnings    []string                 `json:"warnings,omitempty"`
	RefreshedAt time.Time                `json:"refreshed_at"`
}

// Type aliases expose the canonical domain types from package storage without
// duplicating struct definitions or introducing conversion boilerplate.
type (
	AccountConfig         = provider.AccountConfig
	CheckInConfig         = provider.CheckInConfig
	VerificationConfig    = provider.VerificationConfig
	BrowserSPAConfig      = provider.BrowserSPAConfig
	LoginSelectorsConfig  = provider.LoginSelectorsConfig
	AccountRuntimeState   = provider.AccountRuntimeState
	BrowserActionBaseline = provider.BrowserActionBaseline
)

var ErrInvalidSecretKey = errors.New("invalid credential secret key")

// CanonicalSecretKeys defines the strictly bounded set of real authentication
// secrets allowed in the encrypted credentials table. Non-secret configuration
// belongs in accounts.config_json; runtime session state belongs in
// account_runtime_states.
var CanonicalSecretKeys = []string{
	"access_token",
	"refresh_token",
	"username",
	"password",
	"totp_secret",
	"cookie",
	"refresh_cookie",
	"oauth_cookie",
	"oauth_username",
	"oauth_password",
	"oauth_totp_secret",
}

var canonicalSecretKeySet = func() map[string]bool {
	set := make(map[string]bool, len(CanonicalSecretKeys))
	for _, key := range CanonicalSecretKeys {
		set[key] = true
	}
	return set
}()

// IsSecretKey reports whether name is one of the canonical auth secret keys
// permitted in the encrypted credentials table.
func IsSecretKey(name string) bool {
	return canonicalSecretKeySet[name]
}

// NormalizeSecretKey maps legacy secret aliases ("pat", "token", "new_api_refresh",
// "email") to their canonical secret key names. Returns ("", false) for keys
// that are not valid auth secrets.
func NormalizeSecretKey(name string) (string, bool) {
	trimmed := strings.TrimSpace(name)
	switch trimmed {
	case "pat", "token":
		return "access_token", true
	case "new_api_refresh":
		return "refresh_cookie", true
	case "email":
		return "username", true
	}
	if canonicalSecretKeySet[trimmed] {
		return trimmed, true
	}
	return "", false
}

package engine

import (
	"testing"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

func TestRedactMessageKeepsModeWordsAndRedactsSecrets(t *testing.T) {
	credentials := provider.Credentials{
		"checkin_mode":   []byte("login"),
		"auth_mode":      []byte("oauth"),
		"oauth_provider": []byte("github"),
		"access_token":   []byte("super-secret-token"),
		"oauth_cookie":   []byte("session=secret-cookie"),
	}
	message := "login check-in via github oauth failed for super-secret-token; cookie session=secret-cookie"
	got := redactMessage(message, credentials)
	want := "login check-in via github oauth failed for [redacted]; cookie [redacted]"
	if got != want {
		t.Fatalf("redactMessage() = %q, want %q", got, want)
	}
}

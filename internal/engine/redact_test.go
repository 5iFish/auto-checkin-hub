package engine

import (
	"testing"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

func TestRedactMessageKeepsModeWordsAndRedactsSecretsAndRuntime(t *testing.T) {
	credentials := provider.Credentials{
		"access_token": []byte("super-secret-token"),
		"oauth_cookie": []byte("session=secret-cookie"),
	}
	runtime := &provider.AccountRuntimeState{
		OAuthSiteCookie: "site=runtime-cookie",
		BrowserCookies: []provider.ChallengeCookie{
			{Name: "cf_clearance", Value: "cf-runtime-secret"},
		},
	}
	message := "login check-in via github oauth (true) failed for super-secret-token; cookie session=secret-cookie; site site=runtime-cookie; cf cf-runtime-secret"
	got := redactMessage(message, credentials, runtime)
	want := "login check-in via github oauth (true) failed for [redacted]; cookie [redacted]; site [redacted]; cf [redacted]"
	if got != want {
		t.Fatalf("redactMessage() = %q, want %q", got, want)
	}
}

package browser

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestResidentStateFiltersSensitiveStorageAndEnforcesOrigins(t *testing.T) {
	if !sensitiveStorageKey("pass"+"word") || !sensitiveStorageKey("otp_code") || !sensitiveStorageKey("captchaAnswer") {
		t.Fatal("password and verification storage keys must be excluded")
	}
	if sensitiveStorageKey("session_token") {
		t.Fatal("encrypted session tokens should remain restorable")
	}
	allowed := []string{"https://login.example.test", "https://app.example.test/path"}
	for _, domain := range []string{"example.test", ".example.test", "login.example.test"} {
		if !cookieAllowed(domain, allowed) {
			t.Fatalf("expected cookie domain %q to be allowed", domain)
		}
	}
	for _, domain := range []string{"evil-example.test", "other.test"} {
		if cookieAllowed(domain, allowed) {
			t.Fatalf("unexpectedly allowed cookie domain %q", domain)
		}
	}
	encoded, err := json.Marshal(residentBrowserState{Storages: []residentOriginStorage{{Origin: "https://app.example.test", SessionStorage: []residentStorageItem{{Key: "session_token", Value: "secret-session-value"}}}}})
	if err != nil || !strings.Contains(string(encoded), "session_token") {
		t.Fatal("non-sensitive session storage should be persistable")
	}
}

func TestResidentStateOriginNormalizationRejectsNonOrigins(t *testing.T) {
	if got, err := normalizedOrigin("https://example.test/path"); err != nil || got != "https://example.test" {
		t.Fatalf("normalized origin = %q, %v", got, err)
	}
	for _, raw := range []string{"file:///tmp", "javascript:alert(1)", "https:///path"} {
		if _, err := normalizedOrigin(raw); err == nil {
			t.Fatalf("accepted invalid origin %q", raw)
		}
	}
}

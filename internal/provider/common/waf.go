package common

import (
	"strings"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

var wafChallengeMarkers = []string{
	"aliyun_waf",
	"aliyuncaptcha",
	"acw_sc__v2",
	"cf-chl",
	"challenge-platform",
	"turnstile",
}

// LooksLikeHTML reports whether raw begins with an HTML document prefix or
// contains an early <head tag.
func LooksLikeHTML(raw []byte) bool {
	text := strings.ToLower(strings.TrimSpace(string(raw)))
	if len(text) == 0 {
		return false
	}
	return strings.HasPrefix(text, "<!doctype html") ||
		strings.HasPrefix(text, "<html") ||
		strings.Contains(text[:min(len(text), 256)], "<head")
}

// FirstWAFMarker inspects the first 16 KiB of raw and returns the first matched
// WAF/Turnstile marker name (for redacted diagnostics), or "" if none matched.
func FirstWAFMarker(raw []byte) string {
	if len(raw) > 16<<10 {
		raw = raw[:16<<10]
	}
	text := strings.ToLower(string(raw))
	for _, marker := range wafChallengeMarkers {
		if strings.Contains(text, marker) {
			return marker
		}
	}
	return ""
}

// IsWAFChallengePage reports whether raw contains any known WAF or Turnstile
// HTML challenge marker.
func IsWAFChallengePage(raw []byte) bool {
	return FirstWAFMarker(raw) != ""
}

// IsWAFChallengeHTML reports whether an HTML body matches known WAF/captcha
// challenge markers (including generic captcha markers).
func IsWAFChallengeHTML(raw []byte) bool {
	if IsWAFChallengePage(raw) {
		return true
	}
	if len(raw) > 16<<10 {
		raw = raw[:16<<10]
	}
	return strings.Contains(strings.ToLower(string(raw)), "captcha")
}

// ChallengeKind classifies challenge text into a canonical ChallengeType.
func ChallengeKind(value string) provider.ChallengeType {
	text := strings.ToLower(value)
	switch {
	case strings.Contains(text, "turnstile"):
		return provider.ChallengeTurnstile
	case strings.Contains(text, "oauth"), strings.Contains(text, "authorize"), strings.Contains(text, "authorization"):
		return provider.ChallengeOAuth
	case strings.Contains(text, "waf"), strings.Contains(text, "cloudflare"), strings.Contains(text, "cf-chl"), strings.Contains(text, "captcha"):
		return provider.ChallengeWAF
	default:
		return provider.ChallengeUnknown
	}
}

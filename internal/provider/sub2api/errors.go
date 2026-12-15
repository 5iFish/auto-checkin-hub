package sub2api

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

var ErrChallengeRequired = provider.ErrChallengeRequired

type ChallengeError struct {
	Challenge  provider.ChallengeRequest
	RetryAfter time.Duration
	Rotated    provider.Credentials
}

func (e *ChallengeError) Error() string {
	return fmt.Sprintf("%s: %s", ErrChallengeRequired, e.Challenge.Type)
}
func (e *ChallengeError) Is(target error) bool                        { return target == ErrChallengeRequired }
func (e *ChallengeError) ChallengeRequest() provider.ChallengeRequest { return e.Challenge }
func (e *ChallengeError) RetryAfterDuration() time.Duration           { return e.RetryAfter }
func (e *ChallengeError) RotatedCredentials() provider.Credentials    { return e.Rotated }

func siteLoginURL(base string) string {
	return strings.TrimRight(strings.TrimSpace(base), "/") + "/login"
}

// The caller chooses a browser destination. An API response only supplies retry
// timing, never a navigable URL (its request may even be POST-only).
func newChallenge(browserURL string, kind provider.ChallengeType, response *http.Response, page string) *ChallengeError {
	idBytes := make([]byte, 12)
	_, _ = rand.Read(idBytes)
	if len(page) > 1200 {
		page = page[:1200]
	}
	return &ChallengeError{
		Challenge: provider.ChallengeRequest{
			ID: hex.EncodeToString(idBytes), Site: provider.SiteSub2API, Type: kind,
			URL: browserURL, PageText: page, ExpiresAt: time.Now().Add(10 * time.Minute),
		},
		RetryAfter: retryAfter(response),
	}
}

func retryAfter(response *http.Response) time.Duration {
	if response == nil {
		return 0
	}
	raw := response.Header.Get("Retry-After")
	if seconds, err := strconv.Atoi(raw); err == nil && seconds > 0 {
		return time.Duration(seconds) * time.Second
	}
	if at, err := http.ParseTime(raw); err == nil && at.After(time.Now()) {
		return time.Until(at)
	}
	return 0
}

func challengeKind(value string) provider.ChallengeType {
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

func isChallengeError(err error) bool {
	return errors.Is(err, provider.ErrChallengeRequired)
}

package common

import (
	"net/url"
	"strings"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

const DefaultBaselineMaxAge = 10 * time.Minute

func containsControlChar(value string) bool {
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// ValidRelativePath validates a site-relative path (no scheme, host, fragment,
// path traversal, backslashes, or control characters).
func ValidRelativePath(path string) bool {
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") || strings.ContainsAny(path, "\\#") || containsControlChar(path) {
		return false
	}
	parsed, err := url.Parse(path)
	if err != nil || parsed.Host != "" || parsed.Scheme != "" || parsed.User != nil || parsed.Fragment != "" {
		return false
	}
	return strings.HasPrefix(parsed.Path, "/") &&
		!strings.HasPrefix(parsed.Path, "//") &&
		!strings.Contains(parsed.Path, "..") &&
		!strings.Contains(parsed.Path, "//") &&
		!strings.Contains(parsed.Path, "\\")
}

// ValidPagePath validates a browser check-in page path. In addition to standard
// site-relative paths, it allows SPA hash routes whose fragment begins with a
// single "/" (for example "/#/dashboard", "/#/custom/claim?tab=1", or
// "/app/#/checkin"). API paths and response URLs must continue using
// ValidRelativePath, which strictly rejects fragments.
func ValidPagePath(path string) bool {
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") || strings.Contains(path, "\\") || containsControlChar(path) {
		return false
	}
	parsed, err := url.Parse(path)
	if err != nil || parsed.Host != "" || parsed.Scheme != "" || parsed.User != nil {
		return false
	}
	if !strings.HasPrefix(parsed.Path, "/") ||
		strings.HasPrefix(parsed.Path, "//") ||
		strings.Contains(parsed.Path, "..") ||
		strings.Contains(parsed.Path, "//") ||
		strings.Contains(parsed.Path, "\\") {
		return false
	}
	if idx := strings.IndexByte(path, '#'); idx >= 0 {
		rawFrag := path[idx+1:]
		if rawFrag == "" || !strings.HasPrefix(rawFrag, "/") || strings.HasPrefix(rawFrag, "//") {
			return false
		}
		if parsed.Fragment == "" || !strings.HasPrefix(parsed.Fragment, "/") || strings.HasPrefix(parsed.Fragment, "//") {
			return false
		}
		if strings.Contains(parsed.Fragment, "..") || strings.Contains(parsed.Fragment, "\\") || containsControlChar(parsed.Fragment) {
			return false
		}
		fragPath := parsed.Fragment
		if q := strings.IndexByte(fragPath, '?'); q >= 0 {
			fragPath = fragPath[:q]
		}
		if strings.Contains(fragPath, "//") {
			return false
		}
	}
	return true
}

// CanReloginInBrowser reports whether the account has credentials that allow
// the browser solver to re-authenticate if an HTTP preflight session expired.
func CanReloginInBrowser(session provider.Session) bool {
	cred := func(key string) string {
		if session.Credentials == nil {
			return ""
		}
		return string(session.Credentials[key])
	}
	switch session.Account.AuthMode {
	case "password":
		return cred("username") != "" && cred("password") != ""
	case "oauth":
		return strings.TrimSpace(session.Account.Config.OAuthProvider) != "" &&
			(cred("oauth_cookie") != "" || (cred("oauth_username") != "" && cred("oauth_password") != ""))
	case "cookie":
		return cred("cookie") != "" || cred("refresh_cookie") != ""
	default:
		return false
	}
}

// BaselineFresh reports whether an in-memory pre-action baseline is valid and
// recent enough to serve as a Tier-3 quota/allowance delta reference.
func BaselineFresh(baseline *provider.BrowserActionBaseline, now time.Time, maxAge time.Duration) bool {
	if baseline == nil || !baseline.Valid || baseline.CapturedAt.IsZero() {
		return false
	}
	if maxAge <= 0 {
		maxAge = DefaultBaselineMaxAge
	}
	return now.Sub(baseline.CapturedAt) <= maxAge
}

// ReconcileInput captures the provider-supplied Tier-3 measurements used by the
// shared stratified browser_action reconciliation algorithm.
type ReconcileInput struct {
	Solution           provider.ChallengeSolution
	Baseline           *provider.BrowserActionBaseline
	AfterQuota         *int64
	Delta              int64
	DeltaKnown         bool
	Now                time.Time
	FormatReward       func(delta int64) string
	QuotaDeltaSummary  string
	NoEvidenceFallback string
}

// ReconcileBrowserAction reconciles browser solver stratified evidence (Tier 1
// network, Tier 2 DOM state, Tier 3 quota/allowance delta) into a canonical
// CheckInResult shared by all site providers.
func ReconcileBrowserAction(in ReconcileInput) provider.CheckInResult {
	now := in.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var quotaBefore *int64
	if in.Baseline != nil && in.Baseline.Valid {
		qb := in.Baseline.QuotaBefore
		quotaBefore = &qb
	}
	quotaAfter := in.AfterQuota
	solution := in.Solution

	// Tier 1 / Tier 2 verified already checked in.
	if solution.ActionOutcome == provider.CheckInOutcomeAlreadyCheckedIn {
		level := solution.EvidenceLevel
		if level == "" {
			level = provider.EvidenceDOMState
		}
		return provider.CheckInResult{
			Succeeded:       true,
			Outcome:         provider.CheckInOutcomeAlreadyCheckedIn,
			EvidenceLevel:   level,
			EvidenceSummary: solution.EvidenceSummary,
			Message:         "already checked in today",
			QuotaBefore:     quotaBefore,
			QuotaAfter:      quotaAfter,
			CheckedAt:       now,
		}
	}

	// Tier 1 (network) or Tier 2 (dom_state) verified success — succeeds even if
	// the site does not immediately increase quota, while attaching Tier 3 reward
	// delta when observed.
	if solution.ActionOutcome == provider.CheckInOutcomeSucceeded &&
		(solution.EvidenceLevel == provider.EvidenceNetwork || solution.EvidenceLevel == provider.EvidenceDOMState) {
		reward := ""
		if in.DeltaKnown && in.Delta > 0 && in.FormatReward != nil {
			reward = in.FormatReward(in.Delta)
		}
		return provider.CheckInResult{
			Succeeded:       true,
			Outcome:         provider.CheckInOutcomeSucceeded,
			EvidenceLevel:   solution.EvidenceLevel,
			EvidenceSummary: solution.EvidenceSummary,
			Message:         "browser action check-in succeeded",
			Reward:          reward,
			QuotaBefore:     quotaBefore,
			QuotaAfter:      quotaAfter,
			CheckedAt:       now,
		}
	}

	if solution.ActionOutcome == provider.CheckInOutcomeFailed {
		return provider.CheckInResult{
			Succeeded:       false,
			Outcome:         provider.CheckInOutcomeFailed,
			EvidenceLevel:   provider.EvidenceNone,
			EvidenceSummary: solution.EvidenceSummary,
			Message:         "browser action check-in failed",
			QuotaBefore:     quotaBefore,
			QuotaAfter:      quotaAfter,
			CheckedAt:       now,
		}
	}

	// Tier 3 (auxiliary quota/allowance delta): requires an actual check-in action
	// executed during the browser session AND an observed positive allowance delta.
	if solution.ActionExecuted && in.DeltaKnown && in.Delta > 0 {
		reward := ""
		if in.FormatReward != nil {
			reward = in.FormatReward(in.Delta)
		}
		deltaSummary := in.QuotaDeltaSummary
		if deltaSummary == "" {
			deltaSummary = "quota allowance increased after browser check-in action"
		}
		return provider.CheckInResult{
			Succeeded:       true,
			Outcome:         provider.CheckInOutcomeSucceeded,
			EvidenceLevel:   provider.EvidenceQuotaDelta,
			EvidenceSummary: deltaSummary,
			Message:         "browser action check-in succeeded",
			Reward:          reward,
			QuotaBefore:     quotaBefore,
			QuotaAfter:      quotaAfter,
			CheckedAt:       now,
		}
	}

	summary := solution.EvidenceSummary
	if summary == "" {
		summary = in.NoEvidenceFallback
		if summary == "" {
			summary = "no verified network, DOM state, or quota delta evidence observed"
		}
	}
	return provider.CheckInResult{
		Succeeded:       false,
		Outcome:         provider.CheckInOutcomeUnknown,
		EvidenceLevel:   provider.EvidenceNone,
		EvidenceSummary: summary,
		Message:         "browser action completed but no verified check-in evidence was observed",
		QuotaBefore:     quotaBefore,
		QuotaAfter:      quotaAfter,
		CheckedAt:       now,
	}
}

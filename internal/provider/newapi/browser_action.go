package newapi

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

func (p *Provider) checkInByBrowserAction(ctx context.Context, session provider.Session) (provider.CheckInResult, error) {
	solution, solved := provider.ChallengeFromContext(ctx)
	var baseline provider.BrowserActionBaseline
	if session.BrowserBaseline != nil {
		baseline = *session.BrowserBaseline
	}
	hasBaseline := baseline.Valid && !baseline.CapturedAt.IsZero() && time.Since(baseline.CapturedAt) < 10*time.Minute

	if solved && (solution.ActionCompleted || solution.ActionExecuted || solution.ActionOutcome != "") {
		return p.reconcileBrowserAction(ctx, session, solution, baseline, hasBaseline)
	}

	// Capture optional Tier 3 quota baseline before opening the check-in page.
	// If the session is behind WAF/OAuth challenge, propagate ErrChallengeRequired
	// so the challenge/login loop runs first. If session cookies/tokens expired on
	// a browser-login-capable account, still proceed to the check-in page so the
	// browser session can handle login redirect and verify via Tier 1 / Tier 2.
	before, err := p.GetProfile(ctx, session)
	if err != nil {
		if errors.Is(err, provider.ErrChallengeRequired) || !canReloginInBrowser(session) {
			return provider.CheckInResult{}, err
		}
		if session.BrowserBaseline != nil {
			*session.BrowserBaseline = provider.BrowserActionBaseline{}
		}
	} else if session.BrowserBaseline != nil {
		*session.BrowserBaseline = provider.BrowserActionBaseline{
			Total:       before.Quota + before.UsedQuota,
			QuotaBefore: before.Quota,
			CapturedAt:  time.Now().UTC(),
			Valid:       true,
		}
	}

	path := strings.TrimSpace(session.Account.Config.CheckIn.PagePath)
	if path == "" {
		path = provider.DefaultCheckInPagePath(provider.SiteNewAPI)
	}
	if !validRelativePagePath(path) {
		return provider.CheckInResult{}, errors.New("invalid browser check-in path")
	}
	return provider.CheckInResult{}, &ChallengeError{
		Challenge: provider.ChallengeRequest{
			Site:      provider.SiteNewAPI,
			Type:      provider.ChallengeUnknown,
			URL:       strings.TrimRight(session.Account.BaseURL, "/") + path,
			ExpiresAt: time.Now().Add(10 * time.Minute),
			Metadata:  map[string]string{"action": "browser_action"},
		},
	}
}

func (p *Provider) reconcileBrowserAction(ctx context.Context, session provider.Session, solution provider.ChallengeSolution, baseline provider.BrowserActionBaseline, hasBaseline bool) (provider.CheckInResult, error) {
	now := time.Now().UTC()
	var delta int64
	var deltaKnown bool
	var quotaBefore, quotaAfter *int64
	if hasBaseline {
		quotaBefore = ptrInt64(baseline.QuotaBefore)
		if after, err := p.GetProfile(ctx, session); err == nil {
			delta = after.Quota + after.UsedQuota - baseline.Total
			deltaKnown = true
			quotaAfter = ptrInt64(after.Quota)
		}
	}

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
		}, nil
	}

	// Tier 1 (network) or Tier 2 (dom_state) verified success — succeeds even if
	// the site does not immediately increase quota, while attaching Tier 3 reward
	// delta when observed.
	if solution.ActionOutcome == provider.CheckInOutcomeSucceeded &&
		(solution.EvidenceLevel == provider.EvidenceNetwork || solution.EvidenceLevel == provider.EvidenceDOMState) {
		reward := ""
		if deltaKnown && delta > 0 {
			reward = p.formatQuotaReward(ctx, session.Account.BaseURL, &delta)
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
		}, nil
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
		}, nil
	}

	// Tier 3 (auxiliary quota delta): requires an actual check-in click/action
	// executed during the browser session AND an observed positive allowance increase.
	if solution.ActionExecuted && deltaKnown && delta > 0 {
		return provider.CheckInResult{
			Succeeded:       true,
			Outcome:         provider.CheckInOutcomeSucceeded,
			EvidenceLevel:   provider.EvidenceQuotaDelta,
			EvidenceSummary: "quota allowance increased after browser check-in action",
			Message:         "browser action check-in succeeded",
			Reward:          p.formatQuotaReward(ctx, session.Account.BaseURL, &delta),
			QuotaBefore:     quotaBefore,
			QuotaAfter:      quotaAfter,
			CheckedAt:       now,
		}, nil
	}

	summary := solution.EvidenceSummary
	if summary == "" {
		summary = "no verified network, DOM state, or quota delta evidence observed"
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
	}, nil
}

func canReloginInBrowser(session provider.Session) bool {
	switch session.Account.AuthMode {
	case "password":
		return credential(session, "username") != "" && credential(session, "password") != ""
	case "oauth":
		return strings.TrimSpace(session.Account.Config.OAuthProvider) != "" &&
			(credential(session, "oauth_cookie") != "" || (credential(session, "oauth_username") != "" && credential(session, "oauth_password") != ""))
	case "cookie":
		return credential(session, "cookie") != "" || credential(session, "refresh_cookie") != ""
	default:
		return false
	}
}

func validRelativePagePath(path string) bool {
	u, err := url.Parse(path)
	return err == nil &&
		strings.HasPrefix(path, "/") &&
		!strings.HasPrefix(path, "//") &&
		!strings.ContainsAny(path, "\\\r\n") &&
		u.Host == "" &&
		u.Scheme == "" &&
		u.Fragment == "" &&
		!strings.Contains(u.Path, "..")
}

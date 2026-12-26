package newapi

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/provider/common"
)

var _ provider.BrowserCheckInProvider = (*Provider)(nil)

func resolveBrowserCheckInPagePath(session provider.Session) (string, error) {
	path := strings.TrimSpace(session.Account.Config.CheckIn.PagePath)
	if path == "" {
		path = provider.DefaultCheckInPagePath(provider.SiteNewAPI)
	}
	if !common.ValidRelativePath(path) {
		return "", errors.New("invalid browser check-in path")
	}
	return path, nil
}

// CaptureBrowserBaseline captures an optional in-memory Tier-3 quota baseline
// before executing a browser_action check-in. Real WAF/Turnstile/OAuth
// challenges propagate via ErrChallengeRequired so the Runner's challenge
// recovery middleware resolves them uniformly. Expired sessions on accounts
// capable of browser relogin return (nil, nil) so the browser step can log in
// and verify via Tier-1/Tier-2 evidence.
func (p *Provider) CaptureBrowserBaseline(ctx context.Context, session provider.Session) (*provider.BrowserActionBaseline, error) {
	ctx = withCredentials(ctx, session.Credentials)
	if _, err := resolveBrowserCheckInPagePath(session); err != nil {
		return nil, err
	}
	before, err := p.GetProfile(ctx, session)
	if err != nil {
		if errors.Is(err, provider.ErrChallengeRequired) || !common.CanReloginInBrowser(session) {
			return nil, err
		}
		return nil, nil
	}
	return &provider.BrowserActionBaseline{
		Total:       before.Quota + before.UsedQuota,
		QuotaBefore: before.Quota,
		CapturedAt:  time.Now().UTC(),
		Valid:       true,
	}, nil
}

// BuildBrowserCheckInRequest builds the explicit browser_action goal request
// without misusing ErrChallengeRequired as business control flow.
func (p *Provider) BuildBrowserCheckInRequest(_ context.Context, session provider.Session, _ *provider.BrowserActionBaseline) (provider.ChallengeRequest, error) {
	path, err := resolveBrowserCheckInPagePath(session)
	if err != nil {
		return provider.ChallengeRequest{}, err
	}
	base, err := NormalizeBaseURL(session.Account.BaseURL)
	if err != nil {
		return provider.ChallengeRequest{}, err
	}
	return provider.ChallengeRequest{
		AccountID: session.Account.ID,
		Site:      provider.SiteNewAPI,
		Type:      provider.ChallengeUnknown,
		URL:       base + path,
		ExpiresAt: time.Now().Add(10 * time.Minute),
		Metadata: map[string]string{
			"action":     "browser_action",
			"account_id": strconv.FormatInt(session.Account.ID, 10),
			"base_url":   base,
		},
	}, nil
}

// ReconcileBrowserCheckIn reconciles browser solver stratified evidence with
// the optional in-memory pre-action quota baseline.
func (p *Provider) ReconcileBrowserCheckIn(ctx context.Context, session provider.Session, baseline *provider.BrowserActionBaseline, solution provider.ChallengeSolution) (provider.CheckInResult, error) {
	ctx = withCredentials(ctx, session.Credentials)
	now := time.Now().UTC()
	var delta int64
	var deltaKnown bool
	var quotaAfter *int64
	if common.BaselineFresh(baseline, now, common.DefaultBaselineMaxAge) {
		if after, err := p.GetProfile(ctx, session); err == nil {
			delta = after.Quota + after.UsedQuota - baseline.Total
			deltaKnown = true
			quotaAfter = ptrInt64(after.Quota)
		}
	}
	return common.ReconcileBrowserAction(common.ReconcileInput{
		Solution:          solution,
		Baseline:          baseline,
		AfterQuota:        quotaAfter,
		Delta:             delta,
		DeltaKnown:        deltaKnown,
		Now:               now,
		QuotaDeltaSummary: "quota allowance increased after browser check-in action",
		FormatReward: func(d int64) string {
			return p.formatQuotaReward(ctx, session.Account.BaseURL, &d)
		},
	}), nil
}

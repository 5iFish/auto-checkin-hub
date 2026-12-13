package newapi

import (
	"context"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

func (p *Provider) checkInByBrowserAction(ctx context.Context, session provider.Session) (provider.CheckInResult, error) {
	before, err := p.GetProfile(ctx, session)
	if err != nil {
		return provider.CheckInResult{}, err
	}
	solution, solved := provider.ChallengeFromContext(ctx)
	baseline, parseErr := strconv.ParseInt(string(session.Credentials["browser_action_baseline"]), 10, 64)
	at, _ := time.Parse(time.RFC3339, string(session.Credentials["browser_action_baseline_at"]))
	if solved && solution.ActionCompleted && parseErr == nil && time.Since(at) < 10*time.Minute {
		delta := before.Quota + before.UsedQuota - baseline
		if delta <= 0 {
			return provider.CheckInResult{Message: "browser action completed but no allowance increase was observed", CheckedAt: time.Now().UTC()}, nil
		}
		return provider.CheckInResult{Succeeded: true, Message: "browser action check-in succeeded", Reward: formatQuota(delta), CheckedAt: time.Now().UTC()}, nil
	}
	session.Credentials["browser_action_baseline"] = []byte(strconv.FormatInt(before.Quota+before.UsedQuota, 10))
	session.Credentials["browser_action_baseline_at"] = []byte(time.Now().UTC().Format(time.RFC3339))
	path := string(session.Credentials["checkin_page_path"])
	if path == "" {
		path = "/console"
	}
	u, err := url.Parse(path)
	if err != nil || !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") || strings.ContainsAny(path, "\\\r\n") || u.Host != "" || u.Fragment != "" || strings.Contains(u.Path, "..") {
		return provider.CheckInResult{}, errors.New("invalid browser check-in path")
	}
	return provider.CheckInResult{}, &ChallengeError{Challenge: provider.ChallengeRequest{Site: provider.SiteNewAPI, Type: provider.ChallengeUnknown, URL: strings.TrimRight(session.Account.BaseURL, "/") + path, ExpiresAt: time.Now().Add(10 * time.Minute), Metadata: map[string]string{"action": "browser_action"}}}
}

package sub2api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/provider/common"
)

var _ provider.BrowserCheckInProvider = (*Provider)(nil)

var defaultCheckinPaths = []string{"/api/v1/user/checkin", "/api/v1/checkin", "/api/v1/users/checkin", "/api/user/checkin"}

func annotateChallengeError(err error, session provider.Session) {
	var challenge *ChallengeError
	if errors.As(err, &challenge) {
		if challenge.Challenge.Metadata == nil {
			challenge.Challenge.Metadata = map[string]string{}
		}
		challenge.Challenge.Metadata["account_id"] = strconv.FormatInt(session.Account.ID, 10)
		challenge.Challenge.Metadata["base_url"] = session.Account.BaseURL
		if target, parseErr := url.Parse(challenge.Challenge.URL); parseErr == nil && session.Runtime != nil {
			session.Runtime.ChallengeOrigin = target.Scheme + "://" + target.Host
		}
	}
}

func (p *Provider) CheckIn(ctx context.Context, session provider.Session) (provider.CheckInResult, error) {
	if session.Credentials == nil {
		return provider.CheckInResult{}, errors.New("Sub2API credentials are missing")
	}
	var result provider.CheckInResult
	var err error
	switch session.Account.CheckInMode {
	case "login":
		result, err = p.checkInByLogin(ctx, session)
	case "browser_action":
		return provider.CheckInResult{}, errors.New("browser_action check-in must use explicit BrowserCheckInProvider pipeline")
	case "", "api":
		result, err = p.checkInByAPI(ctx, session)
	default:
		return result, errors.New("unsupported check-in mode")
	}
	if err == nil && result.Succeeded && (result.Outcome == "" || result.Outcome == provider.CheckInOutcomeSucceeded || result.Outcome == provider.CheckInOutcomeAlreadyCheckedIn) {
		if session.Runtime != nil {
			session.Runtime.LastCheckInDate = time.Now().UTC().Format(time.RFC3339)
		}
	}
	annotateChallengeError(err, session)
	return result, err
}

func (p *Provider) checkInByAPI(ctx context.Context, session provider.Session) (provider.CheckInResult, error) {
	if err := p.ensureSession(ctx, session); err != nil {
		return provider.CheckInResult{}, err
	}
	var quotaBefore *int64
	if rawProfile, _, profErr := p.client.request(siteChallengeContext(ctx, session), session.Account.BaseURL, http.MethodGet, "/api/v1/auth/me", credentialsValue(session, "access_token"), credentialsValue(session, "cookie"), nil); isChallengeError(profErr) {
		return provider.CheckInResult{}, profErr
	} else if profErr == nil {
		if bal := lookupShallow(unwrapProfileObject(decodeMap(rawProfile)), "balance", "quota", "credits", "amount"); bal != nil {
			q := moneyUnits(bal)
			quotaBefore = &q
		}
	}
	paths := defaultCheckinPaths
	if custom := strings.TrimSpace(session.Account.Config.CheckIn.APIPath); custom != "" {
		if !common.ValidRelativePath(custom) {
			return provider.CheckInResult{}, errors.New("invalid custom check-in path")
		}
		paths = []string{custom}
	}
	var lastTransportErr error
	for _, path := range paths {
		hasStatusEndpoint := false
		statusPath := path
		before, response, err := p.authorizedRequest(ctx, session, http.MethodGet, path, nil)
		if err == nil {
			hasStatusEndpoint = true
		} else {
			if alreadyCheckedError(err) {
				res := alreadyCheckedIn()
				res.QuotaBefore = quotaBefore
				res.QuotaAfter = quotaBefore
				return res, nil
			}
			if isChallengeError(err) {
				return provider.CheckInResult{}, err
			}
			if statusCode(err, response) == http.StatusMethodNotAllowed || statusCode(err, response) == http.StatusNotFound {
				// Gin 的 POST-only 路由可能对 GET 返回 404/405；先尝试独立状态接口，确认无状态接口后才允许受控 POST-only 降级。
				statusPath = path + "/status"
				before, response, err = p.authorizedRequest(ctx, session, http.MethodGet, statusPath, nil)
				if err == nil {
					hasStatusEndpoint = true
				} else if alreadyCheckedError(err) {
					res := alreadyCheckedIn()
					res.QuotaBefore = quotaBefore
					res.QuotaAfter = quotaBefore
					return res, nil
				} else if isChallengeError(err) {
					return provider.CheckInResult{}, err
				} else if unsupportedStatus(statusCode(err, response)) {
					err = nil
				}
			} else if unsupportedStatus(statusCode(err, response)) {
				continue
			}
			if err != nil {
				// 候选路径只是猜测：某个端点超时或连接中断时继续尝试其余路径，
				// 否则一个挂起的路由会掩盖后面真正可用的签到接口。
				if response == nil && ctx.Err() == nil {
					lastTransportErr = err
					continue
				}
				return provider.CheckInResult{}, err
			}
		}
		if hasStatusEndpoint {
			state := decodeMap(before)
			if checkedIn(state) {
				res := alreadyCheckedIn()
				res.QuotaBefore = quotaBefore
				res.QuotaAfter = quotaBefore
				return res, nil
			}
			if enabled := shallowEnabled(state); enabled != nil && !valueBool(enabled) {
				return provider.CheckInResult{}, errors.New("check-in is not enabled")
			}
		} else if !provider.IsManualCheckIn(ctx) &&
			session.Runtime != nil &&
			sameLocalDay(session.Runtime.LastCheckInDate, time.Now(), session.Account.Timezone) &&
			session.Runtime.LastCheckInPath == path {
			res := alreadyCheckedIn()
			res.QuotaBefore = quotaBefore
			res.QuotaAfter = quotaBefore
			return res, nil
		}
		body := map[string]string{}
		addChallengeToken(ctx, body)
		data, response, err := p.authorizedRequest(ctx, session, http.MethodPost, path, body)
		if err != nil {
			if alreadyCheckedError(err) {
				return p.confirmAlreadyCheckedIn(ctx, session, path, statusPath, hasStatusEndpoint, quotaBefore)
			}
			if unsupportedStatus(statusCode(err, response)) {
				continue
			}
			return provider.CheckInResult{}, err
		}
		result := decodeMap(data)
		if err := validateSub2APICheckInRejection(result); err != nil {
			return provider.CheckInResult{}, err
		}
		message := valueString(lookupShallow(result, "message", "msg", "detail"))
		if common.HasCheckInFailureMessage(message) {
			return provider.CheckInResult{}, errors.New("Sub2API check-in rejected")
		}
		reward := lookupShallow(result, "reward", "reward_amount", "quota_awarded", "amount", "credits", "bonus", "points")
		hasPositiveReward := reward != nil && valueFloat(reward) > 0
		if common.IsAlreadyCheckedInMessage(message) {
			return p.confirmAlreadyCheckedIn(ctx, session, path, statusPath, hasStatusEndpoint, quotaBefore)
		}
		if !hasPositiveSub2APICheckInProof(result, hasPositiveReward, message, session.Account.Timezone) {
			return provider.CheckInResult{}, errors.New("Sub2API check-in response lacked positive confirmation")
		}
		if session.Runtime != nil {
			session.Runtime.LastCheckInPath = path
		}
		rewardStr := ""
		if hasPositiveReward {
			rewardStr = formatBalance(reward)
		}
		return provider.CheckInResult{
			Succeeded:   true,
			Outcome:     provider.CheckInOutcomeSucceeded,
			Message:     "check-in succeeded",
			Reward:      rewardStr,
			QuotaBefore: quotaBefore,
			CheckedAt:   time.Now().UTC(),
		}, nil
	}
	if lastTransportErr != nil {
		return provider.CheckInResult{}, lastTransportErr
	}
	return provider.CheckInResult{}, errors.New("no supported Sub2API check-in endpoint; configure checkin_path, login or browser_action")
}

func (p *Provider) confirmAlreadyCheckedIn(ctx context.Context, session provider.Session, path, statusPath string, hasStatusEndpoint bool, quotaBefore *int64) (provider.CheckInResult, error) {
	if hasStatusEndpoint {
		verifyRaw, _, err := p.authorizedRequest(ctx, session, http.MethodGet, statusPath, nil)
		if err != nil {
			return provider.CheckInResult{}, fmt.Errorf("Sub2API already-checked-in verification failed: %w", err)
		}
		if !checkedIn(decodeMap(verifyRaw)) {
			return provider.CheckInResult{}, errors.New("Sub2API reported already checked in but status endpoint did not confirm checked_in_today")
		}
	}
	if session.Runtime != nil {
		session.Runtime.LastCheckInPath = path
	}
	res := alreadyCheckedIn()
	res.QuotaBefore = quotaBefore
	res.QuotaAfter = quotaBefore
	return res, nil
}

func validateSub2APICheckInRejection(result map[string]any) error {
	for _, key := range []string{"success", "succeeded", "ok"} {
		if val := lookupShallow(result, key); val != nil && !valueBool(val) {
			return errors.New("Sub2API check-in rejected")
		}
	}
	for _, key := range []string{"checked_in", "checked_in_today", "is_checked_in", "signed_today"} {
		if val := lookupShallow(result, key); val != nil && !valueBool(val) {
			return errors.New("Sub2API check-in did not confirm checked-in status")
		}
	}
	return nil
}

func hasPositiveSub2APICheckInProof(result map[string]any, hasPositiveReward bool, message, timezone string) bool {
	if hasPositiveReward {
		return true
	}
	for _, key := range []string{"success", "succeeded", "ok", "checked_in", "checked_in_today", "is_checked_in", "signed_today"} {
		if val := lookupShallow(result, key); val != nil && isExplicitTrue(val) {
			return true
		}
	}
	if dateVal := valueString(lookupShallow(result, "checkin_date", "check_in_date", "date")); dateVal != "" {
		return sameLocalDay(dateVal, time.Now(), timezone)
	}
	return common.HasCheckInSuccessMessage(message)
}

func isExplicitTrue(val any) bool {
	switch v := val.(type) {
	case bool:
		return v
	case string:
		lower := strings.ToLower(strings.TrimSpace(v))
		return lower == "true" || lower == "1"
	default:
		return false
	}
}

func shallowEnabled(object map[string]any) any {
	keys := []string{"enabled", "checkin_enabled", "check_in_enabled"}
	if val := lookupShallow(object, keys...); val != nil {
		return val
	}
	for _, container := range []string{"stats", "checkin", "status"} {
		if nested, ok := object[container].(map[string]any); ok {
			if val := lookupShallow(nested, keys...); val != nil {
				return val
			}
		}
	}
	return nil
}

func validCheckinPath(path string) bool {
	return common.ValidRelativePath(path)
}
func checkedIn(object map[string]any) bool {
	keys := []string{"checked_in_today", "already_checked_in", "checked_in", "is_checked_in", "signed_today", "claimed_today"}
	if val := lookupShallow(object, keys...); val != nil {
		return valueBool(val)
	}
	for _, container := range []string{"stats", "today", "checkin", "status"} {
		if nested, ok := object[container].(map[string]any); ok {
			if val := lookupShallow(nested, keys...); val != nil {
				return valueBool(val)
			}
		}
	}
	return false
}
func alreadyCheckedError(err error) bool {
	var httpErr *HTTPError
	return errors.As(err, &httpErr) && httpErr.Message == "already checked in today"
}
func alreadyCheckedIn() provider.CheckInResult {
	return provider.CheckInResult{
		Succeeded: true,
		Outcome:   provider.CheckInOutcomeAlreadyCheckedIn,
		Message:   "already checked in today",
		CheckedAt: time.Now().UTC(),
	}
}

func (p *Provider) checkInByLogin(ctx context.Context, session provider.Session) (provider.CheckInResult, error) {
	before, err := p.GetProfile(ctx, session)
	if err != nil {
		return provider.CheckInResult{}, err
	}
	if sameLocalDay(before.Metadata["last_checkin_at"], time.Now(), session.Account.Timezone) {
		res := alreadyCheckedIn()
		qb := before.Quota
		res.QuotaBefore = &qb
		res.QuotaAfter = &qb
		return res, nil
	}
	// OAuth/密码模式必须真正重新登录，普通 token 刷新不一定会触发站点的登录赠额。
	if session.Account.AuthMode == "password" || session.Account.AuthMode == "oauth" {
		updated, expiresAt, loginErr := p.login(ctx, session)
		if loginErr != nil {
			return provider.CheckInResult{}, loginErr
		}
		applySessionBundle(session, updated, expiresAt)
	} else {
		updated, refreshErr := p.Refresh(ctx, session)
		if refreshErr != nil {
			return provider.CheckInResult{}, refreshErr
		}
		mergeCredentials(session.Credentials, updated)
	}
	after, err := p.GetProfile(ctx, session)
	if err != nil {
		return provider.CheckInResult{}, err
	}
	return verifiedAllowance(before, after, "login"), nil
}

func verifiedAllowance(before, after provider.AccountProfile, mode string) provider.CheckInResult {
	delta := profileTotal(after) - profileTotal(before)
	qb, qa := before.Quota, after.Quota
	result := provider.CheckInResult{
		QuotaBefore: &qb,
		QuotaAfter:  &qa,
		CheckedAt:   time.Now().UTC(),
	}
	if delta > 0 {
		result.Succeeded = true
		result.Outcome = provider.CheckInOutcomeSucceeded
		result.Message = mode + " check-in succeeded"
		result.Reward = moneyDisplayString(delta)
	} else {
		result.Outcome = provider.CheckInOutcomeUnknown
		result.Message = mode + " completed but no daily allowance increase was observed"
	}
	return result
}
func profileTotal(profile provider.AccountProfile) int64 {
	// 订阅余额是 limit-used；每日重置使 used 减少，也属于可用额度增加。
	return profile.Quota + profile.UsedQuota + moneyUnits(profile.Metadata["subscription_quota"]) - moneyUnits(profile.Metadata["subscription_used_quota"])
}
func sameLocalDay(value string, now time.Time, timezone string) bool {
	value = strings.TrimSpace(value)
	if value == "" {
		return false
	}
	location := time.UTC
	if parsed, err := time.LoadLocation(timezone); timezone != "" && err == nil {
		location = parsed
	}
	today := now.In(location).Format("2006-01-02")
	if _, err := time.Parse("2006-01-02", value); err == nil {
		return value == today
	}
	if parsed, err := time.Parse(time.RFC3339, value); err == nil {
		return parsed.In(location).Format("2006-01-02") == today
	}
	if parsed, err := time.ParseInLocation("2006-01-02 15:04:05", value, location); err == nil {
		return parsed.Format("2006-01-02") == today
	}
	return false
}

func resolveBrowserCheckInPagePath(session provider.Session) (string, error) {
	path := strings.TrimSpace(session.Account.Config.CheckIn.PagePath)
	if path == "" {
		path = provider.DefaultCheckInPagePath(provider.SiteSub2API)
	}
	if !common.ValidPagePath(path) {
		return "", errors.New("invalid check-in page path")
	}
	return path, nil
}

// CaptureBrowserBaseline captures an optional in-memory Tier-3 allowance
// baseline before executing a browser_action check-in. Real WAF/Turnstile/OAuth
// or login challenges propagate uniformly via ErrChallengeRequired so the
// Runner's challenge recovery middleware resolves them consistently with NewAPI.
func (p *Provider) CaptureBrowserBaseline(ctx context.Context, session provider.Session) (*provider.BrowserActionBaseline, error) {
	if session.Credentials == nil {
		return nil, errors.New("Sub2API credentials are missing")
	}
	if _, err := resolveBrowserCheckInPagePath(session); err != nil {
		return nil, err
	}
	if _, err := normalizeBaseURL(session.Account.BaseURL); err != nil {
		return nil, err
	}
	before, err := p.GetProfile(ctx, session)
	if err != nil {
		annotateChallengeError(err, session)
		if isChallengeError(err) || !common.CanReloginInBrowser(session) {
			return nil, err
		}
		return nil, nil
	}
	return &provider.BrowserActionBaseline{
		Total:       profileTotal(before),
		QuotaBefore: before.Quota,
		CapturedAt:  time.Now().UTC(),
		Valid:       true,
	}, nil
}

// BuildBrowserCheckInRequest builds the explicit browser_action goal request
// targeting the account's configured check-in page.
func (p *Provider) BuildBrowserCheckInRequest(_ context.Context, session provider.Session, baseline *provider.BrowserActionBaseline) (provider.ChallengeRequest, error) {
	path, err := resolveBrowserCheckInPagePath(session)
	if err != nil {
		return provider.ChallengeRequest{}, err
	}
	base, err := normalizeBaseURL(session.Account.BaseURL)
	if err != nil {
		return provider.ChallengeRequest{}, err
	}
	baselineMeta := ""
	if baseline != nil && baseline.Valid {
		baselineMeta = strconv.FormatInt(baseline.Total, 10)
	}
	req := newChallenge(base+path, provider.ChallengeUnknown, nil, "打开账号页面，完成验证并点击每日签到或领取福利按钮，然后按分层证据核验结果。").Challenge
	req.AccountID = session.Account.ID
	req.Metadata = map[string]string{
		"action":       "browser_action",
		"verification": "stratified_evidence",
		"baseline":     baselineMeta,
		"checkin_path": session.Account.Config.CheckIn.APIPath,
		"account_id":   strconv.FormatInt(session.Account.ID, 10),
		"base_url":     base,
	}
	return req, nil
}

// ReconcileBrowserCheckIn reconciles browser solver stratified evidence with
// the optional in-memory pre-action allowance baseline.
func (p *Provider) ReconcileBrowserCheckIn(ctx context.Context, session provider.Session, baseline *provider.BrowserActionBaseline, solution provider.ChallengeSolution) (provider.CheckInResult, error) {
	now := time.Now().UTC()
	var delta int64
	var deltaKnown bool
	var quotaAfter *int64
	if common.BaselineFresh(baseline, now, common.DefaultBaselineMaxAge) {
		if after, err := p.GetProfile(ctx, session); err == nil {
			delta = profileTotal(after) - baseline.Total
			deltaKnown = true
			qa := after.Quota
			quotaAfter = &qa
		}
	}
	res := common.ReconcileBrowserAction(common.ReconcileInput{
		Solution:           solution,
		Baseline:           baseline,
		AfterQuota:         quotaAfter,
		Delta:              delta,
		DeltaKnown:         deltaKnown,
		Now:                now,
		FormatReward:       moneyDisplayString,
		QuotaDeltaSummary:  "allowance increased after browser check-in action",
		NoEvidenceFallback: "no verified network, DOM state, or allowance increase evidence observed",
	})
	if res.Succeeded && (res.Outcome == "" || res.Outcome == provider.CheckInOutcomeSucceeded || res.Outcome == provider.CheckInOutcomeAlreadyCheckedIn) {
		if session.Runtime != nil {
			session.Runtime.LastCheckInDate = now.Format(time.RFC3339)
		}
	}
	return res, nil
}

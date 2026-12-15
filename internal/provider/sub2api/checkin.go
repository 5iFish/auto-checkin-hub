package sub2api

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

var defaultCheckinPaths = []string{"/api/v1/user/checkin", "/api/v1/checkin", "/api/v1/users/checkin", "/api/user/checkin"}

func (p *Provider) CheckIn(ctx context.Context, session provider.Session) (provider.CheckInResult, error) {
	if session.Credentials == nil {
		return provider.CheckInResult{}, errors.New("Sub2API credentials are missing")
	}
	var result provider.CheckInResult
	var err error
	switch credentialsValue(session, "checkin_mode") {
	case "login":
		result, err = p.checkInByLogin(ctx, session)
	case "browser_action":
		result, err = p.checkInByBrowserAction(ctx, session)
	case "", "api":
		result, err = p.checkInByAPI(ctx, session)
	default:
		return result, errors.New("unsupported check-in mode")
	}
	if err == nil && result.Succeeded && (result.Outcome == "" || result.Outcome == provider.CheckInOutcomeSucceeded || result.Outcome == provider.CheckInOutcomeAlreadyCheckedIn) {
		session.Credentials["last_checkin_date"] = []byte(time.Now().UTC().Format(time.RFC3339))
	}
	var challenge *ChallengeError
	if errors.As(err, &challenge) {
		if challenge.Challenge.Metadata == nil {
			challenge.Challenge.Metadata = map[string]string{}
		}
		challenge.Challenge.Metadata["account_id"] = strconv.FormatInt(session.Account.ID, 10)
		challenge.Challenge.Metadata["base_url"] = session.Account.BaseURL
		if target, parseErr := url.Parse(challenge.Challenge.URL); parseErr == nil {
			session.Credentials["challenge_origin"] = []byte(target.Scheme + "://" + target.Host)
		}
	}
	return result, err
}

func (p *Provider) checkInByAPI(ctx context.Context, session provider.Session) (provider.CheckInResult, error) {
	if err := p.ensureSession(ctx, session); err != nil {
		return provider.CheckInResult{}, err
	}
	var quotaBefore *int64
	if rawProfile, _, profErr := p.client.request(siteChallengeContext(ctx, session), session.Account.BaseURL, http.MethodGet, "/api/v1/auth/me", credentialsValue(session, "access_token"), credentialsValue(session, "cookie"), nil); profErr == nil {
		if bal := lookupShallow(unwrapProfileObject(decodeMap(rawProfile)), "balance", "quota", "credits", "amount"); bal != nil {
			q := moneyUnits(bal)
			quotaBefore = &q
		}
	}
	paths := defaultCheckinPaths
	if custom := credentialsValue(session, "checkin_path"); custom != "" {
		if !validCheckinPath(custom) {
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
			sameLocalDay(credentialsValue(session, "last_checkin_date"), time.Now(), session.Account.Timezone) &&
			credentialsValue(session, "last_checkin_path") == path {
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
				if hasStatusEndpoint {
					if verifyRaw, _, verifyErr := p.authorizedRequest(ctx, session, http.MethodGet, statusPath, nil); verifyErr != nil || !checkedIn(decodeMap(verifyRaw)) {
						return provider.CheckInResult{}, errors.New("Sub2API reported already checked in but status endpoint did not confirm checked_in_today")
					}
				}
				session.Credentials["last_checkin_path"] = []byte(path)
				res := alreadyCheckedIn()
				res.QuotaBefore = quotaBefore
				res.QuotaAfter = quotaBefore
				return res, nil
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
		if hasCheckInFailureMessage(message) {
			return provider.CheckInResult{}, errors.New("Sub2API check-in rejected")
		}
		reward := lookupShallow(result, "reward", "reward_amount", "quota_awarded", "amount", "credits", "bonus", "points")
		hasPositiveReward := reward != nil && valueFloat(reward) > 0
		if isAlreadyCheckedInMessage(message) && !hasPositiveReward {
			if hasStatusEndpoint {
				if verifyRaw, _, verifyErr := p.authorizedRequest(ctx, session, http.MethodGet, statusPath, nil); verifyErr != nil || !checkedIn(decodeMap(verifyRaw)) {
					return provider.CheckInResult{}, errors.New("Sub2API reported already checked in but status endpoint did not confirm checked_in_today")
				}
			}
			session.Credentials["last_checkin_path"] = []byte(path)
			res := alreadyCheckedIn()
			res.QuotaBefore = quotaBefore
			res.QuotaAfter = quotaBefore
			return res, nil
		}
		if !hasPositiveSub2APICheckInProof(result, hasPositiveReward, message) {
			return provider.CheckInResult{}, errors.New("Sub2API check-in response lacked positive confirmation")
		}
		session.Credentials["last_checkin_path"] = []byte(path)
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

func hasPositiveSub2APICheckInProof(result map[string]any, hasPositiveReward bool, message string) bool {
	if hasPositiveReward {
		return true
	}
	for _, key := range []string{"success", "succeeded", "ok", "checked_in", "checked_in_today", "is_checked_in", "signed_today"} {
		if val := lookupShallow(result, key); val != nil && isExplicitTrue(val) {
			return true
		}
	}
	if dateVal := valueString(lookupShallow(result, "checkin_date", "check_in_date", "date")); dateVal != "" {
		if _, err := time.Parse("2006-01-02", dateVal); err == nil {
			return true
		}
	}
	return hasCheckInSuccessMessage(message)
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
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") || strings.ContainsAny(path, "\\\r\n") {
		return false
	}
	parsed, err := url.Parse(path)
	if err != nil || parsed.Host != "" || parsed.Scheme != "" || parsed.Fragment != "" {
		return false
	}
	return !strings.Contains(parsed.Path, "..") && !strings.Contains(parsed.Path, "\\") && !strings.HasPrefix(parsed.Path, "//")
}
func checkedIn(object map[string]any) bool {
	keys := []string{"checked_in_today", "already_checked_in", "checked_in", "is_checked_in", "signed_today"}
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
	var updated provider.Credentials
	if credentialsValue(session, "auth_mode") == "password" || credentialsValue(session, "auth_mode") == "oauth" {
		updated, err = p.login(ctx, session)
	} else {
		updated, err = p.Refresh(ctx, session)
	}
	if err != nil {
		return provider.CheckInResult{}, err
	}
	mergeCredentials(session.Credentials, updated)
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
		result.Reward = moneyString(delta)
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

func (p *Provider) checkInByBrowserAction(ctx context.Context, session provider.Session) (provider.CheckInResult, error) {
	solution, solved := provider.ChallengeFromContext(ctx)
	baseline, parseErr := strconv.ParseInt(credentialsValue(session, "browser_action_baseline"), 10, 64)
	at, _ := time.Parse(time.RFC3339, credentialsValue(session, "browser_action_baseline_at"))
	hasBaseline := parseErr == nil && !at.IsZero() && time.Since(at) <= 10*time.Minute

	if solved && (solution.ActionCompleted || solution.ActionExecuted || solution.ActionOutcome != "") {
		return p.reconcileBrowserAction(ctx, session, solution, baseline, hasBaseline)
	}

	// Capture optional Tier 3 allowance baseline before opening the check-in page.
	// Propagate WAF/OAuth challenges first; if the session expired on an account
	// with browser-capable credentials, still open the check-in page so the
	// browser session can handle login redirect and verify via Tier 1 / Tier 2.
	if err := p.ensureSession(ctx, session); err != nil {
		if errors.Is(err, provider.ErrChallengeRequired) || !canReloginInBrowser(session) {
			return provider.CheckInResult{}, err
		}
		delete(session.Credentials, "browser_action_baseline")
		delete(session.Credentials, "browser_action_baseline_at")
		delete(session.Credentials, "browser_action_quota_before")
	} else {
		before, err := p.GetProfile(ctx, session)
		if err != nil {
			if errors.Is(err, provider.ErrChallengeRequired) || !canReloginInBrowser(session) {
				return provider.CheckInResult{}, err
			}
			delete(session.Credentials, "browser_action_baseline")
			delete(session.Credentials, "browser_action_baseline_at")
			delete(session.Credentials, "browser_action_quota_before")
		} else {
			session.Credentials["browser_action_baseline"] = []byte(strconv.FormatInt(profileTotal(before), 10))
			session.Credentials["browser_action_baseline_at"] = []byte(time.Now().UTC().Format(time.RFC3339))
			session.Credentials["browser_action_quota_before"] = []byte(strconv.FormatInt(before.Quota, 10))
		}
	}

	path := strings.TrimSpace(credentialsValue(session, "checkin_page_path"))
	if path == "" {
		path = "/dashboard"
	}
	if !validCheckinPath(path) {
		return provider.CheckInResult{}, errors.New("invalid check-in page path")
	}
	target := strings.TrimRight(session.Account.BaseURL, "/") + path
	challenge := newChallenge(target, provider.ChallengeUnknown, nil, "打开账号页面，完成验证并点击每日签到或领取福利按钮，然后按分层证据核验结果。")
	challenge.Challenge.Metadata = map[string]string{
		"action":       "browser_action",
		"verification": "stratified_evidence",
		"baseline":     credentialsValue(session, "browser_action_baseline"),
		"checkin_path": credentialsValue(session, "checkin_path"),
	}
	return provider.CheckInResult{}, challenge
}

func (p *Provider) reconcileBrowserAction(ctx context.Context, session provider.Session, solution provider.ChallengeSolution, baseline int64, hasBaseline bool) (provider.CheckInResult, error) {
	now := time.Now().UTC()
	var delta int64
	var deltaKnown bool
	var quotaBefore, quotaAfter *int64
	if hasBaseline {
		if qb, err := strconv.ParseInt(credentialsValue(session, "browser_action_quota_before"), 10, 64); err == nil {
			quotaBefore = &qb
		}
		if after, err := p.GetProfile(ctx, session); err == nil {
			delta = profileTotal(after) - baseline
			deltaKnown = true
			qa := after.Quota
			quotaAfter = &qa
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

	// Tier 1 (network) or Tier 2 (dom_state) verified success — works even when
	// balance/subscription allowance does not change immediately.
	if solution.ActionOutcome == provider.CheckInOutcomeSucceeded &&
		(solution.EvidenceLevel == provider.EvidenceNetwork || solution.EvidenceLevel == provider.EvidenceDOMState) {
		reward := ""
		if deltaKnown && delta > 0 {
			reward = moneyString(delta)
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

	// Tier 3 (auxiliary quota/subscription allowance delta): requires an actual
	// check-in action executed in the browser AND a positive allowance delta.
	if (solution.ActionExecuted || solution.ActionCompleted) && deltaKnown && delta > 0 {
		return provider.CheckInResult{
			Succeeded:       true,
			Outcome:         provider.CheckInOutcomeSucceeded,
			EvidenceLevel:   provider.EvidenceQuotaDelta,
			EvidenceSummary: "allowance increased after browser check-in action",
			Message:         "browser action check-in succeeded",
			Reward:          moneyString(delta),
			QuotaBefore:     quotaBefore,
			QuotaAfter:      quotaAfter,
			CheckedAt:       now,
		}, nil
	}

	summary := solution.EvidenceSummary
	if summary == "" {
		summary = "no verified network, DOM state, or allowance increase evidence observed"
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
	mode := credentialsValue(session, "auth_mode")
	switch mode {
	case "password":
		return (credentialsValue(session, "email") != "" || credentialsValue(session, "username") != "") && credentialsValue(session, "password") != ""
	case "oauth":
		return credentialsValue(session, "oauth_provider") != "" &&
			(credentialsValue(session, "oauth_cookie") != "" || (credentialsValue(session, "oauth_username") != "" && credentialsValue(session, "oauth_password") != ""))
	case "cookie":
		return credentialsValue(session, "cookie") != ""
	default:
		return false
	}
}

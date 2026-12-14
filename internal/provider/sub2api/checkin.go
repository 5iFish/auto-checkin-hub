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
	if sameLocalDay(credentialsValue(session, "last_checkin_date"), time.Now(), session.Account.Timezone) {
		return alreadyCheckedIn(), nil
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
	if err == nil && result.Succeeded {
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
	paths := defaultCheckinPaths
	if custom := credentialsValue(session, "checkin_path"); custom != "" {
		if !validCheckinPath(custom) {
			return provider.CheckInResult{}, errors.New("invalid custom check-in path")
		}
		paths = []string{custom}
	}
	var lastTransportErr error
	for _, path := range paths {
		before, response, err := p.authorizedRequest(ctx, session, http.MethodGet, path, nil)
		if err != nil {
			if alreadyCheckedError(err) {
				return alreadyCheckedIn(), nil
			}
			if isChallengeError(err) {
				return provider.CheckInResult{}, err
			}
			if statusCode(err, response) == http.StatusMethodNotAllowed || statusCode(err, response) == http.StatusNotFound {
				// Gin 的 POST-only 路由可能对 GET 返回 404；先尝试独立状态接口，再使用本地日期防重。
				before, response, err = p.authorizedRequest(ctx, session, http.MethodGet, path+"/status", nil)
				if unsupportedStatus(statusCode(err, response)) {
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
		state := decodeMap(before)
		if checkedIn(state) {
			return alreadyCheckedIn(), nil
		}
		if enabled := lookup(state, "enabled", "checkin_enabled", "check_in_enabled"); enabled != nil && !valueBool(enabled) {
			return provider.CheckInResult{}, errors.New("check-in is not enabled")
		}
		body := map[string]string{}
		addChallengeToken(ctx, body)
		data, response, err := p.authorizedRequest(ctx, session, http.MethodPost, path, body)
		if err != nil {
			if alreadyCheckedError(err) {
				return alreadyCheckedIn(), nil
			}
			if unsupportedStatus(statusCode(err, response)) {
				continue
			}
			return provider.CheckInResult{}, err
		}
		result := decodeMap(data)
		if success := lookup(result, "success", "succeeded"); success != nil && !valueBool(success) {
			return provider.CheckInResult{}, errors.New("Sub2API check-in rejected")
		}
		message := strings.ToLower(valueString(lookup(result, "message", "detail")))
		if strings.Contains(message, "already") || strings.Contains(message, "已签到") {
			return alreadyCheckedIn(), nil
		}
		reward := lookup(result, "reward", "reward_amount", "quota_awarded", "amount", "credits")
		return provider.CheckInResult{Succeeded: true, Message: "check-in succeeded", Reward: formatBalance(reward), CheckedAt: time.Now().UTC()}, nil
	}
	if lastTransportErr != nil {
		return provider.CheckInResult{}, lastTransportErr
	}
	return provider.CheckInResult{}, errors.New("no supported Sub2API check-in endpoint; configure checkin_path, login or browser_action")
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
	return valueBool(lookup(object, "checked_in_today", "already_checked_in", "checked_in", "is_checked_in", "signed_today"))
}
func alreadyCheckedError(err error) bool {
	var httpErr *HTTPError
	return errors.As(err, &httpErr) && httpErr.Message == "already checked in today"
}
func alreadyCheckedIn() provider.CheckInResult {
	return provider.CheckInResult{Succeeded: true, Message: "already checked in today", CheckedAt: time.Now().UTC()}
}

func (p *Provider) checkInByLogin(ctx context.Context, session provider.Session) (provider.CheckInResult, error) {
	before, err := p.GetProfile(ctx, session)
	if err != nil {
		return provider.CheckInResult{}, err
	}
	if sameLocalDay(before.Metadata["last_checkin_at"], time.Now(), session.Account.Timezone) {
		return alreadyCheckedIn(), nil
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
	result := provider.CheckInResult{CheckedAt: time.Now().UTC()}
	if delta > 0 {
		result.Succeeded = true
		result.Message = mode + " check-in succeeded"
		result.Reward = moneyString(delta)
	} else {
		result.Message = mode + " completed but no daily allowance increase was observed"
	}
	return result
}
func profileTotal(profile provider.AccountProfile) int64 {
	// 订阅余额是 limit-used；每日重置使 used 减少，也属于可用额度增加。
	return profile.Quota + profile.UsedQuota + moneyUnits(profile.Metadata["subscription_quota"]) - moneyUnits(profile.Metadata["subscription_used_quota"])
}
func sameLocalDay(value string, now time.Time, timezone string) bool {
	if value == "" {
		return false
	}
	location := time.UTC
	if parsed, err := time.LoadLocation(timezone); timezone != "" && err == nil {
		location = parsed
	}
	if len(value) == 10 {
		return value == now.In(location).Format("2006-01-02")
	}
	if parsed, err := time.Parse(time.RFC3339, value); err == nil {
		return parsed.In(location).Format("2006-01-02") == now.In(location).Format("2006-01-02")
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
	} else {
		before, err := p.GetProfile(ctx, session)
		if err != nil {
			if errors.Is(err, provider.ErrChallengeRequired) || !canReloginInBrowser(session) {
				return provider.CheckInResult{}, err
			}
			delete(session.Credentials, "browser_action_baseline")
			delete(session.Credentials, "browser_action_baseline_at")
		} else {
			session.Credentials["browser_action_baseline"] = []byte(strconv.FormatInt(profileTotal(before), 10))
			session.Credentials["browser_action_baseline_at"] = []byte(time.Now().UTC().Format(time.RFC3339))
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
	if hasBaseline {
		if after, err := p.GetProfile(ctx, session); err == nil {
			delta = profileTotal(after) - baseline
			deltaKnown = true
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
			CheckedAt:       now,
		}, nil
	}

	// Tier 3 (auxiliary quota/subscription allowance delta).
	if deltaKnown && delta > 0 {
		return provider.CheckInResult{
			Succeeded:       true,
			Outcome:         provider.CheckInOutcomeSucceeded,
			EvidenceLevel:   provider.EvidenceQuotaDelta,
			EvidenceSummary: "allowance increased after browser check-in action",
			Message:         "browser action check-in succeeded",
			Reward:          moneyString(delta),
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

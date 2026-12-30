package newapi

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/provider/common"
)

type OAuthEndpoint struct {
	AuthorizeURL string
	CookieDomain string
}

type Provider struct {
	client         *Client
	OAuthEndpoints map[string]OAuthEndpoint
	quotaMu        sync.RWMutex
	quotaUnits     map[string]int64
}

func New(httpClient *http.Client) *Provider {
	return &Provider{
		client:         NewClient(httpClient),
		OAuthEndpoints: map[string]OAuthEndpoint{},
		quotaUnits:     map[string]int64{},
	}
}

func (p *Provider) rememberQuotaPerUnit(base string, perUnit int64) {
	if perUnit <= 0 {
		return
	}
	normalized, err := NormalizeBaseURL(base)
	if err != nil {
		return
	}
	p.quotaMu.Lock()
	if p.quotaUnits == nil {
		p.quotaUnits = map[string]int64{}
	}
	p.quotaUnits[normalized] = perUnit
	p.quotaMu.Unlock()
}

func (p *Provider) cachedQuotaPerUnit(base string) int64 {
	normalized, err := NormalizeBaseURL(base)
	if err != nil {
		return 0
	}
	p.quotaMu.RLock()
	perUnit := p.quotaUnits[normalized]
	p.quotaMu.RUnlock()
	return perUnit
}
func (p *Provider) Type() provider.SiteType { return provider.SiteNewAPI }
func (p *Provider) Capabilities() provider.SiteCapabilities {
	return provider.SiteCapabilities{CheckIn: true, Usage: true, CookieAuth: true, TokenAuth: true, OAuth: true, WAFChallenges: true, Turnstile: true, AutomaticRefresh: true}
}
func (p *Provider) Validate(_ context.Context, account provider.SiteAccount) error {
	if account.Name == "" || account.SiteType != provider.SiteNewAPI {
		return errors.New("invalid NewAPI account")
	}
	_, err := NormalizeBaseURL(account.BaseURL)
	return err
}

func (p *Provider) Probe(ctx context.Context, base string) (provider.SiteCapabilities, error) {
	data, _, err := p.client.request(ctx, base, http.MethodGet, "/api/status", "", "", nil, "", nil)
	if err != nil {
		return provider.SiteCapabilities{}, err
	}
	var status struct {
		Version        string `json:"version"`
		CheckInEnabled *bool  `json:"checkin_enabled"`
		TurnstileCheck *bool  `json:"turnstile_check"`
		GithubOAuth    bool   `json:"github_oauth"`
		LinuxDOOAuth   bool   `json:"linuxdo_oauth"`
		QuotaPerUnit   int64  `json:"quota_per_unit"`
	}
	if err := json.Unmarshal(data, &status); err != nil {
		return provider.SiteCapabilities{}, errors.New("invalid NewAPI status response")
	}
	if status.QuotaPerUnit > 0 {
		p.rememberQuotaPerUnit(base, status.QuotaPerUnit)
	}
	caps := p.Capabilities()
	caps.Version = strings.TrimSpace(status.Version)
	caps.CheckIn = status.CheckInEnabled != nil && *status.CheckInEnabled
	caps.Turnstile = status.TurnstileCheck != nil && *status.TurnstileCheck
	var oauthProviders []string
	if status.GithubOAuth {
		oauthProviders = append(oauthProviders, "github")
	}
	if status.LinuxDOOAuth {
		oauthProviders = append(oauthProviders, "linuxdo")
	}
	caps.OAuthProviders = oauthProviders
	caps.OAuth = len(oauthProviders) > 0
	return caps, nil
}

func (p *Provider) TestConnection(ctx context.Context, session provider.Session) (provider.ConnectionInfo, error) {
	ctx = withCredentials(ctx, session.Credentials)
	_, err := p.GetProfile(ctx, session)
	if err != nil {
		return provider.ConnectionInfo{}, err
	}
	return provider.ConnectionInfo{Reachable: true, Version: "NewAPI", CheckedAt: time.Now().UTC()}, nil
}

func (p *Provider) GetProfile(ctx context.Context, session provider.Session) (provider.AccountProfile, error) {
	user, err := p.self(ctx, session)
	if err != nil {
		return provider.AccountProfile{}, err
	}
	perUnit := p.fetchQuotaPerUnit(ctx, session.Account.BaseURL)
	var metadata map[string]string
	balance := formatRawQuota(*user.Quota)
	if perUnit > 0 {
		balance = formatQuotaDecimal(*user.Quota, perUnit)
		metadata = map[string]string{"quota_per_unit": strconv.FormatInt(perUnit, 10)}
	}
	return provider.AccountProfile{
		UserID:    strconv.FormatInt(user.ID, 10),
		Username:  user.Username,
		Email:     user.Email,
		Balance:   balance,
		Quota:     *user.Quota,
		UsedQuota: user.UsedQuota,
		Metadata:  metadata,
		CheckedAt: time.Now().UTC(),
	}, nil
}

type wireUser struct {
	ID            int64       `json:"id"`
	Username      string      `json:"username"`
	Email         string      `json:"email"`
	Quota         *int64      `json:"quota"`
	UsedQuota     int64       `json:"used_quota"`
	LastLoginTime int64       `json:"last_login_time"`
	Setting       wireSetting `json:"setting"`
}

// wireSetting accepts both the object form used by some NewAPI forks and the
// JSON-encoded string form returned by the upstream deployment. An opaque or
// empty value must not invalidate the whole user profile.
type wireSetting struct {
	AllowanceDate string `json:"allowance_date"`
}

func (s *wireSetting) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	if trimmed[0] == '"' {
		var encoded string
		if err := json.Unmarshal(trimmed, &encoded); err != nil {
			return nil
		}
		trimmed = bytes.TrimSpace([]byte(encoded))
		if len(trimmed) == 0 {
			return nil
		}
	}
	type plain wireSetting
	var value plain
	if err := json.Unmarshal(trimmed, &value); err != nil {
		return nil
	}
	*s = wireSetting(value)
	return nil
}

func (p *Provider) CheckIn(ctx context.Context, session provider.Session) (provider.CheckInResult, error) {
	ctx = withCredentials(ctx, session.Credentials)
	switch session.Account.CheckInMode {
	case "login":
		return p.checkInByLogin(ctx, session)
	case "browser_action":
		return provider.CheckInResult{}, errors.New("browser_action check-in must use explicit BrowserCheckInProvider pipeline")
	}
	userID, err := p.identity(ctx, session)
	if err != nil {
		return provider.CheckInResult{}, err
	}
	var quotaBefore *int64
	if beforeUser, selfErr := p.readSelf(ctx, session); errors.Is(selfErr, provider.ErrChallengeRequired) {
		return provider.CheckInResult{}, selfErr
	} else if selfErr == nil && beforeUser.Quota != nil {
		quotaBefore = ptrInt64(*beforeUser.Quota)
	}
	enabled, checkedToday, err := p.checkInStatus(ctx, session, userID)
	if err != nil {
		return provider.CheckInResult{}, err
	}
	if !enabled {
		return provider.CheckInResult{}, errors.New("check-in is not enabled")
	}
	if checkedToday {
		return provider.CheckInResult{
			Succeeded:   true,
			Outcome:     provider.CheckInOutcomeAlreadyCheckedIn,
			Message:     "already checked in today",
			QuotaBefore: quotaBefore,
			QuotaAfter:  quotaBefore,
			CheckedAt:   time.Now().UTC(),
		}, nil
	}
	data, _, err := p.authorizedRequest(ctx, session, http.MethodPost, "/api/user/checkin", userID, map[string]any{})
	if err != nil {
		if errors.Is(err, errAlreadyCheckedIn) {
			return p.confirmAlreadyCheckedIn(ctx, session, userID, quotaBefore)
		}
		return provider.CheckInResult{}, err
	}
	var result struct {
		Date    string `json:"checkin_date"`
		Quota   *int64 `json:"quota_awarded"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(data, &result); err != nil {
		return provider.CheckInResult{}, errors.New("invalid NewAPI check-in result")
	}
	if result.Date != "" && !validDate(result.Date) {
		return provider.CheckInResult{}, errors.New("invalid NewAPI check-in result")
	}
	if common.HasCheckInFailureMessage(result.Message) {
		return provider.CheckInResult{}, errors.New("NewAPI check-in rejected")
	}
	if common.IsAlreadyCheckedInMessage(result.Message) {
		// A duplicate notice is authoritative even when a broken fork includes a
		// positive quota field.  Never turn an already-consumed reward into a new
		// reward; verify the current-day state with the status endpoint.
		return p.confirmAlreadyCheckedIn(ctx, session, userID, quotaBefore)
	}
	if result.Quota != nil && *result.Quota < 0 {
		return provider.CheckInResult{}, errors.New("invalid NewAPI check-in quota")
	}
	if result.Quota == nil && !validDate(result.Date) {
		return provider.CheckInResult{}, errors.New("NewAPI check-in response missing structured proof")
	}
	reward := p.formatQuotaReward(ctx, session.Account.BaseURL, result.Quota)
	message := result.Message
	if message == "" && result.Quota != nil {
		message = fmt.Sprintf("签到成功，获得 %d 配额", *result.Quota)
	}
	if message == "" {
		message = "check-in succeeded"
	}
	return provider.CheckInResult{
		Succeeded:   true,
		Outcome:     provider.CheckInOutcomeSucceeded,
		Message:     message,
		Reward:      reward,
		QuotaBefore: quotaBefore,
		CheckedAt:   time.Now().UTC(),
	}, nil
}

func (p *Provider) checkInStatus(ctx context.Context, session provider.Session, userID string) (bool, bool, error) {
	before, _, err := p.authorizedRequest(ctx, session, http.MethodGet, "/api/user/checkin", userID, nil)
	if err != nil {
		return false, false, err
	}
	var state struct {
		Enabled *bool `json:"enabled"`
		Stats   *struct {
			CheckedInToday *bool `json:"checked_in_today"`
		} `json:"stats"`
	}
	if err := json.Unmarshal(before, &state); err != nil || state.Enabled == nil || state.Stats == nil || state.Stats.CheckedInToday == nil {
		return false, false, errors.New("invalid NewAPI check-in status")
	}
	return *state.Enabled, *state.Stats.CheckedInToday, nil
}

func (p *Provider) confirmAlreadyCheckedIn(ctx context.Context, session provider.Session, userID string, quotaBefore *int64) (provider.CheckInResult, error) {
	enabled, checkedToday, verifyErr := p.checkInStatus(ctx, session, userID)
	if verifyErr != nil {
		return provider.CheckInResult{}, fmt.Errorf("failed to verify already-checked-in status: %w", verifyErr)
	}
	if !enabled {
		return provider.CheckInResult{}, errors.New("check-in is not enabled")
	}
	if !checkedToday {
		return provider.CheckInResult{}, errors.New("check-in rejected: server reported already checked in but GET /api/user/checkin returned checked_in_today=false")
	}
	return provider.CheckInResult{
		Succeeded:   true,
		Outcome:     provider.CheckInOutcomeAlreadyCheckedIn,
		Message:     "already checked in today",
		QuotaBefore: quotaBefore,
		QuotaAfter:  quotaBefore,
		CheckedAt:   time.Now().UTC(),
	}, nil
}

func (p *Provider) checkInByLogin(ctx context.Context, session provider.Session) (provider.CheckInResult, error) {
	at := time.Now().UTC()
	preexisting := credential(session, "access_token") != "" || credential(session, "cookie") != ""
	if session.Account.AuthMode == "oauth" {
		solution, _ := provider.ChallengeFromContext(ctx)
		_, hasSession := savedOAuthSession(session)
		preexisting = solution.Code == "" && (credential(session, "access_token") != "" || hasSession)
	}
	if !preexisting && credential(session, "refresh_cookie") != "" {
		refreshed, discoveredUserID, err := p.refreshWithIdentity(ctx, session)
		if err != nil {
			return provider.CheckInResult{}, err
		}
		mergeCredentials(session.Credentials, refreshed)
		recordUpstreamUserID(session, discoveredUserID)
		preexisting = true
	}
	var before *wireUser
	if preexisting {
		user, err := p.readSelf(ctx, session)
		if err != nil {
			return provider.CheckInResult{}, err
		}
		before = &user
		if needsDailyLog(session, user) {
			signed, amount, err := p.dailyCheckInLog(ctx, session, user, at)
			if err != nil {
				return provider.CheckInResult{}, err
			}
			if !signed.IsZero() {
				q := ptrInt64(*user.Quota)
				return provider.CheckInResult{
					Succeeded:   true,
					Outcome:     provider.CheckInOutcomeAlreadyCheckedIn,
					Message:     formatDailyLogMessage("already checked in today", signed, amount, session.Account),
					Reward:      amount,
					QuotaBefore: q,
					QuotaAfter:  q,
					CheckedAt:   at,
				}, nil
			}
		}
		if allowanceToday(user, at, session.Account) {
			q := ptrInt64(*user.Quota)
			return provider.CheckInResult{
				Succeeded:   true,
				Outcome:     provider.CheckInOutcomeAlreadyCheckedIn,
				Message:     "already checked in today",
				QuotaBefore: q,
				QuotaAfter:  q,
				CheckedAt:   at,
			}, nil
		}
	}

	var refreshed provider.Credentials
	var discoveredUserID string
	var after wireUser
	var err error
	switch session.Account.AuthMode {
	case "password":
		refreshed, discoveredUserID, err = p.passwordLogin(ctx, session.Account.BaseURL, credential(session, "username"), credential(session, "password"))
	case "oauth":
		after, err = p.oauthProfile(ctx, session)
	case "cookie":
		if credential(session, "refresh_cookie") == "" {
			return provider.CheckInResult{}, errors.New("login check-in requires a refreshable site session")
		}
		refreshed, discoveredUserID, err = p.refreshWithIdentity(ctx, session)
	default:
		return provider.CheckInResult{}, errors.New("login check-in requires password, cookie, or OAuth credentials")
	}
	if err != nil {
		return provider.CheckInResult{}, err
	}
	if refreshed != nil {
		mergeCredentials(session.Credentials, refreshed)
		recordUpstreamUserID(session, discoveredUserID)
		after, err = p.readSelf(ctx, session)
		if err != nil {
			return provider.CheckInResult{}, err
		}
	}
	if needsDailyLog(session, after) {
		checked := time.Now().UTC()
		signed, amount, err := p.dailyCheckInLog(ctx, session, after, checked)
		if err != nil {
			return provider.CheckInResult{}, err
		}
		if signed.IsZero() {
			return provider.CheckInResult{
				Succeeded:   false,
				Outcome:     provider.CheckInOutcomeUnknown,
				Message:     "login completed but no same-day check-in record was observed",
				QuotaBefore: userQuotaPtr(before),
				QuotaAfter:  ptrInt64(*after.Quota),
				CheckedAt:   checked,
			}, nil
		}
		// An exact same-user daily ledger row proves a credit even after it
		// has been spent. Attributing it to this login also requires a known
		// baseline, a positive allowance delta and a newly dated row.
		outcome := provider.CheckInOutcomeAlreadyCheckedIn
		prefix := "already checked in today"
		if before != nil {
			if before.ID != after.ID {
				return provider.CheckInResult{}, errors.New("New-Api-User identity mismatch")
			}
			delta := (*after.Quota + after.UsedQuota) - (*before.Quota + before.UsedQuota)
			if signed.Unix() >= at.Unix() && delta > 0 {
				outcome = provider.CheckInOutcomeSucceeded
				prefix = "login check-in succeeded"
			}
		}
		return provider.CheckInResult{
			Succeeded:   true,
			Outcome:     outcome,
			Message:     formatDailyLogMessage(prefix, signed, amount, session.Account),
			Reward:      amount,
			QuotaBefore: userQuotaPtr(before),
			QuotaAfter:  ptrInt64(*after.Quota),
			CheckedAt:   checked,
		}, nil
	}
	if before == nil {
		return provider.CheckInResult{
			Succeeded:  false,
			Outcome:    provider.CheckInOutcomeUnknown,
			Message:    "login completed without pre-login baseline; allowance increase cannot be confirmed",
			QuotaAfter: ptrInt64(*after.Quota),
			CheckedAt:  at,
		}, nil
	}
	if before.ID != after.ID {
		return provider.CheckInResult{}, errors.New("New-Api-User identity mismatch")
	}
	delta := (*after.Quota + after.UsedQuota) - (*before.Quota + before.UsedQuota)
	today := allowanceToday(after, at, session.Account)
	loggedInToday := lastLoginToday(after.LastLoginTime, at, session.Account)
	sameDaySignal := today || loggedInToday
	if delta > 0 && sameDaySignal {
		reward := p.formatQuotaReward(ctx, session.Account.BaseURL, &delta)
		return provider.CheckInResult{
			Succeeded:   true,
			Outcome:     provider.CheckInOutcomeSucceeded,
			Message:     "login check-in succeeded",
			Reward:      reward,
			QuotaBefore: ptrInt64(*before.Quota),
			QuotaAfter:  ptrInt64(*after.Quota),
			CheckedAt:   at,
		}, nil
	}
	if delta > 0 && !sameDaySignal {
		return provider.CheckInResult{
			Succeeded:   false,
			Outcome:     provider.CheckInOutcomeUnknown,
			Message:     "login completed with quota increase but no same-day login signal was observed",
			QuotaBefore: ptrInt64(*before.Quota),
			QuotaAfter:  ptrInt64(*after.Quota),
			CheckedAt:   at,
		}, nil
	}
	return provider.CheckInResult{
		Succeeded:   false,
		Outcome:     provider.CheckInOutcomeUnknown,
		Message:     "login completed but no same-day allowance increase was observed",
		QuotaBefore: ptrInt64(*before.Quota),
		QuotaAfter:  ptrInt64(*after.Quota),
		CheckedAt:   at,
	}, nil
}

func accountLocation(account provider.SiteAccount) *time.Location {
	if account.Timezone != "" {
		if location, err := time.LoadLocation(account.Timezone); err == nil {
			return location
		}
	}
	return time.UTC
}

func allowanceToday(user wireUser, now time.Time, account provider.SiteAccount) bool {
	value := strings.TrimSpace(user.Setting.AllowanceDate)
	if value == "" {
		return false
	}
	location := accountLocation(account)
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

func lastLoginToday(timestamp int64, now time.Time, account provider.SiteAccount) bool {
	if timestamp <= 0 {
		return false
	}
	if timestamp > 1e12 {
		timestamp /= 1000
	}
	location := accountLocation(account)
	return time.Unix(timestamp, 0).In(location).Format("2006-01-02") == now.In(location).Format("2006-01-02")
}

func (p *Provider) GetUsage(ctx context.Context, session provider.Session) (provider.UsageSnapshot, error) {
	profile, err := p.GetProfile(ctx, session)
	if err != nil {
		return provider.UsageSnapshot{}, err
	}
	return provider.UsageSnapshot{Quota: profile.Quota, UsedQuota: profile.UsedQuota, FetchedAt: time.Now().UTC()}, nil
}

func (p *Provider) GetModels(ctx context.Context, session provider.Session) ([]string, error) {
	ctx = withCredentials(ctx, session.Credentials)
	userID, err := p.identity(ctx, session)
	if err != nil {
		return nil, err
	}
	data, _, err := p.authorizedRequest(ctx, session, http.MethodGet, "/api/user/models", userID, nil)
	if err != nil {
		return nil, err
	}
	var names []string
	if err := json.Unmarshal(data, &names); err != nil || len(names) > 2000 {
		return nil, errors.New("invalid NewAPI models response")
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(names))
	for _, name := range names {
		if strings.TrimSpace(name) == "" || len([]rune(name)) > 200 {
			return nil, errors.New("invalid NewAPI model name")
		}
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	return out, nil
}

func (p *Provider) GetUsageStats(ctx context.Context, session provider.Session) (provider.UsageStats, error) {
	ctx = withCredentials(ctx, session.Credentials)
	userID, err := p.identity(ctx, session)
	if err != nil {
		return provider.UsageStats{}, err
	}
	now := time.Now().UTC()
	start := now.Add(-30 * 24 * time.Hour)
	healthEnd := now.Unix()
	healthStart := healthEnd - 48*1800
	health := &provider.AccountHealth{
		Start:    healthStart,
		End:      healthEnd,
		Buckets:  make([]provider.HealthBucket, 48),
		Complete: true,
		SyncedAt: now,
	}
	for i := range health.Buckets {
		health.Buckets[i].Start = healthStart + int64(i)*1800
	}
	stats := provider.UsageStats{FetchedAt: now, Health24Hours: make([]int64, 48), Health: health}
	usage, usageTruncated, err := p.fetchLogs(ctx, session, userID, 2, start, now, 50)
	if err != nil {
		return stats, err
	}
	var oldestUsage int64
	for _, entry := range usage {
		ts := entry.CreatedAt
		if ts > 1e12 {
			ts /= 1000
		}
		if oldestUsage == 0 || (ts > 0 && ts < oldestUsage) {
			oldestUsage = ts
		}
		age := now.Sub(time.Unix(ts, 0))
		period := provider.UsagePeriod{Requests: 1, Tokens: entry.PromptTokens + entry.CompletionTokens, Quota: entry.Quota}
		stats.Last30Days.Requests += period.Requests
		stats.Last30Days.Tokens += period.Tokens
		stats.Last30Days.Quota += period.Quota
		if age <= 7*24*time.Hour {
			stats.Last7Days.Requests++
			stats.Last7Days.Tokens += period.Tokens
			stats.Last7Days.Quota += period.Quota
		}
		if age <= 24*time.Hour {
			stats.Last24Hours.Requests++
			stats.Last24Hours.Tokens += period.Tokens
			stats.Last24Hours.Quota += period.Quota
		}
		if ts >= healthStart && ts < healthEnd {
			idx := int((ts - healthStart) / 1800)
			if idx >= 0 && idx < 48 {
				health.Buckets[idx].Success++
				health.Success++
			}
		}
	}
	if usageTruncated && (oldestUsage == 0 || oldestUsage > healthStart) {
		health.Complete = false
		health.Truncated = true
		health.Error = "health_truncated"
	}
	failures, errTruncated, err := p.fetchLogs(ctx, session, userID, 5, time.Unix(healthStart, 0).UTC(), time.Unix(healthEnd, 0).UTC(), 20)
	if err != nil {
		if errors.Is(err, provider.ErrChallengeRequired) {
			return stats, err
		}
		health.Complete = false
		if health.Error == "" {
			health.Error = "error_logs_unavailable"
		}
	} else {
		for _, entry := range failures {
			ts := entry.CreatedAt
			if ts > 1e12 {
				ts /= 1000
			}
			if ts >= healthStart && ts < healthEnd {
				idx := int((ts - healthStart) / 1800)
				if idx >= 0 && idx < 48 {
					health.Buckets[idx].Failed++
					health.Failed++
				}
			}
			stats.Last24Hours.Errors++
		}
		if errTruncated {
			health.Complete = false
			health.Truncated = true
			if health.Error == "" {
				health.Error = "health_truncated"
			}
		}
	}
	for i, bucket := range health.Buckets {
		total := bucket.Success + bucket.Failed
		if total == 0 {
			continue
		}
		stats.Health24Hours[i] = bucket.Success * 100 / total
	}
	return stats, nil
}

type logEntry struct {
	CreatedAt        int64 `json:"created_at"`
	PromptTokens     int64 `json:"prompt_tokens"`
	CompletionTokens int64 `json:"completion_tokens"`
	Quota            int64 `json:"quota"`
	Type             int   `json:"type"`
}

func (p *Provider) fetchLogs(ctx context.Context, session provider.Session, userID string, logType int, start, end time.Time, maxPages int) ([]logEntry, bool, error) {
	if maxPages < 1 {
		maxPages = 20
	}
	out := []logEntry{}
	fetched := 0
	truncated := false
	for page := 1; page <= maxPages; page++ {
		path := fmt.Sprintf("/api/log/self?p=%d&page_size=100&type=%d&start_timestamp=%d&end_timestamp=%d", page, logType, start.Unix(), end.Unix())
		data, _, err := p.authorizedRequest(ctx, session, http.MethodGet, path, userID, nil)
		if err != nil {
			return nil, false, err
		}
		var wire struct {
			Items []logEntry `json:"items"`
			Total int        `json:"total"`
		}
		if err := json.Unmarshal(data, &wire); err != nil || wire.Items == nil || len(wire.Items) > 100 {
			return nil, false, errors.New("invalid NewAPI usage log response")
		}
		for _, entry := range wire.Items {
			if entry.Type != logType {
				return nil, false, errors.New("unexpected log type")
			}
			ts := entry.CreatedAt
			if ts > 1e12 {
				ts /= 1000
			}
			if ts < start.Unix() || ts > end.Unix() {
				return nil, false, errors.New("log entry outside requested time window")
			}
			out = append(out, entry)
		}
		fetched += len(wire.Items)
		if len(wire.Items) == 0 || (wire.Total > 0 && fetched >= wire.Total) {
			break
		}
		if page >= maxPages {
			truncated = wire.Total == 0 || fetched < wire.Total
			break
		}
		if len(wire.Items) < 100 {
			break
		}
	}
	return out, truncated, nil
}

func (p *Provider) identity(ctx context.Context, session provider.Session) (string, error) {
	ctx = withCredentials(ctx, session.Credentials)
	_, hasSession := savedOAuthSession(session)
	if id := session.EffectiveUserID(); id != "" && (!usesOAuthCookie(session) || hasSession) {
		if _, err := strconv.ParseInt(id, 10, 64); err != nil {
			return "", errors.New("user_id must be numeric")
		}
		return id, nil
	}
	user, err := p.self(ctx, session)
	if err != nil {
		return "", err
	}
	return strconv.FormatInt(user.ID, 10), nil
}

func (p *Provider) self(ctx context.Context, session provider.Session) (wireUser, error) {
	ctx = withCredentials(ctx, session.Credentials)
	if usesOAuthCookie(session) {
		// The callback clears oauth_state after exchanging the one-time code.
		// A refresh sharing that context must use the verified site session.
		solution, _ := provider.ChallengeFromContext(ctx)
		hasPendingState := session.Runtime != nil && session.Runtime.OAuthState != ""
		if _, ok := savedOAuthSession(session); !ok || (solution.Code != "" && hasPendingState) {
			return p.oauthProfile(ctx, session)
		}
		return p.readSelf(ctx, session)
	}
	if session.Account.AuthMode == "password" && credential(session, "access_token") == "" {
		updated, discoveredUserID, err := p.passwordLogin(ctx, session.Account.BaseURL, credential(session, "username"), credential(session, "password"))
		if err != nil {
			return wireUser{}, err
		}
		mergeCredentials(session.Credentials, updated)
		recordUpstreamUserID(session, discoveredUserID)
	}
	if credential(session, "refresh_cookie") != "" && credential(session, "access_token") == "" {
		updated, discoveredUserID, err := p.refreshWithIdentity(ctx, session)
		if err != nil {
			return wireUser{}, err
		}
		mergeCredentials(session.Credentials, updated)
		recordUpstreamUserID(session, discoveredUserID)
	}
	if bearerToken(session) == "" && credential(session, "cookie") == "" {
		return wireUser{}, errors.New("NewAPI credentials are missing")
	}
	return p.readSelf(ctx, session)
}

func (p *Provider) readSelf(ctx context.Context, session provider.Session) (wireUser, error) {
	expected := session.EffectiveUserID()
	data, _, err := p.authorizedRequest(ctx, session, http.MethodGet, "/api/user/self", expected, nil)
	if err != nil {
		return wireUser{}, err
	}
	var user wireUser
	if json.Unmarshal(data, &user) != nil || user.ID <= 0 || strings.TrimSpace(user.Username) == "" || user.Quota == nil {
		return wireUser{}, errors.New("invalid NewAPI user profile")
	}
	discoveredID := strconv.FormatInt(user.ID, 10)
	if expected != "" && expected != discoveredID {
		return wireUser{}, errors.New("New-Api-User identity mismatch")
	}
	if saved, ok := savedOAuthSession(session); ok && saved.Username != user.Username {
		return wireUser{}, errors.New("New-Api-User identity mismatch")
	}
	recordUpstreamUserID(session, discoveredID)
	return user, nil
}

func bearerToken(session provider.Session) string {
	return credential(session, "access_token")
}

func (p *Provider) authorizedRequest(ctx context.Context, session provider.Session, method, path, userID string, body any) (json.RawMessage, *http.Response, error) {
	if usesOAuthCookie(session) {
		saved, ok := savedOAuthSession(session)
		if !ok || saved.UserID != userID {
			return nil, nil, errors.New("missing or expired NewAPI OAuth site session")
		}
		solution, _ := provider.ChallengeFromContext(ctx)
		ctx = withoutOAuthSolution(ctx)
		// Keep the verified site session isolated; pass only explicitly recognized,
		// same-site WAF clearance cookies from the browser handoff.
		requestURL := strings.TrimRight(session.Account.BaseURL, "/") + path
		cookie := mergeCookieStrings(saved.Cookie, oauthWAFCookies(solution, requestURL))
		return p.client.request(withCredentials(ctx, nil), session.Account.BaseURL, method, path, "", userID, body, cookie, nil)
	}
	ctx = withCredentials(ctx, session.Credentials)
	request := func() (json.RawMessage, *http.Response, error) {
		return p.client.request(ctx, session.Account.BaseURL, method, path, bearerToken(session), userID, body, credential(session, "cookie"), nil)
	}
	data, res, err := request()
	if err == nil || errors.Is(err, provider.ErrChallengeRequired) || res == nil || res.StatusCode != http.StatusUnauthorized || credential(session, "refresh_cookie") == "" {
		return data, res, err
	}
	updated, discoveredUserID, refreshErr := p.refreshWithIdentity(ctx, session)
	if errors.Is(refreshErr, provider.ErrChallengeRequired) {
		return nil, res, refreshErr
	}
	if refreshErr != nil {
		return nil, res, err
	}
	mergeCredentials(session.Credentials, updated)
	recordUpstreamUserID(session, discoveredUserID)
	return request()
}

func (p *Provider) Refresh(ctx context.Context, session provider.Session) (provider.Credentials, error) {
	updated, discoveredUserID, err := p.refreshWithIdentity(ctx, session)
	if err != nil {
		return nil, err
	}
	recordUpstreamUserID(session, discoveredUserID)
	return updated, nil
}

func (p *Provider) refreshWithIdentity(ctx context.Context, session provider.Session) (provider.Credentials, string, error) {
	ctx = withCredentials(ctx, session.Credentials)
	refresh := credential(session, "refresh_cookie")
	if refresh == "" {
		return nil, "", errors.New("NewAPI refresh cookie is missing")
	}
	if err := validRefreshCookie(refresh); err != nil {
		return nil, "", err
	}
	normalized, err := NormalizeBaseURL(session.Account.BaseURL)
	if err != nil {
		return nil, "", err
	}
	data, res, err := p.client.request(ctx, normalized, http.MethodPost, "/api/user/auth/refresh", "", "", map[string]any{}, "new_api_refresh="+refresh, nil)
	if err != nil {
		return nil, "", err
	}
	return sessionBundle(data, res)
}

func (p *Provider) passwordLogin(ctx context.Context, base, username, password string) (provider.Credentials, string, error) {
	if username == "" || password == "" {
		return nil, "", errors.New("username and password are required")
	}
	data, _, err := p.client.request(ctx, base, http.MethodGet, "/api/user/login/encryption-key", "", "", nil, "", nil)
	if err != nil {
		return nil, "", err
	}
	var key struct {
		Enabled   *bool  `json:"enabled"`
		KID       string `json:"kid"`
		PublicKey string `json:"public_key"`
	}
	if json.Unmarshal(data, &key) != nil || key.Enabled == nil {
		return nil, "", errors.New("invalid NewAPI encryption-key response")
	}
	body := map[string]string{"username": username}
	if *key.Enabled {
		encrypted, err := EncryptPassword(key.PublicKey, key.KID, password, rand.Reader)
		if err != nil {
			return nil, "", err
		}
		body["password_encrypted"] = encrypted
		body["encryption_key_id"] = key.KID
	} else {
		body["password"] = password
	}
	response, res, err := p.client.request(ctx, base, http.MethodPost, "/api/user/login", "", "", body, "", nil)
	if err != nil {
		return nil, "", err
	}
	return sessionBundle(response, res)
}

func EncryptPassword(publicKeyPEM, kid, password string, random io.Reader) (string, error) {
	block, _ := pem.Decode([]byte(publicKeyPEM))
	if block == nil || kid == "" {
		return "", errors.New("invalid NewAPI password encryption key")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return "", errors.New("unsupported NewAPI password encryption key")
	}
	pub, ok := key.(*rsa.PublicKey)
	if !ok || pub.N.BitLen() < 2048 || pub.N.BitLen() > 8192 {
		return "", errors.New("unsupported NewAPI RSA key")
	}
	aesKey := make([]byte, 32)
	nonce := make([]byte, 12)
	if _, err := io.ReadFull(random, aesKey); err != nil {
		return "", err
	}
	if _, err := io.ReadFull(random, nonce); err != nil {
		return "", err
	}
	wrapped, err := rsa.EncryptOAEP(sha256.New(), random, pub, aesKey, []byte("password-v2"))
	if err != nil {
		return "", err
	}
	blockCipher, err := aes.NewCipher(aesKey)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(blockCipher)
	if err != nil {
		return "", err
	}
	encrypted := gcm.Seal(nil, nonce, []byte(password), []byte("password-v2:"+kid))
	encode := base64.StdEncoding.EncodeToString
	return "v2." + encode(wrapped) + "." + encode(nonce) + "." + encode(encrypted), nil
}

var errMissingAccessToken = errors.New("NewAPI login missing access token")

func sessionBundle(data json.RawMessage, res *http.Response) (provider.Credentials, string, error) {
	var wire struct {
		Verify  json.RawMessage `json:"require_verification"`
		Access  string          `json:"access_token"`
		Expires int64           `json:"access_expires_at"`
		Session struct {
			SID     string `json:"sid"`
			Expires int64  `json:"expires_at"`
		} `json:"session"`
		User wireUser `json:"user"`
	}
	if json.Unmarshal(data, &wire) != nil {
		return nil, "", errors.New("invalid NewAPI login response")
	}
	switch string(wire.Verify) {
	case "true":
		return nil, "", errors.New("NewAPI login verification required")
	case "", "false":
	default:
		return nil, "", errors.New("invalid NewAPI login verification flag")
	}
	if wire.Access == "" {
		return nil, "", errMissingAccessToken
	}
	refresh := ""
	if res != nil {
		for _, ck := range res.Cookies() {
			if ck.Name == "new_api_refresh" && ck.MaxAge >= 0 {
				refresh = ck.Value
			}
		}
	}
	if refresh != "" && wire.Session.SID != "" && !strings.HasPrefix(refresh, wire.Session.SID+".") {
		return nil, "", errors.New("NewAPI refresh session mismatch")
	}
	result := provider.Credentials{"access_token": []byte(wire.Access)}
	if refresh != "" {
		result["refresh_cookie"] = []byte(refresh)
	}
	discoveredUserID := ""
	if wire.User.ID > 0 {
		discoveredUserID = strconv.FormatInt(wire.User.ID, 10)
	}
	return result, discoveredUserID, nil
}

func recordUpstreamUserID(session provider.Session, userID string) {
	if session.Runtime == nil || strings.TrimSpace(userID) == "" {
		return
	}
	session.Runtime.UpstreamUserID = strings.TrimSpace(userID)
}

func (p *Provider) oauthLogin(ctx context.Context, session provider.Session) (oauthLoginOutcome, error) {
	// The state and callback use a dedicated site jar, never a stale login cookie.
	ctx = withCredentials(ctx, nil)
	providerName := strings.ToLower(strings.TrimSpace(session.Account.Config.OAuthProvider))
	if providerName != "github" && providerName != "linuxdo" {
		return oauthLoginOutcome{}, errors.New("OAuth provider must be github or linuxdo")
	}
	cookie := strings.TrimSpace(credential(session, "oauth_cookie"))
	hasPassword := strings.TrimSpace(credential(session, "oauth_username")) != "" && credential(session, "oauth_password") != ""
	solution, solved := provider.ChallengeFromContext(ctx)
	savedState := ""
	savedSiteCookie := ""
	if session.Runtime != nil {
		savedState = session.Runtime.OAuthState
		savedSiteCookie = session.Runtime.OAuthSiteCookie
	}
	if solved && solution.Code != "" {
		if savedState == "" {
			return oauthLoginOutcome{}, errors.New("OAuth callback missing saved state")
		}
		ctx = withoutOAuthSolution(ctx)
	}
	if cookie == "" && !hasPassword && !(solved && solution.Code != "") {
		return oauthLoginOutcome{}, errors.New("third-party OAuth cookie or credentials are missing")
	}
	statusCookie := mergeCookieStrings("", oauthWAFCookies(solution, strings.TrimRight(session.Account.BaseURL, "/")+"/api/status"))
	statusData, _, err := p.client.request(ctx, session.Account.BaseURL, http.MethodGet, "/api/status", "", "", nil, statusCookie, nil)
	if err != nil {
		return oauthLoginOutcome{}, err
	}
	var status struct {
		GithubOAuth     bool   `json:"github_oauth"`
		LinuxdoOAuth    bool   `json:"linuxdo_oauth"`
		GithubClientID  string `json:"github_client_id"`
		LinuxdoClientID string `json:"linuxdo_client_id"`
		QuotaPerUnit    int64  `json:"quota_per_unit"`
	}
	if json.Unmarshal(statusData, &status) != nil {
		return oauthLoginOutcome{}, errors.New("invalid OAuth status")
	}
	if status.QuotaPerUnit > 0 {
		p.rememberQuotaPerUnit(session.Account.BaseURL, status.QuotaPerUnit)
	}
	clientID := status.GithubClientID
	if providerName == "github" && !status.GithubOAuth {
		return oauthLoginOutcome{}, errors.New("GitHub OAuth is disabled")
	}
	if providerName == "linuxdo" {
		clientID = status.LinuxdoClientID
		if !status.LinuxdoOAuth {
			return oauthLoginOutcome{}, errors.New("LinuxDO OAuth is disabled")
		}
	}
	if clientID == "" {
		return oauthLoginOutcome{}, errors.New("OAuth client ID is missing")
	}
	jar, _ := cookiejar.New(nil)
	siteJar, _ := cookiejar.New(nil)
	rawSiteClient := *p.client.http
	rawSiteClient.Jar = siteJar
	siteClient := provider.ApplyProxyTransport(ctx, &rawSiteClient)
	siteURL, _ := url.Parse(session.Account.BaseURL)
	for name, value := range oauthWAFCookies(solution, session.Account.BaseURL+"/") {
		siteJar.SetCookies(siteURL, []*http.Cookie{{Name: name, Value: value, Path: "/"}})
	}
	if solution.Code != "" {
		for _, ck := range (&http.Request{Header: http.Header{"Cookie": []string{savedSiteCookie}}}).Cookies() {
			ck.Path = "/"
			siteJar.SetCookies(siteURL, []*http.Cookie{ck})
		}
		for name, value := range solution.Cookies {
			ck := &http.Cookie{Name: name, Value: value, Path: "/"}
			if ck.Valid() == nil {
				siteJar.SetCookies(siteURL, []*http.Cookie{ck})
			}
		}
		for name, value := range oauthWAFCookies(solution, session.Account.BaseURL+"/api/oauth/"+providerName) {
			siteJar.SetCookies(siteURL, []*http.Cookie{{Name: name, Value: value, Path: "/"}})
		}
	}
	state := savedState
	if solution.Code == "" {
		state, err = p.oauthState(ctx, session.Account.BaseURL, providerName, siteClient)
		if err != nil {
			return oauthLoginOutcome{}, err
		}
		if session.Runtime != nil {
			session.Runtime.OAuthState = state
		}
	}
	parts := []string{}
	for _, ck := range siteJar.Cookies(siteURL) {
		parts = append(parts, ck.Name+"="+ck.Value)
	}
	if len(parts) > 0 && session.Runtime != nil {
		session.Runtime.OAuthSiteCookie = strings.Join(parts, "; ")
	}
	endpoint := p.oauthEndpoint(providerName)
	providerURL, err := url.Parse(endpoint.AuthorizeURL)
	if err != nil || providerURL.Host == "" {
		return oauthLoginOutcome{}, errors.New("invalid OAuth authorize URL")
	}
	if endpoint.CookieDomain != "" && providerURL.Hostname() != endpoint.CookieDomain {
		return oauthLoginOutcome{}, errors.New("OAuth cookie host does not match configured domain")
	}
	if err := safeProviderURL(providerURL); err != nil {
		return oauthLoginOutcome{}, err
	}
	if cookie != "" {
		// Ignore individual invalid optional cookies instead of letting net/http
		// log and mutate their bytes on every request.
		cookies := (&http.Request{Header: http.Header{"Cookie": {cookie}}}).Cookies()
		if len(cookies) == 0 || strings.ContainsAny(cookie, "\r\n") {
			return oauthLoginOutcome{}, errors.New("invalid third-party OAuth cookie")
		}
		filtered := filterOAuthCookiesForAuthorize(cookies, providerName)
		for _, ck := range filtered {
			ck.Path = "/"
		}
		if len(filtered) > 0 {
			jar.SetCookies(providerURL, filtered)
		}
	}
	rawClient := *p.client.http
	rawClient.Jar = jar
	client := provider.ApplyProxyTransport(ctx, &rawClient)
	query := url.Values{}
	query.Set("client_id", clientID)
	query.Set("state", state)
	if providerName == "linuxdo" {
		query.Set("response_type", "code")
	}
	providerURL.RawQuery = query.Encode()
	current := providerURL.String()
	var callback *url.URL
	if solved && solution.Code != "" {
		callback, _ = url.Parse(session.Account.BaseURL + "/oauth/" + providerName)
		callback.RawQuery = url.Values{"code": []string{solution.Code}, "state": []string{state}}.Encode()
	} else if cookie == "" {
		return oauthLoginOutcome{}, oauthChallenge(session.Account.BaseURL, "oauth", nil, jar, providerURL, providerName, cookie, state, current)
	}
	for hop := 0; hop < 5 && callback == nil; hop++ {
		req, e := http.NewRequestWithContext(ctx, http.MethodGet, current, nil)
		if e != nil {
			return oauthLoginOutcome{}, errors.New("invalid OAuth authorization request")
		}
		req.Header.Set("Accept", "text/html,application/json")
		resp, e := client.Do(req)
		if e != nil {
			return oauthLoginOutcome{}, errors.New("OAuth authorization request failed")
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 128<<10))
		_ = resp.Body.Close()
		if common.IsWAFChallengePage(body) || resp.Header.Get("Cf-Mitigated") == "challenge" {
			// 只记录主机与路径，绝不记录查询串（state）与任何凭据。
			marker := common.FirstWAFMarker(body)
			if marker == "" {
				marker = "unknown"
			}
			log.Printf("newapi oauth_hop_challenge host=%s path=%s status=%d cf_mitigated=%s marker=%s", providerURL.Host, providerURL.Path, resp.StatusCode, resp.Header.Get("Cf-Mitigated"), marker)
			return oauthLoginOutcome{}, oauthChallenge(session.Account.BaseURL, "waf", resp, jar, providerURL, providerName, cookie, state, current)
		}
		if resp.StatusCode/100 != 3 {
			if resp.StatusCode == 403 || resp.StatusCode == 401 {
				log.Printf("newapi oauth_hop_blocked host=%s path=%s status=%d", providerURL.Host, providerURL.Path, resp.StatusCode)
				return oauthLoginOutcome{}, oauthChallenge(session.Account.BaseURL, "waf", resp, jar, providerURL, providerName, cookie, state, current)
			}
			if resp.StatusCode == http.StatusOK {
				log.Printf("newapi oauth_hop_unexpected host=%s path=%s status=%d", providerURL.Host, providerURL.Path, resp.StatusCode)
				return oauthLoginOutcome{}, oauthChallenge(session.Account.BaseURL, "waf", resp, jar, providerURL, providerName, cookie, state, current)
			}
			return oauthLoginOutcome{}, fmt.Errorf("OAuth authorize returned HTTP %d", resp.StatusCode)
		}
		next, e := resp.Location()
		if e != nil || next.User != nil || next.Host == "" {
			return oauthLoginOutcome{}, errors.New("invalid OAuth redirect")
		}
		if strings.EqualFold(next.Host, siteURL.Host) {
			if next.Scheme != siteURL.Scheme || next.Query().Has("error") || len(next.Query()["code"]) != 1 {
				return oauthLoginOutcome{}, errors.New("invalid OAuth callback")
			}
			if len(next.Query()["state"]) != 1 || next.Query().Get("state") != state {
				return oauthLoginOutcome{}, errors.New("OAuth state mismatch")
			}
			callback = next
			break
		}
		if next.Scheme != providerURL.Scheme || !strings.EqualFold(next.Host, providerURL.Host) {
			if providerName == "linuxdo" && next.Scheme == "https" && strings.EqualFold(next.Host, "linux.do") {
				return oauthLoginOutcome{}, oauthChallenge(session.Account.BaseURL, "oauth", resp, jar, providerURL, providerName, cookie, state, current)
			}
			return oauthLoginOutcome{}, errors.New("OAuth redirect left the provider host")
		}
		current = next.String()
	}
	if callback == nil {
		return oauthLoginOutcome{}, errors.New("OAuth callback was not reached")
	}
	code := callback.Query().Get("code")
	if code == "" {
		return oauthLoginOutcome{}, errors.New("OAuth callback did not include an authorization code")
	}
	callbackPath := "/api/oauth/" + providerName + "?code=" + url.QueryEscape(code) + "&state=" + url.QueryEscape(state)
	data, res, err := p.client.request(ctx, session.Account.BaseURL, http.MethodGet, callbackPath, "", "", nil, "", siteClient)
	if err != nil {
		var challenge *ChallengeError
		if errors.As(err, &challenge) {
			challenge.Rotated = rotatedOAuthCredentials(jar, providerURL, cookie)
		}
		return oauthLoginOutcome{}, err
	}
	outcome := oauthLoginOutcome{clearOAuthFlow: true}
	secrets, discoveredUserID, err := sessionBundle(data, res)
	if errors.Is(err, errMissingAccessToken) {
		oauthSessionRaw, cookieUserID, cookieErr := oauthCookieBundle(session, data, res)
		if cookieErr != nil {
			return oauthLoginOutcome{}, cookieErr
		}
		outcome.secrets = provider.Credentials{"access_token": nil}
		outcome.oauthSession = oauthSessionRaw
		outcome.upstreamUserID = cookieUserID
	} else if err != nil {
		return oauthLoginOutcome{}, err
	} else {
		outcome.secrets = secrets
		outcome.upstreamUserID = discoveredUserID
	}
	mergeCredentials(outcome.secrets, rotatedOAuthCredentials(jar, providerURL, cookie))
	return outcome, nil
}

func oauthChallenge(base, kind string, response *http.Response, jar http.CookieJar, providerURL *url.URL, providerName, existingCookie, state, current string) error {
	// OAuth 授权跳转会随后把 URL 覆盖为 current；此处传入空路径保持原行为。
	challenge := challengeError(base, kind, response, "")
	var typed *ChallengeError
	if !errors.As(challenge, &typed) {
		return challenge
	}
	typed.Rotated = rotatedOAuthCredentials(jar, providerURL, existingCookie)
	typed.Challenge.Type = provider.ChallengeOAuth
	typed.Challenge.URL = current
	typed.Challenge.Metadata = map[string]string{"action": "oauth", "provider": providerName, "state": state, "callback_url": strings.TrimRight(base, "/") + "/oauth/" + providerName}
	return typed
}

func filterOAuthCookiesForAuthorize(cookies []*http.Cookie, providerName string) []*http.Cookie {
	out := make([]*http.Cookie, 0, len(cookies))
	for _, ck := range cookies {
		if ck == nil || isTransientOAuthCookie(ck.Name) {
			continue
		}
		if providerName == "linuxdo" && isLinuxDoForumCookie(ck.Name) {
			continue
		}
		out = append(out, ck)
	}
	return out
}

func isTransientOAuthCookie(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "cf_clearance", "__cf_ob", "__cf_bm", "_cfuvid", "__cfruid", "__cfduid", "__cflb", "_ga", "_gid", "_gat", "_fbp", "_fbc":
		return true
	}
	return strings.HasPrefix(lower, "cf_chl_") || strings.HasPrefix(lower, "__cf_") || strings.HasPrefix(lower, "_ga_") || strings.HasPrefix(lower, "_gat_") || strings.HasPrefix(lower, "_gcl_")
}

func isLinuxDoForumCookie(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "_t", "_forum_session", "authentication_data", "destination_url", "cn", "theme_ids", "g_state", "_bypass_cache":
		return true
	}
	return strings.HasPrefix(lower, "discourse_")
}

func rotatedOAuthCredentials(jar http.CookieJar, providerURL *url.URL, existingCookie string) provider.Credentials {
	if jar == nil || providerURL == nil {
		return nil
	}
	jarCookies := make([]*http.Cookie, 0)
	for _, value := range jar.Cookies(providerURL) {
		if isTransientOAuthCookie(value.Name) {
			continue
		}
		jarCookies = append(jarCookies, value)
	}
	if len(jarCookies) == 0 {
		return nil
	}
	merged := map[string]string{}
	if existingCookie != "" {
		for _, ck := range (&http.Request{Header: http.Header{"Cookie": {existingCookie}}}).Cookies() {
			if isTransientOAuthCookie(ck.Name) {
				continue
			}
			merged[ck.Name] = ck.Value
		}
	}
	for _, ck := range jarCookies {
		merged[ck.Name] = ck.Value
	}
	if len(merged) == 0 {
		return nil
	}
	names := make([]string, 0, len(merged))
	for name := range merged {
		names = append(names, name)
	}
	sort.Strings(names)
	parts := make([]string, 0, len(names))
	for _, name := range names {
		parts = append(parts, name+"="+merged[name])
	}
	return provider.Credentials{"oauth_cookie": []byte(strings.Join(parts, "; "))}
}

func (p *Provider) oauthState(ctx context.Context, base, providerName string, client *http.Client) (string, error) {
	data, res, err := p.client.request(ctx, base, http.MethodPost, "/api/oauth/state", "", "", map[string]string{"provider": providerName, "intent": "login"}, "", client)
	if err == nil {
		var wire struct {
			FlowToken string `json:"flow_token"`
		}
		if json.Unmarshal(data, &wire) == nil && wire.FlowToken != "" {
			return wire.FlowToken, nil
		}
	} else if res == nil || errors.Is(err, provider.ErrChallengeRequired) || res.StatusCode != http.StatusNotFound && res.StatusCode != http.StatusMethodNotAllowed && res.StatusCode != http.StatusBadRequest && res.StatusCode != http.StatusNotImplemented && res.StatusCode != http.StatusOK {
		return "", err
	}
	data, _, err = p.client.request(ctx, base, http.MethodGet, "/api/oauth/state?mode=login", "", "", nil, "", client)
	if err != nil {
		return "", err
	}
	var state string
	if json.Unmarshal(data, &state) != nil || state == "" {
		return "", errors.New("invalid OAuth state response")
	}
	return state, nil
}

func (p *Provider) oauthEndpoint(name string) OAuthEndpoint {
	if e, ok := p.OAuthEndpoints[name]; ok {
		return e
	}
	if name == "linuxdo" {
		return OAuthEndpoint{AuthorizeURL: "https://connect.linux.do/oauth2/authorize", CookieDomain: "connect.linux.do"}
	}
	return OAuthEndpoint{AuthorizeURL: "https://github.com/login/oauth/authorize", CookieDomain: "github.com"}
}
func safeProviderURL(u *url.URL) error {
	ip := net.ParseIP(u.Hostname())
	if u.Scheme != "https" && !(u.Scheme == "http" && ip != nil && ip.IsLoopback()) {
		return errors.New("OAuth provider must use HTTPS")
	}
	return nil
}
func validRefreshCookie(value string) error {
	if len(value) > 4096 || strings.ContainsAny(value, ";\r\n \t\"\\") {
		return errors.New("invalid NewAPI refresh cookie")
	}
	parts := strings.Split(value, ".")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return errors.New("invalid NewAPI refresh cookie")
	}
	return nil
}
func credential(session provider.Session, key string) string {
	if session.Credentials == nil {
		return ""
	}
	return string(session.Credentials[key])
}
func mergeCredentials(target, source provider.Credentials) {
	if target == nil {
		return
	}
	for k, v := range source {
		target[k] = append([]byte(nil), v...)
	}
}
func formatQuotaDecimal(value int64, perUnit int64) string {
	if perUnit <= 0 {
		return formatRawQuota(value)
	}
	return provider.FormatMoneyRatio(value, perUnit)
}

func formatRawQuota(value int64) string {
	return fmt.Sprintf("%d quota", value)
}

func (p *Provider) formatQuotaReward(ctx context.Context, base string, value *int64) string {
	if value == nil {
		return ""
	}
	perUnit := p.fetchQuotaPerUnit(ctx, base)
	if perUnit > 0 {
		return "$" + formatQuotaDecimal(*value, perUnit)
	}
	return formatRawQuota(*value)
}

func formatDailyLogMessage(prefix string, signedAt time.Time, amount string, account provider.SiteAccount) string {
	if signedAt.IsZero() {
		return prefix
	}
	localTime := signedAt.In(accountLocation(account)).Format("15:04:05")
	if amount != "" {
		return fmt.Sprintf("%s (credited at %s, +%s)", prefix, localTime, amount)
	}
	return fmt.Sprintf("%s (credited at %s)", prefix, localTime)
}

func ptrInt64(v int64) *int64 {
	return &v
}

func userQuotaPtr(u *wireUser) *int64 {
	if u == nil || u.Quota == nil {
		return nil
	}
	return ptrInt64(*u.Quota)
}

func validDate(value string) bool { _, err := time.Parse("2006-01-02", value); return err == nil }

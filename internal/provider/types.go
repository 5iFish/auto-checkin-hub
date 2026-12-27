// Package provider defines the stable site integration contract used by check-in workers.
package provider

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

var ErrChallengeRequired = errors.New("provider requires an interactive challenge")
var ErrManualVerificationRequired = errors.New("manual verification required")

type challengeContextKey struct{}
type manualCheckInContextKey struct{}

func ContextWithManualCheckIn(ctx context.Context) context.Context {
	return context.WithValue(ctx, manualCheckInContextKey{}, true)
}

func IsManualCheckIn(ctx context.Context) bool {
	v, _ := ctx.Value(manualCheckInContextKey{}).(bool)
	return v
}

func ContextWithChallenge(ctx context.Context, solution ChallengeSolution) context.Context {
	return context.WithValue(ctx, challengeContextKey{}, solution)
}

func ChallengeFromContext(ctx context.Context) (ChallengeSolution, bool) {
	solution, ok := ctx.Value(challengeContextKey{}).(ChallengeSolution)
	return solution, ok
}

func ApplyChallengeHeaders(ctx context.Context, headers http.Header) {
	solution, ok := ChallengeFromContext(ctx)
	if !ok {
		return
	}
	if solution.Token != "" {
		headers.Set("X-Turnstile-Token", solution.Token)
		headers.Set("CF-Turnstile-Response", solution.Token)
	}
	for name, value := range solution.Headers {
		canonical := http.CanonicalHeaderKey(name)
		if canonical != "Authorization" && canonical != "Cookie" && value != "" {
			headers.Set(canonical, value)
		}
	}
	for name, value := range solution.Cookies {
		if name == "" || strings.ContainsAny(name, ";=\r\n \t") || strings.ContainsAny(value, ";\r\n") {
			continue
		}
		cookie := (&http.Cookie{Name: name, Value: value}).String()
		if cookie == "" {
			continue
		}
		if current := headers.Get("Cookie"); current != "" {
			headers.Set("Cookie", current+"; "+cookie)
		} else {
			headers.Set("Cookie", cookie)
		}
	}
}

type SiteType string

const (
	SiteNewAPI      SiteType = "newapi"
	SiteSub2API     SiteType = "sub2api"
	SiteTypeSub2API          = SiteSub2API
)

// DefaultCheckInPagePath returns the canonical default browser_action page path
// for a given site type.
func DefaultCheckInPagePath(site SiteType) string {
	if site == SiteSub2API {
		return "/dashboard"
	}
	return "/console"
}

// CheckInConfig holds non-secret check-in routing paths for an account.
type CheckInConfig struct {
	APIPath  string `json:"api_path,omitempty"`
	PagePath string `json:"page_path,omitempty"`
}

// VerificationConfig holds non-secret browser verification and challenge selectors.
type VerificationConfig struct {
	AutoVerify               bool   `json:"auto_verify,omitempty"`
	ResponseURL              string `json:"response_url,omitempty"`
	ResponseSuccessKey       string `json:"response_success_key,omitempty"`
	SuccessSelector          string `json:"success_selector,omitempty"`
	AlreadySelector          string `json:"already_selector,omitempty"`
	ChallengeSelector        string `json:"challenge_selector,omitempty"`
	ChallengeSuccessSelector string `json:"challenge_success_selector,omitempty"`
	ChallengeTokenSelector   string `json:"challenge_token_selector,omitempty"`
}

// BrowserSPAConfig holds non-secret browser storage key names for SPA session injection.
type BrowserSPAConfig struct {
	LocalTokenKey   string `json:"local_token_key,omitempty"`
	SessionTokenKey string `json:"session_token_key,omitempty"`
	UserIDKey       string `json:"user_id_key,omitempty"`
	UserJSONKey     string `json:"user_json_key,omitempty"`
}

// LoginSelectorsConfig holds optional custom CSS selectors for local browser login forms.
type LoginSelectorsConfig struct {
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	OTP      string `json:"otp,omitempty"`
	Submit   string `json:"submit,omitempty"`
}

// AccountConfig holds all non-secret structured per-account configuration stored
// in plaintext JSON (accounts.config_json).
type AccountConfig struct {
	UserID         string               `json:"user_id,omitempty"`
	OAuthProvider  string               `json:"oauth_provider,omitempty"`
	CheckIn        CheckInConfig        `json:"checkin"`
	Verification   VerificationConfig   `json:"verification"`
	BrowserSPA     BrowserSPAConfig     `json:"browser_spa"`
	LoginSelectors LoginSelectorsConfig `json:"login_selectors"`
}

// Normalize trims whitespace and canonicalizes case on all string fields.
func (c AccountConfig) Normalize() AccountConfig {
	c.UserID = strings.TrimSpace(c.UserID)
	c.OAuthProvider = strings.ToLower(strings.TrimSpace(c.OAuthProvider))
	c.CheckIn.APIPath = strings.TrimSpace(c.CheckIn.APIPath)
	c.CheckIn.PagePath = strings.TrimSpace(c.CheckIn.PagePath)
	c.Verification.ResponseURL = strings.TrimSpace(c.Verification.ResponseURL)
	c.Verification.ResponseSuccessKey = strings.TrimSpace(c.Verification.ResponseSuccessKey)
	c.Verification.SuccessSelector = strings.TrimSpace(c.Verification.SuccessSelector)
	c.Verification.AlreadySelector = strings.TrimSpace(c.Verification.AlreadySelector)
	c.Verification.ChallengeSelector = strings.TrimSpace(c.Verification.ChallengeSelector)
	c.Verification.ChallengeSuccessSelector = strings.TrimSpace(c.Verification.ChallengeSuccessSelector)
	c.Verification.ChallengeTokenSelector = strings.TrimSpace(c.Verification.ChallengeTokenSelector)
	c.BrowserSPA.LocalTokenKey = strings.TrimSpace(c.BrowserSPA.LocalTokenKey)
	c.BrowserSPA.SessionTokenKey = strings.TrimSpace(c.BrowserSPA.SessionTokenKey)
	c.BrowserSPA.UserIDKey = strings.TrimSpace(c.BrowserSPA.UserIDKey)
	c.BrowserSPA.UserJSONKey = strings.TrimSpace(c.BrowserSPA.UserJSONKey)
	c.LoginSelectors.Username = strings.TrimSpace(c.LoginSelectors.Username)
	c.LoginSelectors.Password = strings.TrimSpace(c.LoginSelectors.Password)
	c.LoginSelectors.OTP = strings.TrimSpace(c.LoginSelectors.OTP)
	c.LoginSelectors.Submit = strings.TrimSpace(c.LoginSelectors.Submit)
	return c
}

// AccountRuntimeState holds encrypted runtime session & cache state stored in
// account_runtime_states, cleanly decoupled from user secrets and config.
type AccountRuntimeState struct {
	OAuthSession    json.RawMessage   `json:"oauth_session,omitempty"`
	OAuthState      string            `json:"oauth_state,omitempty"`
	OAuthSiteCookie string            `json:"oauth_site_cookie,omitempty"`
	BrowserCookies  []ChallengeCookie `json:"browser_cookies,omitempty"`
	ResidentState   json.RawMessage   `json:"resident_state,omitempty"`
	UpstreamUserID  string            `json:"upstream_user_id,omitempty"`
	AccessExpiresAt int64             `json:"access_expires_at,omitempty"`
	LastCheckInDate string            `json:"last_checkin_date,omitempty"`
	LastCheckInPath string            `json:"last_checkin_path,omitempty"`
	ChallengeOrigin string            `json:"challenge_origin,omitempty"`
	// WAF retry state is persisted so restarts cannot reset or duplicate the
	// per-account daily cooling budget. Date is interpreted in account timezone.
	WAFRetryDate  string `json:"waf_retry_date,omitempty"`
	WAFRetryCount int    `json:"waf_retry_count,omitempty"`
}

// Clone returns a deep copy of the runtime state.
func (s AccountRuntimeState) Clone() AccountRuntimeState {
	out := s
	if len(s.OAuthSession) > 0 {
		out.OAuthSession = append(json.RawMessage(nil), s.OAuthSession...)
	} else {
		out.OAuthSession = nil
	}
	if len(s.ResidentState) > 0 {
		out.ResidentState = append(json.RawMessage(nil), s.ResidentState...)
	} else {
		out.ResidentState = nil
	}
	if len(s.BrowserCookies) > 0 {
		out.BrowserCookies = make([]ChallengeCookie, len(s.BrowserCookies))
		copy(out.BrowserCookies, s.BrowserCookies)
	} else {
		out.BrowserCookies = nil
	}
	return out
}

// SensitiveValues returns sensitive runtime token/cookie values for error redaction.
func (s *AccountRuntimeState) SensitiveValues() []string {
	if s == nil {
		return nil
	}
	var out []string
	if s.OAuthSiteCookie != "" {
		out = append(out, s.OAuthSiteCookie)
	}
	if s.OAuthState != "" {
		out = append(out, s.OAuthState)
	}
	if len(s.OAuthSession) > 0 {
		out = append(out, string(s.OAuthSession))
		var parsed struct {
			Cookie string `json:"Cookie"`
		}
		if json.Unmarshal(s.OAuthSession, &parsed) == nil && parsed.Cookie != "" {
			out = append(out, parsed.Cookie)
		}
	}
	for _, ck := range s.BrowserCookies {
		if ck.Value != "" {
			out = append(out, ck.Value)
		}
	}
	return out
}

// BrowserActionBaseline holds ephemeral pre-action quota metrics for a single
// browser_action execution. It lives strictly in memory and is never persisted.
type BrowserActionBaseline struct {
	Total       int64
	QuotaBefore int64
	CapturedAt  time.Time
	Valid       bool
}

type SiteCapabilities struct {
	CheckIn          bool     `json:"check_in"`
	Usage            bool     `json:"usage"`
	CookieAuth       bool     `json:"cookie_auth"`
	TokenAuth        bool     `json:"token_auth"`
	OAuth            bool     `json:"oauth"`
	OAuthProviders   []string `json:"oauth_providers,omitempty"`
	TOTP             bool     `json:"totp"`
	WAFChallenges    bool     `json:"waf_challenges"`
	Turnstile        bool     `json:"turnstile"`
	AutomaticRefresh bool     `json:"automatic_refresh"`
	Legacy           bool     `json:"legacy,omitempty"`
	Version          string   `json:"version,omitempty"`
}

type SiteAccount struct {
	ID          int64         `json:"id,omitempty"`
	Name        string        `json:"name"`
	SiteType    SiteType      `json:"site_type"`
	BaseURL     string        `json:"base_url"`
	AuthMode    string        `json:"auth_mode,omitempty"`
	CheckInMode string        `json:"checkin_mode,omitempty"`
	Timezone    string        `json:"-"`
	Config      AccountConfig `json:"config,omitempty"`
}

type Credentials map[string][]byte

type Session struct {
	Account     SiteAccount
	Credentials Credentials
	Runtime     *AccountRuntimeState
	TOTPCode    string
}

// EnsureRuntime returns the session's runtime state pointer, allocating a new
// in-memory state if nil.
func (s *Session) EnsureRuntime() *AccountRuntimeState {
	if s.Runtime == nil {
		s.Runtime = &AccountRuntimeState{}
	}
	return s.Runtime
}

// EffectiveUserID returns the explicitly configured UserID if set, otherwise
// falling back to the runtime-discovered UpstreamUserID.
func (s Session) EffectiveUserID() string {
	if id := strings.TrimSpace(s.Account.Config.UserID); id != "" {
		return id
	}
	if s.Runtime != nil {
		return strings.TrimSpace(s.Runtime.UpstreamUserID)
	}
	return ""
}

type AccountProfile struct {
	UserID    string            `json:"user_id,omitempty"`
	Username  string            `json:"username,omitempty"`
	Email     string            `json:"email,omitempty"`
	Balance   string            `json:"balance,omitempty"`
	Quota     int64             `json:"quota"`
	UsedQuota int64             `json:"used_quota,omitempty"`
	Metadata  map[string]string `json:"metadata,omitempty"`
	CheckedAt time.Time         `json:"checked_at"`
}

type CheckInOutcome string

const (
	CheckInOutcomeSucceeded        CheckInOutcome = "succeeded"
	CheckInOutcomeAlreadyCheckedIn CheckInOutcome = "already_checked_in"
	CheckInOutcomeFailed           CheckInOutcome = "failed"
	CheckInOutcomeUnknown          CheckInOutcome = "unknown"
)

type EvidenceLevel string

const (
	EvidenceNone       EvidenceLevel = "none"
	EvidenceNetwork    EvidenceLevel = "network"
	EvidenceDOMState   EvidenceLevel = "dom_state"
	EvidenceQuotaDelta EvidenceLevel = "quota_delta"
)

type CheckInResult struct {
	Succeeded       bool           `json:"succeeded"`
	Outcome         CheckInOutcome `json:"outcome,omitempty"`
	EvidenceLevel   EvidenceLevel  `json:"evidence_level,omitempty"`
	EvidenceSummary string         `json:"evidence_summary,omitempty"`
	Message         string         `json:"message,omitempty"`
	Reward          string         `json:"reward,omitempty"`
	QuotaBefore     *int64         `json:"quota_before,omitempty"`
	QuotaAfter      *int64         `json:"quota_after,omitempty"`
	CheckedAt       time.Time      `json:"checked_at"`
}

type UsageSnapshot struct {
	Quota     int64     `json:"quota"`
	UsedQuota int64     `json:"used_quota"`
	ResetAt   time.Time `json:"reset_at,omitempty"`
	FetchedAt time.Time `json:"fetched_at"`
}

type UsagePeriod struct {
	Requests int64 `json:"requests"`
	Tokens   int64 `json:"tokens"`
	Quota    int64 `json:"quota"`
	Errors   int64 `json:"errors"`
}

type HealthBucket struct {
	Start   int64 `json:"start"`
	Success int64 `json:"success"`
	Failed  int64 `json:"failed"`
}

type AccountHealth struct {
	Start     int64          `json:"start"`
	End       int64          `json:"end"`
	Buckets   []HealthBucket `json:"buckets"`
	Success   int64          `json:"success"`
	Failed    int64          `json:"failed"`
	Complete  bool           `json:"complete"`
	Truncated bool           `json:"truncated,omitempty"`
	SyncedAt  time.Time      `json:"synced_at,omitempty"`
	Error     string         `json:"error,omitempty"`
}

type UsageStats struct {
	Last24Hours   UsagePeriod    `json:"last_24_hours"`
	Last7Days     UsagePeriod    `json:"last_7_days"`
	Last30Days    UsagePeriod    `json:"last_30_days"`
	Health24Hours []int64        `json:"health_24_hours"`
	Health        *AccountHealth `json:"health,omitempty"`
	FetchedAt     time.Time      `json:"fetched_at"`
}

// UsageWindowQuery defines one aggregation window and timezone-aligned bucket layout.
type UsageWindowQuery struct {
	Window        string
	Start         int64
	End           int64
	BucketSeconds int64
	BucketOffset  int64
	Timezone      string
	MaxPages      int
}

type UsageTotals struct {
	Calls            int64   `json:"calls"`
	PromptTokens     int64   `json:"prompt_tokens"`
	CompletionTokens int64   `json:"completion_tokens"`
	TotalTokens      int64   `json:"total_tokens"`
	CacheTokens      int64   `json:"cache_tokens"`
	Quota            int64   `json:"quota"`
	CostUSD          float64 `json:"cost_usd"`
}

type ModelUsage struct {
	Model            string  `json:"model"`
	Calls            int64   `json:"calls"`
	PromptTokens     int64   `json:"prompt_tokens"`
	CompletionTokens int64   `json:"completion_tokens"`
	TotalTokens      int64   `json:"total_tokens"`
	CacheTokens      int64   `json:"cache_tokens"`
	UseSeconds       int64   `json:"use_seconds,omitempty"`
	Quota            int64   `json:"quota"`
	CostUSD          float64 `json:"cost_usd"`
}

type UsageModelTokens struct {
	Model     string `json:"model"`
	Tokens    int64  `json:"tokens"`
	Aggregate bool   `json:"aggregate,omitempty"`
}

type UsageSeriesBucket struct {
	Start  int64              `json:"start"`
	Tokens []UsageModelTokens `json:"tokens"`
}

// SiteUsageSummary is one account's aggregated consumption within a window.
// Only aggregate counters are retained; raw request details, token names, and
// IP addresses are never parsed or stored.
type SiteUsageSummary struct {
	Totals    UsageTotals         `json:"totals"`
	Models    []ModelUsage        `json:"models"`
	Series    []UsageSeriesBucket `json:"series"`
	PerUnit   int64               `json:"per_unit"`
	CostKnown bool                `json:"cost_known"`
	Truncated bool                `json:"truncated,omitempty"`
}

type UsageSummaryAccount struct {
	AccountID        int64    `json:"account_id"`
	Name             string   `json:"name"`
	SiteType         SiteType `json:"site_type"`
	BaseURL          string   `json:"base_url"`
	Calls            int64    `json:"calls"`
	PromptTokens     int64    `json:"prompt_tokens"`
	CompletionTokens int64    `json:"completion_tokens"`
	TotalTokens      int64    `json:"total_tokens"`
	CacheTokens      int64    `json:"cache_tokens"`
	Quota            int64    `json:"quota"`
	PerUnit          int64    `json:"per_unit"`
	CostKnown        bool     `json:"cost_known"`
	CostUSD          float64  `json:"cost_usd"`
	CacheRate        *float64 `json:"cache_rate,omitempty"`
	AvgRPM           float64  `json:"avg_rpm"`
	AvgTPM           float64  `json:"avg_tpm"`
}

type UsageSummaryModel struct {
	Model            string   `json:"model"`
	Calls            int64    `json:"calls"`
	PromptTokens     int64    `json:"prompt_tokens"`
	CompletionTokens int64    `json:"completion_tokens"`
	TotalTokens      int64    `json:"total_tokens"`
	CacheTokens      int64    `json:"cache_tokens"`
	Quota            int64    `json:"quota"`
	CostUSD          float64  `json:"cost_usd"`
	CacheRate        *float64 `json:"cache_rate,omitempty"`
	AvgRPM           float64  `json:"avg_rpm"`
	AvgTPM           float64  `json:"avg_tpm"`
}

type UsageAccountFailure struct {
	AccountID int64    `json:"account_id"`
	Name      string   `json:"name"`
	SiteType  SiteType `json:"site_type"`
	Error     string   `json:"error"`
}

// UsageSummary is the cross-account aggregated dashboard payload for one window.
type UsageSummary struct {
	Window         string                `json:"window"`
	Start          int64                 `json:"start"`
	End            int64                 `json:"end"`
	BucketSeconds  int64                 `json:"bucket_seconds"`
	SyncedAt       time.Time             `json:"synced_at"`
	FromCache      bool                  `json:"from_cache"`
	Truncated      bool                  `json:"truncated"`
	PartialCost    bool                  `json:"partial_cost"`
	Partial        bool                  `json:"partial"`
	FailedCount    int                   `json:"failed_count"`
	AccountCount   int                   `json:"account_count"`
	SucceededCount int                   `json:"succeeded_count"`
	Totals         UsageTotals           `json:"totals"`
	CacheRate      *float64              `json:"cache_rate,omitempty"`
	AvgRPM         float64               `json:"avg_rpm"`
	AvgTPM         float64               `json:"avg_tpm"`
	Accounts       []UsageSummaryAccount `json:"accounts"`
	Models         []UsageSummaryModel   `json:"models"`
	Series         []UsageSeriesBucket   `json:"series"`
	Failed         []UsageAccountFailure `json:"failed,omitempty"`
}

// AlignBucket floors unix timestamp ts to a bucket of size seconds aligned to offset.
func AlignBucket(ts, size, offset int64) int64 {
	if size <= 0 {
		size = 86400
	}
	shifted := ts + offset
	q := shifted / size
	if shifted < 0 && shifted%size != 0 {
		q--
	}
	return q*size - offset
}

type ConnectionInfo struct {
	Reachable bool      `json:"reachable"`
	Version   string    `json:"version,omitempty"`
	CheckedAt time.Time `json:"checked_at"`
}

type ChallengeType string

const (
	ChallengeWAF       ChallengeType = "waf"
	ChallengeTurnstile ChallengeType = "turnstile"
	ChallengeOAuth     ChallengeType = "oauth"
	ChallengeUnknown   ChallengeType = "unknown"
)

type ChallengeRequest struct {
	ID        string            `json:"id"`
	AccountID int64             `json:"account_id,omitempty"`
	Site      SiteType          `json:"site"`
	Type      ChallengeType     `json:"type"`
	URL       string            `json:"url"`
	PageText  string            `json:"page_text,omitempty"`
	Image     []byte            `json:"-"`
	Metadata  map[string]string `json:"metadata,omitempty"`
	ExpiresAt time.Time         `json:"expires_at,omitempty"`
}

type ChallengeCookie struct {
	Name     string    `json:"name"`
	Value    string    `json:"value"`
	Domain   string    `json:"domain"`
	Path     string    `json:"path,omitempty"`
	Secure   bool      `json:"secure,omitempty"`
	HTTPOnly bool      `json:"http_only,omitempty"`
	Expires  time.Time `json:"expires,omitempty"`
}

type ChallengeSolution struct {
	ActionCompleted bool              `json:"action_completed,omitempty"`
	ActionExecuted  bool              `json:"action_executed,omitempty"`
	ActionOutcome   CheckInOutcome    `json:"action_outcome,omitempty"`
	EvidenceLevel   EvidenceLevel     `json:"evidence_level,omitempty"`
	EvidenceSummary string            `json:"evidence_summary,omitempty"`
	Engine          string            `json:"engine,omitempty"`
	Token           string            `json:"token,omitempty"`
	Code            string            `json:"code,omitempty"`
	Headers         map[string]string `json:"headers,omitempty"`
	Cookies         map[string]string `json:"cookies,omitempty"`
	CookieJar       []ChallengeCookie `json:"cookie_jar,omitempty"`
	ExpiresAt       time.Time         `json:"expires_at,omitempty"`
}

type ChallengeSolver interface {
	Solve(ctx context.Context, challenge ChallengeRequest) (ChallengeSolution, error)
}

type SiteProvider interface {
	Type() SiteType
	Capabilities() SiteCapabilities
	Validate(ctx context.Context, account SiteAccount) error
	TestConnection(ctx context.Context, session Session) (ConnectionInfo, error)
	GetProfile(ctx context.Context, session Session) (AccountProfile, error)
	CheckIn(ctx context.Context, session Session) (CheckInResult, error)
	GetUsage(ctx context.Context, session Session) (UsageSnapshot, error)
}

// BrowserCheckInProvider defines the explicit three-step lifecycle for
// browser_action check-ins, keeping ErrChallengeRequired strictly for genuine
// WAF/Turnstile/OAuth/login interruptions rather than business control flow.
type BrowserCheckInProvider interface {
	CaptureBrowserBaseline(ctx context.Context, session Session) (*BrowserActionBaseline, error)
	BuildBrowserCheckInRequest(ctx context.Context, session Session, baseline *BrowserActionBaseline) (ChallengeRequest, error)
	ReconcileBrowserCheckIn(ctx context.Context, session Session, baseline *BrowserActionBaseline, solution ChallengeSolution) (CheckInResult, error)
}

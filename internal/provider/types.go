// Package provider defines the stable site integration contract used by check-in workers.
package provider

import (
	"context"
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
	ID       int64    `json:"id,omitempty"`
	Name     string   `json:"name"`
	SiteType SiteType `json:"site_type"`
	BaseURL  string   `json:"base_url"`
	Timezone string   `json:"-"`
}

type Credentials map[string][]byte

type Session struct {
	Account     SiteAccount
	Credentials Credentials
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

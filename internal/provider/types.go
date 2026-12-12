// Package provider defines the stable site integration contract used by check-in workers.
package provider

import (
	"context"
	"time"
)

type SiteType string

const (
	SiteNewAPI  SiteType = "newapi"
	SiteSub2API SiteType = "sub2api"
)

type SiteCapabilities struct {
	CheckIn          bool `json:"check_in"`
	Usage            bool `json:"usage"`
	CookieAuth       bool `json:"cookie_auth"`
	TokenAuth        bool `json:"token_auth"`
	OAuth            bool `json:"oauth"`
	TOTP             bool `json:"totp"`
	WAFChallenges    bool `json:"waf_challenges"`
	Turnstile        bool `json:"turnstile"`
	AutomaticRefresh bool `json:"automatic_refresh"`
}

type SiteAccount struct {
	ID       int64    `json:"id,omitempty"`
	Name     string   `json:"name"`
	SiteType SiteType `json:"site_type"`
	BaseURL  string   `json:"base_url"`
}

type Credentials map[string][]byte

type Session struct {
	Account     SiteAccount
	Credentials Credentials
}

type AccountProfile struct {
	UserID    string    `json:"user_id,omitempty"`
	Username  string    `json:"username,omitempty"`
	Email     string    `json:"email,omitempty"`
	Balance   string    `json:"balance,omitempty"`
	Quota     int64     `json:"quota,omitempty"`
	UsedQuota int64     `json:"used_quota,omitempty"`
	CheckedAt time.Time `json:"checked_at"`
}

type CheckInResult struct {
	Succeeded bool      `json:"succeeded"`
	Message   string    `json:"message,omitempty"`
	Reward    string    `json:"reward,omitempty"`
	CheckedAt time.Time `json:"checked_at"`
}

type UsageSnapshot struct {
	Quota     int64     `json:"quota"`
	UsedQuota int64     `json:"used_quota"`
	ResetAt   time.Time `json:"reset_at,omitempty"`
	FetchedAt time.Time `json:"fetched_at"`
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
	Site      SiteType          `json:"site"`
	Type      ChallengeType     `json:"type"`
	URL       string            `json:"url"`
	PageText  string            `json:"page_text,omitempty"`
	Image     []byte            `json:"-"`
	Metadata  map[string]string `json:"metadata,omitempty"`
	ExpiresAt time.Time         `json:"expires_at,omitempty"`
}

type ChallengeSolution struct {
	Token     string            `json:"token,omitempty"`
	Code      string            `json:"code,omitempty"`
	Headers   map[string]string `json:"headers,omitempty"`
	Cookies   map[string]string `json:"cookies,omitempty"`
	ExpiresAt time.Time         `json:"expires_at,omitempty"`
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

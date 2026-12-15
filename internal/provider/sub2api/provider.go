package sub2api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

type Provider struct {
	client         *Client
	OAuthEndpoints map[string]OAuthEndpoint
}

func New(httpClient *http.Client) *Provider {
	return &Provider{client: NewClient(httpClient), OAuthEndpoints: map[string]OAuthEndpoint{}}
}
func (p *Provider) Type() provider.SiteType { return provider.SiteSub2API }
func (p *Provider) Capabilities() provider.SiteCapabilities {
	return provider.SiteCapabilities{CheckIn: true, Usage: true, CookieAuth: true, TokenAuth: true, OAuth: true, TOTP: true, WAFChallenges: true, Turnstile: true, AutomaticRefresh: true}
}

func (p *Provider) Validate(_ context.Context, account provider.SiteAccount) error {
	if strings.TrimSpace(account.Name) == "" || account.SiteType != provider.SiteSub2API {
		return errors.New("invalid Sub2API account")
	}
	_, err := normalizeBaseURL(account.BaseURL)
	return err
}

func (p *Provider) Probe(ctx context.Context, base string) (provider.SiteCapabilities, error) {
	data, res, err := p.client.request(ctx, base, http.MethodGet, "/api/v1/settings/public", "", "", nil)
	if err == nil {
		settings := decodeMap(data)
		caps := p.Capabilities()
		if len(settings) == 0 {
			return p.probeLegacy(ctx, base)
		}
		caps.Turnstile = false
		caps.WAFChallenges = false
		caps.Version = valueString(lookup(settings, "version", "app_version", "build_version"))
		caps.CheckIn = boolOrFallback(lookup(settings, "checkin_enabled", "check_in_enabled", "daily_checkin_enabled"), caps.CheckIn)
		turnstile := lookup(settings, "turnstile_enabled", "turnstile", "captcha_enabled", "cf_turnstile_enabled")
		if turnstile != nil {
			caps.Turnstile = valueBool(turnstile)
		}
		waf := lookup(settings, "waf_enabled", "cloudflare_waf", "waf")
		if waf != nil {
			caps.WAFChallenges = valueBool(waf) || caps.WAFChallenges
		}
		providers := oauthProviders(settings)
		if providers != nil {
			caps.OAuthProviders = providers
			caps.OAuth = len(providers) > 0
		}
		return caps, nil
	}
	if isChallengeError(err) {
		return provider.SiteCapabilities{}, err
	}
	if statusCode(err, res)/100 == 3 {
		return provider.SiteCapabilities{}, newChallenge(base, provider.ChallengeUnknown, nil, "Site probe redirected; browser verification required")
	}
	if !unsupportedStatus(statusCode(err, res)) && !errors.Is(err, errUnsupportedResponse) {
		return provider.SiteCapabilities{}, err
	}
	return p.probeLegacy(ctx, base)
}

func boolOrFallback(value any, fallback bool) bool {
	if value == nil {
		return fallback
	}
	return valueBool(value)
}

func oauthProviders(settings map[string]any) []string {
	found := []string{}
	add := func(name string, enabled any) {
		if valueBool(enabled) {
			found = append(found, name)
		}
	}
	providers := lookup(settings, "oauth_providers", "oauth_channels", "social_login_providers")
	switch items := providers.(type) {
	case []any:
		for _, item := range items {
			name := strings.ToLower(valueString(item))
			if name == "github" || name == "linuxdo" || name == "linux.do" {
				if name == "linux.do" {
					name = "linuxdo"
				}
				found = append(found, name)
			}
		}
	case map[string]any:
		add("github", lookup(items, "github", "github_enabled"))
		add("linuxdo", lookup(items, "linuxdo", "linux_do", "linuxdo_enabled"))
	}
	if len(found) == 0 {
		add("github", lookup(settings, "github_oauth_enabled", "github_oauth", "github_enabled", "oauth_github_enabled"))
		add("linuxdo", lookup(settings, "linuxdo_oauth_enabled", "linuxdo_oauth", "linux_do_oauth", "linuxdo_enabled", "oauth_linuxdo_enabled"))
	}
	unique := make([]string, 0, len(found))
	seen := map[string]bool{}
	for _, name := range found {
		if !seen[name] {
			seen[name] = true
			unique = append(unique, name)
		}
	}
	return unique
}

func (p *Provider) probeLegacy(ctx context.Context, base string) (provider.SiteCapabilities, error) {
	for _, path := range []string{"/health", "/setup/status", "/"} {
		raw, res, err := p.client.request(ctx, base, http.MethodGet, path, "", "", nil)
		if isChallengeError(err) {
			return provider.SiteCapabilities{}, err
		}
		status := statusCode(err, res)
		if status == 0 {
			continue
		}
		if status/100 == 3 {
			return provider.SiteCapabilities{}, newChallenge(base, provider.ChallengeUnknown, nil, "Site probe redirected; browser verification required")
		}
		if status < 200 || status >= 400 {
			continue
		}
		if err == nil {
			obj := decodeMap(raw)
			if len(obj) == 0 {
				continue
			}
			caps := p.Capabilities()
			caps.Legacy = true
			caps.Version = "legacy"
			return caps, nil
		}
		// Reject arbitrary HTTP 200 HTML pages; only accept "/" HTML when it explicitly identifies Sub2API.
		if path == "/" && errors.Is(err, errUnsupportedResponse) && looksLikeSub2APIHTML(raw) {
			caps := p.Capabilities()
			caps.Legacy = true
			caps.Version = "legacy"
			return caps, nil
		}
	}
	return provider.SiteCapabilities{}, errors.New("unable to identify a Sub2API site")
}

func looksLikeSub2APIHTML(raw []byte) bool {
	if !looksLikeHTML(raw) {
		return false
	}
	snippet := strings.ToLower(string(raw[:min(len(raw), 16<<10)]))
	return strings.Contains(snippet, "sub2api")
}

func unwrapProfileObject(raw map[string]any) map[string]any {
	if nested, ok := lookupShallow(raw, "user", "profile", "account").(map[string]any); ok && len(nested) > 0 {
		return nested
	}
	return raw
}

func (p *Provider) TestConnection(ctx context.Context, session provider.Session) (provider.ConnectionInfo, error) {
	profile, err := p.GetProfile(ctx, session)
	if err != nil {
		return provider.ConnectionInfo{}, err
	}
	version := "Sub2API"
	if profile.Metadata["version"] != "" {
		version += " " + profile.Metadata["version"]
	}
	return provider.ConnectionInfo{Reachable: true, Version: version, CheckedAt: time.Now().UTC()}, nil
}

func (p *Provider) GetProfile(ctx context.Context, session provider.Session) (provider.AccountProfile, error) {
	if err := p.ensureSession(ctx, session); err != nil {
		return provider.AccountProfile{}, err
	}
	var data json.RawMessage
	var res *http.Response
	var err error
	for _, path := range []string{"/api/v1/auth/me", "/api/v1/user/profile"} {
		data, res, err = p.authorizedRequest(ctx, session, http.MethodGet, path, nil)
		if err == nil {
			break
		}
		if !unsupportedStatus(statusCode(err, res)) {
			return provider.AccountProfile{}, err
		}
	}
	if err != nil {
		return provider.AccountProfile{}, err
	}
	user := unwrapProfileObject(decodeMap(data))
	id := valueString(lookupShallow(user, "id", "user_id", "uid"))
	username := valueString(lookupShallow(user, "username", "user_name", "name", "nickname"))
	email := valueString(lookupShallow(user, "email", "mail"))
	balanceValue := lookupShallow(user, "balance", "quota", "credits", "amount")
	if id == "" && username == "" && email == "" && balanceValue == nil {
		return provider.AccountProfile{}, errors.New("invalid Sub2API user profile")
	}
	profile := provider.AccountProfile{
		UserID: id, Username: username, Email: email,
		Balance: formatBalance(balanceValue), Quota: moneyUnits(balanceValue),
		UsedQuota: moneyUnits(lookupShallow(user, "used_quota", "used", "consumed", "total_used")),
		Metadata:  map[string]string{"quota_unit": "micro_usd"}, CheckedAt: time.Now().UTC(),
	}
	if mark := lookupShallow(user, "last_checkin_at", "allowance_date", "checkin_date"); mark != nil {
		profile.Metadata["last_checkin_at"] = valueString(mark)
	}
	if err := p.loadSubscriptions(ctx, session, profile.Metadata); err != nil {
		return provider.AccountProfile{}, err
	}
	return profile, nil
}

func (p *Provider) loadSubscriptions(ctx context.Context, session provider.Session, metadata map[string]string) error {
	for _, path := range []string{"/api/v1/subscriptions/active", "/api/v1/subscriptions/summary"} {
		data, res, err := p.authorizedRequest(ctx, session, http.MethodGet, path, nil)
		if err != nil {
			if unsupportedStatus(statusCode(err, res)) {
				continue
			}
			return err
		}
		object := decodeMap(data)
		rows, ok := lookupShallow(object, "subscriptions", "items").([]any)
		if !ok {
			rows = []any{object}
		}
		var quota, used int64
		hasQuota, hasUsed := false, false
		for _, row := range rows {
			if amount := lookup(row, "daily_limit_usd", "quota", "total_quota", "daily_quota", "allowance"); amount != nil {
				quota += moneyUnits(amount)
				hasQuota = true
			}
			if amount := lookup(row, "daily_used_usd", "daily_usage_usd", "used_quota", "used", "consumed"); amount != nil {
				used += moneyUnits(amount)
				hasUsed = true
			}
			if expires := valueString(lookup(row, "expires_at", "expire_at", "end_at", "valid_until")); expires != "" && (metadata["subscription_expires_at"] == "" || expires < metadata["subscription_expires_at"]) {
				metadata["subscription_expires_at"] = expires
			}
			if reset := lookup(row, "reset_at", "next_reset_at", "daily_reset_at"); reset != nil {
				metadata["subscription_reset_at"] = valueString(reset)
			}
			if name := lookup(row, "group_name", "plan_name", "name", "title"); name != nil {
				metadata["subscription_name"] = valueString(name)
			}
		}
		if hasQuota {
			metadata["subscription_quota"] = moneyString(quota)
		}
		if hasUsed {
			metadata["subscription_used_quota"] = moneyString(used)
		}
	}
	return nil
}

func (p *Provider) GetUsage(ctx context.Context, session provider.Session) (provider.UsageSnapshot, error) {
	profile, err := p.GetProfile(ctx, session)
	if err != nil {
		return provider.UsageSnapshot{}, err
	}
	snapshot := provider.UsageSnapshot{Quota: profile.Quota, UsedQuota: profile.UsedQuota, FetchedAt: time.Now().UTC()}
	if reset := profile.Metadata["subscription_reset_at"]; reset != "" {
		if parsed, err := time.Parse(time.RFC3339, reset); err == nil {
			snapshot.ResetAt = parsed
		}
	}
	snapshot.Quota += moneyUnits(profile.Metadata["subscription_quota"]) - moneyUnits(profile.Metadata["subscription_used_quota"])
	snapshot.UsedQuota += moneyUnits(profile.Metadata["subscription_used_quota"])
	return snapshot, nil
}

func (p *Provider) ensureSession(ctx context.Context, session provider.Session) error {
	if session.Credentials == nil {
		return errors.New("Sub2API credentials are missing")
	}
	access := credentialsValue(session, "access_token")
	expiry := valueInt64(credentialsValue(session, "access_expires_at"))
	if expiry == 0 {
		expiry = jwtExpiry(access)
	}
	if access == "" && credentialsValue(session, "cookie") == "" || expiry > 0 && time.Unix(expiry, 0).Before(time.Now().Add(45*time.Second)) {
		_, err := p.Refresh(ctx, session)
		return err
	}
	return nil
}

func (p *Provider) authorizedRequest(ctx context.Context, session provider.Session, method, path string, body any) (json.RawMessage, *http.Response, error) {
	request := func() (json.RawMessage, *http.Response, error) {
		data, res, err := p.client.request(siteChallengeContext(ctx, session), session.Account.BaseURL, method, path, credentialsValue(session, "access_token"), credentialsValue(session, "cookie"), body)
		if !isChallengeError(err) && (statusCode(err, res)/100 == 3 || errors.Is(err, errUnsupportedResponse) && looksLikeHTML(data)) {
			return nil, res, newChallenge(siteLoginURL(session.Account.BaseURL), provider.ChallengeUnknown, res, "Unexpected redirect or authentication page requires browser renewal")
		}
		return data, res, err
	}
	data, res, err := request()
	if isChallengeError(err) || statusCode(err, res) != http.StatusUnauthorized {
		return data, res, err
	}
	rotated, refreshErr := p.Refresh(ctx, session)
	if refreshErr != nil {
		return nil, res, refreshErr
	}
	mergeCredentials(session.Credentials, rotated)
	return request()
}

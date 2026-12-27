package account

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/5iFish/auto-checkin-hub/internal/config"
	"github.com/5iFish/auto-checkin-hub/internal/engine"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/provider/common"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

var ErrInvalidAccount = errors.New("invalid account")

type Input struct {
	Name          string                 `json:"name"`
	SiteType      provider.SiteType      `json:"site_type"`
	BaseURL       string                 `json:"base_url"`
	Enabled       *bool                  `json:"enabled,omitempty"`
	AuthMode      string                 `json:"auth_mode"`
	CheckInMode   string                 `json:"checkin_mode"`
	CheckInAt     string                 `json:"checkin_at"`
	JitterMinutes int                    `json:"jitter_minutes"`
	Timezone      string                 `json:"timezone"`
	ProxyID       int64                  `json:"proxy_id"`
	Secrets       map[string]string      `json:"secrets,omitempty"`
	Config        *storage.AccountConfig `json:"config,omitempty"`
}

type Cache = storage.UsageCache

// RuntimeSummary exposes non-secret, read-only runtime state indicators for the UI.
type RuntimeSummary struct {
	HasBrowserCookies bool   `json:"has_browser_cookies"`
	HasResidentState  bool   `json:"has_resident_state"`
	HasOAuthSession   bool   `json:"has_oauth_session"`
	UpstreamUserID    string `json:"upstream_user_id,omitempty"`
	AccessExpiresAt   int64  `json:"access_expires_at,omitempty"`
	LastCheckInDate   string `json:"last_checkin_date,omitempty"`
	LastCheckInPath   string `json:"last_checkin_path,omitempty"`
}

type Summary struct {
	storage.Account
	ConfiguredSecrets map[string]bool          `json:"configured_secrets"`
	RuntimeSummary    RuntimeSummary           `json:"runtime_summary"`
	Profile           *provider.AccountProfile `json:"profile,omitempty"`
	Usage             *provider.UsageSnapshot  `json:"usage,omitempty"`
	UsageStats        *provider.UsageStats     `json:"usage_stats,omitempty"`
	Models            []string                 `json:"models,omitempty"`
}

type Service struct {
	store           *storage.Store
	registry        *provider.Registry
	runner          *engine.Runner
	scheduler       *engine.Scheduler
	challengeSolver provider.ChallengeSolver
	mu              sync.RWMutex
	defaultSchedule config.ScheduleConfig
	syncNotify      chan struct{}
	syncLogMu       sync.Mutex
	syncFailureLogs map[string]time.Time
}

func NewService(store *storage.Store, registry *provider.Registry, runner *engine.Runner, scheduler *engine.Scheduler, defaults ...config.ScheduleConfig) *Service {
	value := config.Default().Schedule
	if len(defaults) > 0 {
		value = defaults[0]
	}
	return &Service{
		store:           store,
		registry:        registry,
		runner:          runner,
		scheduler:       scheduler,
		defaultSchedule: value,
		syncNotify:      make(chan struct{}, 1),
	}
}

// NotifySyncIntervalChanged wakes the background usage sync loop to reload
// dashboard_preferences immediately without polling SQLite.
func (s *Service) NotifySyncIntervalChanged() {
	if s == nil || s.syncNotify == nil {
		return
	}
	select {
	case s.syncNotify <- struct{}{}:
	default:
	}
}

func (s *Service) SetChallengeSolver(challengeSolver provider.ChallengeSolver) {
	s.challengeSolver = challengeSolver
}

func (s *Service) buildSummary(ctx context.Context, a storage.Account) (Summary, error) {
	configured, err := s.store.ListConfiguredSecrets(ctx, a.ID)
	if err != nil {
		return Summary{}, err
	}
	if configured == nil {
		configured = map[string]bool{}
	}
	rt, _, err := s.store.GetAccountRuntimeState(ctx, a.ID)
	if err != nil {
		return Summary{}, err
	}
	item := Summary{
		Account:           a,
		ConfiguredSecrets: configured,
		RuntimeSummary: RuntimeSummary{
			HasBrowserCookies: len(rt.BrowserCookies) > 0,
			HasResidentState:  len(rt.ResidentState) > 0,
			HasOAuthSession:   len(rt.OAuthSession) > 0,
			UpstreamUserID:    rt.UpstreamUserID,
			AccessExpiresAt:   rt.AccessExpiresAt,
			LastCheckInDate:   rt.LastCheckInDate,
			LastCheckInPath:   rt.LastCheckInPath,
		},
	}
	var cache Cache
	if _, ok, err := s.store.GetUsageCache(ctx, a.ID, &cache); err != nil {
		return Summary{}, err
	} else if ok {
		item.Profile = cache.Profile
		item.Usage = cache.Usage
		item.UsageStats = cache.UsageStats
		item.Models = cache.Models
	}
	return item, nil
}

func (s *Service) List(ctx context.Context) ([]Summary, error) {
	accounts, err := s.store.ListAccounts(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Summary, 0, len(accounts))
	for _, a := range accounts {
		item, err := s.buildSummary(ctx, a)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, nil
}

func (s *Service) Create(ctx context.Context, in Input) (Summary, error) {
	in = s.defaults(in)
	cfg := storage.AccountConfig{}
	if in.Config != nil {
		cfg = *in.Config
	}
	cfg = cfg.Normalize()
	if in.CheckInMode == "browser_action" && cfg.CheckIn.PagePath == "" {
		cfg.CheckIn.PagePath = DefaultPagePath(in.SiteType)
	}
	normalizedSecrets, err := NormalizeSecretInputs(in.Secrets)
	if err != nil {
		return Summary{}, err
	}
	if err := s.validate(ctx, in, cfg, normalizedSecrets); err != nil {
		return Summary{}, err
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	id, err := s.store.CreateAccountWithOptions(ctx, storage.AccountInput{
		Name:          strings.TrimSpace(in.Name),
		SiteType:      string(in.SiteType),
		BaseURL:       strings.TrimRight(strings.TrimSpace(in.BaseURL), "/"),
		Enabled:       enabled,
		AuthMode:      in.AuthMode,
		CheckInMode:   in.CheckInMode,
		CheckInAt:     in.CheckInAt,
		JitterMinutes: in.JitterMinutes,
		Timezone:      in.Timezone,
		ProxyID:       in.ProxyID,
		Config:        cfg,
	})
	if err != nil {
		return Summary{}, err
	}
	if len(normalizedSecrets) > 0 {
		secretBytes := make(map[string][]byte, len(normalizedSecrets))
		expected := make(map[string]uint64, len(normalizedSecrets))
		for name, val := range normalizedSecrets {
			secretBytes[name] = []byte(val)
			expected[name] = 0
		}
		if err := s.store.PutCredentialsCAS(ctx, id, secretBytes, expected); err != nil {
			_ = s.store.DeleteAccount(ctx, id)
			return Summary{}, err
		}
	}
	account, err := s.store.GetAccount(ctx, id)
	if err != nil {
		return Summary{}, err
	}
	if s.scheduler != nil {
		_ = s.scheduler.RescheduleAll(ctx)
	}
	return s.buildSummary(ctx, account)
}

func (s *Service) Update(ctx context.Context, id int64, in Input) (Summary, error) {
	in = s.defaults(in)
	existing, err := s.store.GetAccount(ctx, id)
	if err != nil {
		return Summary{}, err
	}
	cfg := existing.Config
	if in.Config != nil {
		cfg = *in.Config
	}
	cfg = cfg.Normalize()
	if in.CheckInMode == "browser_action" && cfg.CheckIn.PagePath == "" {
		cfg.CheckIn.PagePath = DefaultPagePath(in.SiteType)
	}
	incomingSecrets, err := NormalizeSecretInputs(in.Secrets)
	if err != nil {
		return Summary{}, err
	}
	old, err := s.store.ListCredentials(ctx, id)
	if err != nil {
		return Summary{}, err
	}
	mergedSecrets := make(map[string]string, len(old)+len(incomingSecrets))
	for name, record := range old {
		if storage.IsSecretKey(name) && strings.TrimSpace(string(record.Value)) != "" {
			mergedSecrets[name] = string(record.Value)
		}
	}
	for name, value := range incomingSecrets {
		mergedSecrets[name] = value
	}
	if err := s.validate(ctx, in, cfg, mergedSecrets); err != nil {
		return Summary{}, err
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	err = s.store.UpdateAccount(ctx, id, storage.AccountInput{
		Name:          strings.TrimSpace(in.Name),
		SiteType:      string(in.SiteType),
		BaseURL:       strings.TrimRight(strings.TrimSpace(in.BaseURL), "/"),
		Enabled:       enabled,
		AuthMode:      in.AuthMode,
		CheckInMode:   in.CheckInMode,
		CheckInAt:     in.CheckInAt,
		JitterMinutes: in.JitterMinutes,
		Timezone:      in.Timezone,
		ProxyID:       in.ProxyID,
		Config:        cfg,
	})
	if err != nil {
		return Summary{}, err
	}
	if len(incomingSecrets) > 0 {
		secretBytes := make(map[string][]byte, len(incomingSecrets))
		expected := make(map[string]uint64, len(incomingSecrets))
		for name, val := range incomingSecrets {
			version, err := s.store.CredentialVersion(ctx, id, name)
			if err != nil {
				return Summary{}, err
			}
			secretBytes[name] = []byte(val)
			expected[name] = version
		}
		if err := s.store.PutCredentialsCAS(ctx, id, secretBytes, expected); err != nil {
			return Summary{}, err
		}
	}
	if s.scheduler != nil {
		_ = s.scheduler.RescheduleAll(ctx)
	}
	updated, err := s.store.GetAccount(ctx, id)
	if err != nil {
		return Summary{}, err
	}
	return s.buildSummary(ctx, updated)
}

func (s *Service) Delete(ctx context.Context, id int64) error {
	if err := s.store.DeleteAccount(ctx, id); err != nil {
		return err
	}
	_ = s.store.ClearUsageSummaryCache(ctx, "")
	return nil
}

// ProbeRecommendations provides actionable onboarding defaults derived from
// probing a site and combining the result with the capability matrix.
type ProbeRecommendations struct {
	CheckInMode     string   `json:"checkin_mode"`
	OAuthProvider   string   `json:"oauth_provider,omitempty"`
	AutoVerify      bool     `json:"auto_verify"`
	DefaultPagePath string   `json:"default_page_path"`
	PagePathPresets []string `json:"page_path_presets"`
	BuiltinAPIPaths []string `json:"builtin_api_paths"`
	Notes           []string `json:"notes"`
}

// ProbeResult is the structured response for POST /api/v1/providers/probe.
type ProbeResult struct {
	SiteType        provider.SiteType         `json:"site_type"`
	Capabilities    provider.SiteCapabilities `json:"capabilities"`
	DetectedAuto    bool                      `json:"detected_auto"`
	Recommendations ProbeRecommendations      `json:"recommendations"`
}

func (s *Service) Probe(ctx context.Context, site provider.SiteType, base string) (provider.SiteCapabilities, error) {
	p, err := s.registry.Get(site)
	if err != nil {
		return provider.SiteCapabilities{}, err
	}
	prober, ok := p.(provider.Prober)
	if !ok {
		return provider.SiteCapabilities{}, errors.New("provider does not support probing")
	}
	return prober.Probe(ctx, base)
}

// ProbeSite probes either an explicitly chosen provider or automatically
// identifies whether base is a NewAPI or Sub2API site when site is empty or "auto".
func (s *Service) ProbeSite(ctx context.Context, site provider.SiteType, base string) (ProbeResult, error) {
	normalizedBase, err := validateProbeBaseURL(base)
	if err != nil {
		return ProbeResult{}, err
	}
	rawSite := strings.ToLower(strings.TrimSpace(string(site)))
	if rawSite != "" && rawSite != "auto" {
		target := provider.SiteType(rawSite)
		caps, probeErr := s.Probe(ctx, target, normalizedBase)
		if probeErr != nil {
			if isProbeBlockedError(probeErr) {
				return ProbeResult{}, errors.New("站点探测被拦截或触发人机验证（可能存在 WAF/Cloudflare）：可尝试配置专属代理，或使用页面签到并开启允许自动过检")
			}
			return ProbeResult{}, probeErr
		}
		return ProbeResult{
			SiteType:        target,
			Capabilities:    caps,
			DetectedAuto:    false,
			Recommendations: buildProbeRecommendations(target, caps, false),
		}, nil
	}

	candidates := []provider.SiteType{provider.SiteNewAPI, provider.SiteSub2API}
	type probeOutcome struct {
		site provider.SiteType
		caps provider.SiteCapabilities
		err  error
		ok   bool
	}
	results := make([]probeOutcome, len(candidates))
	var wg sync.WaitGroup
	for i, candidate := range candidates {
		p, regErr := s.registry.Get(candidate)
		if regErr != nil {
			results[i] = probeOutcome{site: candidate, err: regErr}
			continue
		}
		prober, ok := p.(provider.Prober)
		if !ok {
			results[i] = probeOutcome{site: candidate, err: errors.New("provider does not support probing")}
			continue
		}
		wg.Add(1)
		go func(idx int, st provider.SiteType, pr provider.Prober) {
			defer wg.Done()
			caps, err := pr.Probe(ctx, normalizedBase)
			results[idx] = probeOutcome{site: st, caps: caps, err: err, ok: err == nil}
		}(i, candidate, prober)
	}
	wg.Wait()

	// Authoritative (non-legacy) hits always take precedence over legacy fallbacks
	// such as a generic /health 200 response.
	for _, r := range results {
		if r.ok && !r.caps.Legacy {
			return ProbeResult{
				SiteType:        r.site,
				Capabilities:    r.caps,
				DetectedAuto:    true,
				Recommendations: buildProbeRecommendations(r.site, r.caps, true),
			}, nil
		}
	}
	for _, r := range results {
		if r.ok {
			return ProbeResult{
				SiteType:        r.site,
				Capabilities:    r.caps,
				DetectedAuto:    true,
				Recommendations: buildProbeRecommendations(r.site, r.caps, true),
			}, nil
		}
	}
	for _, r := range results {
		if isProbeBlockedError(r.err) {
			return ProbeResult{}, errors.New("站点探测被拦截或触发人机验证（可能存在 WAF/Cloudflare）：可尝试配置专属代理，或使用页面签到并开启允许自动过检")
		}
	}
	return ProbeResult{}, errors.New("未能自动识别站点类型，请检查站点地址、尝试配置专属代理，或手动选择站点类型")
}

func validateProbeBaseURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("invalid site URL")
	}
	u.Scheme = strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	ip := net.ParseIP(host)
	if u.Scheme != "https" && !(u.Scheme == "http" && (host == "localhost" || (ip != nil && ip.IsLoopback()))) {
		return "", errors.New("site URL must use HTTPS (HTTP is allowed only for loopback testing)")
	}
	if port := u.Port(); port != "" {
		if n, e := strconv.Atoi(port); e != nil || n < 1 || n > 65535 {
			return "", errors.New("invalid site port")
		}
	}
	u.Host = strings.ToLower(u.Host)
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = strings.TrimRight(u.RawPath, "/")
	return u.String(), nil
}

func isProbeBlockedError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, provider.ErrChallengeRequired) {
		return true
	}
	lower := strings.ToLower(err.Error())
	for _, marker := range []string{
		"access forbidden",
		"http 403",
		"http 503",
		"cloudflare",
		"turnstile",
		"waf",
		"challenge",
		"upstream service error",
		"upstream error (http 503)",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func buildProbeRecommendations(site provider.SiteType, caps provider.SiteCapabilities, detectedAuto bool) ProbeRecommendations {
	spec, _ := SiteCapability(site)
	checkInMode := "browser_action"
	if caps.CheckIn {
		checkInMode = "api"
	}
	oauthProvider := ""
	if len(caps.OAuthProviders) > 0 {
		oauthProvider = caps.OAuthProviders[0]
	}
	defaultPage := spec.DefaultPagePath
	if defaultPage == "" {
		defaultPage = provider.DefaultCheckInPagePath(site)
	}
	siteLabel := "NewAPI"
	if site == provider.SiteSub2API {
		siteLabel = "Sub2API"
	}
	notes := make([]string, 0, 5)
	if detectedAuto {
		if caps.Legacy {
			notes = append(notes, fmt.Sprintf("已自动识别为 %s（legacy 兼容模式）", siteLabel))
		} else {
			notes = append(notes, fmt.Sprintf("已自动识别为 %s 站点", siteLabel))
		}
	}
	if caps.CheckIn {
		notes = append(notes, "站点支持标准签到接口，推荐使用「标准接口签到」")
	} else {
		notes = append(notes, "站点未开启标准签到接口，推荐使用「页面签到（AI 自动识别）」")
	}
	if caps.Turnstile {
		notes = append(notes, "检测到 Turnstile 人机验证，建议开启「允许自动过检」")
	}
	if len(caps.OAuthProviders) > 0 {
		notes = append(notes, "支持第三方 OAuth 登录："+strings.Join(caps.OAuthProviders, " / "))
	}
	if caps.Legacy {
		notes = append(notes, "如标准接口签到不可用，可改用页面签到或填写自定义 API 路径")
	}
	return ProbeRecommendations{
		CheckInMode:     checkInMode,
		OAuthProvider:   oauthProvider,
		AutoVerify:      caps.Turnstile,
		DefaultPagePath: defaultPage,
		PagePathPresets: slices.Clone(spec.PagePathPresets),
		BuiltinAPIPaths: slices.Clone(spec.BuiltinAPIPaths),
		Notes:           notes,
	}
}

func (s *Service) Logs(ctx context.Context, id int64) ([]storage.CheckInLog, error) {
	if _, err := s.store.GetAccount(ctx, id); err != nil {
		return nil, err
	}
	return s.store.RecentCheckInLogs(ctx, id, time.Now())
}

func (s *Service) Enqueue(ctx context.Context, id int64) (engine.Job, error) {
	if s.runner == nil {
		return engine.Job{}, errors.New("check-in engine is unavailable")
	}
	return s.runner.Enqueue(ctx, id)
}

func (s *Service) RunAll(ctx context.Context) ([]engine.Job, error) {
	if s.runner == nil {
		return nil, errors.New("check-in engine is unavailable")
	}
	return s.runner.RunAll(ctx)
}

func (s *Service) Job(id string) (engine.Job, bool) {
	if s.runner == nil {
		return engine.Job{}, false
	}
	return s.runner.GetJob(id)
}

func (s *Service) Jobs() []engine.Job {
	if s.runner == nil {
		return []engine.Job{}
	}
	return s.runner.Jobs()
}

func (s *Service) Refresh(ctx context.Context, id int64) (result Cache, resultErr error) {
	return s.refresh(ctx, id, s.challengeSolver, true)
}

func (s *Service) refresh(ctx context.Context, id int64, challengeSolver provider.ChallengeSolver, logWarnings bool) (result Cache, resultErr error) {
	account, err := s.store.GetAccount(ctx, id)
	if err != nil {
		return Cache{}, err
	}
	proxy, bound, err := s.store.AccountProxy(ctx, id)
	if err != nil {
		return Cache{}, err
	}
	if bound {
		transport, err := provider.NewProxyTransport(provider.ProxyConfig{URL: proxy.URL, Username: proxy.Username, Password: proxy.Password})
		if err != nil {
			return Cache{}, err
		}
		defer transport.CloseIdleConnections()
		ctx = provider.ContextWithProxyTransport(ctx, transport)
	}
	p, err := s.registry.Get(provider.SiteType(account.SiteType))
	if err != nil {
		return Cache{}, err
	}
	snapshot, err := storage.LoadCredentialSnapshot(ctx, s.store, id)
	if err != nil {
		return Cache{}, err
	}
	credentials := provider.Credentials(snapshot.Values)
	// 即使后续用量接口失败，已轮换的密钥与运行态也必须通过 CAS 落库。
	defer func() {
		flushCtx := ctx
		cancel := func() {}
		if ctx.Err() != nil {
			flushCtx, cancel = context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		}
		defer cancel()
		if err := snapshot.Flush(flushCtx); err != nil {
			result = Cache{}
			resultErr = fmt.Errorf("persist refreshed credentials: %w", err)
		}
	}()
	session := provider.Session{
		Account: provider.SiteAccount{
			ID:          id,
			Name:        account.Name,
			SiteType:    provider.SiteType(account.SiteType),
			BaseURL:     account.BaseURL,
			Timezone:    account.Timezone,
			AuthMode:    account.AuthMode,
			CheckInMode: account.CheckInMode,
			Config:      account.Config,
		},
		Credentials: credentials,
		Runtime:     &snapshot.Runtime,
	}
	if refresher, ok := p.(provider.Refresher); ok && len(credentials["refresh_cookie"]) > 0 {
		updated, refreshErr := runWithChallenge(ctx, session, snapshot, challengeSolver, func(callCtx context.Context) (provider.Credentials, error) {
			return refresher.Refresh(callCtx, session)
		})
		if refreshErr != nil {
			return Cache{}, refreshErr
		}
		for name, value := range updated {
			if storage.IsSecretKey(name) {
				credentials[name] = append([]byte(nil), value...)
			}
		}
	}
	profile, err := runWithChallenge(ctx, session, snapshot, challengeSolver, func(callCtx context.Context) (provider.AccountProfile, error) {
		return p.GetProfile(callCtx, session)
	})
	if err != nil {
		return Cache{}, err
	}
	if ratioProvider, ok := p.(interface {
		QuotaPerUnit(context.Context, string) int64
	}); ok {
		if perUnit := ratioProvider.QuotaPerUnit(ctx, account.BaseURL); perUnit > 0 {
			if profile.Metadata == nil {
				profile.Metadata = map[string]string{}
			}
			profile.Metadata["quota_per_unit"] = strconv.FormatInt(perUnit, 10)
			profile.Balance = strconv.FormatFloat(float64(profile.Quota)/float64(perUnit), 'f', 2, 64)
		}
	}
	usage, err := runWithChallenge(ctx, session, snapshot, challengeSolver, func(callCtx context.Context) (provider.UsageSnapshot, error) {
		return p.GetUsage(callCtx, session)
	})
	if err != nil {
		return Cache{}, err
	}
	var existing Cache
	_, hasExisting, _ := s.store.GetUsageCache(ctx, id, &existing)
	cache := Cache{Profile: &profile, Usage: &usage, RefreshedAt: time.Now().UTC()}
	if statsProvider, ok := p.(provider.UsageStatsProvider); ok {
		stats, err := runWithChallenge(ctx, session, snapshot, challengeSolver, func(callCtx context.Context) (provider.UsageStats, error) {
			return statsProvider.GetUsageStats(callCtx, session)
		})
		if err == nil {
			cache.UsageStats = &stats
		} else if errors.Is(err, provider.ErrChallengeRequired) || errors.Is(err, provider.ErrManualVerificationRequired) {
			return Cache{}, err
		} else {
			if hasExisting && existing.UsageStats != nil {
				cache.UsageStats = existing.UsageStats
			}
			warn := "usage_stats refresh failed: " + safeUsageError(err)
			cache.Warnings = append(cache.Warnings, warn)
			if logWarnings {
				log.Printf("account %d partial refresh warning: %s", id, warn)
			}
		}
	}
	if modelsProvider, ok := p.(provider.ModelProvider); ok {
		models, err := runWithChallenge(ctx, session, snapshot, challengeSolver, func(callCtx context.Context) ([]string, error) {
			return modelsProvider.GetModels(callCtx, session)
		})
		if err == nil {
			cache.Models = models
		} else if errors.Is(err, provider.ErrChallengeRequired) || errors.Is(err, provider.ErrManualVerificationRequired) {
			return Cache{}, err
		} else {
			if hasExisting && len(existing.Models) > 0 {
				cache.Models = existing.Models
			}
			warn := "models refresh failed: " + safeUsageError(err)
			cache.Warnings = append(cache.Warnings, warn)
			if logWarnings {
				log.Printf("account %d partial refresh warning: %s", id, warn)
			}
		}
	}
	persisted := cache
	persisted.Warnings = nil
	if err := s.store.SaveUsageCache(ctx, id, persisted, cache.RefreshedAt); err != nil {
		return Cache{}, err
	}
	return cache, nil
}

func (s *Service) defaults(in Input) Input {
	s.mu.RLock()
	schedule := s.defaultSchedule
	s.mu.RUnlock()
	if spec, ok := SiteCapability(in.SiteType); ok {
		if in.AuthMode == "" {
			in.AuthMode = spec.DefaultAuthMode
		}
		if in.CheckInMode == "" {
			in.CheckInMode = spec.DefaultCheckInMode
		}
	} else {
		if in.AuthMode == "" {
			in.AuthMode = "token"
		}
		if in.CheckInMode == "" {
			in.CheckInMode = "api"
		}
	}
	if in.CheckInAt == "" {
		in.CheckInAt = schedule.CheckInAt
		if in.JitterMinutes == 0 {
			in.JitterMinutes = schedule.JitterMinutes
		}
	}
	if in.Timezone == "" {
		in.Timezone = schedule.Timezone
	}
	return in
}

func (s *Service) ApplySchedule(ctx context.Context, schedule config.ScheduleConfig, applyToAllAccounts bool) error {
	if err := s.store.SetSetting(ctx, "schedule", schedule); err != nil {
		return err
	}
	s.mu.Lock()
	s.defaultSchedule = schedule
	s.mu.Unlock()
	if s.scheduler != nil {
		s.scheduler.SetFallback(schedule)
	}
	if !applyToAllAccounts {
		return nil
	}
	if err := s.store.SetAllAccountSchedule(ctx, schedule.CheckInAt, schedule.JitterMinutes, schedule.Timezone); err != nil {
		return err
	}
	if s.scheduler != nil {
		return s.scheduler.RescheduleAll(ctx)
	}
	return nil
}

func (s *Service) validate(ctx context.Context, in Input, cfg storage.AccountConfig, secrets map[string]string) error {
	if strings.TrimSpace(in.Name) == "" || len(in.Name) > 100 {
		return ErrInvalidAccount
	}
	u, err := url.Parse(in.BaseURL)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return ErrInvalidAccount
	}
	if in.SiteType == "" {
		return ErrInvalidAccount
	}
	if in.ProxyID < 0 {
		return ErrInvalidAccount
	}
	if in.ProxyID > 0 {
		if _, err := s.store.GetProxy(ctx, in.ProxyID); err != nil {
			return errors.New("selected proxy does not exist")
		}
	}
	p, err := s.registry.Get(in.SiteType)
	if err != nil {
		return err
	}
	if err := p.Validate(ctx, provider.SiteAccount{Name: strings.TrimSpace(in.Name), SiteType: in.SiteType, BaseURL: strings.TrimRight(in.BaseURL, "/")}); err != nil {
		return err
	}
	if _, err := time.Parse("15:04", in.CheckInAt); err != nil {
		return fmt.Errorf("checkin_at must use HH:MM")
	}
	if in.JitterMinutes < 0 || in.JitterMinutes > 1440 {
		return fmt.Errorf("jitter_minutes must be between 0 and 1440")
	}
	if _, err := time.LoadLocation(in.Timezone); err != nil {
		return fmt.Errorf("invalid timezone")
	}
	if err := ValidateCombination(in.SiteType, in.AuthMode, in.CheckInMode); err != nil {
		return err
	}
	if err := validateConfig(in.SiteType, in.BaseURL, cfg); err != nil {
		return err
	}
	return ValidateSecretsForMode(in.SiteType, in.AuthMode, in.CheckInMode, cfg, secrets)
}

func validateConfig(site provider.SiteType, baseURL string, cfg storage.AccountConfig) error {
	spec, _ := SiteCapability(site)
	if cfg.UserID != "" {
		if len([]rune(cfg.UserID)) > 128 || containsControl(cfg.UserID) {
			return errors.New("invalid config.user_id")
		}
		if site == provider.SiteNewAPI {
			if n, err := strconv.ParseInt(cfg.UserID, 10, 64); err != nil || n <= 0 {
				return errors.New("newapi config.user_id must be a positive integer")
			}
		}
	}
	if cfg.OAuthProvider != "" && !slices.Contains(spec.OAuthProviders, cfg.OAuthProvider) {
		return errors.New("OAuth provider must be github or linuxdo")
	}
	if cfg.CheckIn.APIPath != "" {
		if !spec.SupportsCustomAPIPath {
			return fmt.Errorf("config.checkin.api_path is not supported for %s", site)
		}
		if !common.ValidRelativePath(cfg.CheckIn.APIPath) {
			return errors.New("invalid config.checkin.api_path")
		}
	}
	if cfg.CheckIn.PagePath != "" && !common.ValidPagePath(cfg.CheckIn.PagePath) {
		return errors.New("invalid config.checkin.page_path")
	}
	if respURL := cfg.Verification.ResponseURL; respURL != "" {
		if strings.HasPrefix(respURL, "/") {
			if !common.ValidRelativePath(respURL) {
				return errors.New("invalid config.verification.response_url path")
			}
		} else {
			base, errB := url.Parse(strings.TrimSpace(baseURL))
			target, errT := url.Parse(respURL)
			if errB != nil || errT != nil || (target.Scheme != "http" && target.Scheme != "https") || target.Host == "" || target.User != nil || !strings.EqualFold(base.Scheme, target.Scheme) || !strings.EqualFold(base.Host, target.Host) {
				return errors.New("config.verification.response_url must share the account site origin")
			}
		}
	}
	if key := cfg.Verification.ResponseSuccessKey; key != "" {
		if len(key) > 128 || strings.ContainsAny(key, " \t\r\n") {
			return errors.New("invalid config.verification.response_success_key")
		}
	}
	selectors := map[string]string{
		"config.verification.success_selector":           cfg.Verification.SuccessSelector,
		"config.verification.already_selector":           cfg.Verification.AlreadySelector,
		"config.verification.challenge_selector":         cfg.Verification.ChallengeSelector,
		"config.verification.challenge_success_selector": cfg.Verification.ChallengeSuccessSelector,
		"config.verification.challenge_token_selector":   cfg.Verification.ChallengeTokenSelector,
		"config.login_selectors.username":                cfg.LoginSelectors.Username,
		"config.login_selectors.password":                cfg.LoginSelectors.Password,
		"config.login_selectors.otp":                     cfg.LoginSelectors.OTP,
		"config.login_selectors.submit":                  cfg.LoginSelectors.Submit,
	}
	for field, sel := range selectors {
		if sel != "" && (len(sel) > 256 || strings.ContainsAny(sel, "\r\n")) {
			return fmt.Errorf("invalid %s", field)
		}
	}
	spaKeys := map[string]string{
		"config.browser_spa.local_token_key":   cfg.BrowserSPA.LocalTokenKey,
		"config.browser_spa.session_token_key": cfg.BrowserSPA.SessionTokenKey,
		"config.browser_spa.user_id_key":       cfg.BrowserSPA.UserIDKey,
		"config.browser_spa.user_json_key":     cfg.BrowserSPA.UserJSONKey,
	}
	for field, key := range spaKeys {
		if err := validateBrowserSPAKey(field, key); err != nil {
			return err
		}
	}
	return nil
}

func validateBrowserSPAKey(field, key string) error {
	if key == "" {
		return nil
	}
	if !utf8.ValidString(key) || containsControl(key) {
		return fmt.Errorf("invalid %s: 存储键名格式无效", field)
	}
	lower := strings.ToLower(key)
	if strings.HasPrefix(lower, "bearer ") || strings.HasPrefix(lower, "bearer:") ||
		strings.HasPrefix(lower, "sk-") ||
		strings.HasPrefix(key, "{") || strings.HasPrefix(key, "[") || strings.HasSuffix(key, "}") ||
		looksLikeJWT(key) {
		return fmt.Errorf("invalid %s: 此处填写存储键名，请勿粘贴明文令牌或 JSON", field)
	}
	if strings.ContainsAny(key, " \t\r\n") {
		return fmt.Errorf("invalid %s: 此处填写存储键名，不能包含空白字符，请勿粘贴明文令牌或 JSON", field)
	}
	if len(key) > 128 {
		return fmt.Errorf("invalid %s: 存储键名长度不能超过 128 字符", field)
	}
	return nil
}

func looksLikeJWT(value string) bool {
	if !strings.HasPrefix(value, "eyJ") {
		return false
	}
	parts := strings.Split(value, ".")
	if len(parts) != 3 {
		return false
	}
	for _, part := range parts {
		if len(part) == 0 {
			return false
		}
	}
	return true
}

func containsControl(value string) bool {
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func runWithChallenge[T any](ctx context.Context, session provider.Session, snapshot *storage.CredentialSnapshot, solver provider.ChallengeSolver, call func(context.Context) (T, error)) (T, error) {
	value, err := call(ctx)
	if !errors.Is(err, provider.ErrChallengeRequired) || solver == nil {
		return value, err
	}
	var challenge interface {
		error
		ChallengeRequest() provider.ChallengeRequest
	}
	if !errors.As(err, &challenge) {
		return value, errors.New("provider returned an unsupported challenge")
	}
	request := challenge.ChallengeRequest()
	request.AccountID = session.Account.ID
	if state := request.Metadata["state"]; state != "" {
		session.EnsureRuntime().OAuthState = state
	}
	if rotated, ok := err.(interface{ RotatedCredentials() provider.Credentials }); ok {
		for name, data := range rotated.RotatedCredentials() {
			if storage.IsSecretKey(name) {
				session.Credentials[name] = append([]byte(nil), data...)
			}
		}
	}
	if err := snapshot.Flush(ctx); err != nil {
		return value, err
	}
	var challengeTTL time.Duration
	if !request.ExpiresAt.IsZero() {
		if d := time.Until(request.ExpiresAt); d > 0 {
			challengeTTL = d
		} else {
			challengeTTL = 10 * time.Minute
		}
	}
	releaseBrowserSlot, slotErr := engine.AcquireBrowserSlot(ctx)
	if slotErr != nil {
		return value, slotErr
	}
	if !request.ExpiresAt.IsZero() && challengeTTL > 0 {
		request.ExpiresAt = time.Now().Add(challengeTTL)
	}
	solution, solveErr := func() (provider.ChallengeSolution, error) {
		defer releaseBrowserSlot()
		return solver.Solve(ctx, request)
	}()
	if solveErr != nil {
		message := strings.ReplaceAll(summarizeSolveError(solveErr), "签到结果尚未确认", "刷新结果尚未确认")
		if errors.Is(solveErr, provider.ErrManualVerificationRequired) {
			return value, fmt.Errorf("%w: %s", provider.ErrManualVerificationRequired, message)
		}
		return value, fmt.Errorf("%w: %s", provider.ErrChallengeRequired, message)
	}
	if err := snapshot.Reload(ctx); err != nil {
		return value, err
	}
	return call(provider.ContextWithChallenge(ctx, solution))
}

func summarizeSolveError(err error) string {
	if err == nil {
		return "challenge solver failed"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "challenge solver failed (solver_timeout)"
	}
	if errors.Is(err, context.Canceled) {
		return "challenge solver failed (solver_canceled)"
	}
	var categorized interface{ ErrorCategory() string }
	if errors.As(err, &categorized) && categorized.ErrorCategory() != "" {
		msg := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(err.Error(), "\r", " "), "\n", " "))
		if idx := strings.IndexByte(msg, '?'); idx >= 0 {
			msg = msg[:idx]
		}
		if len(msg) > 160 {
			msg = msg[:160]
		}
		if msg != "" {
			return "challenge solver failed (" + msg + ")"
		}
		return "challenge solver failed (" + categorized.ErrorCategory() + ")"
	}
	msg := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(err.Error(), "\r", " "), "\n", " "))
	if idx := strings.IndexByte(msg, '?'); idx >= 0 {
		msg = msg[:idx]
	}
	if len(msg) > 160 {
		msg = msg[:160]
	}
	if msg == "" {
		return "challenge solver failed"
	}
	return "challenge solver failed: " + msg
}

func ParseID(raw string) (int64, error) {
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		return 0, ErrInvalidAccount
	}
	return id, nil
}

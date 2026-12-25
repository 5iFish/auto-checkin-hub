package account

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/config"
	"github.com/5iFish/auto-checkin-hub/internal/engine"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

var ErrInvalidAccount = errors.New("invalid account")

type Input struct {
	Name                   string            `json:"name"`
	SiteType               provider.SiteType `json:"site_type"`
	BaseURL                string            `json:"base_url"`
	Enabled                *bool             `json:"enabled,omitempty"`
	AuthMode               string            `json:"auth_mode"`
	CheckInMode            string            `json:"checkin_mode"`
	CheckInAt              string            `json:"checkin_at"`
	JitterMinutes          int               `json:"jitter_minutes"`
	Timezone               string            `json:"timezone"`
	ProxyID                int64             `json:"proxy_id"`
	Credentials            map[string]string `json:"credentials,omitempty"`
	ClearPageCheckInFields []string          `json:"clear_page_checkin_fields,omitempty"`
}

type Cache struct {
	Profile     *provider.AccountProfile `json:"profile,omitempty"`
	Usage       *provider.UsageSnapshot  `json:"usage,omitempty"`
	UsageStats  *provider.UsageStats     `json:"usage_stats,omitempty"`
	Models      []string                 `json:"models,omitempty"`
	Warnings    []string                 `json:"warnings,omitempty"`
	RefreshedAt time.Time                `json:"refreshed_at"`
}

type Summary struct {
	storage.Account
	OAuthProvider             string                   `json:"oauth_provider,omitempty"`
	BrowserTokenStorageKey    string                   `json:"browser_token_storage_key,omitempty"`
	BrowserSessionTokenKey    string                   `json:"browser_session_token_storage_key,omitempty"`
	BrowserUserStorageKey     string                   `json:"browser_user_storage_key,omitempty"`
	BrowserUserJSONStorageKey string                   `json:"browser_user_json_storage_key,omitempty"`
	CheckInPagePath           string                   `json:"checkin_page_path,omitempty"`
	CheckInResponseURL        string                   `json:"checkin_response_url,omitempty"`
	CheckInResponseSuccessKey string                   `json:"checkin_response_success_key,omitempty"`
	ChallengeSuccessSelector  string                   `json:"challenge_success_selector,omitempty"`
	CheckInSelectorInherited  bool                     `json:"checkin_selector_inherited,omitempty"`
	CheckInSuccessSelector    string                   `json:"checkin_success_selector,omitempty"`
	CheckInAlreadySelector    string                   `json:"checkin_already_selector,omitempty"`
	Profile                   *provider.AccountProfile `json:"profile,omitempty"`
	Usage                     *provider.UsageSnapshot  `json:"usage,omitempty"`
	UsageStats                *provider.UsageStats     `json:"usage_stats,omitempty"`
	Models                    []string                 `json:"models,omitempty"`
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

func (s *Service) List(ctx context.Context) ([]Summary, error) {
	accounts, err := s.store.ListAccounts(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Summary, 0, len(accounts))
	for _, a := range accounts {
		item := Summary{Account: a}
		if a.AuthMode == "oauth" {
			if rec, err := s.store.GetCredential(ctx, a.ID, "oauth_provider"); err == nil {
				item.OAuthProvider = strings.ToLower(strings.TrimSpace(string(rec.Value)))
			}
		}
		populatePageCheckInSummary(ctx, s.store, a.ID, &item)
		var cache Cache
		if _, ok, err := s.store.GetUsageCache(ctx, a.ID, &cache); err != nil {
			return nil, err
		} else if ok {
			item.Profile = cache.Profile
			item.Usage = cache.Usage
			item.UsageStats = cache.UsageStats
			item.Models = cache.Models
		}
		out = append(out, item)
	}
	return out, nil
}

func (s *Service) Create(ctx context.Context, in Input) (storage.Account, error) {
	in = s.defaults(in)
	if in.CheckInMode == "browser_action" && strings.TrimSpace(in.Credentials["checkin_page_path"]) == "" {
		if in.Credentials == nil {
			in.Credentials = map[string]string{}
		}
		in.Credentials["checkin_page_path"] = defaultPageCheckInPath(in.SiteType)
	}
	if err := s.validate(ctx, in); err != nil {
		return storage.Account{}, err
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	id, err := s.store.CreateAccountWithOptions(ctx, storage.AccountInput{Name: strings.TrimSpace(in.Name), SiteType: string(in.SiteType), BaseURL: strings.TrimRight(strings.TrimSpace(in.BaseURL), "/"), Enabled: enabled, AuthMode: in.AuthMode, CheckInMode: in.CheckInMode, CheckInAt: in.CheckInAt, JitterMinutes: in.JitterMinutes, Timezone: in.Timezone, ProxyID: in.ProxyID})
	if err != nil {
		return storage.Account{}, err
	}
	secrets := cleanCredentials(in.Credentials)
	if len(secrets) > 0 {
		expected := make(map[string]uint64, len(secrets))
		for name := range secrets {
			expected[name] = 0
		}
		if err := s.store.PutCredentialsCAS(ctx, id, secrets, expected); err != nil {
			_ = s.store.DeleteAccount(ctx, id)
			return storage.Account{}, err
		}
	}
	account, err := s.store.GetAccount(ctx, id)
	if err != nil {
		return storage.Account{}, err
	}
	if s.scheduler != nil {
		_ = s.scheduler.RescheduleAll(ctx)
	}
	return account, nil
}

func (s *Service) Update(ctx context.Context, id int64, in Input) (storage.Account, error) {
	in = s.defaults(in)
	if _, err := s.store.GetAccount(ctx, id); err != nil {
		return storage.Account{}, err
	}
	old, err := s.store.ListCredentials(ctx, id)
	if err != nil {
		return storage.Account{}, err
	}
	validation := in
	validation.Credentials = make(map[string]string, len(old)+len(in.Credentials))
	for name, record := range old {
		validation.Credentials[name] = string(record.Value)
	}
	for name, value := range in.Credentials {
		if strings.TrimSpace(value) != "" {
			validation.Credentials[name] = value
		}
	}
	for _, key := range in.ClearPageCheckInFields {
		if clearablePageCheckInKeys[key] {
			delete(validation.Credentials, key)
		}
	}
	if in.CheckInMode == "browser_action" && strings.TrimSpace(validation.Credentials["checkin_page_path"]) == "" {
		defPath := defaultPageCheckInPath(in.SiteType)
		validation.Credentials["checkin_page_path"] = defPath
		if in.Credentials == nil {
			in.Credentials = map[string]string{}
		}
		in.Credentials["checkin_page_path"] = defPath
	}
	if err := s.validate(ctx, validation); err != nil {
		return storage.Account{}, err
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	err = s.store.UpdateAccount(ctx, id, storage.AccountInput{Name: strings.TrimSpace(in.Name), SiteType: string(in.SiteType), BaseURL: strings.TrimRight(strings.TrimSpace(in.BaseURL), "/"), Enabled: enabled, AuthMode: in.AuthMode, CheckInMode: in.CheckInMode, CheckInAt: in.CheckInAt, JitterMinutes: in.JitterMinutes, Timezone: in.Timezone, ProxyID: in.ProxyID})
	if err != nil {
		return storage.Account{}, err
	}
	secrets := cleanCredentials(in.Credentials)
	for _, key := range in.ClearPageCheckInFields {
		if !clearablePageCheckInKeys[key] {
			continue
		}
		if _, set := secrets[key]; set {
			continue
		}
		if _, exists := old[key]; exists {
			secrets[key] = []byte{}
		}
	}
	if len(secrets) > 0 {
		expected := make(map[string]uint64, len(secrets))
		for name := range secrets {
			version, err := s.store.CredentialVersion(ctx, id, name)
			if err != nil {
				return storage.Account{}, err
			}
			expected[name] = version
		}
		if err := s.store.PutCredentialsCAS(ctx, id, secrets, expected); err != nil {
			return storage.Account{}, err
		}
	}
	if s.scheduler != nil {
		_ = s.scheduler.RescheduleAll(ctx)
	}
	return s.store.GetAccount(ctx, id)
}

func (s *Service) Delete(ctx context.Context, id int64) error {
	if err := s.store.DeleteAccount(ctx, id); err != nil {
		return err
	}
	_ = s.store.ClearUsageSummaryCache(ctx, "")
	return nil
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
	credentials["auth_mode"] = []byte(account.AuthMode)
	credentials["checkin_mode"] = []byte(account.CheckInMode)
	// 即使后续用量接口失败，已轮换的双 Token 也必须通过 CAS 落库。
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
	session := provider.Session{Account: provider.SiteAccount{ID: id, Name: account.Name, SiteType: provider.SiteType(account.SiteType), BaseURL: account.BaseURL, Timezone: account.Timezone}, Credentials: credentials}
	if refresher, ok := p.(provider.Refresher); ok && len(credentials["refresh_cookie"]) > 0 {
		updated, refreshErr := runWithChallenge(ctx, session, snapshot, challengeSolver, func(callCtx context.Context) (provider.Credentials, error) {
			return refresher.Refresh(callCtx, session)
		})
		if refreshErr != nil {
			return Cache{}, refreshErr
		}
		for name, value := range updated {
			credentials[name] = append([]byte(nil), value...)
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
	if in.AuthMode == "" {
		in.AuthMode = "token"
	}
	if in.CheckInMode == "" {
		in.CheckInMode = "api"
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

func defaultPageCheckInPath(site provider.SiteType) string {
	if site == provider.SiteSub2API {
		return "/dashboard"
	}
	return "/console"
}

func (s *Service) ApplySchedule(ctx context.Context, schedule config.ScheduleConfig, applyToAllAccounts bool) error {
	s.mu.Lock()
	s.defaultSchedule = schedule
	s.mu.Unlock()
	if s.scheduler != nil {
		s.scheduler.SetFallback(schedule)
	}
	if err := s.store.SetSetting(ctx, "schedule", schedule); err != nil {
		return err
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
func (s *Service) validate(ctx context.Context, in Input) error {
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
	if in.CheckInMode != "api" && in.CheckInMode != "login" && in.CheckInMode != "browser_action" {
		return ErrInvalidAccount
	}
	if in.AuthMode != "token" && in.AuthMode != "password" && in.AuthMode != "cookie" && in.AuthMode != "oauth" {
		return ErrInvalidAccount
	}
	if err := validatePageCheckInFields(in.BaseURL, in.Credentials); err != nil {
		return err
	}
	if in.SiteType == provider.SiteSub2API {
		for _, key := range []string{"checkin_path", "checkin_page_path"} {
			if path := strings.TrimSpace(in.Credentials[key]); path != "" && !validRelativePath(path) {
				return errors.New("invalid check-in path")
			}
		}
		if in.AuthMode == "token" && strings.TrimSpace(in.Credentials["refresh_token"]) != "" {
			return nil
		}
		if in.AuthMode == "password" && in.Credentials["email"] != "" && in.Credentials["password"] != "" {
			return nil
		}
	}
	return validateSecrets(in.AuthMode, in.Credentials)
}

var clearablePageCheckInKeys = map[string]bool{
	"checkin_response_url":              true,
	"checkin_response_success_key":      true,
	"checkin_success_selector":          true,
	"checkin_already_selector":          true,
	"checkin_path":                      true,
	"challenge_success_selector":        true,
	"browser_token_storage_key":         true,
	"browser_session_token_storage_key": true,
	"browser_user_storage_key":          true,
	"browser_user_json_storage_key":     true,
}

func populatePageCheckInSummary(ctx context.Context, store *storage.Store, accountID int64, item *Summary) {
	read := func(key string) string {
		if rec, err := store.GetCredential(ctx, accountID, key); err == nil {
			return strings.TrimSpace(string(rec.Value))
		}
		return ""
	}
	item.BrowserTokenStorageKey = read("browser_token_storage_key")
	item.BrowserSessionTokenKey = read("browser_session_token_storage_key")
	item.BrowserUserStorageKey = read("browser_user_storage_key")
	item.BrowserUserJSONStorageKey = read("browser_user_json_storage_key")
	item.CheckInPagePath = read("checkin_page_path")
	item.CheckInResponseURL = read("checkin_response_url")
	if item.CheckInResponseURL == "" && item.CheckInMode == "browser_action" {
		item.CheckInResponseURL = read("checkin_path")
	}
	item.CheckInResponseSuccessKey = read("checkin_response_success_key")
	item.ChallengeSuccessSelector = read("challenge_success_selector")
	item.CheckInSuccessSelector = read("checkin_success_selector")
	if item.CheckInSuccessSelector == "" && item.ChallengeSuccessSelector != "" {
		// Preserve the effective selector for older clients without making the editor save a copy.
		item.CheckInSuccessSelector = item.ChallengeSuccessSelector
		item.CheckInSelectorInherited = true
	}
	item.CheckInAlreadySelector = read("checkin_already_selector")
}

func validatePageCheckInFields(baseURL string, creds map[string]string) error {
	if path := strings.TrimSpace(creds["checkin_page_path"]); path != "" && !validRelativePath(path) {
		return errors.New("invalid checkin_page_path")
	}
	if respURL := strings.TrimSpace(creds["checkin_response_url"]); respURL != "" {
		if strings.HasPrefix(respURL, "/") {
			if !validRelativePath(respURL) {
				return errors.New("invalid checkin_response_url path")
			}
		} else {
			base, errB := url.Parse(strings.TrimSpace(baseURL))
			target, errT := url.Parse(respURL)
			if errB != nil || errT != nil || (target.Scheme != "http" && target.Scheme != "https") || target.Host == "" || target.User != nil || !strings.EqualFold(base.Scheme, target.Scheme) || !strings.EqualFold(base.Host, target.Host) {
				return errors.New("checkin_response_url must share the account site origin")
			}
		}
	}
	if key := strings.TrimSpace(creds["checkin_response_success_key"]); key != "" {
		if len(key) > 128 || strings.ContainsAny(key, " \t\r\n") {
			return errors.New("invalid checkin_response_success_key")
		}
	}
	for _, selKey := range []string{"checkin_success_selector", "checkin_already_selector"} {
		if sel := strings.TrimSpace(creds[selKey]); sel != "" {
			if len(sel) > 256 || strings.ContainsAny(sel, "\r\n") {
				return fmt.Errorf("invalid %s", selKey)
			}
		}
	}
	return nil
}

func validRelativePath(path string) bool {
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") || strings.ContainsAny(path, "\\\r\n") {
		return false
	}
	u, err := url.Parse(path)
	return err == nil && u.Host == "" && u.Scheme == "" && u.Fragment == "" && !strings.Contains(u.Path, "..") && !strings.Contains(u.Path, "\\") && !strings.HasPrefix(u.Path, "//")
}
func validateSecrets(mode string, values map[string]string) error {
	get := func(keys ...string) string {
		for _, key := range keys {
			if strings.TrimSpace(values[key]) != "" {
				return values[key]
			}
		}
		return ""
	}
	switch mode {
	case "token":
		if get("pat", "access_token", "token") == "" {
			return errors.New("access token is required")
		}
	case "password":
		if get("username") == "" || get("password") == "" {
			return errors.New("username and password are required")
		}
	case "cookie":
		if get("cookie", "refresh_cookie", "new_api_refresh") == "" {
			return errors.New("site cookie or refresh cookie is required")
		}
	case "oauth":
		providerName := strings.ToLower(strings.TrimSpace(get("oauth_provider")))
		if providerName != "github" && providerName != "linuxdo" {
			return errors.New("OAuth provider must be github or linuxdo")
		}
		hasCookie := get("oauth_cookie") != ""
		hasPassword := get("oauth_username") != "" && get("oauth_password") != ""
		if !hasCookie && !hasPassword {
			return errors.New("OAuth third-party cookie or username and password are required")
		}
	}
	return nil
}
func cleanCredentials(values map[string]string) map[string][]byte {
	out := map[string][]byte{}
	for name, value := range values {
		if strings.TrimSpace(value) != "" {
			if name == "oauth_provider" {
				out[name] = []byte(strings.ToLower(strings.TrimSpace(value)))
			} else {
				out[name] = []byte(value)
			}
		}
	}
	token := out["access_token"]
	if len(token) == 0 {
		token = out["pat"]
	}
	if len(token) == 0 {
		token = out["token"]
	}
	if len(token) > 0 {
		out["access_token"] = append([]byte(nil), token...)
	}
	if _, ok := out["new_api_refresh"]; ok {
		if _, exists := out["refresh_cookie"]; !exists {
			out["refresh_cookie"] = append([]byte(nil), out["new_api_refresh"]...)
		}
	}
	return out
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
		session.Credentials["oauth_state"] = []byte(state)
	}
	if rotated, ok := err.(interface{ RotatedCredentials() provider.Credentials }); ok {
		for name, data := range rotated.RotatedCredentials() {
			session.Credentials[name] = append([]byte(nil), data...)
		}
	}
	if err := snapshot.Flush(ctx); err != nil {
		return value, err
	}
	solution, solveErr := solver.Solve(ctx, request)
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

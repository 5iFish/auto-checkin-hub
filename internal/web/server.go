package web

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/account"
	"github.com/5iFish/auto-checkin-hub/internal/auth"
	"github.com/5iFish/auto-checkin-hub/internal/browser"
	"github.com/5iFish/auto-checkin-hub/internal/config"
	"github.com/5iFish/auto-checkin-hub/internal/notify"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

//go:embed static/*
var assets embed.FS

const (
	settingsKey               = "schedule"
	engineDiagSuccessCacheTTL = 30 * time.Minute
	engineDiagFailureCacheTTL = 2 * time.Minute
)

var Version = "dev"

type scheduleSettings struct {
	CheckInAt             string `json:"checkin_at"`
	JitterMinutes         int    `json:"jitter_minutes"`
	Timezone              string `json:"timezone"`
	MinSpacingMinutes     int    `json:"min_spacing_minutes,omitempty"`
	WAFRetryDelaysMinutes []int  `json:"waf_retry_delays_minutes,omitempty"`
	WAFMaxDailyRetries    int    `json:"waf_max_daily_retries,omitempty"`
}

type updateScheduleRequest struct {
	CheckInAt             string `json:"checkin_at"`
	JitterMinutes         int    `json:"jitter_minutes"`
	Timezone              string `json:"timezone"`
	MinSpacingMinutes     int    `json:"min_spacing_minutes,omitempty"`
	WAFRetryDelaysMinutes []int  `json:"waf_retry_delays_minutes,omitempty"`
	WAFMaxDailyRetries    int    `json:"waf_max_daily_retries,omitempty"`
	ApplyToAllAccounts    bool   `json:"apply_to_all_accounts,omitempty"`
}
type Server struct {
	config                      config.Config
	store                       *storage.Store
	auth                        *auth.Authenticator
	providers                   map[provider.SiteType]provider.SiteProvider
	accounts                    *account.Service
	notifications               *notify.Engine
	browserSessions             browserSessionManager
	prepareTakeover             func(context.Context, int64, string) error
	acquireBrowserSlot          func(context.Context) (func(), error)
	onEvidencePreferencesChange func(bool)
	takeoverMu                  sync.Mutex
	takeoverTickets             map[string]takeoverTicket
	version                     string
	probeEngine                 func(context.Context, string) browser.EngineDiagnostic
	now                         func() time.Time
	diagMu                      sync.Mutex
	diagProbeMu                 sync.Mutex
	diagCached                  browser.EngineDiagnostic
	diagCachedBin               string
	diagCachedAt                time.Time
}

type ServerOption func(*Server)

func WithEvidencePreferencesCallback(fn func(bool)) ServerOption {
	return func(s *Server) {
		s.onEvidencePreferencesChange = fn
	}
}

func WithTakeoverPreparer(fn func(context.Context, int64, string) error) ServerOption {
	return func(s *Server) {
		s.prepareTakeover = fn
	}
}

func WithBrowserSlotAcquirer(fn func(context.Context) (func(), error)) ServerOption {
	return func(s *Server) {
		s.acquireBrowserSlot = fn
	}
}

type dormantTakeoverLister interface {
	DormantTakeovers() []browser.PersistentStatus
}

type browserSessionManager interface {
	PersistentStatuses() []browser.PersistentStatus
	ResetPersistent(int64) error
	PersistentConfigured(int64) bool
	AcquirePersistentTakeover(int64) (browser.Takeover, error)
}

type takeoverTicket struct {
	accountID int64
	expiresAt time.Time
}

func New(cfg config.Config, store *storage.Store, authenticator *auth.Authenticator, providers []provider.SiteProvider) http.Handler {
	return NewWithAccounts(cfg, store, authenticator, providers, nil)
}
func NewWithAccounts(cfg config.Config, store *storage.Store, authenticator *auth.Authenticator, providers []provider.SiteProvider, accounts *account.Service, notifications ...*notify.Engine) http.Handler {
	return newWithBrowserSessions(cfg, store, authenticator, providers, accounts, nil, firstNotifier(notifications...))
}

func NewWithBrowserSessions(cfg config.Config, store *storage.Store, authenticator *auth.Authenticator, providers []provider.SiteProvider, accounts *account.Service, browserManager browserSessionManager, notifications ...*notify.Engine) http.Handler {
	return NewWithOptions(cfg, store, authenticator, providers, accounts, browserManager, firstNotifier(notifications...))
}

func firstNotifier(notifications ...*notify.Engine) *notify.Engine {
	if len(notifications) > 0 {
		return notifications[0]
	}
	return nil
}

func NewWithOptions(cfg config.Config, store *storage.Store, authenticator *auth.Authenticator, providers []provider.SiteProvider, accounts *account.Service, browserManager browserSessionManager, notifier *notify.Engine, opts ...ServerOption) http.Handler {
	return newWithBrowserSessions(cfg, store, authenticator, providers, accounts, browserManager, notifier, opts...)
}

func newWithBrowserSessions(cfg config.Config, store *storage.Store, authenticator *auth.Authenticator, providers []provider.SiteProvider, accounts *account.Service, browserManager browserSessionManager, notifier *notify.Engine, opts ...ServerOption) http.Handler {
	registered := make(map[provider.SiteType]provider.SiteProvider, len(providers))
	for _, p := range providers {
		if p != nil {
			registered[p.Type()] = p
		}
	}
	s := &Server{
		config:          cfg,
		store:           store,
		auth:            authenticator,
		providers:       registered,
		accounts:        accounts,
		notifications:   notifier,
		browserSessions: browserManager,
		takeoverTickets: map[string]takeoverTicket{},
		version:         Version,
		probeEngine:     browser.ProbeEngine,
		now:             time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/health", s.health)
	mux.HandleFunc("POST /api/v1/auth/login", s.login)
	mux.Handle("GET /api/v1/settings", s.requireAuth(http.HandlerFunc(s.getSettings)))
	mux.Handle("PUT /api/v1/settings", s.requireAuth(http.HandlerFunc(s.putSettings)))
	mux.Handle("GET /api/v1/preferences", s.requireAuth(http.HandlerFunc(s.getPreferences)))
	mux.Handle("PUT /api/v1/preferences", s.requireAuth(http.HandlerFunc(s.putPreferences)))
	mux.Handle("GET /api/v1/evidence-preferences", s.requireAuth(http.HandlerFunc(s.getEvidencePreferences)))
	mux.Handle("PUT /api/v1/evidence-preferences", s.requireAuth(http.HandlerFunc(s.putEvidencePreferences)))
	mux.Handle("GET /api/v1/system/info", s.requireAuth(http.HandlerFunc(s.systemInfo)))
	mux.Handle("GET /api/v1/system/capabilities", s.requireAuth(http.HandlerFunc(s.systemCapabilities)))
	mux.Handle("GET /api/v1/browser/sessions", s.requireAuth(http.HandlerFunc(s.browserSessionStatus)))
	mux.Handle("DELETE /api/v1/browser/sessions/{id}", s.requireAuth(http.HandlerFunc(s.resetBrowserSession)))
	mux.Handle("POST /api/v1/browser/sessions/{id}/ticket", s.requireAuth(http.HandlerFunc(s.createBrowserTakeoverTicket)))
	mux.HandleFunc("GET /api/v1/browser/sessions/{id}/stream", s.browserTakeoverStream)
	mux.Handle("GET /api/v1/accounts", s.requireAuth(http.HandlerFunc(s.listAccounts)))
	mux.Handle("POST /api/v1/accounts", s.requireAuth(http.HandlerFunc(s.createAccount)))
	mux.Handle("PUT /api/v1/accounts/{id}", s.requireAuth(http.HandlerFunc(s.updateAccount)))
	mux.Handle("DELETE /api/v1/accounts/{id}", s.requireAuth(http.HandlerFunc(s.deleteAccount)))
	mux.Handle("POST /api/v1/accounts/{id}/checkin", s.requireAuth(http.HandlerFunc(s.checkInAccount)))
	mux.Handle("POST /api/v1/accounts/{id}/refresh", s.requireAuth(http.HandlerFunc(s.refreshAccount)))
	mux.Handle("GET /api/v1/accounts/{id}/logs", s.requireAuth(http.HandlerFunc(s.accountLogs)))
	mux.Handle("POST /api/v1/checkin/run-all", s.requireAuth(http.HandlerFunc(s.runAll)))
	mux.Handle("POST /api/v1/providers/probe", s.requireAuth(http.HandlerFunc(s.probeProvider)))
	mux.Handle("GET /api/v1/usage/summary", s.requireAuth(http.HandlerFunc(s.getUsageSummary)))
	mux.Handle("POST /api/v1/usage/summary/refresh", s.requireAuth(http.HandlerFunc(s.refreshUsageSummary)))
	mux.Handle("GET /api/v1/jobs", s.requireAuth(http.HandlerFunc(s.listJobs)))
	mux.Handle("GET /api/v1/jobs/{id}", s.requireAuth(http.HandlerFunc(s.getJob)))
	mux.Handle("GET /api/v1/llm-providers", s.requireAuth(http.HandlerFunc(s.listLLMProviders)))
	mux.Handle("POST /api/v1/llm-models", s.requireAuth(http.HandlerFunc(s.llmModels)))
	mux.Handle("POST /api/v1/llm-providers", s.requireAuth(http.HandlerFunc(s.createLLMProvider)))
	mux.Handle("PUT /api/v1/llm-providers/{id}", s.requireAuth(http.HandlerFunc(s.updateLLMProvider)))
	mux.Handle("DELETE /api/v1/llm-providers/{id}", s.requireAuth(http.HandlerFunc(s.deleteLLMProvider)))
	mux.Handle("POST /api/v1/llm-providers/{id}/test", s.requireAuth(http.HandlerFunc(s.testLLMProvider)))
	mux.Handle("GET /api/v1/proxies", s.requireAuth(http.HandlerFunc(s.listProxies)))
	mux.Handle("POST /api/v1/proxies", s.requireAuth(http.HandlerFunc(s.createProxy)))
	mux.Handle("PUT /api/v1/proxies/{id}", s.requireAuth(http.HandlerFunc(s.updateProxy)))
	mux.Handle("DELETE /api/v1/proxies/{id}", s.requireAuth(http.HandlerFunc(s.deleteProxy)))
	mux.Handle("GET /api/v1/notify-channels", s.requireAuth(http.HandlerFunc(s.listNotifyChannels)))
	mux.Handle("POST /api/v1/notify-channels", s.requireAuth(http.HandlerFunc(s.createNotifyChannel)))
	mux.Handle("PUT /api/v1/notify-channels/{id}", s.requireAuth(http.HandlerFunc(s.updateNotifyChannel)))
	mux.Handle("DELETE /api/v1/notify-channels/{id}", s.requireAuth(http.HandlerFunc(s.deleteNotifyChannel)))
	mux.Handle("POST /api/v1/notify-channels/{id}/test", s.requireAuth(http.HandlerFunc(s.testNotifyChannel)))
	mux.Handle("GET /api/v1/challenge-traces", s.requireAuth(http.HandlerFunc(s.listChallengeTraces)))
	mux.Handle("GET /api/v1/challenge-traces/{id}/screenshot", s.requireAuth(http.HandlerFunc(s.challengeTraceScreenshot)))
	mux.HandleFunc("/api/v1/", s.apiFallback)
	mux.Handle("/", http.FileServer(http.FS(staticAssets())))
	return securityHeaders(mux)
}
func (s *Server) apiFallback(w http.ResponseWriter, r *http.Request) {
	allowed := ""
	switch r.URL.Path {
	case "/api/v1/health", "/api/v1/settings", "/api/v1/system/info", "/api/v1/system/capabilities", "/api/v1/accounts", "/api/v1/jobs", "/api/v1/usage/summary":
		allowed = http.MethodGet
	case "/api/v1/auth/login", "/api/v1/checkin/run-all", "/api/v1/providers/probe", "/api/v1/usage/summary/refresh":
		allowed = http.MethodPost
	default:
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	if r.URL.Path == "/api/v1/settings" {
		allowed = "GET, PUT"
	}
	if r.URL.Path == "/api/v1/accounts" {
		allowed = "GET, POST"
	}
	w.Header().Set("Allow", allowed)
	writeError(w, http.StatusMethodNotAllowed, "method not allowed")
}
func staticAssets() fs.FS {
	static, err := fs.Sub(assets, "static")
	if err != nil {
		panic(err)
	}
	return static
}
func (s *Server) requireAuth(next http.Handler) http.Handler {
	if s.auth == nil {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			writeError(w, http.StatusServiceUnavailable, "authentication is not configured")
		})
	}
	return s.auth.Middleware(next)
}
func (s *Server) currentTime() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

func (s *Server) engineDiagCacheValidLocked(bin string, now time.Time) bool {
	if s.diagCachedAt.IsZero() || s.diagCachedBin != bin {
		return false
	}
	ttl := engineDiagFailureCacheTTL
	if s.diagCached.Available {
		ttl = engineDiagSuccessCacheTTL
	}
	return now.Sub(s.diagCachedAt) < ttl
}

// cachedBrowserEngineDiagnostic returns the last lazily-probed browser engine
// diagnostic without ever spawning a Chromium subprocess on the healthcheck path.
func (s *Server) cachedBrowserEngineDiagnostic() browser.EngineDiagnostic {
	bin := strings.TrimSpace(s.config.Browser.Binary)
	s.diagMu.Lock()
	defer s.diagMu.Unlock()
	if !s.diagCachedAt.IsZero() && s.diagCachedBin == bin {
		return s.diagCached
	}
	return browser.EngineDiagnostic{Engine: browser.EngineName}
}

func (s *Server) browserEngineDiagnostic(ctx context.Context) browser.EngineDiagnostic {
	bin := strings.TrimSpace(s.config.Browser.Binary)
	s.diagMu.Lock()
	if s.engineDiagCacheValidLocked(bin, s.currentTime()) {
		cached := s.diagCached
		s.diagMu.Unlock()
		return cached
	}
	s.diagMu.Unlock()

	// Coalesce concurrent cache-miss probes so system-info bursts only
	// probe local Chromium availability once.
	s.diagProbeMu.Lock()
	defer s.diagProbeMu.Unlock()

	s.diagMu.Lock()
	if s.engineDiagCacheValidLocked(bin, s.currentTime()) {
		cached := s.diagCached
		s.diagMu.Unlock()
		return cached
	}
	s.diagMu.Unlock()

	probeFn := s.probeEngine
	if probeFn == nil {
		probeFn = browser.ProbeEngine
	}
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	diag := probeFn(probeCtx, bin)
	if ctx.Err() == nil {
		s.diagMu.Lock()
		s.diagCached = diag
		s.diagCachedBin = bin
		s.diagCachedAt = s.currentTime()
		s.diagMu.Unlock()
	}
	return diag
}

func (s *Server) health(w http.ResponseWriter, _ *http.Request) {
	diag := s.cachedBrowserEngineDiagnostic()
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "ok",
		"browser_engine": map[string]any{
			"available": diag.Available,
			"engine":    diag.Engine,
			"version":   diag.Version,
		},
	})
}

type loginRequest struct {
	AdminToken string `json:"admin_token,omitempty"`
	Password   string `json:"password,omitempty"`
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if s.auth == nil {
		writeError(w, http.StatusServiceUnavailable, "authentication is not configured")
		return
	}
	var in loginRequest
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid login request")
		return
	}
	token, err := s.auth.Login(in.AdminToken, in.Password)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"token": token, "token_type": "Bearer"})
}
func scheduleDelayArray(values []int) [3]int {
	var out [3]int
	for i := 0; i < len(values) && i < len(out); i++ {
		out[i] = values[i]
	}
	return out
}

func (s *Server) getSettings(w http.ResponseWriter, r *http.Request) {
	settings := scheduleSettings{CheckInAt: s.config.Schedule.CheckInAt, JitterMinutes: s.config.Schedule.JitterMinutes, Timezone: s.config.Schedule.Timezone, MinSpacingMinutes: s.config.Schedule.MinSpacingMinutes, WAFRetryDelaysMinutes: append([]int(nil), s.config.Schedule.WAFRetryDelaysMinutes[:]...), WAFMaxDailyRetries: s.config.Schedule.WAFMaxDailyRetries}
	if s.store != nil {
		if _, err := s.store.GetSetting(r.Context(), settingsKey, &settings); err != nil {
			writeError(w, http.StatusInternalServerError, "failed to read settings")
			return
		}
	}
	writeJSON(w, http.StatusOK, settings)
}

func (s *Server) browserSessionStatus(w http.ResponseWriter, r *http.Request) {
	if s.browserSessions == nil {
		writeJSON(w, http.StatusOK, []browser.PersistentStatus{})
		return
	}
	writeJSON(w, http.StatusOK, s.mergedBrowserSessions(r.Context()))
}

func (s *Server) mergedBrowserSessions(ctx context.Context) []browser.PersistentStatus {
	live := s.browserSessions.PersistentStatuses()
	out := make([]browser.PersistentStatus, 0, len(live))
	seen := make(map[int64]bool, len(live))
	for _, st := range live {
		if st.State == "" && st.Resident && st.Alive {
			st.State = "live"
		}
		seen[st.AccountID] = true
		out = append(out, st)
	}
	if lister, ok := s.browserSessions.(dormantTakeoverLister); ok {
		for _, st := range lister.DormantTakeovers() {
			if seen[st.AccountID] {
				continue
			}
			seen[st.AccountID] = true
			out = append(out, st)
		}
	}
	if s.store != nil {
		if accounts, err := s.store.ListAccounts(ctx); err == nil {
			for _, acc := range accounts {
				if acc.Status != "challenge_required" || seen[acc.ID] {
					continue
				}
				seen[acc.ID] = true
				out = append(out, browser.PersistentStatus{
					AccountID:  acc.ID,
					Configured: true,
					Resident:   false,
					Active:     false,
					Alive:      false,
					Observed:   true,
					Challenge:  true,
					Resumable:  true,
					State:      "dormant",
					Reason:     "challenge_required",
				})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].AccountID < out[j].AccountID })
	return out
}

func (s *Server) resetBrowserSession(w http.ResponseWriter, r *http.Request) {
	if s.browserSessions == nil {
		writeError(w, http.StatusServiceUnavailable, "persistent browser sessions are unavailable")
		return
	}
	id, err := account.ParseID(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid account id")
		return
	}
	if err := s.browserSessions.ResetPersistent(id); err != nil {
		writeError(w, http.StatusConflict, "persistent browser reset failed")
		return
	}
	if s.store != nil {
		if err := s.store.ClearAccountBrowserRuntimeState(r.Context(), id); err != nil {
			writeError(w, http.StatusInternalServerError, "failed to clear browser runtime state")
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) {
	var req updateScheduleRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid settings request")
		return
	}
	settings := scheduleSettings{CheckInAt: req.CheckInAt, JitterMinutes: req.JitterMinutes, Timezone: req.Timezone, MinSpacingMinutes: req.MinSpacingMinutes, WAFRetryDelaysMinutes: req.WAFRetryDelaysMinutes, WAFMaxDailyRetries: req.WAFMaxDailyRetries}
	if err := settings.validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "storage is not configured")
		return
	}
	if s.accounts == nil {
		if err := s.store.SetSetting(r.Context(), settingsKey, settings); err != nil {
			writeError(w, http.StatusInternalServerError, "failed to save settings")
			return
		}
	} else if err := s.accounts.ApplySchedule(r.Context(), config.ScheduleConfig{CheckInAt: settings.CheckInAt, JitterMinutes: settings.JitterMinutes, Timezone: settings.Timezone, MinSpacingMinutes: settings.MinSpacingMinutes, WAFRetryDelaysMinutes: scheduleDelayArray(settings.WAFRetryDelaysMinutes), WAFMaxDailyRetries: settings.WAFMaxDailyRetries}, req.ApplyToAllAccounts); err != nil {
		writeError(w, http.StatusInternalServerError, "schedule saved but accounts could not be rescheduled")
		return
	}
	writeJSON(w, http.StatusOK, settings)
}

const (
	preferencesKey         = storage.DashboardPreferencesSettingKey
	evidencePreferencesKey = storage.EvidencePreferencesSettingKey
)

type dashboardPreferences = storage.DashboardPreferences
type evidencePreferences = storage.EvidencePreferences

func (s *Server) screenshotsEnabled(ctx context.Context) bool {
	p := evidencePreferences{RetainRedactedScreenshots: s.config.Evidence.SaveScreenshots}
	if s.store != nil {
		if exists, err := s.store.GetSetting(ctx, evidencePreferencesKey, &p); err == nil && exists {
			return p.RetainRedactedScreenshots
		}
	}
	return p.RetainRedactedScreenshots
}
func validateDashboardPreferences(p dashboardPreferences) bool {
	switch p.AutoRefreshSeconds {
	case 0, 900, 1800, 3600, 7200:
		return true
	default:
		return false
	}
}
func (s *Server) getPreferences(w http.ResponseWriter, r *http.Request) {
	var p dashboardPreferences
	if s.store != nil {
		if _, err := s.store.GetSetting(r.Context(), preferencesKey, &p); err != nil {
			writeError(w, http.StatusInternalServerError, "failed to read preferences")
			return
		}
	}
	writeJSON(w, http.StatusOK, p)
}
func (s *Server) putPreferences(w http.ResponseWriter, r *http.Request) {
	var p dashboardPreferences
	if err := decodeJSON(w, r, &p); err != nil || !validateDashboardPreferences(p) {
		writeError(w, http.StatusBadRequest, "invalid preferences")
		return
	}
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "storage is not configured")
		return
	}
	if err := s.store.SetSetting(r.Context(), preferencesKey, p); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to save preferences")
		return
	}
	if s.accounts != nil {
		s.accounts.NotifySyncIntervalChanged()
	}
	writeJSON(w, http.StatusOK, p)
}
func (s *Server) getEvidencePreferences(w http.ResponseWriter, r *http.Request) {
	p := evidencePreferences{RetainRedactedScreenshots: s.config.Evidence.SaveScreenshots}
	if s.store != nil {
		if _, err := s.store.GetSetting(r.Context(), evidencePreferencesKey, &p); err != nil {
			writeError(w, http.StatusInternalServerError, "failed to read evidence preferences")
			return
		}
	}
	writeJSON(w, http.StatusOK, p)
}
func (s *Server) putEvidencePreferences(w http.ResponseWriter, r *http.Request) {
	var p evidencePreferences
	if err := decodeJSON(w, r, &p); err != nil {
		writeError(w, http.StatusBadRequest, "invalid evidence preferences")
		return
	}
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "storage is not configured")
		return
	}
	if err := s.store.SetSetting(r.Context(), evidencePreferencesKey, p); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to save evidence preferences")
		return
	}
	if s.onEvidencePreferencesChange != nil {
		s.onEvidencePreferencesChange(p.RetainRedactedScreenshots)
	}
	writeJSON(w, http.StatusOK, p)
}
func (s *Server) systemInfo(w http.ResponseWriter, r *http.Request) {
	types := make([]string, 0, len(s.providers))
	caps := make(map[string]provider.SiteCapabilities, len(s.providers))
	for site, p := range s.providers {
		types = append(types, string(site))
		caps[string(site)] = p.Capabilities()
	}
	sort.Strings(types)
	diag := s.browserEngineDiagnostic(r.Context())
	status := "未找到本地浏览器；请安装 Chromium 或配置 ACH_BROWSER_BIN"
	if diag.Available {
		if strings.TrimSpace(s.config.Browser.Binary) != "" {
			status = "本地专用 Chromium 已配置（单生命周期隔离）"
		} else {
			status = "已检测到本地 Chromium（单生命周期隔离）"
		}
	} else if strings.TrimSpace(s.config.Browser.Binary) != "" {
		status = "配置的浏览器不可执行"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version":              s.version,
		"providers":            types,
		"capabilities":         caps,
		"account_capabilities": account.Capabilities(),
		"browser_engine":       diag,
		"evidence": map[string]int{
			"challenge_trace_retention_days": s.config.Evidence.ChallengeTraceRetentionDays,
			"challenge_trace_max_rows":       s.config.Evidence.ChallengeTraceMaxRows,
		},
		"browser": map[string]any{
			"status":              status,
			"engine":              diag.Engine,
			"available":           diag.Available,
			"version":             diag.Version,
			"screenshots_enabled": s.screenshotsEnabled(r.Context()),
		},
	})
}

func (s *Server) systemCapabilities(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, account.Capabilities())
}
func (s *Server) listAccounts(w http.ResponseWriter, r *http.Request) {
	if s.accounts == nil {
		writeError(w, http.StatusServiceUnavailable, "account service is unavailable")
		return
	}
	items, err := s.accounts.List(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list accounts")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"accounts": items})
}
func (s *Server) createAccount(w http.ResponseWriter, r *http.Request) {
	if s.accounts == nil {
		writeError(w, http.StatusServiceUnavailable, "account service is unavailable")
		return
	}
	var in account.Input
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid account request")
		return
	}
	created, err := s.accounts.Create(r.Context(), in)
	if err != nil {
		writeAccountError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, created)
}
func (s *Server) updateAccount(w http.ResponseWriter, r *http.Request) {
	if s.accounts == nil {
		writeError(w, http.StatusServiceUnavailable, "account service is unavailable")
		return
	}
	id, err := account.ParseID(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid account id")
		return
	}
	var in account.Input
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid account request")
		return
	}
	updated, err := s.accounts.Update(r.Context(), id, in)
	if err != nil {
		writeAccountError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}
func (s *Server) deleteAccount(w http.ResponseWriter, r *http.Request) {
	if s.accounts == nil {
		writeError(w, http.StatusServiceUnavailable, "account service is unavailable")
		return
	}
	id, err := account.ParseID(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid account id")
		return
	}
	if err := s.accounts.Delete(r.Context(), id); err != nil {
		writeAccountError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
func (s *Server) checkInAccount(w http.ResponseWriter, r *http.Request) {
	if s.accounts == nil {
		writeError(w, http.StatusServiceUnavailable, "account service is unavailable")
		return
	}
	id, err := account.ParseID(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid account id")
		return
	}
	job, err := s.accounts.Enqueue(r.Context(), id)
	if err != nil {
		writeAccountError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, job)
}
func (s *Server) refreshAccount(w http.ResponseWriter, r *http.Request) {
	if s.accounts == nil {
		writeError(w, http.StatusServiceUnavailable, "account service is unavailable")
		return
	}
	id, err := account.ParseID(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid account id")
		return
	}
	cache, err := s.accounts.Refresh(r.Context(), id)
	if err != nil {
		writeAccountError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, cache)
}
func (s *Server) accountLogs(w http.ResponseWriter, r *http.Request) {
	if s.accounts == nil {
		writeError(w, http.StatusServiceUnavailable, "account service is unavailable")
		return
	}
	id, err := account.ParseID(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid account id")
		return
	}
	logs, err := s.accounts.Logs(r.Context(), id)
	if err != nil {
		writeAccountError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"logs": logs})
}
func (s *Server) runAll(w http.ResponseWriter, r *http.Request) {
	if s.accounts == nil {
		writeError(w, http.StatusServiceUnavailable, "check-in engine is unavailable")
		return
	}
	jobs, err := s.accounts.RunAll(r.Context())
	if err != nil {
		writeAccountError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"jobs": jobs})
}
func (s *Server) probeProvider(w http.ResponseWriter, r *http.Request) {
	if s.accounts == nil {
		writeError(w, http.StatusServiceUnavailable, "provider service is unavailable")
		return
	}
	var in struct {
		SiteType provider.SiteType `json:"site_type"`
		BaseURL  string            `json:"base_url"`
		ProxyID  int64             `json:"proxy_id"`
	}
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid probe request")
		return
	}
	ctx := r.Context()
	if in.ProxyID < 0 {
		writeError(w, http.StatusBadRequest, "invalid proxy_id")
		return
	}
	if in.ProxyID > 0 {
		proxy, err := s.store.GetProxy(ctx, in.ProxyID)
		if err != nil {
			writeError(w, http.StatusBadRequest, "proxy not found")
			return
		}
		if !proxy.Enabled {
			writeError(w, http.StatusBadRequest, "proxy is disabled")
			return
		}
		transport, err := provider.NewProxyTransport(provider.ProxyConfig{URL: proxy.URL, Username: proxy.Username, Password: proxy.Password})
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid proxy")
			return
		}
		defer transport.CloseIdleConnections()
		ctx = provider.ContextWithProxyTransport(ctx, transport)
	}
	res, err := s.accounts.ProbeSite(ctx, in.SiteType, in.BaseURL)
	if err != nil {
		writeAccountError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}
func (s *Server) listJobs(w http.ResponseWriter, _ *http.Request) {
	if s.accounts == nil {
		writeJSON(w, http.StatusOK, map[string]any{"jobs": []any{}})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"jobs": s.accounts.Jobs()})
}
func (s *Server) getUsageSummary(w http.ResponseWriter, r *http.Request) {
	s.handleUsageSummary(w, r, false)
}
func (s *Server) refreshUsageSummary(w http.ResponseWriter, r *http.Request) {
	s.handleUsageSummary(w, r, true)
}
func (s *Server) handleUsageSummary(w http.ResponseWriter, r *http.Request, forceRefresh bool) {
	if s.accounts == nil {
		writeError(w, http.StatusServiceUnavailable, "account service is unavailable")
		return
	}
	window := strings.TrimSpace(r.URL.Query().Get("window"))
	if window == "" {
		window = "7d"
	}
	ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()
	summary, err := s.accounts.UsageSummary(ctx, window, forceRefresh)
	if err != nil {
		if errors.Is(err, account.ErrInvalidWindow) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeAccountError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, summary)
}
func (s *Server) getJob(w http.ResponseWriter, r *http.Request) {
	if s.accounts == nil {
		writeError(w, http.StatusNotFound, "job not found")
		return
	}
	job, ok := s.accounts.Job(r.PathValue("id"))
	if !ok {
		writeError(w, http.StatusNotFound, "job not found")
		return
	}
	writeJSON(w, http.StatusOK, job)
}
func writeAccountError(w http.ResponseWriter, err error) {
	status := http.StatusBadRequest
	if errors.Is(err, storage.ErrAccountNotFound) {
		status = http.StatusNotFound
	} else if strings.Contains(err.Error(), "disabled") || strings.Contains(err.Error(), "conflict") {
		status = http.StatusConflict
	} else if strings.Contains(err.Error(), "unavailable") {
		status = http.StatusServiceUnavailable
	}
	message := err.Error()
	if runes := []rune(message); len(runes) > 256 {
		message = string(runes[:256])
	}
	writeError(w, status, message)
}
func (settings scheduleSettings) validate() error {
	if _, err := time.Parse("15:04", settings.CheckInAt); err != nil {
		return errors.New("checkin_at must use HH:MM")
	}
	if settings.JitterMinutes < 0 || settings.JitterMinutes > 1440 {
		return errors.New("jitter_minutes must be between 0 and 1440")
	}
	if _, err := time.LoadLocation(settings.Timezone); err != nil {
		return errors.New("timezone is invalid")
	}
	if settings.MinSpacingMinutes < 0 || settings.WAFMaxDailyRetries < 0 {
		return errors.New("spacing and WAF retry limits must be non-negative")
	}
	for _, minutes := range settings.WAFRetryDelaysMinutes {
		if minutes <= 0 {
			return errors.New("WAF retry delays must be positive")
		}
	}
	return nil
}
func decodeJSON(w http.ResponseWriter, r *http.Request, target any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("request must contain one JSON value")
	}
	return nil
}
func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data: blob:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

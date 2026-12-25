// Package solver 实现本地浏览器、视觉模型、代理重试与审计组成的有界交互闭环。
package solver

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	"image/png"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/browser"
	"github.com/5iFish/auto-checkin-hub/internal/browser/agentbrowser"
	"github.com/5iFish/auto-checkin-hub/internal/config"
	"github.com/5iFish/auto-checkin-hub/internal/llm"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
	"github.com/5iFish/auto-checkin-hub/internal/totp"
)

type Vision interface {
	Decide(context.Context, llm.DecisionRequest) (llm.Decision, string, error)
}

// Login 只能由可信的本地 Resolver 从 Vault 取得，不能从页面或模型读取。
type Login struct {
	Input       browser.LoginInput
	TOTPSecret  string
	TOTPOptions totp.Options
}

type Access struct {
	AccountID          int64
	ProfileKey         string
	AllowedOrigins     []string
	Cookies            []browser.Cookie
	Logins             []Login
	Goal               browser.Goal
	CredentialVersions map[string]uint64
	CredentialValues   map[string][]byte
	AuthMode           string
	OAuthProvider      string
	SiteOrigin         string
	OAuthOrigin        string
	OAuthOrigins       []string
	LocalStorage       []browser.StorageValue
	SessionStorage     []browser.StorageValue
}

// Result 保留带域的全部 Cookie，避免把第三方 OAuth Cookie 注入目标站点。
// 标准 OAuth Code 由上层使用原有 state/PKCE 上下文兑换，不能作为 Turnstile Token。
type Result struct {
	Solution  provider.ChallengeSolution
	Cookies   []browser.Cookie
	SiteToken string
}

type Options struct {
	Browser browser.Factory
	Vision  Vision
	Store   *storage.Store
	Resolve func(context.Context, provider.ChallengeRequest) (Access, error)
	// Persist 可将带域 Cookie 及 OAuth 结果原子写回本地 Vault；失败会终止成功返回。
	Persist                func(context.Context, Access, Result) error
	MaxSteps               int
	PassiveChecks          int
	TurnstilePassiveChecks int
	PollInterval           time.Duration
	Timeout                time.Duration
	MaxProxyAttempts            int
	SaveScreenshots             bool
	ChallengeTraceRetentionDays int
	ChallengeTraceMaxRows       int
	Now                         func() time.Time
	Sleep                       func(context.Context, time.Duration) error
}

const (
	defaultTurnstileWaitSteps    = 12
	defaultChallengeWaitTimeout  = 75 * time.Second
	challengeWaitIncrement       = 2 * time.Second
	browserActionSettleChecks    = 3
	postLoginWaitChecks          = 5
	maxConsecutiveVLMFailures    = 3
	maxConsecutiveUnverifiedDone = 3
	maxConsecutiveStaticRetries  = 2
	maxServerErrorReloads        = 2
	proxyProbeTimeout            = 10 * time.Second
)

// ClassifiedError represents a sanitized, categorized solver failure safe for logs and alerts.
type ClassifiedError struct {
	Category  string
	Message   string
	permanent bool
	audited   bool
}

// NonRetryable applies to both proxy rotation and the outer check-in job.
func (e *ClassifiedError) NonRetryable() bool  { return e != nil && e.permanent }
func (e *ClassifiedError) AuditRecorded() bool { return e != nil && e.audited }

func (e *ClassifiedError) Error() string {
	if e == nil {
		return ""
	}
	if e.Category == "" {
		return e.Message
	}
	if e.Message == "" {
		return e.Category
	}
	return e.Category + ": " + e.Message
}

func (e *ClassifiedError) ErrorCategory() string {
	if e == nil {
		return ""
	}
	return e.Category
}

func (e *ClassifiedError) Unwrap() error {
	if e != nil && e.Category == "manual_verification_required" {
		return provider.ErrManualVerificationRequired
	}
	return nil
}

func hasVerifiedCheckInEvidence(state browser.State) bool {
	if state.Outcome != provider.CheckInOutcomeSucceeded && state.Outcome != provider.CheckInOutcomeAlreadyCheckedIn {
		return false
	}
	return state.EvidenceLevel == provider.EvidenceNetwork || state.EvidenceLevel == provider.EvidenceDOMState
}

func isSecurityChallengeGoal(kind string) bool {
	return kind == string(provider.ChallengeWAF) || kind == string(provider.ChallengeTurnstile)
}

// autoVerifyChallenges 仅在账号凭据显式写入 challenge_auto_verify=true 时启用：
// WAF/Turnstile 目标允许进入视觉模型交互路径；未授权账号保持原有的 fail-closed 行为。
func autoVerifyChallenges(a Access) bool {
	return strings.EqualFold(strings.TrimSpace(string(a.CredentialValues["challenge_auto_verify"])), "true")
}

func isManualVerificationState(state browser.State) bool {
	return state.Challenge || state.LoginRequired || state.TOTPRequired || pageObserved(state)
}

func pageObserved(state browser.State) bool {
	return state.PageObserved && state.DocumentStatus >= http.StatusOK && state.DocumentStatus < http.StatusMultipleChoices &&
		!state.Challenge && !state.LoginRequired && !state.TOTPRequired
}

// challengeCleared reports whether a security challenge (WAF/Turnstile) is no longer blocking
// the main document. In addition to a clean 2xx page, protected API/auth endpoints such as
// /api/user/self may return HTTP 401 (or 403 without a challenge page) once the WAF clears;
// returning the harvested cookies lets the provider handle re-authentication cleanly.
func challengeCleared(state browser.State) bool {
	if pageObserved(state) {
		return true
	}
	return (state.PageObserved || state.Ready) &&
		(state.DocumentStatus == http.StatusUnauthorized || state.DocumentStatus == http.StatusForbidden) &&
		!state.Challenge && !state.LoginRequired && !state.TOTPRequired
}

// A plain authorization response can be handed back without any visual interaction.
// A successful page still requires the account's existing auto-verification opt-in.
func canCollectChallenge(kind string, autoVerify bool, state browser.State) bool {
	return isSecurityChallengeGoal(kind) && challengeCleared(state) &&
		(autoVerify || state.DocumentStatus == http.StatusUnauthorized || state.DocumentStatus == http.StatusForbidden)
}

func (s *Solver) manualVerificationRequired(ctx context.Context, request provider.ChallengeRequest, a Access, round, step int, phase string) error {
	failure := &ClassifiedError{
		Category:  "manual_verification_required",
		Message:   "网站交互验证待人工处理，签到结果尚未确认",
		permanent: true,
	}
	extra := map[string]any{
		"phase":                 phase,
		"challenge_type":        string(request.Type),
		"error_category":        failure.Category,
		"business_confirmation": "pending_manual_verification",
		"outcome":               string(provider.CheckInOutcomeUnknown),
		"evidence_level":        string(provider.EvidenceNone),
	}
	log.Printf("solver manual_verification_required account=%d goal=%s round=%d step=%d phase=%s challenge_type=%s business_confirmation=pending", a.AccountID, visualCategory(a.Goal.Kind), round, step, phase, request.Type)
	if s.options.Store == nil {
		return failure
	}
	if err := s.trace(ctx, request, a, round, step, "challenge", "manual_verification_required", "", s.options.Now(), nil, nil, extra); err != nil {
		return errors.Join(failure, err)
	}
	failure.audited = true
	return failure
}

// ErrorSummary returns a concise, sanitized description of a solver failure.
func ErrorSummary(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "solver_timeout: 浏览器交互超时"
	}
	if errors.Is(err, context.Canceled) {
		return "solver_canceled: 浏览器交互已取消"
	}
	var classified *ClassifiedError
	if errors.As(err, &classified) {
		return classified.Error()
	}
	var audit *auditError
	if errors.As(err, &audit) {
		return "audit_error: 无法写入交互审计记录"
	}
	var conn *connectionError
	if errors.As(err, &conn) {
		switch conn.category {
		case "proxy_unreachable":
			return "proxy_unreachable: " + conn.message
		case "browser_open_failed":
			return "browser_open_failed: " + conn.message
		case "browser_navigate_failed":
			return "browser_navigate_failed: " + conn.message
		default:
			return "browser_connection_error: " + conn.message
		}
	}
	msg := strings.TrimSpace(err.Error())
	msg = strings.ReplaceAll(msg, "\r", " ")
	msg = strings.ReplaceAll(msg, "\n", " ")
	if idx := strings.IndexByte(msg, '?'); idx >= 0 {
		msg = msg[:idx]
	}
	if len(msg) > 160 {
		msg = msg[:160]
	}
	if msg == "" {
		return "unknown_solver_error"
	}
	return msg
}

func defaultSolverTimeout() time.Duration {
	if d := config.SolverEnvironment().Timeout; d > 0 {
		return d
	}
	return config.Default().Solver.Timeout
}

type Solver struct{ options Options }

var _ provider.ChallengeSolver = (*Solver)(nil)

func New(options Options) (*Solver, error) {
	if options.Browser == nil {
		return nil, errors.New("solver 需要浏览器 Factory")
	}
	if options.MaxSteps == 0 {
		options.MaxSteps = 10
	}
	if options.MaxSteps < 1 || options.MaxSteps > 30 {
		return nil, errors.New("MaxSteps 必须在 1 到 30 之间")
	}
	if options.PassiveChecks == 0 {
		options.PassiveChecks = 5
		if options.TurnstilePassiveChecks == 0 {
			options.TurnstilePassiveChecks = defaultTurnstileWaitSteps
		}
	} else if options.TurnstilePassiveChecks == 0 {
		options.TurnstilePassiveChecks = options.PassiveChecks
	}
	if options.PassiveChecks < 0 || options.PassiveChecks > 30 {
		return nil, errors.New("PassiveChecks 必须在 0 到 30 之间")
	}
	if options.TurnstilePassiveChecks < 0 || options.TurnstilePassiveChecks > 30 {
		return nil, errors.New("TurnstilePassiveChecks 必须在 0 到 30 之间")
	}
	if options.PollInterval <= 0 {
		options.PollInterval = time.Second
	}
	if options.Timeout <= 0 {
		options.Timeout = defaultSolverTimeout()
	}
	if options.MaxProxyAttempts == 0 {
		options.MaxProxyAttempts = 2
	}
	if options.MaxProxyAttempts < 1 || options.MaxProxyAttempts > 5 {
		return nil, errors.New("MaxProxyAttempts 必须在 1 到 5 之间")
	}
	if options.ChallengeTraceRetentionDays <= 0 {
		options.ChallengeTraceRetentionDays = config.Default().Evidence.ChallengeTraceRetentionDays
	}
	if options.ChallengeTraceMaxRows <= 0 {
		options.ChallengeTraceMaxRows = config.Default().Evidence.ChallengeTraceMaxRows
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	if options.Sleep == nil {
		options.Sleep = browser.Sleep
	}
	if options.Resolve == nil {
		options.Resolve = defaultAccess
	}
	return &Solver{options: options}, nil
}

func defaultAccess(ctx context.Context, request provider.ChallengeRequest) (Access, error) {
	origin, err := browser.Origin(request.URL)
	if err != nil {
		return Access{}, err
	}
	// 当前 provider 接口不携带账号信息。默认只允许匿名访问该精确来源；
	// Phase 5 接线必须通过 Resolver 提供真实账号身份与登录凭据。
	return Access{ProfileKey: "anonymous:" + origin, AllowedOrigins: []string{origin}, Goal: browser.Goal{Kind: string(request.Type)}}, nil
}

func (s *Solver) Solve(ctx context.Context, request provider.ChallengeRequest) (provider.ChallengeSolution, error) {
	result, err := s.SolveDetailed(ctx, request)
	return result.Solution, err
}

func (s *Solver) SolveDetailed(ctx context.Context, request provider.ChallengeRequest) (Result, error) {
	if s == nil {
		return Result{}, errors.New("solver 未初始化")
	}
	if !request.ExpiresAt.IsZero() && !request.ExpiresAt.After(s.options.Now()) {
		return Result{}, errors.New("交互请求已过期")
	}
	ctx, cancel := context.WithTimeout(ctx, s.options.Timeout)
	defer cancel()
	if !request.ExpiresAt.IsZero() {
		var expiryCancel context.CancelFunc
		ctx, expiryCancel = context.WithDeadline(ctx, request.ExpiresAt)
		defer expiryCancel()
	}
	access, err := s.options.Resolve(ctx, request)
	if err != nil {
		return Result{}, errors.New("无法取得本地交互授权配置")
	}
	if access.Goal.Kind == "" {
		access.Goal.Kind = string(request.Type)
	}
	if err := validateAccess(request, access); err != nil {
		return Result{}, err
	}
	if s.options.Store != nil {
		if _, err := s.options.Store.CleanupChallengeTracesWithLimits(ctx, s.options.Now(), s.options.ChallengeTraceRetentionDays, s.options.ChallengeTraceMaxRows); err != nil {
			return Result{}, fmt.Errorf("清理审计记录失败: %w", err)
		}
	}
	proxies, err := s.proxyCandidates(ctx, access.AccountID)
	if err != nil {
		return Result{}, err
	}
	var last error
	for round, p := range proxies {
		if ctx.Err() != nil {
			return Result{}, ctx.Err()
		}
		result, err := s.round(ctx, request, access, p, round+1)
		if err == nil {
			if s.options.Store != nil && p.ID != 0 {
				if err := s.options.Store.ReportProxyResult(ctx, p.ID, true); err != nil {
					return Result{}, err
				}
			}
			if s.options.Persist != nil {
				if err := s.options.Persist(ctx, access, result); err != nil {
					return Result{}, fmt.Errorf("无法持久化浏览器登录态: %w", err)
				}
			}
			return result, nil
		}
		var failure *ClassifiedError
		if errors.As(err, &failure) && failure.NonRetryable() {
			return Result{}, err
		}
		last = err
		// 只有真正的代理连通性故障才计入代理健康；浏览器打开失败、页面导航失败、
		// 挑战响应各自单独归类，不得把代理标记为不健康。
		if s.options.Store != nil && p.ID != 0 && browser.IsProxyConnectivityError(err) {
			if updateErr := s.options.Store.ReportProxyResult(ctx, p.ID, false); updateErr != nil {
				return Result{}, updateErr
			}
		}
		if ctx.Err() != nil {
			return Result{}, ctx.Err()
		}
		// 审计失败不得悄悄重试并执行未审计动作。
		var audit *auditError
		if errors.As(err, &audit) {
			return Result{}, err
		}
	}
	if last == nil {
		last = errors.New("没有可用浏览器代理")
	}
	return Result{}, last
}

func validateAccess(request provider.ChallengeRequest, a Access) error {
	if a.ProfileKey == "" || !browser.AllowedURL(request.URL, a.AllowedOrigins) {
		return errors.New("请求不在授权浏览器范围内")
	}
	for _, login := range a.Logins {
		if !browser.AllowedURL(login.Input.Origin, a.AllowedOrigins) {
			return errors.New("本地登录来源不在授权范围内")
		}
	}
	if a.Goal.Kind == "browser_action" && a.Goal.ResponseURL != "" && !browser.AllowedURL(a.Goal.ResponseURL, a.AllowedOrigins) {
		return errors.New("网页签到的成功响应 URL 不在授权来源白名单内")
	}
	if request.Type == provider.ChallengeOAuth || a.Goal.Kind == "oauth" {
		if a.Goal.CallbackURL == "" || a.Goal.OAuthState == "" || !browser.AllowedURL(a.Goal.CallbackURL, a.AllowedOrigins) {
			return errors.New("OAuth 必须配置授权的回调地址及预期 state")
		}
	}
	return nil
}

func (s *Solver) proxyCandidates(ctx context.Context, accountID int64) ([]storage.Proxy, error) {
	if s.options.Store == nil || accountID <= 0 {
		return []storage.Proxy{{}}, nil
	}
	if proxy, bound, err := s.options.Store.AccountProxy(ctx, accountID); err != nil {
		return nil, err
	} else if bound {
		if !proxy.Healthy {
			return nil, errors.New("绑定的代理不可用，禁止静默直连")
		}
		return []storage.Proxy{proxy}, nil
	}
	// Legacy compatibility: honor proxies explicitly assigned to this account via
	// proxy.AccountID (> 0), but never apply unbound proxies (AccountID == 0)
	// globally. Accounts with no explicit proxy binding always connect directly.
	all, err := s.options.Store.ListProxies(ctx)
	if err != nil {
		return nil, err
	}
	candidates := []storage.Proxy{}
	hasBound := false
	hasEnabled := false
	for _, p := range all {
		if p.AccountID != accountID {
			continue
		}
		hasBound = true
		if p.Enabled {
			hasEnabled = true
			if p.Healthy {
				candidates = append(candidates, p)
			}
		}
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		return candidates[i].Priority < candidates[j].Priority
	})
	if len(candidates) == 0 {
		if hasEnabled {
			return nil, errors.New("绑定的代理不可用，禁止静默直连")
		}
		if hasBound {
			return nil, errors.New("绑定的代理已停用，禁止静默直连")
		}
		return []storage.Proxy{{}}, nil
	}
	if len(candidates) > s.options.MaxProxyAttempts {
		candidates = candidates[:s.options.MaxProxyAttempts]
	}
	return candidates, nil
}

// connectionError 表示浏览器会话层面的失败，并保留根因以便区分真正的代理连通性故障。
type connectionError struct {
	message  string
	category string
	cause    error
}

func (e *connectionError) Error() string { return e.message }

func (e *connectionError) Unwrap() error { return e.cause }

// classifyTransportFailure 只在探测确认代理本身不可达时归因为代理故障；
// 浏览器打开失败、页面导航失败各自单独归类，不影响代理健康状态。
func (s *Solver) classifyTransportFailure(ctx context.Context, p storage.Proxy, category, message string, cause error) error {
	failure := &connectionError{message: message, category: category, cause: cause}
	if p.ID == 0 {
		return failure
	}
	// 使用独立超时探测，避免父 ctx 已取消时把取消误判为代理不可达。
	probeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), proxyProbeTimeout)
	defer cancel()
	probe := browser.Proxy{URL: p.URL, Username: p.Username, Password: p.Password}
	if probeErr := browser.ProbeProxy(probeCtx, probe, "", proxyProbeTimeout); probeErr != nil {
		log.Printf("solver proxy_unreachable account_proxy=%d category=%s", p.ID, category)
		return &connectionError{message: "代理不可达", category: "proxy_unreachable", cause: probeErr}
	}
	return failure
}

type auditError struct{ err error }

func (e *auditError) Error() string      { return "无法写入交互审计记录" }
func (e *auditError) Unwrap() error      { return e.err }
func (e *auditError) NonRetryable() bool { return true }

func observeSession(ctx context.Context, session browser.Session, goal browser.Goal) (browser.State, error) {
	state, err := session.Observe(ctx, goal)
	if err == nil {
		if reporter, ok := session.(browser.PersistentStateReporter); ok {
			reporter.ReportState(state)
		}
	}
	return state, err
}

func (s *Solver) round(ctx context.Context, request provider.ChallengeRequest, a Access, p storage.Proxy, round int) (Result, error) {
	opts := browser.OpenOptions{
		AccountID:          a.AccountID,
		ProfileKey:         a.ProfileKey,
		AllowedOrigins:     a.AllowedOrigins,
		Goal:               a.Goal,
		LocalStorageOrigin: a.SiteOrigin,
		LocalStorage:       a.LocalStorage,
		SessionStorage:     a.SessionStorage,
	}
	if p.ID != 0 {
		opts.Proxy = &browser.Proxy{URL: p.URL, Username: p.Username, Password: p.Password}
	}
	for _, login := range a.Logins {
		opts.SensitiveValues = append(opts.SensitiveValues, login.Input.Username, login.Input.Password, login.TOTPSecret)
	}
	for _, secretKey := range []string{"access_token", "refresh_token", "api_key", "pat", "cookie", "refresh_cookie"} {
		if raw := strings.TrimSpace(string(a.CredentialValues[secretKey])); len(raw) >= 8 {
			opts.SensitiveValues = append(opts.SensitiveValues, raw)
		}
	}
	for _, c := range a.Cookies {
		if browser.ShouldRedactCookieValue(c.Value) {
			opts.SensitiveValues = append(opts.SensitiveValues, c.Value)
		}
	}
	start := s.options.Now()
	openStart := time.Now()
	session, err := s.options.Browser.Open(ctx, opts)
	if err != nil {
		log.Printf("solver open_failed account=%d goal=%s round=%d duration_ms=%d", a.AccountID, visualCategory(a.Goal.Kind), round, time.Since(openStart).Milliseconds())
		if e := s.trace(ctx, request, a, round, 0, "open", "failed", "", start, nil, nil, nil); e != nil {
			return Result{}, e
		}
		return Result{}, s.classifyTransportFailure(ctx, p, "browser_open_failed", "无法打开浏览器会话", err)
	}
	defer session.Close()
	if err := session.SetCookies(ctx, a.Cookies); err != nil {
		return Result{}, errors.New("无法注入授权 Cookie")
	}
	navStart := time.Now()
	if err := session.Navigate(ctx, request.URL); err != nil {
		log.Printf("solver navigate_failed account=%d goal=%s round=%d duration_ms=%d", a.AccountID, visualCategory(a.Goal.Kind), round, time.Since(navStart).Milliseconds())
		if e := s.trace(ctx, request, a, round, 0, "navigate", "failed", "", start, nil, nil, nil); e != nil {
			return Result{}, e
		}
		return Result{}, s.classifyTransportFailure(ctx, p, "browser_navigate_failed", "浏览器导航失败", err)
	}
	log.Printf("solver ready account=%d goal=%s round=%d requested_route=%s open_ms=%d nav_ms=%d", a.AccountID, visualCategory(a.Goal.Kind), round, documentRoute(request.URL, request.URL), navStart.Sub(openStart).Milliseconds(), time.Since(navStart).Milliseconds())
	// DocumentStatus is the main frame only. Do not infer a missing page from
	// API responses, text on the page or a stale success signal.
	var lastRoute string
	var lastStatus int
	checkDocument := func(state browser.State, phase string, step int) error {
		if state.URL == "" && state.DocumentStatus == 0 {
			return nil // No observation, e.g. a transition wait that timed out.
		}
		route := documentRoute(state.URL, request.URL)
		if route != lastRoute || state.DocumentStatus != lastStatus {
			log.Printf("solver document account=%d goal=%s round=%d step=%d phase=%s route=%s http_status=%d", a.AccountID, visualCategory(a.Goal.Kind), round, step, phase, route, state.DocumentStatus)
			lastRoute, lastStatus = route, state.DocumentStatus
		}
		if state.DocumentStatus != http.StatusNotFound {
			return nil
		}
		failure := &ClassifiedError{Category: "origin_http_404", Message: "主页面返回 HTTP 404，请检查页面地址", permanent: true}
		extra := map[string]any{"phase": phase, "route": route, "http_status": state.DocumentStatus, "error_category": failure.Category}
		if err := s.trace(ctx, request, a, round, step, "document", "failed", "", start, nil, nil, extra); err != nil {
			return errors.Join(failure, err)
		}
		return failure
	}
	var lastObservedState browser.State
	manualVerification := func(step int, phase string) error {
		failure := s.manualVerificationRequired(ctx, request, a, round, step, phase)
		if lastObservedState.Challenge || lastObservedState.LoginRequired || lastObservedState.TOTPRequired {
			if promoter, ok := session.(interface{ PromoteResident(browser.State) error }); ok {
				if err := promoter.PromoteResident(lastObservedState); err != nil {
					return errors.Join(failure, fmt.Errorf("retain blocked browser session: %w", err))
				}
			}
		}
		return failure
	}
	// challengeAware 让所有目标（含登录/签到页）在账号显式授权时，把检测到的交互挑战
	// 交给视觉模型处理，而不是立刻转人工；未授权账号一律保持 fail-closed。
	challengeAware := autoVerifyChallenges(a) && s.options.Vision != nil
	// autoVerify 表示该目标本身就是 WAF/Turnstile 挑战：挑战解除即视为本次求解完成。
	autoVerify := isSecurityChallengeGoal(a.Goal.Kind) && challengeAware
	// L2：只使用本地观测和等待，不调用视觉模型；检测到 Turnstile/Cloudflare 质询时适当延长被动等待。
	// 对 browser_action 进行有界 SPA 稳定探测（最多 3 次，约 2-3s），等待前端路由从 /dashboard 跳到 /login 或挂载稳定，
	// 避免第 0 轮即退入 Step 1 在过渡页白耗一轮 VLM 推理与失效点击。
	passiveLimit := s.options.PassiveChecks
	if a.Goal.Kind == "turnstile" && s.options.TurnstilePassiveChecks > passiveLimit {
		passiveLimit = s.options.TurnstilePassiveChecks
	}
	if a.Goal.Kind == "browser_action" && passiveLimit > browserActionSettleChecks {
		passiveLimit = browserActionSettleChecks
	}
	var prevBrowserActionURL string
	browserActionStableCount := 0
	var lastPassiveState browser.State
	var lastPassiveErr error
	for i := 0; i < passiveLimit; i++ {
		state, err := observeSession(ctx, session, a.Goal)
		if err != nil {
			if ctx.Err() != nil {
				return Result{}, ctx.Err()
			}
			if isSecurityChallengeGoal(a.Goal.Kind) && !autoVerify {
				lastPassiveErr = err
			}
			break
		}
		if isSecurityChallengeGoal(a.Goal.Kind) {
			state.Completed = false
			if !autoVerify {
				state.Token = ""
			}
		}
		if err := checkDocument(state, "passive", 0); err != nil {
			return Result{}, err
		}
		lastPassiveState = state
		lastObservedState = state
		if state.Challenge && s.options.TurnstilePassiveChecks > passiveLimit {
			passiveLimit = s.options.TurnstilePassiveChecks
		}
		if state.DocumentStatus >= 500 {
			break
		}
		if state.Challenge {
			// Allow bounded passive redirects to settle before escalating.
			if i+1 < passiveLimit {
				if err := s.options.Sleep(ctx, s.options.PollInterval); err != nil {
					return Result{}, err
				}
			}
			continue
		}
		if canCollectChallenge(a.Goal.Kind, autoVerify, state) {
			extra := map[string]any{"phase": "page_observation", "http_status": state.DocumentStatus, "business_confirmation": "pending", "outcome": string(provider.CheckInOutcomeUnknown), "evidence_level": string(provider.EvidenceNone)}
			if err := s.trace(ctx, request, a, round, 0, "passive", "challenge_cleared", "", start, nil, nil, extra); err != nil {
				return Result{}, err
			}
			return s.collectChallengeCleared(ctx, session, request, a, state)
		}
		if isSecurityChallengeGoal(a.Goal.Kind) && pageObserved(state) {
			break
		}
		if state.Completed {
			if a.Goal.Kind == "browser_action" && !hasVerifiedCheckInEvidence(state) {
				// Keep the normal status, stability and wait checks below.
			} else {
				if err := s.trace(ctx, request, a, round, 0, "passive", "done", "", start, nil, nil, nil); err != nil {
					return Result{}, err
				}
				return s.collect(ctx, session, request, a, state, false)
			}
		}
		if state.LoginRequired || state.TOTPRequired {
			break
		}
		if a.Goal.Kind == "browser_action" {
			if state.Challenge {
				break
			}
			if state.Ready && i > 0 && state.URL != "" && state.URL == prevBrowserActionURL {
				browserActionStableCount++
				if browserActionStableCount >= 1 {
					break
				}
			} else {
				browserActionStableCount = 0
			}
			prevBrowserActionURL = state.URL
		}
		if i+1 < passiveLimit {
			if err := s.options.Sleep(ctx, s.options.PollInterval); err != nil {
				return Result{}, err
			}
		}
	}
	if lastPassiveErr != nil {
		return Result{}, lastPassiveErr
	}
	if isSecurityChallengeGoal(a.Goal.Kind) && !autoVerify && lastPassiveState.DocumentStatus < 500 && isManualVerificationState(lastPassiveState) {
		return Result{}, manualVerification(0, "page_observation")
	}
	passiveStatus := "pending_interaction"
	passiveExtra := map[string]any{
		"phase":                 "page_observation",
		"business_confirmation": "pending",
		"outcome":               string(provider.CheckInOutcomeUnknown),
		"evidence_level":        string(provider.EvidenceNone),
	}
	if pageObserved(lastPassiveState) {
		passiveStatus = "page_observed"
	}
	if err := s.trace(ctx, request, a, round, 0, "passive", passiveStatus, "", start, nil, nil, passiveExtra); err != nil {
		return Result{}, err
	}
	if pageObserved(lastPassiveState) {
		log.Printf("solver page_observed account=%d goal=%s round=%d phase=page_observation http_status=%d business_confirmation=pending", a.AccountID, visualCategory(a.Goal.Kind), round, lastPassiveState.DocumentStatus)
	}
	loginAttempts := map[string]int{}
	modelOffset := 0
	consecutiveVLMFailures := 0
	consecutiveUnverifiedDone := 0
	consecutiveStaticRetries := 0
	var lastRetryStep int
	var lastRetryState browser.State
	var lastRetryImage []byte
	var lastRetryTree string
	serverErrRetries := 0
	var lastVLMError *ClassifiedError
	var challengeActionPending bool
	var challengeWait time.Duration
	var beforeDOM *browser.DOMSnapshot
	actionExecuted := false
	domAction := false
	loginOccurred := false
	loginRelocated := false
	for step := 1; step <= s.options.MaxSteps; step++ {
		if ctx.Err() != nil {
			return Result{}, ctx.Err()
		}
		start = s.options.Now()
		state, err := observeSession(ctx, session, a.Goal)
		if err != nil {
			if e := s.trace(ctx, request, a, round, step, "observe", "failed", "", start, nil, nil, nil); e != nil {
				return Result{}, e
			}
			if isSecurityChallengeGoal(a.Goal.Kind) {
				if ctx.Err() != nil {
					return Result{}, ctx.Err()
				}
				return Result{}, err
			}
			if err := s.options.Sleep(ctx, s.options.PollInterval); err != nil {
				return Result{}, err
			}
			continue
		}
		if isSecurityChallengeGoal(a.Goal.Kind) {
			state.Completed = false
			if !autoVerify {
				state.Token = ""
			}
		}
		lastObservedState = state
		if err := checkDocument(state, "observe", step); err != nil {
			return Result{}, err
		}
		if !browser.AllowedURL(state.URL, a.AllowedOrigins) {
			return Result{}, errors.New("页面跳转超出授权来源")
		}
		if canCollectChallenge(a.Goal.Kind, autoVerify, state) {
			extra := map[string]any{"phase": "step_observation", "http_status": state.DocumentStatus, "business_confirmation": "pending", "outcome": string(provider.CheckInOutcomeUnknown), "evidence_level": string(provider.EvidenceNone)}
			if err := s.trace(ctx, request, a, round, step, "observe", "challenge_cleared", "", start, nil, nil, extra); err != nil {
				return Result{}, err
			}
			return s.collectChallengeCleared(ctx, session, request, a, state)
		}
		if challengeAware && state.Challenge {
			if state.ChallengePhase == "failed" {
				challengeActionPending = false
				challengeWait = 0
				if err := s.options.Sleep(ctx, s.options.PollInterval*time.Duration(step)); err != nil {
					return Result{}, err
				}
			} else if state.ChallengePhase == "verifying" || challengeActionPending {
				if challengeWait >= defaultChallengeWaitTimeout {
					return Result{}, manualVerification(step, "challenge_wait_timeout")
				}
				wait := challengeWaitIncrement
				if remaining := defaultChallengeWaitTimeout - challengeWait; wait > remaining {
					wait = remaining
				}
				if err := s.options.Sleep(ctx, wait); err != nil {
					return Result{}, err
				}
				challengeWait += wait
				step--
				continue
			}
		}
		if state.DocumentStatus >= 500 {
			serverErrRetries++
			category := fmt.Sprintf("origin_http_%d", state.DocumentStatus)
			status := "retry"
			if serverErrRetries > maxServerErrorReloads {
				status = "failed"
			}
			extra := map[string]any{"error_category": category, "http_status": state.DocumentStatus, "retry_count": serverErrRetries}
			if e := s.trace(ctx, request, a, round, step, "http_5xx", status, "", start, nil, nil, extra); e != nil {
				return Result{}, e
			}
			if serverErrRetries > maxServerErrorReloads {
				return Result{}, &ClassifiedError{Category: category, Message: fmt.Sprintf("目标站点持续返回 HTTP %d", state.DocumentStatus)}
			}
			backoff := s.options.PollInterval * time.Duration(serverErrRetries*2)
			if err := s.options.Sleep(ctx, backoff); err != nil {
				return Result{}, err
			}
			reloadTarget := reloadURL(state.URL, request.URL, a.AllowedOrigins)
			if navErr := session.Navigate(ctx, reloadTarget); navErr != nil {
				if ctx.Err() != nil {
					return Result{}, ctx.Err()
				}
				failure := &ClassifiedError{Category: category, Message: fmt.Sprintf("目标站点返回 HTTP %d 且重载失败", state.DocumentStatus)}
				if e := s.trace(ctx, request, a, round, step, "reload", "failed", "", start, nil, nil, extra); e != nil {
					return Result{}, errors.Join(failure, e)
				}
				return Result{}, failure
			}
			beforeDOM = nil
			domAction = false
			consecutiveUnverifiedDone = 0
			continue
		}
		if state.Challenge && !challengeAware {
			return Result{}, manualVerification(step, "step_observation")
		}
		if state.Completed {
			if a.Goal.Kind == "browser_action" && !hasVerifiedCheckInEvidence(state) {
				// The page is observable, but no site check-in result was confirmed.
			} else {
				extra := evidenceTraceExtra(state, "")
				if err := s.trace(ctx, request, a, round, step, "observe", "done", "", start, nil, nil, extra); err != nil {
					return Result{}, err
				}
				return s.collect(ctx, session, request, a, state, actionExecuted)
			}
		}
		if state.DocumentStatus > 0 && state.DocumentStatus < 500 {
			serverErrRetries = 0
		}
		// 页面同时存在交互挑战与登录框，或提交控件仍被站点锁定时，先由视觉模型完成挑战，
		// 再提交本地登录，避免白白消耗本地登录次数；未授权账号保持原有行为。
		if (state.LoginRequired || state.TOTPRequired) && !(challengeAware && (state.Challenge || state.SubmitLocked)) {
			if isSecurityChallengeGoal(a.Goal.Kind) && !autoVerify {
				return Result{}, manualVerification(step, "page_observation")
			}
			loginStart := time.Now()
			wasTOTP := state.TOTPRequired
			loginURL := state.URL
			handled, err := s.localLogin(ctx, session, a, state, loginAttempts)
			status := "pending"
			if err != nil {
				status = "failed"
			}
			if handled {
				status = "submitted"
				loginOccurred = true
			}
			log.Printf("solver local_login account=%d round=%d step=%d totp=%v status=%s duration_ms=%d", a.AccountID, round, step, wasTOTP, status, time.Since(loginStart).Milliseconds())
			if e := s.trace(ctx, request, a, round, step, "local_login", status, "", start, nil, nil, nil); e != nil {
				return Result{}, e
			}
			if err != nil {
				return Result{}, err
			}
			if handled {
				consecutiveUnverifiedDone = 0
				if a.Goal.Kind == "login" || a.Goal.Kind == "totp" {
					a.Goal.AuthSubmittedURL = loginURL
				}
				next, waitErr := s.waitPostLoginTransition(ctx, session, a.Goal, wasTOTP)
				if waitErr != nil {
					return Result{}, waitErr
				}
				if err := checkDocument(next, "post_login", step); err != nil {
					return Result{}, err
				}
				if a.Goal.AuthSubmittedURL != "" && next.Completed && !next.Challenge && next.DocumentStatus < 500 {
					if err := s.trace(ctx, request, a, round, step, "post_login", "done", "", start, nil, nil, nil); err != nil {
						return Result{}, err
					}
					return s.collect(ctx, session, request, a, next, false)
				}
				continue
			}
			return Result{}, errors.New("页面需要未配置的本地登录凭据")
		}
		if a.Goal.AuthSubmittedURL != "" {
			// Keep observing a delayed authentication transition without asking a model to decide it.
			if err := s.options.Sleep(ctx, s.options.PollInterval); err != nil {
				return Result{}, err
			}
			continue
		}
		if a.Goal.Kind == "browser_action" && loginOccurred && !loginRelocated && !sameURLPath(state.URL, request.URL) {
			if navErr := session.Navigate(ctx, request.URL); navErr != nil {
				if ctx.Err() != nil {
					return Result{}, ctx.Err()
				}
				// A failed navigation may leave the previous document active.
				// Stop this round before inspecting or acting on the wrong page.
				failure := &ClassifiedError{Category: "checkin_navigation_failed", Message: "登录后返回签到页失败"}
				extra := map[string]any{"phase": "post_login", "route": "target", "error_category": failure.Category}
				if err := s.trace(ctx, request, a, round, step, "navigate", "failed", "", start, nil, nil, extra); err != nil {
					return Result{}, err
				}
				return Result{}, failure
			}
			loginRelocated = true
			beforeDOM = nil
			actionExecuted, domAction = false, false
			consecutiveUnverifiedDone = 0
			continue
		}
		if isSecurityChallengeGoal(a.Goal.Kind) && !autoVerify {
			if isManualVerificationState(state) {
				return Result{}, manualVerification(step, "page_observation")
			}
			return Result{}, errors.New("安全挑战状态未能确认")
		}
		if s.options.Vision == nil {
			return Result{}, errors.New("页面需要视觉模型但未配置")
		}
		snapStart := time.Now()
		snapshot, err := session.Snapshot(ctx)
		snapDuration := time.Since(snapStart)
		if err != nil {
			if classified := classifyFatalAgentBrowserError(err); classified != nil {
				log.Printf("solver snapshot_failed account=%d round=%d step=%d duration_ms=%d category=%s", a.AccountID, round, step, snapDuration.Milliseconds(), classified.Category)
				extra := map[string]any{"engine": agentbrowser.EngineName, "error_category": classified.Category}
				if e := s.trace(ctx, request, a, round, step, "snapshot", "failed", "", start, nil, nil, extra); e != nil {
					return Result{}, e
				}
				return Result{}, classified
			}
			log.Printf("solver snapshot_failed account=%d round=%d step=%d duration_ms=%d category=snapshot_error", a.AccountID, round, step, snapDuration.Milliseconds())
			if e := s.trace(ctx, request, a, round, step, "snapshot", "failed", "", start, nil, nil, map[string]any{"engine": agentbrowser.EngineName}); e != nil {
				return Result{}, e
			}
			continue
		}
		engineName := snapshot.Engine
		if engineName == "" {
			engineName = agentbrowser.EngineName
		}
		if a.Goal.Kind == "browser_action" && !domAction && snapshot.DOMState != nil {
			beforeDOM = snapshot.DOMState
			if outcome, summary, matched := browser.EvaluateDOMTransition(nil, beforeDOM, false, a.AllowedOrigins); matched {
				verified := state
				verified.URL = beforeDOM.URL
				verified.Completed = true
				verified.Outcome = outcome
				verified.EvidenceLevel = provider.EvidenceDOMState
				verified.EvidenceSummary = summary
				extra := evidenceTraceExtra(verified, engineName)
				log.Printf("solver verified_pre_action account=%d round=%d step=%d outcome=%s evidence=%s snap_ms=%d", a.AccountID, round, step, outcome, provider.EvidenceDOMState, snapDuration.Milliseconds())
				if err := s.trace(ctx, request, a, round, step, "verify", string(outcome), "", start, nil, snapshot.Image, extra); err != nil {
					return Result{}, err
				}
				return s.collect(ctx, session, request, a, verified, actionExecuted)
			}
		}
		// 不使用 request.PageText、Metadata、Image 或任意提示词作为模型上下文；
		// 仅传递经 agent-browser 本地严格脱敏并包裹不可信数据边界的快照与遮罩截图。
		visual := llm.DecisionRequest{
			Image:            snapshot.Image,
			MIMEType:         snapshot.MIMEType,
			Challenge:        visualCategory(a.Goal.Kind),
			SnapshotText:     snapshot.UntrustedBlock,
			Refs:             snapshot.Refs,
			Marks:            snapshot.Marks,
			Width:            snapshot.Width,
			Height:           snapshot.Height,
			Attempt:          step,
			ChallengePending: challengeAware && (state.Challenge || state.SubmitLocked),
			StartProvider:    modelOffset,
		}
		vlmStart := time.Now()
		decision, model, err := s.options.Vision.Decide(ctx, visual)
		vlmDuration := time.Since(vlmStart)
		if err != nil {
			if ctx.Err() != nil {
				return Result{}, ctx.Err()
			}
			consecutiveVLMFailures++
			category := string(llm.ClassifyError(err))
			providerName, modelID, httpStatus := llm.ErrorDetails(err)
			if model == "" {
				model = providerName
			}
			log.Printf("solver vlm_failed account=%d round=%d step=%d model=%s category=%s http_status=%d consecutive=%d snap_ms=%d vlm_ms=%d", a.AccountID, round, step, model, category, httpStatus, consecutiveVLMFailures, snapDuration.Milliseconds(), vlmDuration.Milliseconds())
			extra := map[string]any{
				"engine":               engineName,
				"error_category":       category,
				"consecutive_failures": consecutiveVLMFailures,
			}
			if modelID != "" {
				extra["provider_model"] = modelID
			}
			if httpStatus > 0 {
				extra["http_status"] = httpStatus
			}
			if e := s.trace(ctx, request, a, round, step, "model", "failed", model, start, nil, snapshot.Image, extra); e != nil {
				return Result{}, e
			}
			lastVLMError = &ClassifiedError{
				Category: category,
				Message:  vlmErrorMessage(category),
			}
			modelOffset++
			if consecutiveVLMFailures >= maxConsecutiveVLMFailures {
				return Result{}, lastVLMError
			}
			if sleepErr := s.options.Sleep(ctx, s.options.PollInterval); sleepErr != nil {
				return Result{}, sleepErr
			}
			continue
		}
		consecutiveVLMFailures = 0
		lastVLMError = nil
		if err := validateAction(decision, snapshot); err != nil {
			log.Printf("solver invalid_action account=%d round=%d step=%d model=%s action=%s snap_ms=%d vlm_ms=%d", a.AccountID, round, step, model, decision.Action, snapDuration.Milliseconds(), vlmDuration.Milliseconds())
			if e := s.trace(ctx, request, a, round, step, "model", "invalid", model, start, nil, snapshot.Image, map[string]any{"engine": engineName, "error_category": string(llm.ErrCategoryInvalidAction)}); e != nil {
				return Result{}, e
			}
			continue
		}
		status := "executed"
		var fatalExecErr *ClassifiedError
		execStart := time.Now()
		switch decision.Action {
		case llm.ActionFailed:
			status = "failed"
		case llm.ActionRetry, llm.ActionDone:
			// 模型的 done 永远不是成功证据，必须走本地分层证据判定器复核。
			status = "recheck"
			err = s.options.Sleep(ctx, s.options.PollInterval)
		default:
			err = session.Execute(ctx, decision)
			if err != nil {
				fatalExecErr = classifyFatalAgentBrowserError(err)
			} else if a.Goal.Kind == "browser_action" {
				// A coordinate click or activation key can cause a verifiable DOM
				// transition, but cannot identify a check-in target on its own.
				actionExecuted = actionExecuted || isCheckInAction(a.Goal.Kind, decision, snapshot)
				domAction = domAction || actionExecuted || decision.Action == llm.ActionClick ||
					(decision.Action == llm.ActionPress && (decision.Key == "Enter" || decision.Key == "Space"))
			}
		}
		execDuration := time.Since(execStart)
		if err != nil {
			status = "failed"
			modelOffset++
		}
		if decision.Action == llm.ActionRetry || decision.Action == llm.ActionDone {
			modelOffset++
		}
		execErrCategory := ""
		if fatalExecErr != nil {
			execErrCategory = fatalExecErr.Category
		} else if err != nil {
			var abErr *agentbrowser.Error
			if errors.As(err, &abErr) && abErr.Category != "" {
				execErrCategory = string(abErr.Category)
			} else if errors.Is(err, context.DeadlineExceeded) {
				execErrCategory = "exec_timeout"
			} else {
				execErrCategory = "exec_error"
			}
		}
		if challengeAware && state.Challenge &&
			(decision.Action == llm.ActionClick || decision.Action == llm.ActionClickRef || decision.Action == llm.ActionDrag || decision.Action == llm.ActionPress) && err == nil {
			challengeActionPending = true
			challengeWait = 0
		}
		log.Printf("solver step account=%d round=%d step=%d model=%s action=%s status=%s snap_ms=%d vlm_ms=%d exec_ms=%d category=%s", a.AccountID, round, step, model, decision.Action, status, snapDuration.Milliseconds(), vlmDuration.Milliseconds(), execDuration.Milliseconds(), execErrCategory)
		stepExtra := map[string]any{"engine": engineName}
		if fatalExecErr != nil {
			stepExtra["error_category"] = fatalExecErr.Category
		}
		if e := s.trace(ctx, request, a, round, step, string(decision.Action), status, model, start, &decision, snapshot.Image, stepExtra); e != nil {
			return Result{}, e
		}
		if fatalExecErr != nil {
			return Result{}, fatalExecErr
		}
		if decision.Action == llm.ActionFailed {
			return Result{}, errors.New("视觉模型未找到可执行动作")
		}
		if decision.Action == llm.ActionRetry && !state.Challenge {
			// SPA content can change without a navigation. Compare the redacted
			// snapshot, excluding the per-snapshot nonce and generation.
			if lastRetryStep == step-1 && lastRetryState.URL == state.URL && lastRetryState.DocumentStatus == state.DocumentStatus &&
				lastRetryState.Ready == state.Ready && lastRetryState.LoginRequired == state.LoginRequired && lastRetryState.TOTPRequired == state.TOTPRequired &&
				lastRetryTree == snapshot.SanitizedTree && bytes.Equal(lastRetryImage, snapshot.Image) {
				consecutiveStaticRetries++
			} else {
				consecutiveStaticRetries = 1
			}
			lastRetryStep, lastRetryState = step, state
			lastRetryImage, lastRetryTree = snapshot.Image, snapshot.SanitizedTree
			if consecutiveStaticRetries >= maxConsecutiveStaticRetries && !actionExecuted {
				failure := &ClassifiedError{
					Category:  "static_retry_loop",
					Message:   "页面状态无变化且视觉模型在非验证页面连续返回重试，已提前终止",
					permanent: true,
				}
				extra := map[string]any{
					"engine":         engineName,
					"error_category": failure.Category,
					"http_status":    state.DocumentStatus,
					"retry_count":    consecutiveStaticRetries,
				}
				if e := s.trace(ctx, request, a, round, step, "retry", "failed", model, s.options.Now(), nil, nil, extra); e != nil {
					return Result{}, errors.Join(failure, e)
				}
				return Result{}, failure
			}
		} else {
			consecutiveStaticRetries = 0
			lastRetryImage, lastRetryTree = nil, ""
		}
		if err := s.options.Sleep(ctx, s.options.PollInterval); err != nil {
			return Result{}, err
		}
		if a.Goal.Kind == "browser_action" && (domAction || decision.Action == llm.ActionDone) {
			verified, matched, verifyErr := s.verifyPageCheckIn(ctx, session, request, a, round, step, beforeDOM, domAction)
			if err := checkDocument(verified, "verify", step); err != nil {
				return Result{}, err
			}
			if verifyErr != nil {
				if fatal := classifyPageVerificationError(verifyErr); fatal != nil {
					return Result{}, fatal
				}
			}
			if verifyErr != nil || verified.DocumentStatus >= 500 {
				// A transient observation failure or an origin error cannot confirm a model decision.
				continue
			}
			if matched {
				extra := evidenceTraceExtra(verified, engineName)
				if e := s.trace(ctx, request, a, round, step, "verify", string(verified.Outcome), model, s.options.Now(), nil, nil, extra); e != nil {
					return Result{}, e
				}
				return s.collect(ctx, session, request, a, verified, actionExecuted)
			}
			// After submitting a check-in, keep an inconclusive result eligible for provider confirmation.
			if actionExecuted && (decision.Action == llm.ActionDone || consecutiveStaticRetries >= maxConsecutiveStaticRetries) {
				extra := map[string]any{
					"engine":                engineName,
					"outcome":               string(provider.CheckInOutcomeUnknown),
					"evidence_level":        string(provider.EvidenceNone),
					"business_confirmation": "pending",
					"evidence_summary":      "check-in action executed without confirmation after bounded local observation",
				}
				if e := s.trace(ctx, request, a, round, step, "verify", "unknown", model, s.options.Now(), nil, nil, extra); e != nil {
					return Result{}, e
				}
				return s.collectUnknown(ctx, session, request, a, verified, engineName)
			}
			// 若模型声称 done 但本地 Tier 1 / Tier 2 均未命中，且确实执行过交互动作，
			// 则交由上层 Provider 结合 Tier 3 额度增量作最终有界裁决（绝不凭模型口头 done 判成功）。
			if decision.Action == llm.ActionDone && !actionExecuted {
				consecutiveUnverifiedDone++
				if consecutiveUnverifiedDone >= maxConsecutiveUnverifiedDone {
					failure := &ClassifiedError{
						Category: "unverified_done_loop",
						Message:  "视觉模型连续返回已完成，但本地未观测到可信签到证据",
					}
					extra := map[string]any{
						"engine":           engineName,
						"outcome":          string(provider.CheckInOutcomeUnknown),
						"evidence_level":   string(provider.EvidenceNone),
						"error_category":   failure.Category,
						"evidence_summary": "model repeatedly reported done without action or verified local evidence",
					}
					if e := s.trace(ctx, request, a, round, step, "verify", "failed", model, s.options.Now(), nil, nil, extra); e != nil {
						return Result{}, e
					}
					return Result{}, failure
				}
			} else {
				consecutiveUnverifiedDone = 0
			}
		} else {
			consecutiveUnverifiedDone = 0
		}
	}
	// 最后一步触发的动作仍需一次本地检查，不再消耗模型 Token。
	if a.Goal.Kind == "browser_action" {
		verified, matched, verifyErr := s.verifyPageCheckIn(ctx, session, request, a, round, s.options.MaxSteps, beforeDOM, domAction)
		if err := checkDocument(verified, "final_verify", s.options.MaxSteps); err != nil {
			return Result{}, err
		}
		if verifyErr != nil {
			if fatal := classifyPageVerificationError(verifyErr); fatal != nil {
				return Result{}, fatal
			}
		}
		if matched {
			extra := evidenceTraceExtra(verified, agentbrowser.EngineName)
			if err := s.trace(ctx, request, a, round, s.options.MaxSteps, "verify", string(verified.Outcome), "", s.options.Now(), nil, nil, extra); err != nil {
				return Result{}, err
			}
			return s.collect(ctx, session, request, a, verified, actionExecuted)
		}
		if actionExecuted {
			extra := map[string]any{
				"engine":           agentbrowser.EngineName,
				"outcome":          string(provider.CheckInOutcomeUnknown),
				"evidence_level":   string(provider.EvidenceNone),
				"evidence_summary": "step budget exhausted after action without verified network or DOM evidence",
			}
			if err := s.trace(ctx, request, a, round, s.options.MaxSteps, "verify", "unknown", "", s.options.Now(), nil, nil, extra); err != nil {
				return Result{}, err
			}
			return s.collectUnknown(ctx, session, request, a, verified, agentbrowser.EngineName)
		}
		// 步数用尽而交互验证仍未解除时，如实转人工确认，绝不伪造通过或继续消耗站点额度。
		if challengeAware && verified.Challenge {
			return Result{}, manualVerification(s.options.MaxSteps, "final_observation")
		}
	} else {
		state, err := observeSession(ctx, session, a.Goal)
		if err != nil {
			if ctx.Err() != nil {
				return Result{}, ctx.Err()
			}
			return Result{}, err
		}
		if isSecurityChallengeGoal(a.Goal.Kind) {
			state.Completed = false
			state.Token = ""
		}
		if err := checkDocument(state, "final", s.options.MaxSteps); err != nil {
			return Result{}, err
		}
		if state.DocumentStatus >= 500 {
			category := fmt.Sprintf("origin_http_%d", state.DocumentStatus)
			extra := map[string]any{"error_category": category, "http_status": state.DocumentStatus, "retry_count": serverErrRetries}
			if traceErr := s.trace(ctx, request, a, round, s.options.MaxSteps, "http_5xx", "failed", "", start, nil, nil, extra); traceErr != nil {
				return Result{}, errors.Join(&ClassifiedError{Category: category, Message: fmt.Sprintf("目标站点持续返回 HTTP %d", state.DocumentStatus)}, traceErr)
			}
			return Result{}, &ClassifiedError{Category: category, Message: fmt.Sprintf("目标站点持续返回 HTTP %d", state.DocumentStatus)}
		}
		if state.Challenge {
			return Result{}, manualVerification(s.options.MaxSteps, "final_observation")
		}
		if canCollectChallenge(a.Goal.Kind, autoVerify, state) {
			extra := map[string]any{"phase": "final_observation", "http_status": state.DocumentStatus, "business_confirmation": "pending", "outcome": string(provider.CheckInOutcomeUnknown), "evidence_level": string(provider.EvidenceNone)}
			if err := s.trace(ctx, request, a, round, s.options.MaxSteps, "observe", "challenge_cleared", "", start, nil, nil, extra); err != nil {
				return Result{}, err
			}
			return s.collectChallengeCleared(ctx, session, request, a, state)
		}
		if state.Completed {
			extra := evidenceTraceExtra(state, agentbrowser.EngineName)
			if err := s.trace(ctx, request, a, round, s.options.MaxSteps, "verify", "done", "", s.options.Now(), nil, nil, extra); err != nil {
				return Result{}, err
			}
			return s.collect(ctx, session, request, a, state, actionExecuted)
		}
		if isSecurityChallengeGoal(a.Goal.Kind) && !autoVerify {
			if isManualVerificationState(state) {
				return Result{}, manualVerification(s.options.MaxSteps, "final_observation")
			}
			return Result{}, errors.New("安全挑战状态未能确认")
		}
	}
	if err := s.trace(ctx, request, a, round, s.options.MaxSteps, "budget", "exhausted", "", s.options.Now(), nil, nil, map[string]any{"engine": agentbrowser.EngineName}); err != nil {
		return Result{}, err
	}
	// 视觉模型无法完成 WAF/Turnstile 交互时转人工确认，绝不伪造通过。
	if autoVerify {
		return Result{}, manualVerification(s.options.MaxSteps, "vlm_unresolved")
	}
	if lastVLMError != nil {
		return Result{}, lastVLMError
	}
	return Result{}, errors.New("交互步数已达到上限，未获得可信成功证据")
}

func (s *Solver) waitPostLoginTransition(ctx context.Context, session browser.Session, goal browser.Goal, wasTOTP bool) (browser.State, error) {
	for i := 0; i < postLoginWaitChecks; i++ {
		if err := s.options.Sleep(ctx, s.options.PollInterval); err != nil {
			return browser.State{}, err
		}
		state, err := observeSession(ctx, session, goal)
		if err != nil {
			if ctx.Err() != nil {
				return browser.State{}, ctx.Err()
			}
			continue
		}
		if state.DocumentStatus == http.StatusNotFound || state.DocumentStatus >= 500 || state.Challenge {
			return state, nil
		}
		if state.Completed || (!wasTOTP && state.TOTPRequired) || (wasTOTP && state.LoginRequired) {
			return state, nil
		}
		if goal.AuthSubmittedURL == "" && !state.LoginRequired && !state.TOTPRequired {
			return state, nil
		}
	}
	return browser.State{}, nil
}

func (s *Solver) localLogin(ctx context.Context, session browser.Session, a Access, state browser.State, attempts map[string]int) (bool, error) {
	current, err := browser.Origin(state.URL)
	if err != nil {
		return false, err
	}
	for _, login := range a.Logins {
		origin, err := browser.Origin(login.Input.Origin)
		if err != nil || origin != current {
			continue
		}
		stage := origin + ":" + strconv.FormatBool(state.TOTPRequired)
		if attempts[stage] >= 2 {
			return false, errors.New("本地登录尝试已达到上限")
		}
		input := login.Input
		input.Origin = origin
		if state.TOTPRequired {
			if login.TOTPSecret == "" {
				return false, errors.New("需要 TOTP 但未配置本地密钥")
			}
			code, err := totp.GenerateAt(login.TOTPSecret, s.options.Now(), login.TOTPOptions)
			if err != nil {
				return false, errors.New("本地 TOTP 配置无效")
			}
			input.OTP = code
			input.Username = ""
			input.Password = ""
		} else {
			input.OTP = ""
		}
		attempts[stage]++
		handled, err := session.FillLogin(ctx, input)
		if err != nil {
			return false, errors.New("本地浏览器登录提交失败")
		}
		return handled, nil
	}
	return false, nil
}

func validateAction(d llm.Decision, snapshot browser.Snapshot) error {
	if err := d.Validate(); err != nil {
		return err
	}
	if d.Action == llm.ActionClickRef || ((d.Action == llm.ActionFill || d.Action == llm.ActionType) && d.Ref != "") {
		want, ok := agentbrowser.NormalizeRef(d.Ref)
		if !ok {
			return errors.New("无效的 @eN 元素引用")
		}
		found := false
		for _, ref := range snapshot.Refs {
			if id, ok := agentbrowser.NormalizeRef(ref.ID); ok && id == want {
				found = true
				break
			}
		}
		if !found {
			return errors.New("元素引用不存在或已过期，必须重新 snapshot")
		}
	}
	if d.Action == llm.ActionClickMark || d.Action == llm.ActionType && d.MarkID > 0 {
		found := false
		for _, m := range snapshot.Marks {
			if m.ID == d.MarkID {
				found = true
				break
			}
		}
		if !found {
			return errors.New("无效的 SoM 标号")
		}
	}
	if d.Action == llm.ActionClick || d.Action == llm.ActionDrag {
		if snapshot.Width <= 0 || snapshot.Height <= 0 {
			return errors.New("截图缺少视口尺寸")
		}
		if d.X >= snapshot.Width || d.Y >= snapshot.Height {
			return errors.New("动作超出截图范围")
		}
	}
	if d.Action == llm.ActionDrag && (d.X2 >= snapshot.Width || d.Y2 >= snapshot.Height) {
		return errors.New("拖动超出截图范围")
	}
	return nil
}

func (s *Solver) verifyPageCheckIn(ctx context.Context, session browser.Session, request provider.ChallengeRequest, a Access, round, step int, beforeDOM *browser.DOMSnapshot, actionExecuted bool) (browser.State, bool, error) {
	var state browser.State
	// 显式授权自动验证的账号，签到动作后若出现交互挑战，交回主循环由视觉模型处理；
	// 未授权账号保持原有的 fail-closed 行为。
	challengeAware := autoVerifyChallenges(a) && s.options.Vision != nil
	for i := 0; i < browserActionSettleChecks; i++ {
		observed, err := observeSession(ctx, session, a.Goal)
		if err != nil {
			return browser.State{}, false, err
		}
		state = observed
		if state.DocumentStatus == http.StatusNotFound {
			return state, false, nil
		}
		if state.DocumentStatus >= 500 {
			if !actionExecuted && step < s.options.MaxSteps {
				return state, false, nil // Let the next step handle the bounded reload.
			}
			category := fmt.Sprintf("origin_http_%d", state.DocumentStatus)
			extra := map[string]any{"phase": "post_action_observation", "error_category": category, "http_status": state.DocumentStatus}
			if traceErr := s.trace(ctx, request, a, round, step, "http_5xx", "failed", "", s.options.Now(), nil, nil, extra); traceErr != nil {
				return state, false, errors.Join(&ClassifiedError{Category: category, Message: fmt.Sprintf("目标站点返回 HTTP %d", state.DocumentStatus)}, traceErr)
			}
			return state, false, &ClassifiedError{Category: category, Message: fmt.Sprintf("目标站点返回 HTTP %d", state.DocumentStatus)}
		}
		if state.Challenge && !challengeAware {
			failure := s.manualVerificationRequired(ctx, request, a, round, step, "post_action_observation")
			if promoter, ok := session.(interface{ PromoteResident(browser.State) error }); ok {
				if err := promoter.PromoteResident(state); err != nil {
					failure = errors.Join(failure, err)
				}
			}
			return state, false, failure
		}
		if state.Completed && hasVerifiedCheckInEvidence(state) {
			return state, true, nil
		}
		if capturer, ok := session.(browser.DOMStateCapturer); ok {
			afterDOM, domErr := capturer.CaptureDOMState(ctx, a.Goal)
			if domErr != nil {
				return state, false, domErr
			}
			if outcome, summary, matched := browser.EvaluateDOMTransition(beforeDOM, afterDOM, actionExecuted, a.AllowedOrigins); matched {
				state.URL, state.Completed, state.Outcome = afterDOM.URL, true, outcome
				state.EvidenceLevel, state.EvidenceSummary = provider.EvidenceDOMState, summary
				return state, true, nil
			}
		}
		if i+1 < browserActionSettleChecks {
			if err := s.options.Sleep(ctx, s.options.PollInterval); err != nil {
				return state, false, err
			}
		}
	}
	return state, false, nil
}

// collectChallengeCleared 在视觉模型完成 WAF/Turnstile 交互、页面已无挑战时回传浏览器会话：
// 只带回站点的 Cookie 与一次性挑战 Token，供上层 Provider 重试；绝不声明签到成功。
func (s *Solver) collectChallengeCleared(ctx context.Context, session browser.Session, request provider.ChallengeRequest, a Access, state browser.State) (Result, error) {
	if state.URL != "" && !browser.AllowedURL(state.URL, a.AllowedOrigins) {
		return Result{}, errors.New("页面跳转超出授权来源")
	}
	result, err := s.collectUnknown(ctx, session, request, a, state, agentbrowser.EngineName)
	if err != nil {
		return Result{}, err
	}
	result.Solution.ActionExecuted = false
	result.Solution.ActionCompleted = false
	result.Solution.ActionOutcome = ""
	result.Solution.EvidenceSummary = "security challenge no longer observed; business result not confirmed here"
	// 一次性 Token 仅用于当前重试，不写入持久凭据（StorePersister 只在 SiteToken 非空时写 access_token）。
	result.Solution.Token = state.Token
	result.SiteToken = ""
	return result, nil
}

func (s *Solver) collectUnknown(ctx context.Context, session browser.Session, request provider.ChallengeRequest, a Access, state browser.State, engine string) (Result, error) {
	if state.URL != "" && !browser.AllowedURL(state.URL, a.AllowedOrigins) {
		return Result{}, errors.New("页面跳转超出授权来源")
	}
	target := request.URL
	siteCookies, err := session.Cookies(ctx, []string{target})
	if err != nil {
		return Result{}, errors.New("无法读取目标站 Cookie")
	}
	all, err := session.Cookies(ctx, a.AllowedOrigins)
	if err != nil {
		return Result{}, errors.New("无法读取轮换后的授权 Cookie")
	}
	result := Result{
		Cookies: all,
		Solution: provider.ChallengeSolution{
			ActionCompleted: false,
			ActionExecuted:  true,
			ActionOutcome:   provider.CheckInOutcomeUnknown,
			EvidenceLevel:   provider.EvidenceNone,
			EvidenceSummary: "action executed without verified network or DOM state evidence",
			Engine:          engine,
			Cookies:         map[string]string{},
			ExpiresAt:       request.ExpiresAt,
		},
	}
	for _, c := range all {
		result.Solution.CookieJar = append(result.Solution.CookieJar, provider.ChallengeCookie{Name: c.Name, Value: c.Value, Domain: c.Domain, Path: c.Path, Secure: c.Secure, HTTPOnly: c.HTTPOnly, Expires: c.Expires})
	}
	for _, c := range siteCookies {
		if _, exists := result.Solution.Cookies[c.Name]; !exists {
			result.Solution.Cookies[c.Name] = c.Value
		}
	}
	return result, nil
}

func isCheckInAction(goalKind string, decision llm.Decision, snapshot browser.Snapshot) bool {
	if goalKind != "browser_action" {
		return false
	}
	switch decision.Action {
	case llm.ActionClickRef:
		want, ok := agentbrowser.NormalizeRef(decision.Ref)
		if !ok {
			return false
		}
		for _, ref := range snapshot.Refs {
			if id, ok := agentbrowser.NormalizeRef(ref.ID); ok && id == want {
				return !ref.Disabled && browser.IsCheckInControl(ref.Role, ref.Name)
			}
		}
	case llm.ActionClickMark:
		for _, mark := range snapshot.Marks {
			if mark.ID == decision.MarkID {
				return browser.IsCheckInControl("", mark.Text)
			}
		}
	}
	return false
}

func classifyFatalAgentBrowserError(err error) *ClassifiedError {
	var abErr *agentbrowser.Error
	if !errors.As(err, &abErr) || abErr == nil {
		return nil
	}
	switch abErr.Category {
	case agentbrowser.CategoryUnavailable,
		agentbrowser.CategorySharedCDPUnsupported,
		agentbrowser.CategoryTargetBindingFailed,
		agentbrowser.CategoryOriginViolation:
		return &ClassifiedError{Category: string(abErr.Category), Message: abErr.Message}
	default:
		return nil
	}
}

func classifyPageVerificationError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, provider.ErrManualVerificationRequired) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	var audit *auditError
	var classified *ClassifiedError
	if errors.As(err, &audit) || (errors.As(err, &classified) && classified != nil) {
		return err // Keep any joined audit error visible to the proxy loop.
	}
	if fatal := classifyFatalAgentBrowserError(err); fatal != nil {
		return fatal
	}
	return nil
}

func evidenceTraceExtra(state browser.State, engine string) map[string]any {
	extra := map[string]any{}
	if engine != "" {
		extra["engine"] = engine
	}
	if state.Outcome != "" {
		extra["outcome"] = string(state.Outcome)
	}
	if state.EvidenceLevel != "" {
		extra["evidence_level"] = string(state.EvidenceLevel)
	}
	if state.EvidenceSummary != "" {
		extra["evidence_summary"] = state.EvidenceSummary
	}
	if len(extra) == 0 {
		return nil
	}
	return extra
}

// documentRoute emits fixed diagnostic labels only. Do not log arbitrary paths,
// query strings, fragments or hostnames supplied by a site.
func documentRoute(current, target string) string {
	if u, err := url.Parse(current); err == nil {
		path := strings.TrimRight(u.Path, "/")
		switch {
		case strings.HasSuffix(path, "/api/v1/auth/login"), strings.HasSuffix(path, "/api/v1/auth/login/2fa"):
			return "login_api"
		case strings.HasSuffix(path, "/login"):
			return "login"
		}
	}
	if current != "" && sameURLPath(current, target) {
		return "target"
	}
	return "other"
}

func sameURLPath(a, b string) bool {
	ua, errA := url.Parse(strings.TrimSpace(a))
	ub, errB := url.Parse(strings.TrimSpace(b))
	if errA != nil || errB != nil {
		return false
	}
	return strings.EqualFold(ua.Scheme, ub.Scheme) &&
		strings.EqualFold(ua.Host, ub.Host) &&
		strings.TrimRight(ua.Path, "/") == strings.TrimRight(ub.Path, "/")
}

func (s *Solver) collect(ctx context.Context, session browser.Session, request provider.ChallengeRequest, a Access, state browser.State, actionExecuted bool) (Result, error) {
	if !state.Completed || !browser.AllowedURL(state.URL, a.AllowedOrigins) {
		return Result{}, errors.New("无可信的授权页面成功证据")
	}
	if a.Goal.Kind == "browser_action" && !hasVerifiedCheckInEvidence(state) {
		return Result{}, errors.New("缺少可信的业务签到确认")
	}
	if a.Goal.Kind == "oauth" {
		current, err := url.Parse(state.URL)
		expected, expectedErr := url.Parse(a.Goal.CallbackURL)
		if err != nil || expectedErr != nil || current.Scheme != expected.Scheme || current.Host != expected.Host || current.Path != expected.Path || current.Query().Get("state") != a.Goal.OAuthState || current.Query().Get("code") == "" || current.Query().Get("code") != state.Code || current.Query().Get("error") != "" {
			return Result{}, errors.New("OAuth 回调或 state 校验失败")
		}
	}
	target := request.URL
	if a.Goal.CallbackURL != "" {
		target = a.Goal.CallbackURL
	}
	siteCookies, err := session.Cookies(ctx, []string{target})
	if err != nil {
		return Result{}, errors.New("无法读取目标站 Cookie")
	}
	all, err := session.Cookies(ctx, a.AllowedOrigins)
	if err != nil {
		return Result{}, errors.New("无法读取轮换后的授权 Cookie")
	}
	result := Result{Cookies: all, Solution: provider.ChallengeSolution{Cookies: map[string]string{}, Code: state.Code, ExpiresAt: request.ExpiresAt}}
	for _, c := range all {
		result.Solution.CookieJar = append(result.Solution.CookieJar, provider.ChallengeCookie{Name: c.Name, Value: c.Value, Domain: c.Domain, Path: c.Path, Secure: c.Secure, HTTPOnly: c.HTTPOnly, Expires: c.Expires})
	}
	for _, c := range siteCookies {
		if _, exists := result.Solution.Cookies[c.Name]; !exists {
			result.Solution.Cookies[c.Name] = c.Value
		}
	}
	result.Solution.ActionCompleted = a.Goal.Kind == "browser_action" && state.Completed
	result.Solution.Engine = agentbrowser.EngineName
	if a.Goal.Kind == "browser_action" {
		outcome := state.Outcome
		result.Solution.ActionOutcome = outcome
		result.Solution.EvidenceLevel = state.EvidenceLevel
		result.Solution.EvidenceSummary = state.EvidenceSummary
		result.Solution.ActionExecuted = actionExecuted
	}
	result.SiteToken = state.SiteToken
	if a.Goal.Kind == "oauth" && result.SiteToken == "" {
		result.SiteToken = state.Token
	} else if a.Goal.Kind != "oauth" {
		result.Solution.Token = state.Token
	}
	return result, nil
}

func (s *Solver) trace(ctx context.Context, request provider.ChallengeRequest, a Access, round, step int, action, status, model string, start time.Time, decision *llm.Decision, image []byte, extra map[string]any) error {
	if s.options.Store == nil {
		return nil
	}
	metadata := map[string]any{"round": round, "step": step, "action": action, "model": model, "duration_ms": s.options.Now().Sub(start).Milliseconds()}
	for k, v := range extra {
		metadata[k] = v
	}
	if decision != nil {
		switch decision.Action {
		case llm.ActionClickRef:
			if ref, ok := agentbrowser.NormalizeRef(decision.Ref); ok {
				metadata["ref"] = ref
			}
		case llm.ActionFill, llm.ActionType:
			if ref, ok := agentbrowser.NormalizeRef(decision.Ref); ok {
				metadata["ref"] = ref
			}
			if decision.MarkID > 0 {
				metadata["mark_id"] = decision.MarkID
			}
		case llm.ActionClickMark:
			if decision.MarkID > 0 {
				metadata["mark_id"] = decision.MarkID
			}
		case llm.ActionClick:
			metadata["x"], metadata["y"] = decision.X, decision.Y
		case llm.ActionDrag:
			metadata["x"], metadata["y"], metadata["x2"], metadata["y2"] = decision.X, decision.Y, decision.X2, decision.Y2
		case llm.ActionScroll:
			if decision.Direction == "up" || decision.Direction == "down" {
				metadata["direction"] = decision.Direction
			}
		case llm.ActionPress:
			if decision.Key == "Enter" || decision.Key == "Space" || decision.Key == "Tab" || decision.Key == "Escape" {
				metadata["key"] = decision.Key
			}
		}
		if decision.Confidence >= 0 && decision.Confidence <= 1 {
			metadata["confidence"] = decision.Confidence
		}
	}
	// 不存 reason/text、页面 URL、响应正文、密码或 OTP；只保存结构化动作坐标与脱敏错误分类。
	evidence := []byte(nil)
	retainScreenshots := s.options.SaveScreenshots
	var configured bool
	var preference struct {
		RetainRedactedScreenshots bool `json:"retain_redacted_screenshots"`
	}
	if exists, settingErr := s.options.Store.GetSetting(ctx, "dashboard_preferences", &preference); settingErr != nil {
		return &auditError{settingErr}
	} else if exists {
		configured = true
		retainScreenshots = preference.RetainRedactedScreenshots
	}
	// Persist only the screenshot returned by the existing redaction pipeline.
	// Explicit saved preferences override the legacy environment default.
	if retainScreenshots && len(image) > 0 && (configured || s.options.SaveScreenshots) {
		// Keep evidence within the storage/API limit. The browser has already
		// applied its privacy overlay before producing this PNG. Decode and
		// re-encode only pixels, then downsample if needed.
		evidence = compactRedactedPNG(image, 2<<20)
	}
	_, err := s.options.Store.SaveChallengeTrace(ctx, storage.ChallengeTrace{AccountID: a.AccountID, ChallengeType: visualCategory(a.Goal.Kind), Status: status, Metadata: metadata, Evidence: evidence, CreatedAt: s.options.Now()})
	if err != nil {
		return &auditError{err}
	}
	return nil
}

func compactRedactedPNG(raw []byte, maxBytes int) []byte {
	if len(raw) == 0 || len(raw) <= maxBytes {
		return raw
	}
	decoded, err := png.Decode(bytes.NewReader(raw))
	if err != nil {
		return nil
	}
	current := decoded
	for i := 0; i < 8; i++ {
		bounds := current.Bounds()
		w, h := max(1, bounds.Dx()/2), max(1, bounds.Dy()/2)
		scaled := image.NewRGBA(image.Rect(0, 0, w, h))
		for y := 0; y < h; y++ {
			for x := 0; x < w; x++ {
				sx := bounds.Min.X + x*bounds.Dx()/w
				sy := bounds.Min.Y + y*bounds.Dy()/h
				scaled.Set(x, y, current.At(sx, sy))
			}
		}
		var out bytes.Buffer
		encoder := png.Encoder{CompressionLevel: png.BestCompression}
		if encoder.Encode(&out, scaled) != nil {
			return nil
		}
		if out.Len() <= maxBytes {
			return out.Bytes()
		}
		current = scaled
	}
	return nil
}

func reloadURL(currentURL, fallbackURL string, allowedOrigins []string) string {
	candidate := strings.TrimSpace(currentURL)
	if candidate == "" || !browser.AllowedURL(candidate, allowedOrigins) {
		return fallbackURL
	}
	parsed, err := url.Parse(candidate)
	if err != nil {
		return fallbackURL
	}
	q := parsed.Query()
	if q.Has("__cf_chl_rt_tk") {
		q.Del("__cf_chl_rt_tk")
		parsed.RawQuery = q.Encode()
	}
	return parsed.String()
}

func vlmErrorMessage(category string) string {
	switch llm.ErrorCategory(category) {
	case llm.ErrCategoryTimeout:
		return "视觉模型请求超时"
	case llm.ErrCategoryMaxTokensExhausted:
		return "视觉模型输出被 max_tokens 截断"
	case llm.ErrCategoryHTTP4xx:
		return "视觉模型返回客户端错误"
	case llm.ErrCategoryHTTP5xx:
		return "视觉模型返回服务端错误"
	case llm.ErrCategoryParseError:
		return "视觉模型响应解析失败"
	case llm.ErrCategoryInvalidAction:
		return "视觉模型返回非法动作"
	case llm.ErrCategoryNetworkError:
		return "视觉模型网络请求失败"
	default:
		return "所有视觉模型均不可用或返回非法动作"
	}
}

func visualCategory(kind string) string {
	switch kind {
	case "waf", "turnstile", "oauth", "browser_action", "slider":
		return kind
	default:
		return "page_interaction"
	}
}

// CookieHeader 只用于可信调用方将同一域的 Cookie 转成现有凭据格式。
func CookieHeader(cookies []browser.Cookie, rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	ordered := append([]browser.Cookie(nil), cookies...)
	sort.SliceStable(ordered, func(i, j int) bool { return len(ordered[i].Path) > len(ordered[j].Path) })
	parts := []string{}
	for _, c := range ordered {
		domain := strings.TrimPrefix(c.Domain, ".")
		if u.Hostname() != domain && !(strings.HasPrefix(c.Domain, ".") && strings.HasSuffix(u.Hostname(), "."+domain)) {
			continue
		}
		if c.Secure && u.Scheme != "https" || !c.Expires.IsZero() && !c.Expires.After(time.Now()) {
			continue
		}
		path := c.Path
		if path == "" {
			path = "/"
		}
		requestPath := u.Path
		if requestPath == "" {
			requestPath = "/"
		}
		if requestPath != path && !(strings.HasPrefix(requestPath, path) && (strings.HasSuffix(path, "/") || strings.HasPrefix(strings.TrimPrefix(requestPath, path), "/"))) {
			continue
		}
		if c.Name == "" || strings.ContainsAny(c.Name, ";=\r\n \t") || strings.ContainsAny(c.Value, ";\r\n") {
			continue
		}
		parts = append(parts, c.Name+"="+c.Value)
	}
	return strings.Join(parts, "; ")
}

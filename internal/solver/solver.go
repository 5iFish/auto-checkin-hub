// Package solver 实现本地浏览器、视觉模型、代理重试与审计组成的有界交互闭环。
package solver

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/url"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/browser"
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
	AutoVerify         bool
	CredentialVersions map[string]uint64
	CredentialValues   map[string][]byte
	RuntimeState       storage.AccountRuntimeState
	RuntimeVersion     uint64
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
	Persist                     func(context.Context, Access, Result) error
	MaxSteps                    int
	PassiveChecks               int
	TurnstilePassiveChecks      int
	PollInterval                time.Duration
	Timeout                     time.Duration
	MaxProxyAttempts            int
	SaveScreenshots             bool
	ChallengeTraceRetentionDays int
	ChallengeTraceMaxRows       int
	Now                         func() time.Time
	Sleep                       func(context.Context, time.Duration) error
}

const (
	defaultTurnstileWaitSteps       = 12
	defaultChallengeWaitTimeout     = 75 * time.Second
	challengeWaitIncrement          = 2 * time.Second
	browserActionSettleChecks       = 3
	postLoginWaitChecks             = 5
	maxConsecutiveVLMFailures       = 3
	maxConsecutiveUnverifiedDone    = 3
	maxConsecutiveStaticRetries     = 2
	maxConsecutiveNoProgressScrolls = 2
	maxServerErrorReloads           = 2
	proxyProbeTimeout               = 10 * time.Second
)

func defaultSolverTimeout() time.Duration {
	return config.Default().Solver.Timeout
}

type Solver struct {
	options                   Options
	saveScreenshots           atomic.Bool
	saveScreenshotsOverridden atomic.Bool
}

var _ provider.ChallengeSolver = (*Solver)(nil)

func (s *Solver) SetSaveScreenshots(enabled bool) {
	s.saveScreenshots.Store(enabled)
	s.saveScreenshotsOverridden.Store(true)
}

func (s *Solver) SaveScreenshots() bool {
	if s.saveScreenshotsOverridden.Load() {
		return s.saveScreenshots.Load()
	}
	return s.options.SaveScreenshots
}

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
	s := &Solver{options: options}
	s.SetSaveScreenshots(options.SaveScreenshots)
	return s, nil
}

func defaultAccess(ctx context.Context, request provider.ChallengeRequest) (Access, error) {
	origin, err := browser.Origin(request.URL)
	if err != nil {
		return Access{}, err
	}
	// 当前 provider 接口不携带账号信息。默认只允许匿名访问该精确来源；
	// 生产接线必须通过 Resolver 提供真实账号身份与登录凭据。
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
		// 浏览器超时或本地启动失败不得在同一次求解内立即重拉新浏览器。
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			return Result{}, err
		}
		var conn *connectionError
		if errors.As(err, &conn) && conn.category == "browser_open_failed" {
			return Result{}, err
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
	return []storage.Proxy{{}}, nil
}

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
	for _, val := range a.CredentialValues {
		if raw := strings.TrimSpace(string(val)); len(raw) >= 8 {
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
	res, runErr := newRoundFSM(s, request, a, session, round, start).run(ctx)
	if runErr == nil {
		if completer, ok := session.(interface{ MarkCompleted() }); ok {
			completer.MarkCompleted()
		}
	}
	return res, runErr
}

// collectChallengeCleared 在视觉模型完成 WAF/Turnstile 交互、页面已无挑战时回传浏览器会话：
// 只带回站点的 Cookie 与一次性挑战 Token，供上层 Provider 重试；绝不声明签到成功。
func (s *Solver) collectChallengeCleared(ctx context.Context, session browser.Session, request provider.ChallengeRequest, a Access, state browser.State) (Result, error) {
	if state.URL != "" && !browser.AllowedURL(state.URL, a.AllowedOrigins) {
		return Result{}, errors.New("页面跳转超出授权来源")
	}
	result, err := s.collectUnknown(ctx, session, request, a, state, browser.EngineName)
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
	result.Solution.Engine = browser.EngineName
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

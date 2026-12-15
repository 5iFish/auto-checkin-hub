// Package solver 实现本地浏览器、视觉模型、代理重试与审计组成的有界交互闭环。
package solver

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/browser"
	"github.com/5iFish/auto-checkin-hub/internal/browser/agentbrowser"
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
	MaxProxyAttempts       int
	SaveScreenshots        bool
	Now                    func() time.Time
	Sleep                  func(context.Context, time.Duration) error
}

const (
	defaultTimeout            = 5 * time.Minute
	defaultTurnstileWaitSteps = 12
	maxConsecutiveVLMFailures = 3
	maxServerErrorReloads     = 2
)

// ClassifiedError represents a sanitized, categorized solver failure safe for logs and alerts.
type ClassifiedError struct {
	Category string
	Message  string
}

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
		return "browser_connection_error: " + conn.message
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
	raw := strings.TrimSpace(os.Getenv("ACH_SOLVER_TIMEOUT"))
	if raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d > 0 {
			return d
		}
		if secs, err := strconv.Atoi(raw); err == nil && secs > 0 {
			return time.Duration(secs) * time.Second
		}
	}
	return defaultTimeout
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
		if _, err := s.options.Store.CleanupChallengeTraces(ctx, s.options.Now()); err != nil {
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
					return Result{}, errors.New("无法持久化浏览器登录态")
				}
			}
			return result, nil
		}
		last = err
		var connection *connectionError
		if errors.As(err, &connection) && s.options.Store != nil && p.ID != 0 {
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
	if s.options.Store == nil {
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
	all, err := s.options.Store.ListProxies(ctx)
	if err != nil {
		return nil, err
	}
	candidates := []storage.Proxy{}
	configured := false
	for _, p := range all {
		if p.AccountID != 0 && p.AccountID != accountID {
			continue
		}
		if p.Enabled {
			configured = true
			if p.Healthy {
				candidates = append(candidates, p)
			}
		}
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		specificI := accountID != 0 && candidates[i].AccountID == accountID
		specificJ := accountID != 0 && candidates[j].AccountID == accountID
		if specificI != specificJ {
			return specificI
		}
		return candidates[i].Priority < candidates[j].Priority
	})
	if len(candidates) == 0 {
		if configured {
			return nil, errors.New("配置的代理均不可用，禁止静默直连")
		}
		return []storage.Proxy{{}}, nil
	}
	if len(candidates) > s.options.MaxProxyAttempts {
		candidates = candidates[:s.options.MaxProxyAttempts]
	}
	return candidates, nil
}

type connectionError struct{ message string }

func (e *connectionError) Error() string { return e.message }

type auditError struct{ err error }

func (e *auditError) Error() string { return "无法写入交互审计记录" }
func (e *auditError) Unwrap() error { return e.err }

func (s *Solver) round(ctx context.Context, request provider.ChallengeRequest, a Access, p storage.Proxy, round int) (Result, error) {
	opts := browser.OpenOptions{ProfileKey: a.ProfileKey, AllowedOrigins: a.AllowedOrigins, Goal: a.Goal}
	if p.ID != 0 {
		opts.Proxy = &browser.Proxy{URL: p.URL, Username: p.Username, Password: p.Password}
	}
	for _, login := range a.Logins {
		opts.SensitiveValues = append(opts.SensitiveValues, login.Input.Username, login.Input.Password, login.TOTPSecret)
	}
	for _, c := range a.Cookies {
		if browser.ShouldRedactCookieValue(c.Value) {
			opts.SensitiveValues = append(opts.SensitiveValues, c.Value)
		}
	}
	start := s.options.Now()
	session, err := s.options.Browser.Open(ctx, opts)
	if err != nil {
		if e := s.trace(ctx, request, a, round, 0, "open", "failed", "", start, nil, nil, nil); e != nil {
			return Result{}, e
		}
		return Result{}, &connectionError{"无法打开浏览器会话"}
	}
	defer session.Close()
	if err := session.SetCookies(ctx, a.Cookies); err != nil {
		return Result{}, errors.New("无法注入授权 Cookie")
	}
	if err := session.Navigate(ctx, request.URL); err != nil {
		if e := s.trace(ctx, request, a, round, 0, "navigate", "failed", "", start, nil, nil, nil); e != nil {
			return Result{}, e
		}
		return Result{}, &connectionError{"浏览器导航失败"}
	}
	// L2：只使用本地观测和等待，不调用视觉模型；检测到 Turnstile/Cloudflare 质询时适当延长被动等待。
	passiveLimit := s.options.PassiveChecks
	if a.Goal.Kind == "turnstile" && s.options.TurnstilePassiveChecks > passiveLimit {
		passiveLimit = s.options.TurnstilePassiveChecks
	}
	for i := 0; i < passiveLimit; i++ {
		state, err := session.Observe(ctx, a.Goal)
		if err != nil {
			if ctx.Err() != nil {
				return Result{}, ctx.Err()
			}
			break
		}
		if state.Completed {
			if err := s.trace(ctx, request, a, round, 0, "passive", "done", "", start, nil, nil, nil); err != nil {
				return Result{}, err
			}
			return s.collect(ctx, session, request, a, state)
		}
		if state.DocumentStatus >= 500 {
			break
		}
		if state.LoginRequired || state.TOTPRequired || a.Goal.Kind == "browser_action" {
			break
		}
		if state.Challenge && s.options.TurnstilePassiveChecks > passiveLimit {
			passiveLimit = s.options.TurnstilePassiveChecks
		}
		if err := s.options.Sleep(ctx, s.options.PollInterval); err != nil {
			return Result{}, err
		}
	}
	if err := s.trace(ctx, request, a, round, 0, "passive", "pending", "", start, nil, nil, nil); err != nil {
		return Result{}, err
	}
	loginAttempts := map[string]int{}
	modelOffset := 0
	consecutiveVLMFailures := 0
	serverErrRetries := 0
	var lastVLMError *ClassifiedError
	var beforeDOM *browser.DOMSnapshot
	actionExecuted := false
	loginOccurred := false
	loginRelocated := false
	for step := 1; step <= s.options.MaxSteps; step++ {
		if ctx.Err() != nil {
			return Result{}, ctx.Err()
		}
		start = s.options.Now()
		state, err := session.Observe(ctx, a.Goal)
		if err != nil {
			if e := s.trace(ctx, request, a, round, step, "observe", "failed", "", start, nil, nil, nil); e != nil {
				return Result{}, e
			}
			if err := s.options.Sleep(ctx, s.options.PollInterval); err != nil {
				return Result{}, err
			}
			continue
		}
		if state.Completed {
			extra := evidenceTraceExtra(state, "")
			if err := s.trace(ctx, request, a, round, step, "observe", "done", "", start, nil, nil, extra); err != nil {
				return Result{}, err
			}
			return s.collect(ctx, session, request, a, state)
		}
		if !browser.AllowedURL(state.URL, a.AllowedOrigins) {
			return Result{}, errors.New("页面跳转超出授权来源")
		}
		if state.DocumentStatus >= 500 {
			serverErrRetries++
			category := fmt.Sprintf("origin_http_%d", state.DocumentStatus)
			status := "retry"
			if serverErrRetries > maxServerErrorReloads {
				status = "failed"
			}
			extra := map[string]any{
				"error_category": category,
				"http_status":    state.DocumentStatus,
				"retry_count":    serverErrRetries,
			}
			if e := s.trace(ctx, request, a, round, step, "http_5xx", status, "", start, nil, nil, extra); e != nil {
				return Result{}, e
			}
			if serverErrRetries > maxServerErrorReloads {
				return Result{}, &ClassifiedError{
					Category: category,
					Message:  fmt.Sprintf("目标站点持续返回 HTTP %d", state.DocumentStatus),
				}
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
				if e := s.trace(ctx, request, a, round, step, "reload", "failed", "", start, nil, nil, extra); e != nil {
					return Result{}, e
				}
				return Result{}, &ClassifiedError{
					Category: category,
					Message:  fmt.Sprintf("目标站点返回 HTTP %d 且重载失败", state.DocumentStatus),
				}
			}
			continue
		}
		if state.DocumentStatus > 0 && state.DocumentStatus < 500 {
			serverErrRetries = 0
		}
		if state.LoginRequired || state.TOTPRequired {
			handled, err := s.localLogin(ctx, session, a, state, loginAttempts)
			status := "pending"
			if err != nil {
				status = "failed"
			}
			if handled {
				status = "submitted"
				loginOccurred = true
			}
			if e := s.trace(ctx, request, a, round, step, "local_login", status, "", start, nil, nil, nil); e != nil {
				return Result{}, e
			}
			if err != nil {
				return Result{}, err
			}
			if handled {
				if err := s.options.Sleep(ctx, s.options.PollInterval); err != nil {
					return Result{}, err
				}
				continue
			}
			return Result{}, errors.New("页面需要未配置的本地登录凭据")
		}
		if a.Goal.Kind == "browser_action" && loginOccurred && !loginRelocated && !sameURLPath(state.URL, request.URL) {
			loginRelocated = true
			if navErr := session.Navigate(ctx, request.URL); navErr == nil {
				beforeDOM = nil
				continue
			}
		}
		if s.options.Vision == nil {
			return Result{}, errors.New("页面需要视觉模型但未配置")
		}
		snapshot, err := session.Snapshot(ctx)
		if err != nil {
			if classified := classifyFatalAgentBrowserError(err); classified != nil {
				extra := map[string]any{"engine": agentbrowser.EngineName, "error_category": classified.Category}
				if e := s.trace(ctx, request, a, round, step, "snapshot", "failed", "", start, nil, nil, extra); e != nil {
					return Result{}, e
				}
				return Result{}, classified
			}
			if e := s.trace(ctx, request, a, round, step, "snapshot", "failed", "", start, nil, nil, map[string]any{"engine": agentbrowser.EngineName}); e != nil {
				return Result{}, e
			}
			continue
		}
		engineName := snapshot.Engine
		if engineName == "" {
			engineName = agentbrowser.EngineName
		}
		if a.Goal.Kind == "browser_action" && beforeDOM == nil && snapshot.DOMState != nil {
			beforeDOM = snapshot.DOMState
			if outcome, summary, matched := browser.EvaluateDOMTransition(nil, beforeDOM, false, a.AllowedOrigins); matched {
				verified := state
				verified.URL = beforeDOM.URL
				verified.Completed = true
				verified.Outcome = outcome
				verified.EvidenceLevel = provider.EvidenceDOMState
				verified.EvidenceSummary = summary
				extra := evidenceTraceExtra(verified, engineName)
				if err := s.trace(ctx, request, a, round, step, "verify", string(outcome), "", start, nil, snapshot.Image, extra); err != nil {
					return Result{}, err
				}
				return s.collect(ctx, session, request, a, verified)
			}
		}
		// 不使用 request.PageText、Metadata、Image 或任意提示词作为模型上下文；
		// 仅传递经 agent-browser 本地严格脱敏并包裹不可信数据边界的快照与遮罩截图。
		visual := llm.DecisionRequest{
			Image:         snapshot.Image,
			MIMEType:      snapshot.MIMEType,
			Challenge:     visualCategory(a.Goal.Kind),
			SnapshotText:  snapshot.UntrustedBlock,
			Refs:          snapshot.Refs,
			Marks:         snapshot.Marks,
			Width:         snapshot.Width,
			Height:        snapshot.Height,
			Attempt:       step,
			StartProvider: modelOffset,
		}
		decision, model, err := s.options.Vision.Decide(ctx, visual)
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
			if e := s.trace(ctx, request, a, round, step, "model", "invalid", model, start, nil, snapshot.Image, map[string]any{"engine": engineName, "error_category": string(llm.ErrCategoryInvalidAction)}); e != nil {
				return Result{}, e
			}
			continue
		}
		status := "executed"
		var fatalExecErr *ClassifiedError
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
			} else if isCheckInAction(a.Goal.Kind, decision, snapshot) {
				actionExecuted = true
			}
		}
		if err != nil {
			status = "failed"
			modelOffset++
		}
		if decision.Action == llm.ActionRetry || decision.Action == llm.ActionDone {
			modelOffset++
		}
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
		if err := s.options.Sleep(ctx, s.options.PollInterval); err != nil {
			return Result{}, err
		}
		if a.Goal.Kind == "browser_action" && (actionExecuted || decision.Action == llm.ActionDone) {
			verified, matched, verifyErr := s.verifyPageCheckIn(ctx, session, a, beforeDOM, actionExecuted)
			if verifyErr != nil {
				if classified := classifyFatalAgentBrowserError(verifyErr); classified != nil {
					return Result{}, classified
				}
			}
			if matched {
				extra := evidenceTraceExtra(verified, engineName)
				if e := s.trace(ctx, request, a, round, step, "verify", string(verified.Outcome), model, s.options.Now(), nil, nil, extra); e != nil {
					return Result{}, e
				}
				return s.collect(ctx, session, request, a, verified)
			}
			// 若模型声称 done 但本地 Tier 1 / Tier 2 均未命中，且确实执行过交互动作，
			// 则交由上层 Provider 结合 Tier 3 额度增量作最终有界裁决（绝不凭模型口头 done 判成功）。
			if decision.Action == llm.ActionDone && actionExecuted {
				extra := map[string]any{
					"engine":           engineName,
					"outcome":          string(provider.CheckInOutcomeUnknown),
					"evidence_level":   string(provider.EvidenceNone),
					"evidence_summary": "model reported done without verified network or DOM evidence",
				}
				if e := s.trace(ctx, request, a, round, step, "verify", "unknown", model, s.options.Now(), nil, nil, extra); e != nil {
					return Result{}, e
				}
				return s.collectUnknown(ctx, session, request, a, verified, engineName)
			}
		}
	}
	// 最后一步触发的动作仍需一次本地检查，不再消耗模型 Token。
	if a.Goal.Kind == "browser_action" {
		verified, matched, verifyErr := s.verifyPageCheckIn(ctx, session, a, beforeDOM, actionExecuted)
		if verifyErr != nil {
			if classified := classifyFatalAgentBrowserError(verifyErr); classified != nil {
				return Result{}, classified
			}
		}
		if matched {
			extra := evidenceTraceExtra(verified, agentbrowser.EngineName)
			if err := s.trace(ctx, request, a, round, s.options.MaxSteps, "verify", string(verified.Outcome), "", s.options.Now(), nil, nil, extra); err != nil {
				return Result{}, err
			}
			return s.collect(ctx, session, request, a, verified)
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
	}
	state, err := session.Observe(ctx, a.Goal)
	if err == nil && state.Completed {
		extra := evidenceTraceExtra(state, agentbrowser.EngineName)
		if err := s.trace(ctx, request, a, round, s.options.MaxSteps, "verify", "done", "", s.options.Now(), nil, nil, extra); err != nil {
			return Result{}, err
		}
		return s.collect(ctx, session, request, a, state)
	}
	if err := s.trace(ctx, request, a, round, s.options.MaxSteps, "budget", "exhausted", "", s.options.Now(), nil, nil, map[string]any{"engine": agentbrowser.EngineName}); err != nil {
		return Result{}, err
	}
	if lastVLMError != nil {
		return Result{}, lastVLMError
	}
	return Result{}, errors.New("交互步数已达到上限，未获得可信成功证据")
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

func (s *Solver) verifyPageCheckIn(ctx context.Context, session browser.Session, a Access, beforeDOM *browser.DOMSnapshot, actionExecuted bool) (browser.State, bool, error) {
	state, err := session.Observe(ctx, a.Goal)
	if err != nil {
		return browser.State{}, false, err
	}
	if state.Completed {
		if state.Outcome == "" {
			state.Outcome = provider.CheckInOutcomeSucceeded
		}
		if state.EvidenceLevel == "" {
			state.EvidenceLevel = provider.EvidenceNetwork
		}
		return state, true, nil
	}
	if capturer, ok := session.(browser.DOMStateCapturer); ok {
		afterDOM, domErr := capturer.CaptureDOMState(ctx, a.Goal)
		if domErr != nil {
			return state, false, domErr
		}
		if outcome, summary, matched := browser.EvaluateDOMTransition(beforeDOM, afterDOM, actionExecuted, a.AllowedOrigins); matched {
			state.URL = afterDOM.URL
			state.Completed = true
			state.Outcome = outcome
			state.EvidenceLevel = provider.EvidenceDOMState
			state.EvidenceSummary = summary
			return state, true, nil
		}
	}
	return state, false, nil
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

func isInteractiveAction(action llm.Action) bool {
	switch action {
	case llm.ActionClickRef, llm.ActionClick, llm.ActionDrag, llm.ActionPress, llm.ActionFill, llm.ActionType, llm.ActionClickMark:
		return true
	default:
		return false
	}
}

func isCheckInAction(goalKind string, decision llm.Decision, snapshot browser.Snapshot) bool {
	if goalKind != "browser_action" {
		return isInteractiveAction(decision.Action)
	}
	switch decision.Action {
	case llm.ActionClickRef:
		want, ok := agentbrowser.NormalizeRef(decision.Ref)
		if ok {
			for _, ref := range snapshot.Refs {
				if id, ok := agentbrowser.NormalizeRef(ref.ID); ok && id == want {
					if isDismissOrNonCheckInControl(ref.Name) {
						return false
					}
					break
				}
			}
		}
		return true
	case llm.ActionClick, llm.ActionPress, llm.ActionClickMark:
		return true
	default:
		// Typing, filling forms, scrolling, waiting, or dragging are not check-in click actions.
		return false
	}
}

func isDismissOrNonCheckInControl(raw string) bool {
	name := strings.ToLower(strings.TrimSpace(raw))
	if name == "" {
		return false
	}
	for _, keep := range []string{"签到", "打卡", "领取", "check in", "check-in", "claim", "reward", "bonus", "sign in"} {
		if strings.Contains(name, keep) {
			return false
		}
	}
	for _, dismiss := range []string{
		"关闭", "取消", "跳过", "稍后再说", "知道了", "我知道了", "不再提示", "暂不",
		"close", "cancel", "dismiss", "skip", "got it", "later", "no thanks", "accept cookies", "reject",
	} {
		if name == dismiss || strings.Contains(name, dismiss) {
			return true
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

func (s *Solver) collect(ctx context.Context, session browser.Session, request provider.ChallengeRequest, a Access, state browser.State) (Result, error) {
	if !state.Completed || !browser.AllowedURL(state.URL, a.AllowedOrigins) {
		return Result{}, errors.New("无可信的授权页面成功证据")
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
		if outcome == "" && state.Completed {
			outcome = provider.CheckInOutcomeSucceeded
		}
		result.Solution.ActionOutcome = outcome
		result.Solution.EvidenceLevel = state.EvidenceLevel
		result.Solution.EvidenceSummary = state.EvidenceSummary
		result.Solution.ActionExecuted = state.Completed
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
		if decision.Ref != "" {
			metadata["ref"] = decision.Ref
		}
		if decision.Direction != "" {
			metadata["direction"] = decision.Direction
		}
		if decision.Key != "" {
			metadata["key"] = decision.Key
		}
		metadata["mark_id"] = decision.MarkID
		metadata["x"] = decision.X
		metadata["y"] = decision.Y
		metadata["x2"] = decision.X2
		metadata["y2"] = decision.Y2
		metadata["confidence"] = decision.Confidence
	}
	// 不存 reason/text、页面 URL、响应正文、密码或 OTP；只保存结构化动作坐标与脱敏错误分类。
	evidence := []byte(nil)
	if s.options.SaveScreenshots && len(image) <= 2<<20 {
		evidence = image
	}
	_, err := s.options.Store.SaveChallengeTrace(ctx, storage.ChallengeTrace{AccountID: a.AccountID, ChallengeType: visualCategory(a.Goal.Kind), Status: status, Metadata: metadata, Evidence: evidence, CreatedAt: s.options.Now()})
	if err != nil {
		return &auditError{err}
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

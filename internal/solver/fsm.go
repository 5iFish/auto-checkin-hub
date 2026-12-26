package solver

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/browser"
	"github.com/5iFish/auto-checkin-hub/internal/llm"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

type fsmState string

const (
	fsmObserving           fsmState = "observing"
	fsmTurnstileWaiting    fsmState = "turnstile_waiting"
	fsmLocalAuthFilling    fsmState = "local_auth_filling"
	fsmVLMPlanning         fsmState = "vlm_planning"
	fsmActionExecuting     fsmState = "action_executing"
	fsmPostActionVerifying fsmState = "post_action_verifying"
)

type roundFSM struct {
	solver  *Solver
	request provider.ChallengeRequest
	access  Access
	session browser.Session
	round   int

	// challengeAware 让所有目标（含登录/签到页）在账号显式授权时，把检测到的交互挑战
	// 交给视觉模型处理，而不是立刻转人工；未授权账号一律保持 fail-closed。
	challengeAware bool
	// autoVerify 表示该目标本身就是 WAF/Turnstile 挑战：挑战解除即视为本次求解完成。
	autoVerify bool

	phase     fsmState
	step      int
	stepStart time.Time

	lastRoute         string
	lastStatus        int
	lastObservedState browser.State

	loginAttempts    map[string]int
	serverErrRetries int
	beforeDOM        *browser.DOMSnapshot
	actionExecuted   bool
	domAction        bool
	loginOccurred    bool
	loginRelocated   bool

	turnstile turnstileWaitState
	guard     loopGuard

	// Per-step handoff across fsmObserving -> fsmVLMPlanning -> fsmActionExecuting -> fsmPostActionVerifying.
	currentState    browser.State
	currentSnapshot browser.Snapshot
	currentEngine   string
	snapDuration    time.Duration
	currentDecision llm.Decision
	currentModel    string
	vlmDuration     time.Duration
}

func newRoundFSM(s *Solver, request provider.ChallengeRequest, a Access, session browser.Session, round int, start time.Time) *roundFSM {
	challengeAware := autoVerifyChallenges(a) && s.options.Vision != nil
	return &roundFSM{
		solver:         s,
		request:        request,
		access:         a,
		session:        session,
		round:          round,
		challengeAware: challengeAware,
		autoVerify:     isSecurityChallengeGoal(a.Goal.Kind) && challengeAware,
		phase:          fsmObserving,
		step:           1,
		stepStart:      start,
		loginAttempts:  map[string]int{},
	}
}

func (f *roundFSM) advanceStep() {
	f.step++
	f.phase = fsmObserving
}

func (f *roundFSM) run(ctx context.Context) (Result, error) {
	if done, res, err := f.runPassivePhase(ctx); done {
		return res, err
	}
	f.step = 1
	f.phase = fsmObserving
	for f.step <= f.solver.options.MaxSteps {
		var (
			done bool
			res  Result
			err  error
		)
		switch f.phase {
		case fsmObserving:
			done, res, err = f.handleObserving(ctx)
		case fsmTurnstileWaiting:
			done, res, err = f.handleTurnstileWaiting(ctx)
		case fsmLocalAuthFilling:
			done, res, err = f.handleLocalAuthFilling(ctx)
		case fsmVLMPlanning:
			done, res, err = f.handleVLMPlanning(ctx)
		case fsmActionExecuting:
			done, res, err = f.handleActionExecuting(ctx)
		case fsmPostActionVerifying:
			done, res, err = f.handlePostActionVerifying(ctx)
		default:
			return Result{}, fmt.Errorf("unknown solver fsm state: %s", f.phase)
		}
		if done {
			return res, err
		}
	}
	return f.finalizeBudgetExhausted(ctx)
}

// DocumentStatus is the main frame only. Do not infer a missing page from
// API responses, text on the page or a stale success signal.
func (f *roundFSM) checkDocument(ctx context.Context, state browser.State, phase string, step int) error {
	if state.URL == "" && state.DocumentStatus == 0 {
		return nil // No observation, e.g. a transition wait that timed out.
	}
	route := documentRoute(state.URL, f.request.URL)
	if route != f.lastRoute || state.DocumentStatus != f.lastStatus {
		log.Printf("solver document account=%d goal=%s round=%d step=%d phase=%s route=%s http_status=%d", f.access.AccountID, visualCategory(f.access.Goal.Kind), f.round, step, phase, route, state.DocumentStatus)
		f.lastRoute, f.lastStatus = route, state.DocumentStatus
	}
	if state.DocumentStatus != http.StatusNotFound {
		return nil
	}
	failure := &ClassifiedError{Category: "origin_http_404", Message: "主页面返回 HTTP 404，请检查页面地址", permanent: true}
	extra := map[string]any{"phase": phase, "route": route, "http_status": state.DocumentStatus, "error_category": failure.Category}
	if err := f.solver.trace(ctx, f.request, f.access, f.round, step, "document", "failed", "", f.stepStart, nil, nil, extra); err != nil {
		return errors.Join(failure, err)
	}
	return failure
}

func (f *roundFSM) manualVerification(ctx context.Context, step int, phase string) error {
	failure := f.solver.manualVerificationRequired(ctx, f.request, f.access, f.round, step, phase)
	if f.lastObservedState.Challenge || f.lastObservedState.LoginRequired || f.lastObservedState.TOTPRequired {
		if promoter, ok := f.session.(interface{ PromoteResident(browser.State) error }); ok {
			if err := promoter.PromoteResident(f.lastObservedState); err != nil {
				return errors.Join(failure, fmt.Errorf("retain blocked browser session: %w", err))
			}
		}
	}
	return failure
}

// runPassivePhase executes L2 bounded local observation without invoking the VLM.
func (f *roundFSM) runPassivePhase(ctx context.Context) (bool, Result, error) {
	// L2：只使用本地观测和等待，不调用视觉模型；检测到 Turnstile/Cloudflare 质询时适当延长被动等待。
	// 对 browser_action 进行有界 SPA 稳定探测（最多 3 次，约 2-3s），等待前端路由从 /dashboard 跳到 /login 或挂载稳定，
	// 避免第 0 轮即退入 Step 1 在过渡页白耗一轮 VLM 推理与失效点击。
	passiveLimit := f.solver.options.PassiveChecks
	if f.access.Goal.Kind == "turnstile" && f.solver.options.TurnstilePassiveChecks > passiveLimit {
		passiveLimit = f.solver.options.TurnstilePassiveChecks
	}
	if f.access.Goal.Kind == "browser_action" && passiveLimit > browserActionSettleChecks {
		passiveLimit = browserActionSettleChecks
	}
	var prevBrowserActionURL string
	browserActionStableCount := 0
	var lastPassiveState browser.State
	var lastPassiveErr error
	for i := 0; i < passiveLimit; i++ {
		state, err := observeSession(ctx, f.session, f.access.Goal)
		if err != nil {
			if ctx.Err() != nil {
				return true, Result{}, ctx.Err()
			}
			if isSecurityChallengeGoal(f.access.Goal.Kind) && !f.autoVerify {
				lastPassiveErr = err
			}
			break
		}
		if isSecurityChallengeGoal(f.access.Goal.Kind) {
			state.Completed = false
			if !f.autoVerify {
				state.Token = ""
			}
		}
		if err := f.checkDocument(ctx, state, "passive", 0); err != nil {
			return true, Result{}, err
		}
		lastPassiveState = state
		f.lastObservedState = state
		if state.Challenge && f.solver.options.TurnstilePassiveChecks > passiveLimit {
			passiveLimit = f.solver.options.TurnstilePassiveChecks
		}
		if state.DocumentStatus >= 500 {
			break
		}
		if state.Challenge {
			// Allow bounded passive redirects to settle before escalating.
			if i+1 < passiveLimit {
				if err := f.solver.options.Sleep(ctx, f.solver.options.PollInterval); err != nil {
					return true, Result{}, err
				}
			}
			continue
		}
		if canCollectChallenge(f.access.Goal.Kind, f.autoVerify, state) {
			extra := map[string]any{"phase": "page_observation", "http_status": state.DocumentStatus, "business_confirmation": "pending", "outcome": string(provider.CheckInOutcomeUnknown), "evidence_level": string(provider.EvidenceNone)}
			if err := f.solver.trace(ctx, f.request, f.access, f.round, 0, "passive", "challenge_cleared", "", f.stepStart, nil, nil, extra); err != nil {
				return true, Result{}, err
			}
			res, err := f.solver.collectChallengeCleared(ctx, f.session, f.request, f.access, state)
			return true, res, err
		}
		if isSecurityChallengeGoal(f.access.Goal.Kind) && pageObserved(state) {
			break
		}
		if state.Completed {
			if f.access.Goal.Kind == "browser_action" && !hasVerifiedCheckInEvidence(state) {
				// Keep the normal status, stability and wait checks below.
			} else {
				if err := f.solver.trace(ctx, f.request, f.access, f.round, 0, "passive", "done", "", f.stepStart, nil, nil, nil); err != nil {
					return true, Result{}, err
				}
				res, err := f.solver.collect(ctx, f.session, f.request, f.access, state, false)
				return true, res, err
			}
		}
		if state.LoginRequired || state.TOTPRequired {
			break
		}
		if f.access.Goal.Kind == "browser_action" {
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
			if err := f.solver.options.Sleep(ctx, f.solver.options.PollInterval); err != nil {
				return true, Result{}, err
			}
		}
	}
	if lastPassiveErr != nil {
		return true, Result{}, lastPassiveErr
	}
	if isSecurityChallengeGoal(f.access.Goal.Kind) && !f.autoVerify && lastPassiveState.DocumentStatus < 500 && isManualVerificationState(lastPassiveState) {
		return true, Result{}, f.manualVerification(ctx, 0, "page_observation")
	}
	if f.access.Goal.Kind == "browser_action" &&
		lastPassiveState.DocumentStatus < 500 &&
		!lastPassiveState.Challenge &&
		!lastPassiveState.LoginRequired &&
		!lastPassiveState.TOTPRequired &&
		browser.AllowedURL(lastPassiveState.URL, f.access.AllowedOrigins) {
		if capturer, ok := f.session.(browser.DOMStateCapturer); ok {
			if dom, domErr := capturer.CaptureDOMState(ctx, f.access.Goal); domErr == nil && dom != nil {
				if outcome, summary, matched := browser.EvaluateDOMTransition(nil, dom, false, f.access.AllowedOrigins); matched {
					verified := lastPassiveState
					verified.URL = dom.URL
					verified.Completed = true
					verified.Outcome = outcome
					verified.EvidenceLevel = provider.EvidenceDOMState
					verified.EvidenceSummary = summary
					extra := evidenceTraceExtra(verified, browser.EngineName)
					log.Printf("solver passive_verified account=%d round=%d step=0 outcome=%s evidence=%s", f.access.AccountID, f.round, outcome, provider.EvidenceDOMState)
					if err := f.solver.trace(ctx, f.request, f.access, f.round, 0, "passive", string(outcome), "", f.stepStart, nil, nil, extra); err != nil {
						return true, Result{}, err
					}
					res, err := f.solver.collect(ctx, f.session, f.request, f.access, verified, false)
					return true, res, err
				}
				if summary, paused := browser.EvaluateDOMPaused(dom, f.access.AllowedOrigins); paused {
					failure := pausedCheckInError()
					extra := map[string]any{
						"engine":           browser.EngineName,
						"error_category":   failure.Category,
						"evidence_level":   string(provider.EvidenceDOMState),
						"evidence_summary": summary,
					}
					log.Printf("solver passive_paused account=%d round=%d step=0 category=%s", f.access.AccountID, f.round, failure.Category)
					if err := f.solver.trace(ctx, f.request, f.access, f.round, 0, "passive", "paused", "", f.stepStart, nil, nil, extra); err != nil {
						return true, Result{}, errors.Join(failure, err)
					}
					return true, Result{}, failure
				}
			}
		}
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
	if err := f.solver.trace(ctx, f.request, f.access, f.round, 0, "passive", passiveStatus, "", f.stepStart, nil, nil, passiveExtra); err != nil {
		return true, Result{}, err
	}
	if pageObserved(lastPassiveState) {
		log.Printf("solver page_observed account=%d goal=%s round=%d phase=page_observation http_status=%d business_confirmation=pending", f.access.AccountID, visualCategory(f.access.Goal.Kind), f.round, lastPassiveState.DocumentStatus)
	}
	return false, Result{}, nil
}

func (f *roundFSM) handleObserving(ctx context.Context) (bool, Result, error) {
	if ctx.Err() != nil {
		return true, Result{}, ctx.Err()
	}
	f.stepStart = f.solver.options.Now()
	state, err := observeSession(ctx, f.session, f.access.Goal)
	if err != nil {
		if e := f.solver.trace(ctx, f.request, f.access, f.round, f.step, "observe", "failed", "", f.stepStart, nil, nil, nil); e != nil {
			return true, Result{}, e
		}
		if isSecurityChallengeGoal(f.access.Goal.Kind) {
			if ctx.Err() != nil {
				return true, Result{}, ctx.Err()
			}
			return true, Result{}, err
		}
		if err := f.solver.options.Sleep(ctx, f.solver.options.PollInterval); err != nil {
			return true, Result{}, err
		}
		f.advanceStep()
		return false, Result{}, nil
	}
	if isSecurityChallengeGoal(f.access.Goal.Kind) {
		state.Completed = false
		if !f.autoVerify {
			state.Token = ""
		}
	}
	f.lastObservedState = state
	f.currentState = state
	if err := f.checkDocument(ctx, state, "observe", f.step); err != nil {
		return true, Result{}, err
	}
	if !browser.AllowedURL(state.URL, f.access.AllowedOrigins) {
		return true, Result{}, errors.New("页面跳转超出授权来源")
	}
	if canCollectChallenge(f.access.Goal.Kind, f.autoVerify, state) {
		extra := map[string]any{"phase": "step_observation", "http_status": state.DocumentStatus, "business_confirmation": "pending", "outcome": string(provider.CheckInOutcomeUnknown), "evidence_level": string(provider.EvidenceNone)}
		if err := f.solver.trace(ctx, f.request, f.access, f.round, f.step, "observe", "challenge_cleared", "", f.stepStart, nil, nil, extra); err != nil {
			return true, Result{}, err
		}
		res, err := f.solver.collectChallengeCleared(ctx, f.session, f.request, f.access, state)
		return true, res, err
	}
	if f.challengeAware && state.Challenge {
		if state.ChallengePhase == "failed" {
			f.turnstile.reset()
			if err := f.solver.options.Sleep(ctx, f.solver.options.PollInterval*time.Duration(f.step)); err != nil {
				return true, Result{}, err
			}
		} else if f.turnstile.shouldWait(state) {
			f.phase = fsmTurnstileWaiting
			return false, Result{}, nil
		}
	} else if !state.Challenge {
		f.turnstile.reset()
	}
	if state.DocumentStatus >= 500 {
		return f.handleServerError(ctx, state)
	}
	if state.Challenge && !f.challengeAware {
		return true, Result{}, f.manualVerification(ctx, f.step, "step_observation")
	}
	if state.Completed {
		if f.access.Goal.Kind == "browser_action" && !hasVerifiedCheckInEvidence(state) {
			// The page is observable, but no site check-in result was confirmed.
		} else {
			extra := evidenceTraceExtra(state, "")
			if err := f.solver.trace(ctx, f.request, f.access, f.round, f.step, "observe", "done", "", f.stepStart, nil, nil, extra); err != nil {
				return true, Result{}, err
			}
			res, err := f.solver.collect(ctx, f.session, f.request, f.access, state, f.actionExecuted)
			return true, res, err
		}
	}
	if state.DocumentStatus > 0 && state.DocumentStatus < 500 {
		f.serverErrRetries = 0
	}
	// 页面同时存在交互挑战与登录框，或提交控件仍被站点锁定时，先由视觉模型完成挑战，
	// 再提交本地登录，避免白白消耗本地登录次数；未授权账号保持原有行为。
	if (state.LoginRequired || state.TOTPRequired) && !(f.challengeAware && (state.Challenge || state.SubmitLocked)) {
		f.phase = fsmLocalAuthFilling
		return false, Result{}, nil
	}
	if f.access.Goal.AuthSubmittedURL != "" {
		// Keep observing a delayed authentication transition without asking a model to decide it.
		if err := f.solver.options.Sleep(ctx, f.solver.options.PollInterval); err != nil {
			return true, Result{}, err
		}
		f.advanceStep()
		return false, Result{}, nil
	}
	if f.access.Goal.Kind == "browser_action" && f.loginOccurred && !f.loginRelocated && !sameURLPath(state.URL, f.request.URL) {
		if err := f.relocateAfterLogin(ctx); err != nil {
			return true, Result{}, err
		}
		f.advanceStep()
		return false, Result{}, nil
	}
	if isSecurityChallengeGoal(f.access.Goal.Kind) && !f.autoVerify {
		if isManualVerificationState(state) {
			return true, Result{}, f.manualVerification(ctx, f.step, "page_observation")
		}
		return true, Result{}, errors.New("安全挑战状态未能确认")
	}
	if f.solver.options.Vision == nil {
		return true, Result{}, errors.New("页面需要视觉模型但未配置")
	}
	f.phase = fsmVLMPlanning
	return false, Result{}, nil
}

func (f *roundFSM) handleServerError(ctx context.Context, state browser.State) (bool, Result, error) {
	f.serverErrRetries++
	category := fmt.Sprintf("origin_http_%d", state.DocumentStatus)
	status := "retry"
	if f.serverErrRetries > maxServerErrorReloads {
		status = "failed"
	}
	extra := map[string]any{"error_category": category, "http_status": state.DocumentStatus, "retry_count": f.serverErrRetries}
	if e := f.solver.trace(ctx, f.request, f.access, f.round, f.step, "http_5xx", status, "", f.stepStart, nil, nil, extra); e != nil {
		return true, Result{}, e
	}
	if f.serverErrRetries > maxServerErrorReloads {
		return true, Result{}, &ClassifiedError{Category: category, Message: fmt.Sprintf("目标站点持续返回 HTTP %d", state.DocumentStatus)}
	}
	backoff := f.solver.options.PollInterval * time.Duration(f.serverErrRetries*2)
	if err := f.solver.options.Sleep(ctx, backoff); err != nil {
		return true, Result{}, err
	}
	reloadTarget := reloadURL(state.URL, f.request.URL, f.access.AllowedOrigins)
	if navErr := f.session.Navigate(ctx, reloadTarget); navErr != nil {
		if ctx.Err() != nil {
			return true, Result{}, ctx.Err()
		}
		failure := &ClassifiedError{Category: category, Message: fmt.Sprintf("目标站点返回 HTTP %d 且重载失败", state.DocumentStatus)}
		if e := f.solver.trace(ctx, f.request, f.access, f.round, f.step, "reload", "failed", "", f.stepStart, nil, nil, extra); e != nil {
			return true, Result{}, errors.Join(failure, e)
		}
		return true, Result{}, failure
	}
	f.beforeDOM = nil
	f.domAction = false
	f.guard.resetUnverifiedDone()
	f.guard.resetScrollStall()
	f.advanceStep()
	return false, Result{}, nil
}

func (f *roundFSM) handleVLMPlanning(ctx context.Context) (bool, Result, error) {
	state := f.currentState
	snapStart := time.Now()
	snapshot, err := f.session.Snapshot(ctx)
	snapDuration := time.Since(snapStart)
	if err != nil {
		if classified := classifyFatalBrowserEngineError(err); classified != nil {
			log.Printf("solver snapshot_failed account=%d round=%d step=%d duration_ms=%d category=%s", f.access.AccountID, f.round, f.step, snapDuration.Milliseconds(), classified.Category)
			extra := map[string]any{"engine": browser.EngineName, "error_category": classified.Category}
			if e := f.solver.trace(ctx, f.request, f.access, f.round, f.step, "snapshot", "failed", "", f.stepStart, nil, nil, extra); e != nil {
				return true, Result{}, e
			}
			return true, Result{}, classified
		}
		log.Printf("solver snapshot_failed account=%d round=%d step=%d duration_ms=%d category=snapshot_error", f.access.AccountID, f.round, f.step, snapDuration.Milliseconds())
		if e := f.solver.trace(ctx, f.request, f.access, f.round, f.step, "snapshot", "failed", "", f.stepStart, nil, nil, map[string]any{"engine": browser.EngineName}); e != nil {
			return true, Result{}, e
		}
		f.advanceStep()
		return false, Result{}, nil
	}
	engineName := snapshot.Engine
	if engineName == "" {
		engineName = browser.EngineName
	}
	if f.access.Goal.Kind == "browser_action" && !f.domAction && snapshot.DOMState != nil {
		f.beforeDOM = snapshot.DOMState
		if outcome, summary, matched := browser.EvaluateDOMTransition(nil, f.beforeDOM, false, f.access.AllowedOrigins); matched {
			verified := state
			verified.URL = f.beforeDOM.URL
			verified.Completed = true
			verified.Outcome = outcome
			verified.EvidenceLevel = provider.EvidenceDOMState
			verified.EvidenceSummary = summary
			extra := evidenceTraceExtra(verified, engineName)
			log.Printf("solver verified_pre_action account=%d round=%d step=%d outcome=%s evidence=%s snap_ms=%d", f.access.AccountID, f.round, f.step, outcome, provider.EvidenceDOMState, snapDuration.Milliseconds())
			if err := f.solver.trace(ctx, f.request, f.access, f.round, f.step, "verify", string(outcome), "", f.stepStart, nil, snapshot.Image, extra); err != nil {
				return true, Result{}, err
			}
			res, err := f.solver.collect(ctx, f.session, f.request, f.access, verified, f.actionExecuted)
			return true, res, err
		}
		if summary, paused := browser.EvaluateDOMPaused(f.beforeDOM, f.access.AllowedOrigins); paused {
			failure := pausedCheckInError()
			extra := map[string]any{
				"engine":           engineName,
				"error_category":   failure.Category,
				"evidence_level":   string(provider.EvidenceDOMState),
				"evidence_summary": summary,
			}
			log.Printf("solver paused_pre_action account=%d round=%d step=%d category=%s snap_ms=%d", f.access.AccountID, f.round, f.step, failure.Category, snapDuration.Milliseconds())
			if err := f.solver.trace(ctx, f.request, f.access, f.round, f.step, "verify", "paused", "", f.stepStart, nil, snapshot.Image, extra); err != nil {
				return true, Result{}, errors.Join(failure, err)
			}
			return true, Result{}, failure
		}
	}
	if scrollLoop, stalledDir, scrollCount := f.guard.evaluateScrollProgress(state, snapshot, f.actionExecuted); scrollLoop {
		failure := noProgressScrollError()
		extra := map[string]any{
			"engine":            engineName,
			"error_category":    failure.Category,
			"scroll_direction":  stalledDir,
			"no_progress_count": scrollCount,
		}
		log.Printf("solver scroll_loop_stopped account=%d round=%d step=%d dir=%s count=%d", f.access.AccountID, f.round, f.step, stalledDir, scrollCount)
		if e := f.solver.trace(ctx, f.request, f.access, f.round, f.step, "scroll", "failed", "", f.solver.options.Now(), nil, snapshot.Image, extra); e != nil {
			return true, Result{}, errors.Join(failure, e)
		}
		return true, Result{}, failure
	}
	// 不使用 request.PageText、Metadata、Image 或任意提示词作为模型上下文；
	// 仅传递经本地严格脱敏并包裹不可信数据边界的快照与遮罩截图。
	visual := llm.DecisionRequest{
		Image:                  snapshot.Image,
		MIMEType:               snapshot.MIMEType,
		Challenge:              visualCategory(f.access.Goal.Kind),
		SnapshotText:           snapshot.UntrustedBlock,
		Refs:                   snapshot.Refs,
		Marks:                  snapshot.Marks,
		Width:                  snapshot.Width,
		Height:                 snapshot.Height,
		Attempt:                f.step,
		ChallengePending:       f.challengeAware && (state.Challenge || state.SubmitLocked),
		ScrollStalledDirection: f.guard.stalledDirection(),
	}
	vlmStart := time.Now()
	decision, model, err := f.solver.options.Vision.Decide(ctx, visual)
	vlmDuration := time.Since(vlmStart)
	if err != nil {
		if ctx.Err() != nil {
			return true, Result{}, ctx.Err()
		}
		category := string(llm.ClassifyError(err))
		consecutive, vlmErr, exceeded := f.guard.recordVLMFailure(category)
		providerName, modelID, httpStatus := llm.ErrorDetails(err)
		if model == "" {
			model = providerName
		}
		log.Printf("solver vlm_failed account=%d round=%d step=%d model=%s category=%s http_status=%d consecutive=%d snap_ms=%d vlm_ms=%d", f.access.AccountID, f.round, f.step, model, category, httpStatus, consecutive, snapDuration.Milliseconds(), vlmDuration.Milliseconds())
		extra := map[string]any{
			"engine":               engineName,
			"error_category":       category,
			"consecutive_failures": consecutive,
		}
		if modelID != "" {
			extra["provider_model"] = modelID
		}
		if httpStatus > 0 {
			extra["http_status"] = httpStatus
		}
		if e := f.solver.trace(ctx, f.request, f.access, f.round, f.step, "model", "failed", model, f.stepStart, nil, snapshot.Image, extra); e != nil {
			return true, Result{}, e
		}
		if exceeded {
			return true, Result{}, vlmErr
		}
		if sleepErr := f.solver.options.Sleep(ctx, f.solver.options.PollInterval); sleepErr != nil {
			return true, Result{}, sleepErr
		}
		f.advanceStep()
		return false, Result{}, nil
	}
	f.guard.resetVLMFailures()
	if err := validateAction(decision, snapshot); err != nil {
		log.Printf("solver invalid_action account=%d round=%d step=%d model=%s action=%s snap_ms=%d vlm_ms=%d", f.access.AccountID, f.round, f.step, model, decision.Action, snapDuration.Milliseconds(), vlmDuration.Milliseconds())
		if e := f.solver.trace(ctx, f.request, f.access, f.round, f.step, "model", "invalid", model, f.stepStart, nil, snapshot.Image, map[string]any{"engine": engineName, "error_category": string(llm.ErrCategoryInvalidAction)}); e != nil {
			return true, Result{}, e
		}
		f.advanceStep()
		return false, Result{}, nil
	}
	f.currentSnapshot = snapshot
	f.currentEngine = engineName
	f.snapDuration = snapDuration
	f.currentDecision = decision
	f.currentModel = model
	f.vlmDuration = vlmDuration
	f.phase = fsmActionExecuting
	return false, Result{}, nil
}

func (f *roundFSM) handleActionExecuting(ctx context.Context) (bool, Result, error) {
	state := f.currentState
	snapshot := f.currentSnapshot
	decision := f.currentDecision
	model := f.currentModel
	engineName := f.currentEngine

	status := "executed"
	var (
		err          error
		fatalExecErr *ClassifiedError
	)
	execStart := time.Now()
	switch decision.Action {
	case llm.ActionFailed:
		status = "failed"
	case llm.ActionRetry, llm.ActionDone:
		// 模型的 done 永远不是成功证据，必须走本地分层证据判定器复核。
		status = "recheck"
		err = f.solver.options.Sleep(ctx, f.solver.options.PollInterval)
	default:
		err = f.session.Execute(ctx, decision)
		if err != nil {
			fatalExecErr = classifyFatalBrowserEngineError(err)
		} else if f.access.Goal.Kind == "browser_action" {
			// A coordinate click or activation key can cause a verifiable DOM
			// transition, but cannot identify a check-in target on its own.
			f.actionExecuted = f.actionExecuted || isCheckInAction(f.access.Goal.Kind, decision, snapshot)
			f.domAction = f.domAction || f.actionExecuted || decision.Action == llm.ActionClick ||
				(decision.Action == llm.ActionPress && (decision.Key == "Enter" || decision.Key == "Space"))
		}
	}
	execDuration := time.Since(execStart)
	if err != nil {
		status = "failed"
	}
	execErrCategory := ""
	if fatalExecErr != nil {
		execErrCategory = fatalExecErr.Category
	} else if err != nil {
		var engErr *browser.EngineError
		if errors.As(err, &engErr) && engErr.Category != "" {
			execErrCategory = string(engErr.Category)
		} else if errors.Is(err, context.DeadlineExceeded) {
			execErrCategory = "exec_timeout"
		} else {
			execErrCategory = "exec_error"
		}
	}
	if f.challengeAware && state.Challenge &&
		(decision.Action == llm.ActionClick || decision.Action == llm.ActionClickRef || decision.Action == llm.ActionDrag || decision.Action == llm.ActionPress) && err == nil {
		f.turnstile.arm()
	}
	log.Printf("solver step account=%d round=%d step=%d model=%s action=%s status=%s snap_ms=%d vlm_ms=%d exec_ms=%d category=%s", f.access.AccountID, f.round, f.step, model, decision.Action, status, f.snapDuration.Milliseconds(), f.vlmDuration.Milliseconds(), execDuration.Milliseconds(), execErrCategory)
	stepExtra := map[string]any{"engine": engineName}
	if fatalExecErr != nil {
		stepExtra["error_category"] = fatalExecErr.Category
	}
	if e := f.solver.trace(ctx, f.request, f.access, f.round, f.step, string(decision.Action), status, model, f.stepStart, &decision, snapshot.Image, stepExtra); e != nil {
		return true, Result{}, e
	}
	if fatalExecErr != nil {
		return true, Result{}, fatalExecErr
	}
	if decision.Action == llm.ActionFailed {
		return true, Result{}, errors.New("视觉模型未找到可执行动作")
	}
	if decision.Action == llm.ActionScroll && err == nil {
		var outcome *browser.ScrollOutcome
		if reporter, ok := f.session.(browser.ScrollStateReporter); ok {
			o := reporter.LastScrollOutcome()
			outcome = &o
		}
		if scrollLoop, scrollCount := f.guard.recordScrollExecuted(decision.Direction, state, snapshot, outcome, f.actionExecuted); scrollLoop {
			failure := noProgressScrollError()
			extra := map[string]any{
				"engine":            engineName,
				"error_category":    failure.Category,
				"scroll_direction":  decision.Direction,
				"no_progress_count": scrollCount,
			}
			log.Printf("solver scroll_loop_stopped account=%d round=%d step=%d dir=%s count=%d", f.access.AccountID, f.round, f.step, decision.Direction, scrollCount)
			if e := f.solver.trace(ctx, f.request, f.access, f.round, f.step, "scroll", "failed", model, f.solver.options.Now(), nil, nil, extra); e != nil {
				return true, Result{}, errors.Join(failure, e)
			}
			return true, Result{}, failure
		}
	} else {
		f.guard.resetScrollStall()
	}
	if staticLoop, retryCount := f.guard.recordActionOutcome(f.step, state, snapshot, decision.Action, f.actionExecuted); staticLoop {
		failure := &ClassifiedError{
			Category:  "static_retry_loop",
			Message:   "页面状态无变化且视觉模型在非验证页面连续返回重试，已提前终止",
			permanent: true,
		}
		extra := map[string]any{
			"engine":         engineName,
			"error_category": failure.Category,
			"http_status":    state.DocumentStatus,
			"retry_count":    retryCount,
		}
		if e := f.solver.trace(ctx, f.request, f.access, f.round, f.step, "retry", "failed", model, f.solver.options.Now(), nil, nil, extra); e != nil {
			return true, Result{}, errors.Join(failure, e)
		}
		return true, Result{}, failure
	}
	f.phase = fsmPostActionVerifying
	return false, Result{}, nil
}

func (f *roundFSM) handlePostActionVerifying(ctx context.Context) (bool, Result, error) {
	if err := f.solver.options.Sleep(ctx, f.solver.options.PollInterval); err != nil {
		return true, Result{}, err
	}
	decision := f.currentDecision
	model := f.currentModel
	engineName := f.currentEngine

	if f.access.Goal.Kind == "browser_action" && (f.domAction || decision.Action == llm.ActionDone) {
		verified, matched, verifyErr := f.solver.verifyPageCheckIn(ctx, f.session, f.request, f.access, f.round, f.step, f.beforeDOM, f.domAction)
		if err := f.checkDocument(ctx, verified, "verify", f.step); err != nil {
			return true, Result{}, err
		}
		if verifyErr != nil {
			if fatal := classifyPageVerificationError(verifyErr); fatal != nil {
				return true, Result{}, fatal
			}
		}
		if verifyErr != nil || verified.DocumentStatus >= 500 {
			// A transient observation failure or an origin error cannot confirm a model decision.
			f.advanceStep()
			return false, Result{}, nil
		}
		if matched {
			extra := evidenceTraceExtra(verified, engineName)
			if e := f.solver.trace(ctx, f.request, f.access, f.round, f.step, "verify", string(verified.Outcome), model, f.solver.options.Now(), nil, nil, extra); e != nil {
				return true, Result{}, e
			}
			res, err := f.solver.collect(ctx, f.session, f.request, f.access, verified, f.actionExecuted)
			return true, res, err
		}
		// After submitting a check-in, keep an inconclusive result eligible for provider confirmation.
		if f.actionExecuted && (decision.Action == llm.ActionDone || f.guard.staticRetryLimitReached()) {
			extra := map[string]any{
				"engine":                engineName,
				"outcome":               string(provider.CheckInOutcomeUnknown),
				"evidence_level":        string(provider.EvidenceNone),
				"business_confirmation": "pending",
				"evidence_summary":      "check-in action executed without confirmation after bounded local observation",
			}
			if e := f.solver.trace(ctx, f.request, f.access, f.round, f.step, "verify", "unknown", model, f.solver.options.Now(), nil, nil, extra); e != nil {
				return true, Result{}, e
			}
			res, err := f.solver.collectUnknown(ctx, f.session, f.request, f.access, verified, engineName)
			return true, res, err
		}
		// 若模型声称 done 但本地 Tier 1 / Tier 2 均未命中，且确实执行过交互动作，
		// 则交由上层 Provider 结合 Tier 3 额度增量作最终有界裁决（绝不凭模型口头 done 判成功）。
		if decision.Action == llm.ActionDone && !f.actionExecuted {
			if f.guard.recordUnverifiedDone() {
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
				if e := f.solver.trace(ctx, f.request, f.access, f.round, f.step, "verify", "failed", model, f.solver.options.Now(), nil, nil, extra); e != nil {
					return true, Result{}, e
				}
				return true, Result{}, failure
			}
		} else {
			f.guard.resetUnverifiedDone()
		}
	} else {
		f.guard.resetUnverifiedDone()
	}
	f.advanceStep()
	return false, Result{}, nil
}

func pausedCheckInError() *ClassifiedError {
	return &ClassifiedError{
		Category:  "checkin_paused",
		Message:   "目标站点当前已暂停签到",
		permanent: true,
	}
}

func noProgressScrollError() *ClassifiedError {
	return &ClassifiedError{
		Category:  "no_progress_scroll_loop",
		Message:   "页面或内层容器已无法继续滚动，已提前终止无进展滚动循环",
		permanent: true,
	}
}

func (f *roundFSM) finalizeBudgetExhausted(ctx context.Context) (Result, error) {
	maxSteps := f.solver.options.MaxSteps
	// 最后一步触发的动作仍需一次本地检查，不再消耗模型 Token。
	if f.access.Goal.Kind == "browser_action" {
		verified, matched, verifyErr := f.solver.verifyPageCheckIn(ctx, f.session, f.request, f.access, f.round, maxSteps, f.beforeDOM, f.domAction)
		if err := f.checkDocument(ctx, verified, "final_verify", maxSteps); err != nil {
			return Result{}, err
		}
		if verifyErr != nil {
			if fatal := classifyPageVerificationError(verifyErr); fatal != nil {
				return Result{}, fatal
			}
		}
		if verified.URL != "" || verified.Challenge || verified.DocumentStatus > 0 {
			f.lastObservedState = verified
		}
		if matched {
			extra := evidenceTraceExtra(verified, browser.EngineName)
			if err := f.solver.trace(ctx, f.request, f.access, f.round, maxSteps, "verify", string(verified.Outcome), "", f.solver.options.Now(), nil, nil, extra); err != nil {
				return Result{}, err
			}
			return f.solver.collect(ctx, f.session, f.request, f.access, verified, f.actionExecuted)
		}
		if f.actionExecuted {
			extra := map[string]any{
				"engine":           browser.EngineName,
				"outcome":          string(provider.CheckInOutcomeUnknown),
				"evidence_level":   string(provider.EvidenceNone),
				"evidence_summary": "step budget exhausted after action without verified network or DOM evidence",
			}
			if err := f.solver.trace(ctx, f.request, f.access, f.round, maxSteps, "verify", "unknown", "", f.solver.options.Now(), nil, nil, extra); err != nil {
				return Result{}, err
			}
			return f.solver.collectUnknown(ctx, f.session, f.request, f.access, verified, browser.EngineName)
		}
		// 步数用尽而交互验证仍未解除时，如实转人工确认，绝不伪造通过或继续消耗站点额度。
		if f.challengeAware && verified.Challenge {
			return Result{}, f.manualVerification(ctx, maxSteps, "final_observation")
		}
	} else {
		state, err := observeSession(ctx, f.session, f.access.Goal)
		if err != nil {
			if ctx.Err() != nil {
				return Result{}, ctx.Err()
			}
			return Result{}, err
		}
		if isSecurityChallengeGoal(f.access.Goal.Kind) {
			state.Completed = false
			if !f.autoVerify {
				state.Token = ""
			}
		}
		f.lastObservedState = state
		if err := f.checkDocument(ctx, state, "final", maxSteps); err != nil {
			return Result{}, err
		}
		if state.DocumentStatus >= 500 {
			category := fmt.Sprintf("origin_http_%d", state.DocumentStatus)
			extra := map[string]any{"error_category": category, "http_status": state.DocumentStatus, "retry_count": f.serverErrRetries}
			if traceErr := f.solver.trace(ctx, f.request, f.access, f.round, maxSteps, "http_5xx", "failed", "", f.stepStart, nil, nil, extra); traceErr != nil {
				return Result{}, errors.Join(&ClassifiedError{Category: category, Message: fmt.Sprintf("目标站点持续返回 HTTP %d", state.DocumentStatus)}, traceErr)
			}
			return Result{}, &ClassifiedError{Category: category, Message: fmt.Sprintf("目标站点持续返回 HTTP %d", state.DocumentStatus)}
		}
		if state.Challenge {
			return Result{}, f.manualVerification(ctx, maxSteps, "final_observation")
		}
		if canCollectChallenge(f.access.Goal.Kind, f.autoVerify, state) {
			extra := map[string]any{"phase": "final_observation", "http_status": state.DocumentStatus, "business_confirmation": "pending", "outcome": string(provider.CheckInOutcomeUnknown), "evidence_level": string(provider.EvidenceNone)}
			if err := f.solver.trace(ctx, f.request, f.access, f.round, maxSteps, "observe", "challenge_cleared", "", f.stepStart, nil, nil, extra); err != nil {
				return Result{}, err
			}
			return f.solver.collectChallengeCleared(ctx, f.session, f.request, f.access, state)
		}
		if state.Completed {
			extra := evidenceTraceExtra(state, browser.EngineName)
			if err := f.solver.trace(ctx, f.request, f.access, f.round, maxSteps, "verify", "done", "", f.solver.options.Now(), nil, nil, extra); err != nil {
				return Result{}, err
			}
			return f.solver.collect(ctx, f.session, f.request, f.access, state, f.actionExecuted)
		}
		if isSecurityChallengeGoal(f.access.Goal.Kind) && !f.autoVerify {
			if isManualVerificationState(state) {
				return Result{}, f.manualVerification(ctx, maxSteps, "final_observation")
			}
			return Result{}, errors.New("安全挑战状态未能确认")
		}
	}
	if err := f.solver.trace(ctx, f.request, f.access, f.round, maxSteps, "budget", "exhausted", "", f.solver.options.Now(), nil, nil, map[string]any{"engine": browser.EngineName}); err != nil {
		return Result{}, err
	}
	// 视觉模型无法完成 WAF/Turnstile 交互时转人工确认，绝不伪造通过。
	if f.autoVerify {
		return Result{}, f.manualVerification(ctx, maxSteps, "vlm_unresolved")
	}
	if lastErr := f.guard.lastVLMError(); lastErr != nil {
		return Result{}, lastErr
	}
	return Result{}, errors.New("交互步数已达到上限，未获得可信成功证据")
}

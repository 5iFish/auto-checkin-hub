package solver

import (
	"context"
	"net/http"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/browser"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

// turnstileWaitState tracks bounded waiting after a challenge enters "verifying"
// or after the VLM clicks/drags a challenge widget, without repeating clicks or
// consuming step budget.
type turnstileWaitState struct {
	actionPending bool
	waited        time.Duration
}

func (t *turnstileWaitState) arm() {
	t.actionPending = true
	t.waited = 0
}

func (t *turnstileWaitState) reset() {
	t.actionPending = false
	t.waited = 0
}

func (t *turnstileWaitState) shouldWait(state browser.State) bool {
	return state.ChallengePhase == "verifying" || t.actionPending
}

func (t *turnstileWaitState) exhausted() bool {
	return t.waited >= defaultChallengeWaitTimeout
}

func (t *turnstileWaitState) nextWait() time.Duration {
	wait := challengeWaitIncrement
	if remaining := defaultChallengeWaitTimeout - t.waited; wait > remaining {
		wait = remaining
	}
	return wait
}

func (t *turnstileWaitState) recordWait(d time.Duration) {
	t.waited += d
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

// autoVerifyChallenges 仅在账号配置 config.verification.auto_verify=true 时启用：
// WAF/Turnstile 目标允许进入视觉模型交互路径；未授权账号保持原有的 fail-closed 行为。
func autoVerifyChallenges(a Access) bool {
	return a.AutoVerify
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

// A cleared challenge may return any positively observed non-challenge page. This
// only hands cookies back to the provider; it is not business-success evidence.
// The caller entered this solver through a provider-issued challenge, so manual
// clearance does not need the separate auto_verify opt-in used for autonomous
// visual interaction.
func canCollectChallenge(kind string, _ bool, state browser.State) bool {
	return isSecurityChallengeGoal(kind) && challengeCleared(state)
}

// handleTurnstileWaiting waits in bounded increments up to defaultChallengeWaitTimeout
// without re-invoking the VLM, repeating clicks, or incrementing the step counter.
func (f *roundFSM) handleTurnstileWaiting(ctx context.Context) (bool, Result, error) {
	if ctx.Err() != nil {
		return true, Result{}, ctx.Err()
	}
	if f.turnstile.exhausted() {
		return true, Result{}, f.manualVerification(ctx, f.step, "challenge_wait_timeout")
	}
	wait := f.turnstile.nextWait()
	if err := f.solver.options.Sleep(ctx, wait); err != nil {
		return true, Result{}, err
	}
	f.turnstile.recordWait(wait)
	f.phase = fsmObserving
	return false, Result{}, nil
}

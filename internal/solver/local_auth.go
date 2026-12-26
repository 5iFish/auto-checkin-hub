package solver

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/browser"
	"github.com/5iFish/auto-checkin-hub/internal/totp"
)

func (f *roundFSM) handleLocalAuthFilling(ctx context.Context) (bool, Result, error) {
	state := f.currentState
	if isSecurityChallengeGoal(f.access.Goal.Kind) && !f.autoVerify {
		return true, Result{}, f.manualVerification(ctx, f.step, "page_observation")
	}
	loginStart := time.Now()
	wasTOTP := state.TOTPRequired
	loginURL := state.URL
	handled, err := f.solver.localLogin(ctx, f.session, f.access, state, f.loginAttempts)
	status := "pending"
	if err != nil {
		status = "failed"
	}
	if handled {
		status = "submitted"
		f.loginOccurred = true
	}
	log.Printf("solver local_login account=%d round=%d step=%d totp=%v status=%s duration_ms=%d", f.access.AccountID, f.round, f.step, wasTOTP, status, time.Since(loginStart).Milliseconds())
	if e := f.solver.trace(ctx, f.request, f.access, f.round, f.step, "local_login", status, "", f.stepStart, nil, nil, nil); e != nil {
		return true, Result{}, e
	}
	if err != nil {
		return true, Result{}, err
	}
	if !handled {
		return true, Result{}, errors.New("页面需要未配置的本地登录凭据")
	}
	f.guard.resetUnverifiedDone()
	if f.access.Goal.Kind == "login" || f.access.Goal.Kind == "totp" {
		f.access.Goal.AuthSubmittedURL = loginURL
	}
	next, waitErr := f.solver.waitPostLoginTransition(ctx, f.session, f.access.Goal, wasTOTP)
	if waitErr != nil {
		return true, Result{}, waitErr
	}
	if err := f.checkDocument(ctx, next, "post_login", f.step); err != nil {
		return true, Result{}, err
	}
	if f.access.Goal.AuthSubmittedURL != "" && next.Completed && !next.Challenge && next.DocumentStatus < 500 {
		if err := f.solver.trace(ctx, f.request, f.access, f.round, f.step, "post_login", "done", "", f.stepStart, nil, nil, nil); err != nil {
			return true, Result{}, err
		}
		res, collectErr := f.solver.collect(ctx, f.session, f.request, f.access, next, false)
		return true, res, collectErr
	}
	f.advanceStep()
	return false, Result{}, nil
}

func (f *roundFSM) relocateAfterLogin(ctx context.Context) error {
	if navErr := f.session.Navigate(ctx, f.request.URL); navErr != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// A failed navigation may leave the previous document active.
		// Stop this round before inspecting or acting on the wrong page.
		failure := &ClassifiedError{Category: "checkin_navigation_failed", Message: "登录后返回签到页失败"}
		extra := map[string]any{"phase": "post_login", "route": "target", "error_category": failure.Category}
		if err := f.solver.trace(ctx, f.request, f.access, f.round, f.step, "navigate", "failed", "", f.stepStart, nil, nil, extra); err != nil {
			return err
		}
		return failure
	}
	f.loginRelocated = true
	f.beforeDOM = nil
	f.actionExecuted, f.domAction = false, false
	f.guard.resetUnverifiedDone()
	return nil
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

package solver

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/5iFish/auto-checkin-hub/internal/browser"
	"github.com/5iFish/auto-checkin-hub/internal/llm"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

func validateAction(d llm.Decision, snapshot browser.Snapshot) error {
	if err := d.Validate(); err != nil {
		return err
	}
	if d.Action == llm.ActionClickRef || ((d.Action == llm.ActionFill || d.Action == llm.ActionType) && d.Ref != "") {
		want, ok := browser.NormalizeRef(d.Ref)
		if !ok {
			return errors.New("无效的 @eN 元素引用")
		}
		found := false
		for _, ref := range snapshot.Refs {
			if id, ok := browser.NormalizeRef(ref.ID); ok && id == want {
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

func isCheckInAction(goalKind string, decision llm.Decision, snapshot browser.Snapshot) bool {
	if goalKind != "browser_action" {
		return false
	}
	switch decision.Action {
	case llm.ActionClickRef:
		want, ok := browser.NormalizeRef(decision.Ref)
		if !ok {
			return false
		}
		for _, ref := range snapshot.Refs {
			if id, ok := browser.NormalizeRef(ref.ID); ok && id == want {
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
			if !actionExecuted {
				if summary, paused := browser.EvaluateDOMPaused(afterDOM, a.AllowedOrigins); paused {
					failure := pausedCheckInError()
					extra := map[string]any{
						"engine":           browser.EngineName,
						"error_category":   failure.Category,
						"evidence_level":   string(provider.EvidenceDOMState),
						"evidence_summary": summary,
					}
					if traceErr := s.trace(ctx, request, a, round, step, "verify", "paused", "", s.options.Now(), nil, nil, extra); traceErr != nil {
						return state, false, errors.Join(failure, traceErr)
					}
					return state, false, failure
				}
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

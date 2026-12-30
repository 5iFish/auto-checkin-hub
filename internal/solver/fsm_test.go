package solver

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/browser"
	"github.com/5iFish/auto-checkin-hub/internal/llm"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

type fsmTestSession struct {
	states         []browser.State
	observeIdx     int
	snapshot       browser.Snapshot
	actions        []llm.Decision
	cookies        []browser.Cookie
	promotedStates []browser.State
}

func (s *fsmTestSession) Navigate(context.Context, string) error             { return nil }
func (s *fsmTestSession) SetCookies(context.Context, []browser.Cookie) error { return nil }
func (s *fsmTestSession) Close() error                                       { return nil }

func (s *fsmTestSession) Observe(context.Context, browser.Goal) (browser.State, error) {
	if len(s.states) == 0 {
		return browser.State{}, nil
	}
	idx := s.observeIdx
	if idx >= len(s.states) {
		idx = len(s.states) - 1
	}
	s.observeIdx++
	return s.states[idx], nil
}

func (s *fsmTestSession) Snapshot(context.Context) (browser.Snapshot, error) {
	if len(s.snapshot.Image) == 0 {
		return browser.Snapshot{
			Image:         []byte("fsm-snap"),
			MIMEType:      "image/png",
			Width:         800,
			Height:        600,
			SanitizedTree: "button[Verify]",
			Refs:          []llm.SnapshotRef{{ID: "@e1", Role: "button", Name: "Verify"}},
		}, nil
	}
	return s.snapshot, nil
}

func (s *fsmTestSession) Execute(_ context.Context, d llm.Decision) error {
	s.actions = append(s.actions, d)
	return nil
}

func (s *fsmTestSession) FillLogin(context.Context, browser.LoginInput) (bool, error) {
	return false, nil
}

func (s *fsmTestSession) Cookies(context.Context, []string) ([]browser.Cookie, error) {
	return append([]browser.Cookie(nil), s.cookies...), nil
}

func (s *fsmTestSession) PromoteResident(state browser.State) error {
	s.promotedStates = append(s.promotedStates, state)
	return nil
}

type fsmTestFactory struct {
	session browser.Session
}

func (f fsmTestFactory) Open(context.Context, browser.OpenOptions) (browser.Session, error) {
	return f.session, nil
}

type fsmTestVision struct {
	decisions []llm.Decision
	attempts  []int
	requests  []llm.DecisionRequest
}

func (v *fsmTestVision) Decide(_ context.Context, req llm.DecisionRequest) (llm.Decision, string, error) {
	v.attempts = append(v.attempts, req.Attempt)
	v.requests = append(v.requests, req)
	if len(v.decisions) == 0 {
		return llm.Decision{Action: llm.ActionRetry}, "fsm-vlm", nil
	}
	idx := len(v.attempts) - 1
	if idx >= len(v.decisions) {
		idx = len(v.decisions) - 1
	}
	return v.decisions[idx], "fsm-vlm", nil
}

func TestFSMTurnstileWaitPreservesMonotonicStepsAndNoRepeatClick(t *testing.T) {
	target := "https://example.com/app"
	sess := &fsmTestSession{
		states: []browser.State{
			// Passive check (1): Turnstile present.
			{URL: target, DocumentStatus: http.StatusForbidden, Challenge: true},
			// Step 1 observe: interactive Turnstile ready to click.
			{URL: target, DocumentStatus: http.StatusForbidden, Challenge: true},
			// Step 2 observe #1..#3: verifying after click (must wait without VLM/click).
			{URL: target, DocumentStatus: http.StatusForbidden, Challenge: true, ChallengePhase: "verifying"},
			{URL: target, DocumentStatus: http.StatusForbidden, Challenge: true, ChallengePhase: "verifying"},
			{URL: target, DocumentStatus: http.StatusForbidden, Challenge: true, ChallengePhase: "verifying"},
			// Step 2 observe #4: cleared!
			{URL: target, DocumentStatus: http.StatusOK, PageObserved: true},
		},
		cookies: []browser.Cookie{{Name: "cf_clearance", Value: "cleared-tok", Domain: "example.com", Path: "/"}},
	}
	vision := &fsmTestVision{
		decisions: []llm.Decision{{Action: llm.ActionClickRef, Ref: "@e1"}},
	}
	var slept time.Duration
	s, err := New(Options{
		Browser:                fsmTestFactory{session: sess},
		Vision:                 vision,
		MaxSteps:               2, // Tight budget: waiting MUST NOT consume steps.
		PassiveChecks:          1,
		TurnstilePassiveChecks: 1,
		PollInterval:           time.Millisecond,
		Sleep: func(_ context.Context, d time.Duration) error {
			slept += d
			return nil
		},
		Resolve: func(context.Context, provider.ChallengeRequest) (Access, error) {
			return Access{
				AccountID:      42,
				ProfileKey:     "acct:42",
				AllowedOrigins: []string{"https://example.com"},
				AutoVerify:     true,
				Goal:           browser.Goal{Kind: string(provider.ChallengeTurnstile)},
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	res, err := s.SolveDetailed(context.Background(), provider.ChallengeRequest{
		Type: provider.ChallengeTurnstile,
		URL:  target,
	})
	if err != nil {
		t.Fatalf("SolveDetailed: %v", err)
	}
	if len(vision.attempts) != 1 || vision.attempts[0] != 1 {
		t.Fatalf("expected exactly 1 VLM call at step 1, got %v", vision.attempts)
	}
	if len(sess.actions) != 1 {
		t.Fatalf("expected exactly 1 click (no repeat clicks while verifying), got %d", len(sess.actions))
	}
	if slept < 3*challengeWaitIncrement {
		t.Fatalf("expected at least 3 bounded wait increments (%v), got %v", 3*challengeWaitIncrement, slept)
	}
	if res.Solution.Cookies["cf_clearance"] != "cleared-tok" {
		t.Fatalf("expected cf_clearance cookie returned, got %+v", res.Solution.Cookies)
	}
}

func TestFSMTurnstileWaitTimeoutPromotesResident(t *testing.T) {
	target := "https://example.com/app"
	sess := &fsmTestSession{
		states: []browser.State{
			{URL: target, DocumentStatus: http.StatusForbidden, Challenge: true, ChallengePhase: "verifying"},
		},
	}
	vision := &fsmTestVision{}
	var slept time.Duration
	s, err := New(Options{
		Browser:                fsmTestFactory{session: sess},
		Vision:                 vision,
		MaxSteps:               2,
		PassiveChecks:          1,
		TurnstilePassiveChecks: 1,
		PollInterval:           time.Millisecond,
		Sleep: func(_ context.Context, d time.Duration) error {
			slept += d
			return nil
		},
		Resolve: func(context.Context, provider.ChallengeRequest) (Access, error) {
			return Access{
				AccountID:      7,
				ProfileKey:     "acct:7",
				AllowedOrigins: []string{"https://example.com"},
				AutoVerify:     true,
				Goal:           browser.Goal{Kind: string(provider.ChallengeTurnstile)},
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, err = s.SolveDetailed(context.Background(), provider.ChallengeRequest{
		Type: provider.ChallengeTurnstile,
		URL:  target,
	})
	if !errors.Is(err, provider.ErrManualVerificationRequired) {
		t.Fatalf("expected ErrManualVerificationRequired, got %v", err)
	}
	if slept != defaultChallengeWaitTimeout {
		t.Fatalf("expected exact bounded timeout %v, got %v", defaultChallengeWaitTimeout, slept)
	}
	if len(vision.attempts) != 0 {
		t.Fatalf("expected 0 VLM calls while verifying, got %d", len(vision.attempts))
	}
	if len(sess.promotedStates) != 1 || !sess.promotedStates[0].Challenge {
		t.Fatalf("expected blocked Turnstile session to be promoted resident, got %+v", sess.promotedStates)
	}
}

func TestFSM401ChallengeClearanceReturnsCookiesWithoutAutoVerify(t *testing.T) {
	target := "https://example.com/api/user/self"
	sess := &fsmTestSession{
		states: []browser.State{
			{URL: target, DocumentStatus: http.StatusUnauthorized, PageObserved: true},
		},
		cookies: []browser.Cookie{{Name: "cf_clearance", Value: "waf-ok", Domain: "example.com", Path: "/"}},
	}
	s, err := New(Options{
		Browser:                fsmTestFactory{session: sess},
		Vision:                 nil,
		MaxSteps:               3,
		PassiveChecks:          1,
		TurnstilePassiveChecks: 1,
		PollInterval:           time.Millisecond,
		Sleep:                  func(context.Context, time.Duration) error { return nil },
		Resolve: func(context.Context, provider.ChallengeRequest) (Access, error) {
			return Access{
				AccountID:      11,
				ProfileKey:     "acct:11",
				AllowedOrigins: []string{"https://example.com"},
				AutoVerify:     false,
				Goal:           browser.Goal{Kind: string(provider.ChallengeWAF)},
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	res, err := s.SolveDetailed(context.Background(), provider.ChallengeRequest{
		Type: provider.ChallengeWAF,
		URL:  target,
	})
	if err != nil {
		t.Fatalf("expected 401 clearance to return cookies cleanly, got %v", err)
	}
	if res.Solution.Cookies["cf_clearance"] != "waf-ok" {
		t.Fatalf("expected cf_clearance cookie returned, got %+v", res.Solution.Cookies)
	}
}

func TestFSM200ChallengeClearanceReturnsCookiesWithoutAutoVerify(t *testing.T) {
	target := "https://example.com/api/status"
	sess := &fsmTestSession{
		states: []browser.State{
			{URL: target, Ready: true, PageObserved: true, DocumentStatus: http.StatusOK},
		},
		cookies: []browser.Cookie{{Name: "acw_sc__v2", Value: "waf-ok", Domain: "example.com", Path: "/"}},
	}
	s, err := New(Options{
		Browser:                fsmTestFactory{session: sess},
		Vision:                 nil,
		MaxSteps:               3,
		PassiveChecks:          1,
		TurnstilePassiveChecks: 1,
		PollInterval:           time.Millisecond,
		Sleep:                  func(context.Context, time.Duration) error { return nil },
		Resolve: func(context.Context, provider.ChallengeRequest) (Access, error) {
			return Access{
				AccountID:      12,
				ProfileKey:     "acct:12",
				AllowedOrigins: []string{"https://example.com"},
				AutoVerify:     false,
				Goal:           browser.Goal{Kind: string(provider.ChallengeWAF)},
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	res, err := s.SolveDetailed(context.Background(), provider.ChallengeRequest{
		Type: provider.ChallengeWAF,
		URL:  target,
	})
	if err != nil {
		t.Fatalf("expected 200 clearance to return cookies cleanly, got %v", err)
	}
	if res.Solution.Cookies["acw_sc__v2"] != "waf-ok" {
		t.Fatalf("expected acw_sc__v2 cookie returned, got %+v", res.Solution.Cookies)
	}
}

func TestFSMStaticRetryLoopEarlyStopsAsPermanent(t *testing.T) {
	target := "https://example.com/checkin"
	sess := &fsmTestSession{
		states: []browser.State{
			{URL: target, DocumentStatus: http.StatusOK, Ready: true, PageObserved: true},
		},
	}
	vision := &fsmTestVision{
		decisions: []llm.Decision{{Action: llm.ActionRetry}},
	}
	s, err := New(Options{
		Browser:                fsmTestFactory{session: sess},
		Vision:                 vision,
		MaxSteps:               10,
		PassiveChecks:          0,
		TurnstilePassiveChecks: 0,
		PollInterval:           time.Millisecond,
		Sleep:                  func(context.Context, time.Duration) error { return nil },
		Resolve: func(context.Context, provider.ChallengeRequest) (Access, error) {
			return Access{
				AccountID:      19,
				ProfileKey:     "acct:19",
				AllowedOrigins: []string{"https://example.com"},
				Goal:           browser.Goal{Kind: "browser_action"},
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, err = s.SolveDetailed(context.Background(), provider.ChallengeRequest{
		URL: target,
	})
	var classified *ClassifiedError
	if !errors.As(err, &classified) || classified.Category != "static_retry_loop" || !classified.NonRetryable() {
		t.Fatalf("expected permanent static_retry_loop error, got %v", err)
	}
	if len(vision.attempts) != maxConsecutiveStaticRetries {
		t.Fatalf("expected early stop at %d VLM calls, got %d (%v)", maxConsecutiveStaticRetries, len(vision.attempts), vision.attempts)
	}
}

func TestFSMAutoVerifyGateFailClosedVsEnabled(t *testing.T) {
	target := "https://example.com/app"
	// AutoVerify=false must fail closed without calling VLM and promote resident.
	sessBlocked := &fsmTestSession{
		states: []browser.State{
			{URL: target, DocumentStatus: http.StatusForbidden, Challenge: true},
		},
	}
	visionBlocked := &fsmTestVision{
		decisions: []llm.Decision{{Action: llm.ActionClickRef, Ref: "@e1"}},
	}
	sBlocked, err := New(Options{
		Browser:                fsmTestFactory{session: sessBlocked},
		Vision:                 visionBlocked,
		MaxSteps:               3,
		PassiveChecks:          1,
		TurnstilePassiveChecks: 1,
		PollInterval:           time.Millisecond,
		Sleep:                  func(context.Context, time.Duration) error { return nil },
		Resolve: func(context.Context, provider.ChallengeRequest) (Access, error) {
			return Access{
				AccountID:      21,
				ProfileKey:     "acct:21",
				AllowedOrigins: []string{"https://example.com"},
				AutoVerify:     false,
				Goal:           browser.Goal{Kind: string(provider.ChallengeTurnstile)},
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, err = sBlocked.SolveDetailed(context.Background(), provider.ChallengeRequest{
		Type: provider.ChallengeTurnstile,
		URL:  target,
	})
	if !errors.Is(err, provider.ErrManualVerificationRequired) {
		t.Fatalf("expected ErrManualVerificationRequired when auto_verify=false, got %v", err)
	}
	if len(visionBlocked.attempts) != 0 {
		t.Fatalf("auto_verify=false must not call VLM, got %d calls", len(visionBlocked.attempts))
	}
	if len(sessBlocked.promotedStates) != 1 {
		t.Fatalf("expected blocked session promoted resident, got %d", len(sessBlocked.promotedStates))
	}
}

func TestFSMTurnstileStateResetsAcrossSubsequentChallenges(t *testing.T) {
	target := "https://example.com/checkin"
	sess := &fsmTestSession{
		states: []browser.State{
			// Passive check (1): initial Turnstile challenge.
			{URL: target, DocumentStatus: http.StatusOK, Challenge: true},
			// Step 1: initial Turnstile challenge -> click @e1 (arms turnstileWaitState).
			{URL: target, DocumentStatus: http.StatusOK, Challenge: true},
			// Step 2: challenge cleared -> non-challenge page -> click @e1 (must reset turnstileWaitState).
			{URL: target, DocumentStatus: http.StatusOK, Ready: true, PageObserved: true},
			// Step 3: a second Turnstile challenge appears -> must call VLM immediately, NOT enter 75s wait.
			{URL: target, DocumentStatus: http.StatusOK, Challenge: true},
			// Step 4: verified check-in completed!
			{URL: target, DocumentStatus: http.StatusOK, Completed: true, Outcome: provider.CheckInOutcomeSucceeded, EvidenceLevel: provider.EvidenceNetwork},
		},
		cookies: []browser.Cookie{{Name: "session", Value: "ok", Domain: "example.com", Path: "/"}},
	}
	vision := &fsmTestVision{
		decisions: []llm.Decision{
			{Action: llm.ActionClickRef, Ref: "@e1"},
			{Action: llm.ActionClickRef, Ref: "@e1"},
			{Action: llm.ActionClickRef, Ref: "@e1"},
		},
	}
	var slept time.Duration
	s, err := New(Options{
		Browser:                fsmTestFactory{session: sess},
		Vision:                 vision,
		MaxSteps:               5,
		PassiveChecks:          1,
		TurnstilePassiveChecks: 1,
		PollInterval:           time.Millisecond,
		Sleep: func(_ context.Context, d time.Duration) error {
			slept += d
			return nil
		},
		Resolve: func(context.Context, provider.ChallengeRequest) (Access, error) {
			return Access{
				AccountID:      25,
				ProfileKey:     "acct:25",
				AllowedOrigins: []string{"https://example.com"},
				AutoVerify:     true,
				Goal:           browser.Goal{Kind: "browser_action"},
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	res, err := s.SolveDetailed(context.Background(), provider.ChallengeRequest{
		URL: target,
	})
	if err != nil {
		t.Fatalf("SolveDetailed: %v", err)
	}
	if !res.Solution.ActionCompleted || res.Solution.ActionOutcome != provider.CheckInOutcomeSucceeded {
		t.Fatalf("expected succeeded check-in, got %+v", res.Solution)
	}
	if len(vision.attempts) != 3 || vision.attempts[0] != 1 || vision.attempts[1] != 2 || vision.attempts[2] != 3 {
		t.Fatalf("expected strictly monotonic VLM attempts [1 2 3], got %v", vision.attempts)
	}
	if slept >= challengeWaitIncrement {
		t.Fatalf("expected no stale Turnstile wait on second challenge, got slept=%v", slept)
	}
}

func TestFSMBudgetExhaustedPreservesTokenWhenAutoVerifyEnabled(t *testing.T) {
	target := "https://example.com/challenge"
	sess := &fsmTestSession{
		states: []browser.State{
			// Passive check: challenge active.
			{URL: target, DocumentStatus: http.StatusOK, Challenge: true},
			// Step 1 observe: challenge active -> VLM clicks @e1.
			{URL: target, DocumentStatus: http.StatusOK, Challenge: true},
			// Final observation (budget exhausted after 1 step): challenge cleared with Turnstile token.
			{URL: target, DocumentStatus: http.StatusOK, PageObserved: true, Token: "turnstile-final-token"},
		},
		cookies: []browser.Cookie{{Name: "cf_clearance", Value: "cf-final", Domain: "example.com", Path: "/"}},
	}
	vision := &fsmTestVision{
		decisions: []llm.Decision{{Action: llm.ActionClickRef, Ref: "@e1"}},
	}
	s, err := New(Options{
		Browser:                fsmTestFactory{session: sess},
		Vision:                 vision,
		MaxSteps:               1,
		PassiveChecks:          1,
		TurnstilePassiveChecks: 1,
		PollInterval:           time.Millisecond,
		Sleep:                  func(context.Context, time.Duration) error { return nil },
		Resolve: func(context.Context, provider.ChallengeRequest) (Access, error) {
			return Access{
				AccountID:      31,
				ProfileKey:     "acct:31",
				AllowedOrigins: []string{"https://example.com"},
				AutoVerify:     true,
				Goal:           browser.Goal{Kind: string(provider.ChallengeTurnstile)},
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	res, err := s.SolveDetailed(context.Background(), provider.ChallengeRequest{
		Type: provider.ChallengeTurnstile,
		URL:  target,
	})
	if err != nil {
		t.Fatalf("SolveDetailed: %v", err)
	}
	if res.Solution.Token != "turnstile-final-token" {
		t.Fatalf("expected final-step Turnstile token preserved when auto_verify=true, got %q", res.Solution.Token)
	}
}

type fsmDOMTestSession struct {
	*fsmTestSession
	domState *browser.DOMSnapshot
}

func (s *fsmDOMTestSession) CaptureDOMState(context.Context, browser.Goal) (*browser.DOMSnapshot, error) {
	return s.domState, nil
}

type fsmScrollTestSession struct {
	*fsmTestSession
	scrollOutcomes []browser.ScrollOutcome
	scrollIdx      int
	snapshots      []browser.Snapshot
	snapIdx        int
}

func (s *fsmScrollTestSession) Snapshot(ctx context.Context) (browser.Snapshot, error) {
	if len(s.snapshots) > 0 {
		idx := s.snapIdx
		if idx >= len(s.snapshots) {
			idx = len(s.snapshots) - 1
		}
		s.snapIdx++
		return s.snapshots[idx], nil
	}
	return s.fsmTestSession.Snapshot(ctx)
}

func (s *fsmScrollTestSession) Execute(ctx context.Context, d llm.Decision) error {
	if d.Action == llm.ActionScroll {
		s.scrollIdx++
	}
	return s.fsmTestSession.Execute(ctx, d)
}

func (s *fsmScrollTestSession) LastScrollOutcome() browser.ScrollOutcome {
	if len(s.scrollOutcomes) == 0 {
		return browser.ScrollOutcome{Direction: "down", Moved: false}
	}
	idx := s.scrollIdx - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(s.scrollOutcomes) {
		idx = len(s.scrollOutcomes) - 1
	}
	return s.scrollOutcomes[idx]
}

func TestFSMPassivePhaseResolvesAlreadyCheckedInAtStepZeroWithZeroVLMCalls(t *testing.T) {
	target := "https://apikey.casa/redeem"
	now := time.Date(2026, 12, 26, 5, 10, 0, 0, time.UTC)
	sess := &fsmDOMTestSession{
		fsmTestSession: &fsmTestSession{
			states: []browser.State{
				{URL: target, DocumentStatus: http.StatusOK, Ready: true, PageObserved: true},
			},
			cookies: []browser.Cookie{{Name: "session", Value: "tok", Domain: "apikey.casa", Path: "/"}},
		},
		domState: &browser.DOMSnapshot{
			URL:        target,
			Refs:       []browser.Ref{{ID: "e1", Role: "button", Name: "今日已签到", Disabled: true}},
			BodyText:   "每日签到\n今日奖励：$20\n今日已签到\n请先输入有效兑换码，如果过期请联系管理员",
			Timezone:   "Asia/Shanghai",
			CapturedAt: now,
		},
	}
	vision := &fsmTestVision{
		decisions: []llm.Decision{{Action: llm.ActionDone}},
	}
	s, err := New(Options{
		Browser:                fsmTestFactory{session: sess},
		Vision:                 vision,
		MaxSteps:               5,
		PassiveChecks:          2,
		TurnstilePassiveChecks: 2,
		PollInterval:           time.Millisecond,
		Sleep:                  func(context.Context, time.Duration) error { return nil },
		Resolve: func(context.Context, provider.ChallengeRequest) (Access, error) {
			return Access{
				AccountID:      7,
				ProfileKey:     "acct:7",
				AllowedOrigins: []string{"https://apikey.casa"},
				Goal:           browser.Goal{Kind: "browser_action", Timezone: "Asia/Shanghai"},
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	res, err := s.SolveDetailed(context.Background(), provider.ChallengeRequest{URL: target})
	if err != nil {
		t.Fatalf("SolveDetailed: %v", err)
	}
	if res.Solution.ActionOutcome != provider.CheckInOutcomeAlreadyCheckedIn {
		t.Fatalf("expected already_checked_in, got %q", res.Solution.ActionOutcome)
	}
	if len(vision.attempts) != 0 {
		t.Fatalf("expected 0 VLM calls when step=0 passive DOM resolves already_checked_in, got %d", len(vision.attempts))
	}
}

func TestFSMPassivePhaseAndPreVLMDetectCheckInPausedAsPermanentWithZeroVLMCalls(t *testing.T) {
	target := "https://sub.omniai.cc/custom/daily-checkin"
	now := time.Date(2026, 12, 26, 5, 30, 0, 0, time.UTC)
	pausedDOM := &browser.DOMSnapshot{
		URL:        target,
		BodyText:   "Daily Check-in\n26 Today\nCheck-in is paused\nClaimed",
		Timezone:   "Asia/Shanghai",
		CapturedAt: now,
	}

	t.Run("step=0 passive DOMStateCapturer stops immediately as permanent checkin_paused", func(t *testing.T) {
		sess := &fsmDOMTestSession{
			fsmTestSession: &fsmTestSession{
				states: []browser.State{
					{URL: target, DocumentStatus: http.StatusOK, Ready: true, PageObserved: true},
				},
			},
			domState: pausedDOM,
		}
		vision := &fsmTestVision{decisions: []llm.Decision{{Action: llm.ActionScroll, Direction: "down", Pixels: 400}}}
		s, err := New(Options{
			Browser:                fsmTestFactory{session: sess},
			Vision:                 vision,
			MaxSteps:               10,
			PassiveChecks:          2,
			TurnstilePassiveChecks: 2,
			PollInterval:           time.Millisecond,
			Sleep:                  func(context.Context, time.Duration) error { return nil },
			Resolve: func(context.Context, provider.ChallengeRequest) (Access, error) {
				return Access{
					AccountID:      9,
					ProfileKey:     "acct:9",
					AllowedOrigins: []string{"https://sub.omniai.cc"},
					Goal:           browser.Goal{Kind: "browser_action", Timezone: "Asia/Shanghai"},
				}, nil
			},
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		_, err = s.SolveDetailed(context.Background(), provider.ChallengeRequest{URL: target})
		var classified *ClassifiedError
		if !errors.As(err, &classified) || classified.Category != "checkin_paused" || !classified.NonRetryable() {
			t.Fatalf("expected permanent checkin_paused error, got %v", err)
		}
		if len(vision.attempts) != 0 {
			t.Fatalf("expected 0 VLM calls for paused check-in, got %d", len(vision.attempts))
		}
	})

	t.Run("step=1 Snapshot.DOMState stops before VLM call as permanent checkin_paused", func(t *testing.T) {
		sess := &fsmTestSession{
			states: []browser.State{
				{URL: target, DocumentStatus: http.StatusOK, Ready: true, PageObserved: true},
			},
			snapshot: browser.Snapshot{
				Image:         []byte("paused-snap"),
				MIMEType:      "image/png",
				Width:         1280,
				Height:        900,
				SanitizedTree: "heading[Daily Check-in]",
				DOMState:      pausedDOM,
			},
		}
		vision := &fsmTestVision{decisions: []llm.Decision{{Action: llm.ActionScroll, Direction: "down", Pixels: 400}}}
		s, err := New(Options{
			Browser:                fsmTestFactory{session: sess},
			Vision:                 vision,
			MaxSteps:               10,
			PassiveChecks:          0,
			TurnstilePassiveChecks: 0,
			PollInterval:           time.Millisecond,
			Sleep:                  func(context.Context, time.Duration) error { return nil },
			Resolve: func(context.Context, provider.ChallengeRequest) (Access, error) {
				return Access{
					AccountID:      9,
					ProfileKey:     "acct:9",
					AllowedOrigins: []string{"https://sub.omniai.cc"},
					Goal:           browser.Goal{Kind: "browser_action", Timezone: "Asia/Shanghai"},
				}, nil
			},
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		_, err = s.SolveDetailed(context.Background(), provider.ChallengeRequest{URL: target})
		var classified *ClassifiedError
		if !errors.As(err, &classified) || classified.Category != "checkin_paused" || !classified.NonRetryable() {
			t.Fatalf("expected permanent checkin_paused error, got %v", err)
		}
		if len(vision.attempts) != 0 {
			t.Fatalf("expected 0 VLM calls for pre-VLM paused check-in, got %d", len(vision.attempts))
		}
	})
}

func TestFSMNoProgressScrollLoopFeedsHintThenEarlyStopsAsPermanent(t *testing.T) {
	target := "https://sub.omniai.cc/custom/daily-checkin"

	t.Run("with ScrollStateReporter reporting Moved=false", func(t *testing.T) {
		sess := &fsmScrollTestSession{
			fsmTestSession: &fsmTestSession{
				states: []browser.State{
					{URL: target, DocumentStatus: http.StatusOK, Ready: true, PageObserved: true},
				},
			},
			scrollOutcomes: []browser.ScrollOutcome{
				{Direction: "down", Moved: false},
				{Direction: "down", Moved: false},
			},
		}
		vision := &fsmTestVision{
			decisions: []llm.Decision{
				{Action: llm.ActionScroll, Direction: "down", Pixels: 400},
				{Action: llm.ActionScroll, Direction: "down", Pixels: 400},
			},
		}
		s, err := New(Options{
			Browser:                fsmTestFactory{session: sess},
			Vision:                 vision,
			MaxSteps:               10,
			PassiveChecks:          0,
			TurnstilePassiveChecks: 0,
			PollInterval:           time.Millisecond,
			Sleep:                  func(context.Context, time.Duration) error { return nil },
			Resolve: func(context.Context, provider.ChallengeRequest) (Access, error) {
				return Access{
					AccountID:      9,
					ProfileKey:     "acct:9",
					AllowedOrigins: []string{"https://sub.omniai.cc"},
					Goal:           browser.Goal{Kind: "browser_action"},
				}, nil
			},
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		_, err = s.SolveDetailed(context.Background(), provider.ChallengeRequest{URL: target})
		var classified *ClassifiedError
		if !errors.As(err, &classified) || classified.Category != "no_progress_scroll_loop" || !classified.NonRetryable() {
			t.Fatalf("expected permanent no_progress_scroll_loop error, got %v", err)
		}
		if len(vision.requests) != maxConsecutiveNoProgressScrolls {
			t.Fatalf("expected early stop after %d VLM calls, got %d", maxConsecutiveNoProgressScrolls, len(vision.requests))
		}
		if vision.requests[0].ScrollStalledDirection != "" {
			t.Fatalf("step 1 should have empty ScrollStalledDirection, got %q", vision.requests[0].ScrollStalledDirection)
		}
		if vision.requests[1].ScrollStalledDirection != "down" {
			t.Fatalf("step 2 must receive ScrollStalledDirection=down after first stalled scroll, got %q", vision.requests[1].ScrollStalledDirection)
		}
	})

	t.Run("without ScrollStateReporter uses unchanged snapshot comparison", func(t *testing.T) {
		sess := &fsmTestSession{
			states: []browser.State{
				{URL: target, DocumentStatus: http.StatusOK, Ready: true, PageObserved: true},
			},
		}
		vision := &fsmTestVision{
			decisions: []llm.Decision{
				{Action: llm.ActionScroll, Direction: "down", Pixels: 400},
				{Action: llm.ActionScroll, Direction: "down", Pixels: 400},
				{Action: llm.ActionScroll, Direction: "down", Pixels: 400},
			},
		}
		s, err := New(Options{
			Browser:                fsmTestFactory{session: sess},
			Vision:                 vision,
			MaxSteps:               10,
			PassiveChecks:          0,
			TurnstilePassiveChecks: 0,
			PollInterval:           time.Millisecond,
			Sleep:                  func(context.Context, time.Duration) error { return nil },
			Resolve: func(context.Context, provider.ChallengeRequest) (Access, error) {
				return Access{
					AccountID:      9,
					ProfileKey:     "acct:9",
					AllowedOrigins: []string{"https://sub.omniai.cc"},
					Goal:           browser.Goal{Kind: "browser_action"},
				}, nil
			},
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		_, err = s.SolveDetailed(context.Background(), provider.ChallengeRequest{URL: target})
		var classified *ClassifiedError
		if !errors.As(err, &classified) || classified.Category != "no_progress_scroll_loop" || !classified.NonRetryable() {
			t.Fatalf("expected permanent no_progress_scroll_loop error, got %v", err)
		}
		if len(vision.requests) != maxConsecutiveNoProgressScrolls {
			t.Fatalf("expected early stop at %d VLM calls without extra 3rd call, got %d", maxConsecutiveNoProgressScrolls, len(vision.requests))
		}
		if vision.requests[1].ScrollStalledDirection != "down" {
			t.Fatalf("step 2 must receive ScrollStalledDirection=down, got %q", vision.requests[1].ScrollStalledDirection)
		}
	})

	t.Run("moving scroll resets stall counter", func(t *testing.T) {
		sess := &fsmScrollTestSession{
			fsmTestSession: &fsmTestSession{
				states: []browser.State{
					{URL: target, DocumentStatus: http.StatusOK, Ready: true, PageObserved: true},
				},
			},
			scrollOutcomes: []browser.ScrollOutcome{
				{Direction: "down", Moved: true, DeltaY: 400},
				{Direction: "down", Moved: true, DeltaY: 400},
			},
		}
		vision := &fsmTestVision{
			decisions: []llm.Decision{
				{Action: llm.ActionScroll, Direction: "down", Pixels: 400},
				{Action: llm.ActionScroll, Direction: "down", Pixels: 400},
				{Action: llm.ActionFailed},
			},
		}
		s, err := New(Options{
			Browser:                fsmTestFactory{session: sess},
			Vision:                 vision,
			MaxSteps:               5,
			PassiveChecks:          0,
			TurnstilePassiveChecks: 0,
			PollInterval:           time.Millisecond,
			Sleep:                  func(context.Context, time.Duration) error { return nil },
			Resolve: func(context.Context, provider.ChallengeRequest) (Access, error) {
				return Access{
					AccountID:      9,
					ProfileKey:     "acct:9",
					AllowedOrigins: []string{"https://sub.omniai.cc"},
					Goal:           browser.Goal{Kind: "browser_action"},
				}, nil
			},
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		_, err = s.SolveDetailed(context.Background(), provider.ChallengeRequest{URL: target})
		var classified *ClassifiedError
		if errors.As(err, &classified) && classified.Category == "no_progress_scroll_loop" {
			t.Fatalf("moving scroll must not trigger no_progress_scroll_loop: %v", err)
		}
		if len(vision.requests) != 3 {
			t.Fatalf("expected 3 VLM calls (2 moving scrolls + 1 failed), got %d", len(vision.requests))
		}
		for i, req := range vision.requests {
			if req.ScrollStalledDirection != "" {
				t.Fatalf("step %d should have empty ScrollStalledDirection when scroll moved, got %q", i+1, req.ScrollStalledDirection)
			}
		}
	})
}

type fsmAuthStepSession struct {
	*fsmTestSession
	fills    []browser.LoginInput
	onFill   func(*fsmAuthStepSession, browser.LoginInput) (bool, error)
	curState browser.State
}

func (s *fsmAuthStepSession) Observe(context.Context, browser.Goal) (browser.State, error) {
	return s.curState, nil
}

func (s *fsmAuthStepSession) FillLogin(_ context.Context, in browser.LoginInput) (bool, error) {
	s.fills = append(s.fills, in)
	if s.onFill != nil {
		return s.onFill(s, in)
	}
	return true, nil
}

func TestFSMMultiStepOAuthGitHub2FAFlows(t *testing.T) {
	const (
		ghLoginURL    = "https://github.com/login"
		gh2FAURL      = "https://github.com/sessions/two-factor/app"
		ghPasskeyURL  = "https://github.com/sessions/two-factor/webauthn"
		callbackURL   = "https://site.test/oauth/github"
		callbackState = "st-expected"
		totpSecret    = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" // Produces "287082" at time.Unix(59, 0)
	)

	t.Run("configured oauth_totp_secret auto-fills step 2 and completes with zero VLM calls", func(t *testing.T) {
		sess := &fsmAuthStepSession{
			fsmTestSession: &fsmTestSession{
				cookies: []browser.Cookie{
					{Name: "user_session", Value: "gh-ok", Domain: "github.com", Path: "/"},
					{Name: "session", Value: "site-ok", Domain: "site.test", Path: "/"},
				},
			},
			curState: browser.State{URL: ghLoginURL, DocumentStatus: http.StatusOK, Ready: true, LoginRequired: true},
		}
		sess.onFill = func(s *fsmAuthStepSession, in browser.LoginInput) (bool, error) {
			if in.Password != "" {
				s.curState = browser.State{URL: gh2FAURL, DocumentStatus: http.StatusOK, Ready: true, TOTPRequired: true}
				return true, nil
			}
			if in.OTP != "287082" || in.Username != "" || in.Password != "" {
				t.Errorf("unexpected step-2 TOTP fill input: %+v", in)
			}
			s.curState = browser.State{
				URL:            callbackURL + "?state=" + callbackState + "&code=gh-code-123",
				DocumentStatus: http.StatusOK,
				Ready:          true,
				PageObserved:   true,
				Completed:      true,
				Code:           "gh-code-123",
			}
			return true, nil
		}
		vision := &fsmTestVision{decisions: []llm.Decision{{Action: llm.ActionRetry}}}
		s, err := New(Options{
			Browser:       fsmTestFactory{session: sess},
			Vision:        vision,
			MaxSteps:      5,
			PassiveChecks: 1,
			PollInterval:  time.Millisecond,
			Now:           func() time.Time { return time.Unix(59, 0) },
			Sleep:         func(context.Context, time.Duration) error { return nil },
			Resolve: func(context.Context, provider.ChallengeRequest) (Access, error) {
				return Access{
					AccountID:      2,
					ProfileKey:     "account:2",
					AllowedOrigins: []string{"https://site.test", "https://github.com"},
					Goal:           browser.Goal{Kind: "oauth", SessionOrigin: "https://site.test", CallbackURL: callbackURL, OAuthState: callbackState},
					Logins: []Login{{
						Input:      browser.LoginInput{Origin: "https://github.com", Username: "gh-user", Password: "gh-password"},
						TOTPSecret: totpSecret,
					}},
				}, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := s.SolveDetailed(context.Background(), provider.ChallengeRequest{
			AccountID: 2,
			Type:      provider.ChallengeOAuth,
			URL:       ghLoginURL,
		})
		if err != nil {
			t.Fatalf("expected OAuth 2FA auto-fill to succeed, got %v", err)
		}
		if res.Solution.Code != "gh-code-123" || len(sess.fills) != 2 || len(vision.attempts) != 0 {
			t.Fatalf("unexpected result: code=%q fills=%d vlm=%d", res.Solution.Code, len(sess.fills), len(vision.attempts))
		}
	})

	t.Run("missing oauth_totp_secret escalates immediately to ErrManualVerificationRequired and promotes resident", func(t *testing.T) {
		sess := &fsmAuthStepSession{
			fsmTestSession: &fsmTestSession{},
			curState:       browser.State{URL: ghLoginURL, DocumentStatus: http.StatusOK, Ready: true, LoginRequired: true},
		}
		sess.onFill = func(s *fsmAuthStepSession, in browser.LoginInput) (bool, error) {
			s.curState = browser.State{URL: gh2FAURL, DocumentStatus: http.StatusOK, Ready: true, TOTPRequired: true}
			return true, nil
		}
		vision := &fsmTestVision{decisions: []llm.Decision{{Action: llm.ActionRetry}}}
		s, err := New(Options{
			Browser:       fsmTestFactory{session: sess},
			Vision:        vision,
			MaxSteps:      5,
			PassiveChecks: 1,
			PollInterval:  time.Millisecond,
			Now:           func() time.Time { return time.Unix(59, 0) },
			Sleep:         func(context.Context, time.Duration) error { return nil },
			Resolve: func(context.Context, provider.ChallengeRequest) (Access, error) {
				return Access{
					AccountID:      2,
					ProfileKey:     "account:2",
					AllowedOrigins: []string{"https://site.test", "https://github.com"},
					Goal:           browser.Goal{Kind: "oauth", SessionOrigin: "https://site.test", CallbackURL: callbackURL, OAuthState: callbackState},
					Logins: []Login{{
						Input:      browser.LoginInput{Origin: "https://github.com", Username: "gh-user", Password: "gh-password"},
						TOTPSecret: "",
					}},
				}, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.SolveDetailed(context.Background(), provider.ChallengeRequest{
			AccountID: 2,
			Type:      provider.ChallengeOAuth,
			URL:       ghLoginURL,
		})
		if !errors.Is(err, provider.ErrManualVerificationRequired) {
			t.Fatalf("expected ErrManualVerificationRequired when oauth_totp_secret is missing, got %v", err)
		}
		var classified *ClassifiedError
		if !errors.As(err, &classified) || classified.Category != "manual_verification_required" || !classified.NonRetryable() {
			t.Fatalf("expected permanent manual_verification_required error, got %v", err)
		}
		if len(vision.attempts) != 0 {
			t.Fatalf("must not call VLM on missing TOTP secret (would risk static_retry_loop), got %d VLM calls", len(vision.attempts))
		}
		if len(sess.fills) != 1 {
			t.Fatalf("expected only password fill before TOTP manual escalation, got %d fills", len(sess.fills))
		}
		if len(sess.promotedStates) != 1 || !sess.promotedStates[0].TOTPRequired || sess.promotedStates[0].URL != gh2FAURL {
			t.Fatalf("expected resident session promoted on 2FA page, got %+v", sess.promotedStates)
		}
	})

	t.Run("same 30s TOTP step is never resubmitted and escalates to manual takeover", func(t *testing.T) {
		sess := &fsmAuthStepSession{
			fsmTestSession: &fsmTestSession{},
			curState:       browser.State{URL: gh2FAURL, DocumentStatus: http.StatusOK, Ready: true, TOTPRequired: true},
		}
		sess.onFill = func(s *fsmAuthStepSession, in browser.LoginInput) (bool, error) {
			// Page remains on /sessions/two-factor/app after TOTP submit (e.g. rejected or delayed).
			return true, nil
		}
		vision := &fsmTestVision{decisions: []llm.Decision{{Action: llm.ActionRetry}}}
		s, err := New(Options{
			Browser:       fsmTestFactory{session: sess},
			Vision:        vision,
			MaxSteps:      5,
			PassiveChecks: 1,
			PollInterval:  time.Millisecond,
			Now:           func() time.Time { return time.Unix(59, 0) },
			Sleep:         func(context.Context, time.Duration) error { return nil },
			Resolve: func(context.Context, provider.ChallengeRequest) (Access, error) {
				return Access{
					AccountID:      2,
					ProfileKey:     "account:2",
					AllowedOrigins: []string{"https://site.test", "https://github.com"},
					Goal:           browser.Goal{Kind: "oauth", SessionOrigin: "https://site.test", CallbackURL: callbackURL, OAuthState: callbackState},
					Logins: []Login{{
						Input:      browser.LoginInput{Origin: "https://github.com", Username: "gh-user", Password: "gh-password"},
						TOTPSecret: totpSecret,
					}},
				}, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.SolveDetailed(context.Background(), provider.ChallengeRequest{
			AccountID: 2,
			Type:      provider.ChallengeOAuth,
			URL:       gh2FAURL,
		})
		if !errors.Is(err, provider.ErrManualVerificationRequired) {
			t.Fatalf("expected ErrManualVerificationRequired after same-step TOTP remained on 2FA page, got %v", err)
		}
		if len(sess.fills) != 1 || len(vision.attempts) != 0 || len(sess.promotedStates) != 1 {
			t.Fatalf("expected 1 TOTP fill, 0 VLM calls, 1 resident promotion; got fills=%d vlm=%d promoted=%d", len(sess.fills), len(vision.attempts), len(sess.promotedStates))
		}
	})

	t.Run("unfillable passkey 2FA page escalates to manual takeover even when totp secret is set", func(t *testing.T) {
		sess := &fsmAuthStepSession{
			fsmTestSession: &fsmTestSession{},
			curState:       browser.State{URL: ghPasskeyURL, DocumentStatus: http.StatusOK, Ready: true, TOTPRequired: true},
		}
		sess.onFill = func(s *fsmAuthStepSession, in browser.LoginInput) (bool, error) {
			return false, nil
		}
		vision := &fsmTestVision{decisions: []llm.Decision{{Action: llm.ActionRetry}}}
		s, err := New(Options{
			Browser:       fsmTestFactory{session: sess},
			Vision:        vision,
			MaxSteps:      5,
			PassiveChecks: 1,
			PollInterval:  time.Millisecond,
			Now:           func() time.Time { return time.Unix(59, 0) },
			Sleep:         func(context.Context, time.Duration) error { return nil },
			Resolve: func(context.Context, provider.ChallengeRequest) (Access, error) {
				return Access{
					AccountID:      2,
					ProfileKey:     "account:2",
					AllowedOrigins: []string{"https://site.test", "https://github.com"},
					Goal:           browser.Goal{Kind: "oauth", SessionOrigin: "https://site.test", CallbackURL: callbackURL, OAuthState: callbackState},
					Logins: []Login{{
						Input:      browser.LoginInput{Origin: "https://github.com", Username: "gh-user", Password: "gh-password"},
						TOTPSecret: totpSecret,
					}},
				}, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.SolveDetailed(context.Background(), provider.ChallengeRequest{
			AccountID: 2,
			Type:      provider.ChallengeOAuth,
			URL:       ghPasskeyURL,
		})
		if !errors.Is(err, provider.ErrManualVerificationRequired) {
			t.Fatalf("expected ErrManualVerificationRequired on unfillable passkey 2FA page, got %v", err)
		}
		if len(vision.attempts) != 0 || len(sess.promotedStates) != 1 {
			t.Fatalf("expected 0 VLM calls and resident promotion, got vlm=%d promoted=%d", len(vision.attempts), len(sess.promotedStates))
		}
	})
}

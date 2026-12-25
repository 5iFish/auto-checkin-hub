package solver

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/browser"
	"github.com/5iFish/auto-checkin-hub/internal/browser/agentbrowser"
	"github.com/5iFish/auto-checkin-hub/internal/llm"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

type brokenSession struct {
	*fakeSession
	fail  string
	count int
}

type observeErrorSession struct {
	*fakeSession
	observeCount int
	failAt       int
	err          error
	onFail       func()
}

type typedObserveError struct{ message string }

func (e *typedObserveError) Error() string { return e.message }

func (s *observeErrorSession) Observe(ctx context.Context, goal browser.Goal) (browser.State, error) {
	s.observeCount++
	if s.observeCount == s.failAt {
		if s.onFail != nil {
			s.onFail()
		}
		return browser.State{}, s.err
	}
	return s.fakeSession.Observe(ctx, goal)
}

func (b *brokenSession) Observe(ctx context.Context, g browser.Goal) (browser.State, error) {
	b.count++
	if b.fail == "observe" && b.count <= 2 {
		return browser.State{}, errors.New("temporary")
	}
	return b.fakeSession.Observe(ctx, g)
}
func (b *brokenSession) Snapshot(ctx context.Context) (browser.Snapshot, error) {
	if b.fail == "snapshot" {
		return browser.Snapshot{}, errors.New("snapshot")
	}
	return b.fakeSession.Snapshot(ctx)
}
func (b *brokenSession) SetCookies(ctx context.Context, c []browser.Cookie) error {
	if b.fail == "cookies" {
		return errors.New("cookies")
	}
	return nil
}
func (b *brokenSession) Navigate(ctx context.Context, u string) error {
	if b.fail == "navigate" {
		return errors.New("navigate")
	}
	return b.fakeSession.Navigate(ctx, u)
}

type fixedVision struct {
	decision llm.Decision
	err      error
}

func (v fixedVision) Decide(context.Context, llm.DecisionRequest) (llm.Decision, string, error) {
	return v.decision, "fixed", v.err
}

type challengeClickSession struct{ fakeSession }

func (s *challengeClickSession) Snapshot(context.Context) (browser.Snapshot, error) {
	return browser.Snapshot{
		Image: []byte("sanitized-image"), MIMEType: "image/png", Width: 800, Height: 600,
		Refs: []llm.SnapshotRef{{ID: "@e1", Role: "button", Name: "Continue"}},
	}, nil
}

func browserActionChallengeAccess() Access {
	access := baseAccess(0, "browser_action")
	access.CredentialValues = map[string][]byte{"challenge_auto_verify": []byte("true")}
	return access
}

func TestBrowserActionTurnstileWaitsWithoutRepeatingClick(t *testing.T) {
	states := []browser.State{
		{URL: "https://site.test/", Ready: true, DocumentStatus: 200, Challenge: true, ChallengePhase: "ready"},
		{URL: "https://site.test/", Ready: true, DocumentStatus: 200, Challenge: true, ChallengePhase: "ready"},
		{URL: "https://site.test/", Ready: true, DocumentStatus: 200, Challenge: true, ChallengePhase: "verifying"},
		{URL: "https://site.test/", Ready: true, DocumentStatus: 200, Challenge: true, ChallengePhase: "verifying"},
		{URL: "https://site.test/", Ready: true, PageObserved: true, DocumentStatus: 200},
	}
	observations := 0
	session := &challengeClickSession{fakeSession: fakeSession{observe: func(*fakeSession) browser.State {
		index := observations
		observations++
		if index >= len(states) {
			return states[len(states)-1]
		}
		return states[index]
	}}}
	vision := &scriptedVision{fn: func(call int) (llm.Decision, string, error) {
		if call == 2 {
			return llm.Decision{Action: llm.ActionFailed}, "fixed", nil
		}
		return llm.Decision{Action: llm.ActionClickRef, Ref: "@e1"}, "fixed", nil
	}}
	var slept time.Duration
	solver := makeSolver(t, &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}, vision, nil, browserActionChallengeAccess(), func(o *Options) {
		o.MaxSteps = 2
		o.TurnstilePassiveChecks = 1
		o.Sleep = func(_ context.Context, duration time.Duration) error { slept += duration; return nil }
	})
	if _, err := solver.Solve(context.Background(), provider.ChallengeRequest{URL: "https://site.test/"}); err == nil {
		t.Fatal("expected fake terminal action to stop the browser_action flow")
	}
	if len(session.actions) != 1 || vision.calls != 2 || slept < challengeWaitIncrement*2 {
		t.Fatalf("browser_action verifying challenge should wait without repeat click, actions=%d model_calls=%d slept=%s", len(session.actions), vision.calls, slept)
	}
}

func TestBrowserActionChallengeRetriesOnlyAfterExplicitFailure(t *testing.T) {
	states := []browser.State{
		{URL: "https://site.test/", Ready: true, DocumentStatus: 200, Challenge: true, ChallengePhase: "ready"},
		{URL: "https://site.test/", Ready: true, DocumentStatus: 200, Challenge: true, ChallengePhase: "ready"},
		{URL: "https://site.test/", Ready: true, DocumentStatus: 200, Challenge: true, ChallengePhase: "verifying"},
		{URL: "https://site.test/", Ready: true, DocumentStatus: 200, Challenge: true, ChallengePhase: "failed"},
		{URL: "https://site.test/", Ready: true, DocumentStatus: 200, Challenge: true, ChallengePhase: "ready"},
		{URL: "https://site.test/", Ready: true, PageObserved: true, DocumentStatus: 200},
	}
	observations := 0
	session := &challengeClickSession{fakeSession: fakeSession{observe: func(*fakeSession) browser.State {
		index := observations
		observations++
		if index >= len(states) {
			return states[len(states)-1]
		}
		return states[index]
	}}}
	vision := &scriptedVision{fn: func(call int) (llm.Decision, string, error) {
		if call == 3 {
			return llm.Decision{Action: llm.ActionFailed}, "fixed", nil
		}
		return llm.Decision{Action: llm.ActionClickRef, Ref: "@e1"}, "fixed", nil
	}}
	var slept time.Duration
	solver := makeSolver(t, &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}, vision, nil, browserActionChallengeAccess(), func(o *Options) {
		o.MaxSteps = 3
		o.TurnstilePassiveChecks = 1
		o.Sleep = func(_ context.Context, duration time.Duration) error { slept += duration; return nil }
	})
	_, _ = solver.Solve(context.Background(), provider.ChallengeRequest{URL: "https://site.test/"})
	if len(session.actions) != 2 || vision.calls != 3 || slept < solver.options.PollInterval*2 {
		t.Fatalf("explicit failure should permit one backed-off retry, actions=%d model_calls=%d slept=%s", len(session.actions), vision.calls, slept)
	}
}

func TestBrowserActionChallengeWaitHasBoundedTimeout(t *testing.T) {
	session := &challengeClickSession{fakeSession: fakeSession{state: browser.State{
		URL: "https://site.test/", Ready: true, DocumentStatus: 200, Challenge: true, ChallengePhase: "verifying",
	}}}
	vision := &scriptedVision{fn: func(int) (llm.Decision, string, error) {
		return llm.Decision{Action: llm.ActionClickRef, Ref: "@e1"}, "fixed", nil
	}}
	var slept time.Duration
	solver := makeSolver(t, &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}, vision, nil, browserActionChallengeAccess(), func(o *Options) {
		o.MaxSteps = 1
		o.TurnstilePassiveChecks = 1
		o.Sleep = func(_ context.Context, duration time.Duration) error { slept += duration; return nil }
	})
	_, err := solver.Solve(context.Background(), provider.ChallengeRequest{URL: "https://site.test/"})
	if !errors.Is(err, provider.ErrManualVerificationRequired) || slept != defaultChallengeWaitTimeout || vision.calls != 0 {
		t.Fatalf("browser_action challenge should manually escalate at wait cap, err=%v slept=%s model_calls=%d", err, slept, vision.calls)
	}
}

func TestTurnstileWaitsForVerificationWithoutRepeatingClick(t *testing.T) {
	access := baseAccess(0, "turnstile")
	access.CredentialValues = map[string][]byte{"challenge_auto_verify": []byte("true")}
	var observations int
	session := &fakeSession{observe: func(*fakeSession) browser.State {
		observations++
		if observations < 5 {
			return browser.State{URL: "https://site.test/", Ready: true, DocumentStatus: 200, Challenge: true, ChallengePhase: "verifying"}
		}
		return browser.State{URL: "https://site.test/", Ready: true, PageObserved: true, DocumentStatus: 200}
	}}
	var slept time.Duration
	s := makeSolver(t, &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}, fixedVision{decision: llm.Decision{Action: llm.ActionClick, X: 100, Y: 100}}, nil, access, func(o *Options) {
		o.MaxSteps = 1
		o.TurnstilePassiveChecks = 1
		o.Sleep = func(_ context.Context, d time.Duration) error { slept += d; return nil }
	})
	if _, err := s.Solve(context.Background(), provider.ChallengeRequest{URL: "https://site.test/", Type: provider.ChallengeTurnstile}); err != nil {
		t.Fatal(err)
	}
	if len(session.actions) != 0 || slept < challengeWaitIncrement*3 {
		t.Fatalf("verifying challenge should settle without extra actions, actions=%v slept=%s", session.actions, slept)
	}
}

func TestTurnstileClickWaitsAndRetriesAfterExplicitFailure(t *testing.T) {
	access := baseAccess(0, "turnstile")
	access.CredentialValues = map[string][]byte{"challenge_auto_verify": []byte("true")}
	states := []browser.State{
		{URL: "https://site.test/", Ready: true, DocumentStatus: 200, Challenge: true, ChallengePhase: "ready"},
		{URL: "https://site.test/", Ready: true, DocumentStatus: 200, Challenge: true, ChallengePhase: "ready"},
		{URL: "https://site.test/", Ready: true, DocumentStatus: 200, Challenge: true, ChallengePhase: "verifying"},
		{URL: "https://site.test/", Ready: true, DocumentStatus: 200, Challenge: true, ChallengePhase: "failed"},
		{URL: "https://site.test/", Ready: true, DocumentStatus: 200, Challenge: true, ChallengePhase: "ready"},
		{URL: "https://site.test/", Ready: true, PageObserved: true, DocumentStatus: 200},
	}
	var observations int
	session := &fakeSession{observe: func(*fakeSession) browser.State {
		index := observations
		observations++
		if index >= len(states) {
			return states[len(states)-1]
		}
		return states[index]
	}}
	vision := &scriptedVision{fn: func(int) (llm.Decision, string, error) {
		return llm.Decision{Action: llm.ActionClick, X: 100, Y: 100}, "fixed", nil
	}}
	var slept time.Duration
	s := makeSolver(t, &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}, vision, nil, access, func(o *Options) {
		o.MaxSteps = 3
		o.TurnstilePassiveChecks = 1
		o.Sleep = func(_ context.Context, d time.Duration) error { slept += d; return nil }
	})
	if _, err := s.Solve(context.Background(), provider.ChallengeRequest{URL: "https://site.test/", Type: provider.ChallengeTurnstile}); err != nil {
		t.Fatal(err)
	}
	if len(session.actions) != 2 || vision.calls != 2 || slept < challengeWaitIncrement {
		t.Fatalf("expected one click per ready attempt and failure backoff, actions=%d model_calls=%d slept=%s", len(session.actions), vision.calls, slept)
	}
}

func TestTurnstileInProgressWaitHasBoundedTotal(t *testing.T) {
	access := baseAccess(0, "turnstile")
	access.CredentialValues = map[string][]byte{"challenge_auto_verify": []byte("true")}
	session := &fakeSession{state: browser.State{URL: "https://site.test/", Ready: true, DocumentStatus: 200, Challenge: true, ChallengePhase: "verifying"}}
	var slept time.Duration
	vision := &scriptedVision{fn: func(int) (llm.Decision, string, error) {
		return llm.Decision{Action: llm.ActionWait, WaitMS: 1000}, "fixed", nil
	}}
	s := makeSolver(t, &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}, vision, nil, access, func(o *Options) {
		o.MaxSteps = 1
		o.TurnstilePassiveChecks = 1
		o.Sleep = func(_ context.Context, d time.Duration) error { slept += d; return nil }
	})
	_, err := s.Solve(context.Background(), provider.ChallengeRequest{URL: "https://site.test/", Type: provider.ChallengeTurnstile})
	if !errors.Is(err, provider.ErrManualVerificationRequired) || slept < defaultChallengeWaitTimeout || slept > defaultChallengeWaitTimeout+time.Second || vision.calls != 0 {
		t.Fatalf("challenge wait should time out at its cap, err=%v slept=%s model_calls=%d", err, slept, vision.calls)
	}
}

func TestBrowserActionDoesNotUseTurnstileWaitPath(t *testing.T) {
	access := baseAccess(0, "browser_action")
	session := &fakeSession{state: browser.State{URL: "https://site.test/", Ready: true, PageObserved: true, DocumentStatus: 200}}
	vision := &scriptedVision{fn: func(int) (llm.Decision, string, error) {
		return llm.Decision{Action: llm.ActionFailed}, "fixed", nil
	}}
	var slept time.Duration
	s := makeSolver(t, &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}, vision, nil, access, func(o *Options) {
		o.Sleep = func(_ context.Context, d time.Duration) error { slept += d; return nil }
	})
	_, err := s.Solve(context.Background(), provider.ChallengeRequest{URL: "https://site.test/"})
	if err == nil || vision.calls != 1 || slept >= challengeWaitIncrement {
		t.Fatalf("ordinary browser_action should retain its regular VLM flow, err=%v model_calls=%d slept=%s", err, vision.calls, slept)
	}
}

func TestRetryTransientStepAndTerminalPaths(t *testing.T) {
	for _, mode := range []string{"observe", "snapshot", "cookies", "navigate", "invalid", "failed", "model", "missing", "execute"} {
		t.Run(mode, func(t *testing.T) {
			b := &brokenSession{fakeSession: &fakeSession{}, fail: mode}
			b.execute = func(f *fakeSession, _ llm.Decision) error {
				f.state = browser.State{URL: "https://site.test", Ready: true, DocumentStatus: http.StatusOK, Completed: true, Outcome: provider.CheckInOutcomeSucceeded, EvidenceLevel: provider.EvidenceNetwork}
				return nil
			}
			if mode == "execute" {
				b.execute = func(*fakeSession, llm.Decision) error { return errors.New("temporary") }
			}
			factory := &fakeFactory{make: func(int) (browser.Session, error) { return b, nil }}
			var vision Vision = fixedVision{decision: llm.Decision{Action: llm.ActionClickMark, MarkID: 1}}
			switch mode {
			case "invalid":
				vision = fixedVision{decision: llm.Decision{Action: llm.ActionClickMark, MarkID: 99}}
			case "failed":
				vision = fixedVision{decision: llm.Decision{Action: llm.ActionFailed}}
			case "model":
				vision = fixedVision{err: errors.New("unavailable")}
			case "missing":
				vision = nil
			}
			s := makeSolver(t, factory, vision, nil, baseAccess(0, "browser_action"), nil)
			_, err := s.Solve(context.Background(), provider.ChallengeRequest{Type: provider.ChallengeUnknown, URL: "https://site.test"})
			if mode == "observe" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil {
				t.Fatal("故障未返回错误")
			}
			if !b.closed {
				t.Fatal("会话未关闭")
			}
		})
	}
}

func TestConfigurationExpiryPersistenceAndAuditFailures(t *testing.T) {
	factory := &fakeFactory{make: func(int) (browser.Session, error) {
		return &fakeSession{state: browser.State{URL: "https://site.test", Ready: true, PageObserved: true, DocumentStatus: http.StatusOK, Challenge: true}}, nil
	}}
	for _, options := range []Options{{Browser: factory, MaxSteps: 31}, {Browser: factory, PassiveChecks: -1}, {Browser: factory, MaxProxyAttempts: 6}} {
		if _, err := New(options); err == nil {
			t.Fatal("非法配置")
		}
	}
	if _, err := defaultAccess(context.Background(), provider.ChallengeRequest{URL: "file:///x"}); err == nil {
		t.Fatal("非法默认来源")
	}
	s, err := New(Options{Browser: factory, PassiveChecks: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Solve(context.Background(), provider.ChallengeRequest{URL: "https://site.test", Type: provider.ChallengeWAF}); !errors.Is(err, provider.ErrManualVerificationRequired) {
		t.Fatalf("WAF verification should remain pending for a person, got %v", err)
	}
	if _, err := s.Solve(context.Background(), provider.ChallengeRequest{URL: "https://site.test", ExpiresAt: time.Now().Add(-time.Hour)}); err == nil {
		t.Fatal("过期请求")
	}
	persistFailure := errors.New("disk")
	persistCalls := 0
	completed := &fakeSession{state: browser.State{URL: "https://site.test", Ready: true, DocumentStatus: http.StatusOK, Completed: true, Outcome: provider.CheckInOutcomeSucceeded, EvidenceLevel: provider.EvidenceNetwork}}
	factory = &fakeFactory{make: func(int) (browser.Session, error) { return completed, nil }}
	a := baseAccess(0, "browser_action")
	s = makeSolver(t, factory, nil, nil, a, func(o *Options) {
		o.Persist = func(context.Context, Access, Result) error { persistCalls++; return persistFailure }
	})
	if _, err := s.Solve(context.Background(), provider.ChallengeRequest{URL: "https://site.test"}); !errors.Is(err, persistFailure) {
		t.Fatalf("持久化错误未保留: %v", err)
	}
	if persistCalls != 1 {
		t.Fatalf("Persist 调用次数 = %d, want 1", persistCalls)
	}
	store, _ := testStore(t)
	a.AccountID = 99999
	s = makeSolver(t, factory, nil, store, a, nil)
	_, err = s.Solve(context.Background(), provider.ChallengeRequest{URL: "https://site.test"})
	var audit *auditError
	if !errors.As(err, &audit) {
		t.Fatalf("审计失败类型 %v", err)
	}
}

func TestSecurityChallengeObserveErrorsArePreserved(t *testing.T) {
	t.Run("passive origin failure", func(t *testing.T) {
		originErr := &typedObserveError{message: "outside allowed origin"}
		session := &observeErrorSession{fakeSession: &fakeSession{}, failAt: 1, err: originErr}
		s := makeSolver(t, &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}, nil, nil, baseAccess(0, "waf"), nil)
		_, err := s.Solve(context.Background(), provider.ChallengeRequest{URL: "https://site.test", Type: provider.ChallengeWAF})
		var gotOriginErr *typedObserveError
		if !errors.As(err, &gotOriginErr) || gotOriginErr != originErr || errors.Is(err, provider.ErrManualVerificationRequired) {
			t.Fatalf("passive Observe error misclassified: %v", err)
		}
	})
	t.Run("final context cancellation", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		session := &observeErrorSession{fakeSession: &fakeSession{state: browser.State{URL: "https://site.test", Ready: true, DocumentStatus: 520}}, failAt: 3, err: context.Canceled, onFail: cancel}
		s := makeSolver(t, &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}, nil, nil, baseAccess(0, "waf"), func(o *Options) { o.MaxSteps = 1 })
		_, err := s.Solve(ctx, provider.ChallengeRequest{URL: "https://site.test", Type: provider.ChallengeWAF})
		if !errors.Is(err, context.Canceled) || errors.Is(err, provider.ErrManualVerificationRequired) {
			t.Fatalf("final Observe cancellation misclassified: %v", err)
		}
	})
	t.Run("recovery after 5xx reload", func(t *testing.T) {
		for _, goalKind := range []string{"waf", "turnstile"} {
			for _, recovered := range []struct {
				name   string
				state  browser.State
				manual bool
			}{
				{name: "page observed", state: browser.State{PageObserved: true}, manual: true},
				{name: "login required", state: browser.State{LoginRequired: true}, manual: true},
				{name: "totp required", state: browser.State{TOTPRequired: true}, manual: true},
				{name: "unconfirmed", state: browser.State{}, manual: false},
			} {
				t.Run(goalKind+"/"+recovered.name, func(t *testing.T) {
					session := &observeErrorSession{fakeSession: &fakeSession{}, failAt: 99}
					session.observe = func(*fakeSession) browser.State {
						state := browser.State{URL: "https://site.test/", Ready: true, DocumentStatus: 520}
						if session.observeCount >= 3 {
							state.DocumentStatus = http.StatusOK
							state.PageObserved = recovered.state.PageObserved
							state.LoginRequired = recovered.state.LoginRequired
							state.TOTPRequired = recovered.state.TOTPRequired
						}
						return state
					}
					s := makeSolver(t, &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}, nil, nil, baseAccess(0, goalKind), func(o *Options) { o.MaxSteps = 1 })
					_, err := s.Solve(context.Background(), provider.ChallengeRequest{URL: "https://site.test/", Type: provider.ChallengeWAF})
					if recovered.manual {
						if !errors.Is(err, provider.ErrManualVerificationRequired) {
							t.Fatalf("recovered state should require manual verification, got %v", err)
						}
					} else if err == nil || errors.Is(err, provider.ErrManualVerificationRequired) || err.Error() != "安全挑战状态未能确认" {
						t.Fatalf("unconfirmed security state should use explicit fallback, got %v", err)
					}
				})
			}
		}
	})
	t.Run("passive observed page requires manual verification", func(t *testing.T) {
		session := &fakeSession{state: browser.State{URL: "https://site.test/", Ready: true, DocumentStatus: http.StatusOK, PageObserved: true}}
		s := makeSolver(t, &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}, nil, nil, baseAccess(0, "waf"), nil)
		_, err := s.Solve(context.Background(), provider.ChallengeRequest{URL: "https://site.test/", Type: provider.ChallengeWAF})
		if !errors.Is(err, provider.ErrManualVerificationRequired) {
			t.Fatalf("passive observed page should require manual verification, got %v", err)
		}
	})
	t.Run("final classified challenge", func(t *testing.T) {
		session := &observeErrorSession{fakeSession: &fakeSession{state: browser.State{URL: "https://site.test", Ready: true, DocumentStatus: 520}}, failAt: 99}
		// Passive and step observations encounter 5xx, then the final observation
		// reports the actual challenge after the bounded reload budget.
		session.observe = func(f *fakeSession) browser.State {
			if session.observeCount >= 3 {
				return browser.State{URL: "https://site.test", Ready: true, DocumentStatus: http.StatusOK, Challenge: true}
			}
			return browser.State{URL: "https://site.test", Ready: true, DocumentStatus: 520}
		}
		s := makeSolver(t, &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}, nil, nil, baseAccess(0, "waf"), func(o *Options) { o.MaxSteps = 1 })
		_, err := s.Solve(context.Background(), provider.ChallengeRequest{URL: "https://site.test", Type: provider.ChallengeWAF})
		if !errors.Is(err, provider.ErrManualVerificationRequired) {
			t.Fatalf("final observed challenge not classified for manual verification: %v", err)
		}
	})
	t.Run("step network failure", func(t *testing.T) {
		stepErr := errors.New("CDP evaluation failed")
		session := &observeErrorSession{fakeSession: &fakeSession{state: browser.State{URL: "https://site.test", Ready: true, DocumentStatus: 520}}, failAt: 2, err: stepErr}
		s := makeSolver(t, &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}, nil, nil, baseAccess(0, "turnstile"), func(o *Options) { o.MaxSteps = 2 })
		_, err := s.Solve(context.Background(), provider.ChallengeRequest{URL: "https://site.test", Type: provider.ChallengeTurnstile})
		if !errors.Is(err, stepErr) || errors.Is(err, provider.ErrManualVerificationRequired) {
			t.Fatalf("step Observe error misclassified: %v", err)
		}
	})
}

func TestLoginSafetyAndNoProxyBypass(t *testing.T) {
	ctx := context.Background()
	session := &fakeSession{state: browser.State{URL: "https://identity.test", TOTPRequired: true}}
	factory := &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}
	access := baseAccess(0, "turnstile")
	access.Logins = []Login{{Input: browser.LoginInput{Origin: "https://identity.test"}}}
	s := makeSolver(t, factory, nil, nil, access, nil)
	if _, err := s.localLogin(ctx, session, access, session.state, map[string]int{}); err == nil {
		t.Fatal("未配置 TOTP")
	}
	access.Logins[0].TOTPSecret = "invalid!"
	if _, err := s.localLogin(ctx, session, access, session.state, map[string]int{}); err == nil {
		t.Fatal("非法 TOTP")
	}
	session.state.TOTPRequired = false
	session.state.LoginRequired = true
	if _, err := s.localLogin(ctx, session, access, session.state, map[string]int{"https://identity.test:false": 2}); err == nil {
		t.Fatal("登录预算失效")
	}
	store, id := testStore(t)
	_, err := store.CreateProxy(ctx, storage.Proxy{Name: "broken", URL: "http://127.0.0.1:9001", AccountID: id, Enabled: true, FailureCount: 3, Healthy: false})
	if err != nil {
		t.Fatal(err)
	}
	s = makeSolver(t, factory, nil, store, baseAccess(id, "waf"), nil)
	if _, err := s.proxyCandidates(ctx, id); err == nil {
		t.Fatal("不健康代理被静默绕过")
	}
}

func TestStoreGatewayAndBrowserAction(t *testing.T) {
	store, id := testStore(t)
	client := visionServer(t, func(w http.ResponseWriter, r *http.Request) { answer(w, `{"action":"click_mark","mark_id":1}`) })
	if _, err := VisionFromStore(context.Background(), nil, llm.Options{}); err == nil {
		t.Fatal("nil store")
	}
	if _, err := VisionFromStore(context.Background(), store, llm.Options{}); err == nil {
		t.Fatal("无模型")
	}
	_, err := store.CreateLLMProvider(context.Background(), storage.LLMProvider{Name: "configured", ProviderType: "openai-compatible", Enabled: true, APIKey: "key", Config: map[string]any{"base_url": "http://127.0.0.1:1", "model": "mock"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VisionFromStore(context.Background(), store, llm.Options{}); err != nil {
		t.Fatal(err)
	}
	session := &fakeSession{}
	session.execute = func(f *fakeSession, _ llm.Decision) error {
		f.state = browser.State{URL: "https://site.test/", Completed: true, Outcome: provider.CheckInOutcomeSucceeded, EvidenceLevel: provider.EvidenceNetwork}
		return nil
	}
	factory := &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}
	access := baseAccess(id, "browser_action")
	access.Goal.ResponseURL = "https://site.test/check"
	access.Goal.ResponseSuccessKey = "success"
	s := makeSolver(t, factory, client, store, access, func(o *Options) { o.MaxSteps = 1 })
	if _, err := s.Solve(context.Background(), provider.ChallengeRequest{URL: "https://site.test"}); err != nil {
		t.Fatal(err)
	}
}

type scriptedVision struct {
	calls int
	fn    func(step int) (llm.Decision, string, error)
}

func (v *scriptedVision) Decide(ctx context.Context, req llm.DecisionRequest) (llm.Decision, string, error) {
	v.calls++
	return v.fn(v.calls)
}

func TestVLMTransientRetriesClassifiedTraceTimeoutAndHTTP5xxReload(t *testing.T) {
	// 1. Default solver timeout is 5m; explicit Options.Timeout overrides it, and env is NOT read directly by solver.
	factoryNoop := &fakeFactory{make: func(int) (browser.Session, error) { return &fakeSession{}, nil }}
	t.Setenv("ACH_SOLVER_TIMEOUT", "7m")
	sDef, err := New(Options{Browser: factoryNoop})
	if err != nil {
		t.Fatal(err)
	}
	if sDef.options.Timeout != 5*time.Minute || sDef.options.TurnstilePassiveChecks != 12 {
		t.Fatalf("unexpected defaults (solver must not read ACH_SOLVER_TIMEOUT directly): timeout=%s turnstilePassive=%d", sDef.options.Timeout, sDef.options.TurnstilePassiveChecks)
	}
	sOpt, err := New(Options{Browser: factoryNoop, Timeout: 7 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if sOpt.options.Timeout != 7*time.Minute {
		t.Fatalf("explicit Options.Timeout not applied: %s", sOpt.options.Timeout)
	}

	// 2. Single-step VLM transient failures retry without destroying browser session,
	// and traces record real model name + sanitized error_category.
	store, id := testStore(t)
	session := &fakeSession{}
	session.execute = func(f *fakeSession, _ llm.Decision) error {
		f.state = browser.State{URL: "https://site.test", Ready: true, DocumentStatus: http.StatusOK, Completed: true, Outcome: provider.CheckInOutcomeSucceeded, EvidenceLevel: provider.EvidenceNetwork}
		return nil
	}
	factory := &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}
	vision := &scriptedVision{fn: func(call int) (llm.Decision, string, error) {
		switch call {
		case 1:
			return llm.Decision{}, "deepseek", &llm.CallError{Provider: "deepseek", Model: "deepseek-v4-1-flash", Category: llm.ErrCategoryMaxTokensExhausted, Err: llm.ErrMaxTokensExhausted}
		case 2:
			return llm.Decision{}, "deepseek", &llm.CallError{Provider: "deepseek", Model: "deepseek-v4-1-flash", Category: llm.ErrCategoryTimeout, Err: context.DeadlineExceeded}
		default:
			return llm.Decision{Action: llm.ActionClickMark, MarkID: 1}, "deepseek", nil
		}
	}}
	s := makeSolver(t, factory, vision, store, baseAccess(id, "browser_action"), func(o *Options) { o.MaxSteps = 6 })
	if _, err := s.Solve(context.Background(), provider.ChallengeRequest{Type: provider.ChallengeUnknown, URL: "https://site.test"}); err != nil {
		t.Fatalf("transient VLM errors should retry and succeed on same session: %v", err)
	}
	if len(factory.opens) != 1 || vision.calls != 3 {
		t.Fatalf("expected 1 browser session and 3 VLM calls, got opens=%d calls=%d", len(factory.opens), vision.calls)
	}
	traces, err := store.ListChallengeTraces(context.Background(), id, time.Time{}, 100)
	if err != nil {
		t.Fatal(err)
	}
	var sawMaxTokensTrace, sawTimeoutTrace bool
	for _, tr := range traces {
		if tr.Metadata["action"] == "model" && tr.Status == "failed" {
			if tr.Metadata["model"] != "deepseek" || tr.Metadata["provider_model"] != "deepseek-v4-1-flash" {
				t.Fatalf("failed model trace missing real model names: %+v", tr.Metadata)
			}
			if tr.Metadata["error_category"] == string(llm.ErrCategoryMaxTokensExhausted) {
				sawMaxTokensTrace = true
			}
			if tr.Metadata["error_category"] == string(llm.ErrCategoryTimeout) {
				sawTimeoutTrace = true
			}
		}
	}
	if !sawMaxTokensTrace || !sawTimeoutTrace {
		t.Fatalf("missing classified VLM failure traces: maxTokens=%v timeout=%v traces=%+v", sawMaxTokensTrace, sawTimeoutTrace, traces)
	}

	// 3. Persistent VLM failures (3 consecutive) abort early with ClassifiedError.
	store2, id2 := testStore(t)
	failVision := &scriptedVision{fn: func(int) (llm.Decision, string, error) {
		return llm.Decision{}, "deepseek", &llm.CallError{Provider: "deepseek", Model: "deepseek-v4-1-flash", Category: llm.ErrCategoryMaxTokensExhausted, Err: llm.ErrMaxTokensExhausted}
	}}
	s2 := makeSolver(t, &fakeFactory{make: func(int) (browser.Session, error) { return &fakeSession{}, nil }}, failVision, store2, baseAccess(id2, "browser_action"), func(o *Options) { o.MaxSteps = 10 })
	_, err = s2.Solve(context.Background(), provider.ChallengeRequest{Type: provider.ChallengeUnknown, URL: "https://site.test"})
	var classified *ClassifiedError
	if !errors.As(err, &classified) || classified.Category != string(llm.ErrCategoryMaxTokensExhausted) {
		t.Fatalf("expected ClassifiedError(vlm_max_tokens_exhausted), got %v", err)
	}
	if failVision.calls != 3 {
		t.Fatalf("expected abort after 3 consecutive VLM failures, got %d calls", failVision.calls)
	}

	// 4. WAF requests stop before browser observation or model interaction.
	checks := 0
	turnstileSess := &fakeSession{observe: func(f *fakeSession) browser.State {
		checks++
		if checks >= 10 {
			return browser.State{URL: "https://site.test", Ready: true, PageObserved: true, Completed: true, DocumentStatus: 200}
		}
		return browser.State{URL: "https://site.test", Challenge: true, DocumentStatus: 403}
	}}
	neverVision := &scriptedVision{fn: func(int) (llm.Decision, string, error) {
		t.Error("VLM should not be called when Turnstile resolves during extended passive wait")
		return llm.Decision{Action: llm.ActionFailed}, "deepseek", nil
	}}
	sTurnstile, err := New(Options{
		Browser:      &fakeFactory{make: func(int) (browser.Session, error) { return turnstileSess, nil }},
		Vision:       neverVision,
		PollInterval: time.Millisecond,
		Sleep:        func(context.Context, time.Duration) error { return nil },
		Resolve:      func(context.Context, provider.ChallengeRequest) (Access, error) { return baseAccess(0, "waf"), nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sTurnstile.Solve(context.Background(), provider.ChallengeRequest{Type: provider.ChallengeWAF, URL: "https://site.test"}); !errors.Is(err, provider.ErrManualVerificationRequired) {
		t.Fatalf("WAF verification should stop for manual handling: %v (checks=%d)", err, checks)
	}
	if checks != 10 || neverVision.calls != 0 {
		t.Fatalf("WAF handling should wait passively and never interact with the challenge page: checks=%d vlmCalls=%d", checks, neverVision.calls)
	}

	// 5. Main document HTTP 520 skips VLM, performs bounded backoff reloads, and returns origin_http_520 if persistent.
	store520, id520 := testStore(t)
	navCount := 0
	sess520 := &fakeSession{}
	sess520.observe = func(f *fakeSession) browser.State {
		return browser.State{URL: "https://site.test/oauth2/authorize?__cf_chl_rt_tk=stale", DocumentStatus: 520}
	}
	navWrapper := &countingNavSession{fakeSession: sess520, onNav: func(u string) { navCount++ }}
	vlm520 := &scriptedVision{fn: func(int) (llm.Decision, string, error) {
		t.Error("VLM must be skipped on HTTP 520 error page")
		return llm.Decision{Action: llm.ActionFailed}, "deepseek", nil
	}}
	s520 := makeSolver(t, &fakeFactory{make: func(int) (browser.Session, error) { return navWrapper, nil }}, vlm520, store520, baseAccess(id520, "browser_action"), func(o *Options) { o.MaxSteps = 6 })
	_, err = s520.Solve(context.Background(), provider.ChallengeRequest{Type: provider.ChallengeUnknown, URL: "https://site.test/oauth2/authorize"})
	if !errors.As(err, &classified) || classified.Category != "origin_http_520" {
		t.Fatalf("expected ClassifiedError(origin_http_520), got %v", err)
	}
	if vlm520.calls != 0 || navCount != 3 { // 1 initial navigate + 2 reloads
		t.Fatalf("expected 0 VLM calls and 3 navigations (1 initial + 2 reloads), got vlm=%d nav=%d", vlm520.calls, navCount)
	}
	if navWrapper.lastURL != "https://site.test/oauth2/authorize" {
		t.Fatalf("expected reload to strip __cf_chl_rt_tk, got %q", navWrapper.lastURL)
	}
}

type countingNavSession struct {
	*fakeSession
	onNav   func(string)
	lastURL string
}

func (c *countingNavSession) Navigate(ctx context.Context, u string) error {
	c.lastURL = u
	if c.onNav != nil {
		c.onNav(u)
	}
	return c.fakeSession.Navigate(ctx, u)
}

func TestWAFGoalRetriesOrigin520InsteadOfManualVerification(t *testing.T) {
	for _, kind := range []string{"waf", "browser_action"} {
		for _, steps := range []int{1, 2, 5} {
			for _, challenge := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/steps=%d/challenge=%t", kind, steps, challenge), func(t *testing.T) {
					store, id := testStore(t)
					base := &fakeSession{}
					base.observe = func(*fakeSession) browser.State {
						return browser.State{URL: "https://site.test/claim", DocumentStatus: 520, Challenge: challenge, Completed: true, Outcome: provider.CheckInOutcomeSucceeded, EvidenceLevel: provider.EvidenceNetwork}
					}
					navigations := 0
					session := &countingNavSession{fakeSession: base, onNav: func(string) { navigations++ }}
					vision := &scriptedVision{fn: func(int) (llm.Decision, string, error) {
						t.Fatal("origin 520 must not reach visual interaction")
						return llm.Decision{}, "", nil
					}}
					s := makeSolver(t, &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}, vision, store, baseAccess(id, kind), func(o *Options) { o.MaxSteps = steps })
					_, err := s.Solve(context.Background(), provider.ChallengeRequest{Type: provider.ChallengeWAF, URL: "https://site.test/claim"})
					var classified *ClassifiedError
					if !errors.As(err, &classified) || classified.Category != "origin_http_520" {
						t.Fatalf("expected bounded origin_http_520, got %v", err)
					}
					if navigations != 1+min(steps, maxServerErrorReloads) || vision.calls != 0 || classified.NonRetryable() || errors.Is(err, provider.ErrManualVerificationRequired) {
						t.Fatalf("expected two bounded reloads without model use, navigations=%d vlm=%d", navigations, vision.calls)
					}
					traces, e := store.ListChallengeTraces(context.Background(), id, time.Time{}, 100)
					if e != nil || len(traces) == 0 || traces[0].Status != "failed" || traces[0].Metadata["error_category"] != "origin_http_520" {
						t.Fatalf("missing final 520 audit: %+v %v", traces, e)
					}
				})
			}
		}
	}
}

func TestPageVerificationPreservesFatalErrorsAndIgnoresTransientErrors(t *testing.T) {
	var empty *ClassifiedError
	for _, err := range []error{nil, empty, errors.New("page temporarily detached")} {
		if got := classifyPageVerificationError(err); got != nil {
			t.Fatalf("unexpected non-nil fatal error %#v for %#v", got, err)
		}
	}
	cause := errors.New("storage unavailable")
	audit := &auditError{cause}
	failure := &ClassifiedError{Category: "origin_http_520"}
	for _, err := range []error{audit, errors.Join(failure, audit), errors.Join(provider.ErrManualVerificationRequired, audit)} {
		got := classifyPageVerificationError(err)
		var a *auditError
		if !errors.As(got, &a) || !errors.Is(got, cause) || !errors.Is(got, err) {
			t.Fatalf("lost error chain %v -> %v", err, got)
		}
	}
	fatal := classifyPageVerificationError(&agentbrowser.Error{Category: agentbrowser.CategoryOriginViolation})
	if !errors.As(fatal, &failure) || failure == nil || failure.Category != string(agentbrowser.CategoryOriginViolation) {
		t.Fatalf("lost origin violation: %v", fatal)
	}
}

func TestPostActionAuditFailureStopsProxyFallback(t *testing.T) {
	ctx := context.Background()
	store, id := testStore(t)
	for i := 1; i <= 2; i++ {
		if _, err := store.CreateProxy(ctx, storage.Proxy{Name: fmt.Sprint(i), URL: fmt.Sprintf("http://127.0.0.1:900%d", i), AccountID: id, Enabled: true, Priority: i}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.DB().Exec("CREATE TRIGGER reject_failure BEFORE INSERT ON challenge_traces WHEN NEW.status='failed' BEGIN SELECT RAISE(FAIL, 'audit unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	const target = "https://site.test/claim"
	factory := &fakeFactory{make: func(int) (browser.Session, error) {
		return &pageCheckInSession{fakeSession: &fakeSession{}, initialDOM: &browser.DOMSnapshot{URL: target, Refs: []agentbrowser.Ref{{ID: "e1", Role: "button", Name: "立即签到"}}}, stateAfterExec: &browser.State{URL: target, DocumentStatus: 520}}, nil
	}}
	vision := &scriptedVision{fn: func(int) (llm.Decision, string, error) {
		return llm.Decision{Action: llm.ActionClickRef, Ref: "@e1"}, "mock", nil
	}}
	s := makeSolver(t, factory, vision, store, baseAccess(id, "browser_action"), func(o *Options) {
		o.MaxProxyAttempts = 2
		o.Persist = func(context.Context, Access, Result) error {
			t.Fatal("must not persist after audit failure")
			return nil
		}
	})
	_, err := s.SolveDetailed(ctx, provider.ChallengeRequest{AccountID: id, URL: target})
	var audit *auditError
	var failure *ClassifiedError
	if !errors.As(err, &audit) || !errors.As(err, &failure) || failure.Category != "origin_http_520" || len(factory.opens) != 1 || vision.calls != 1 {
		t.Fatalf("audit failure must stop proxy fallback: opens=%d calls=%d error=%v", len(factory.opens), vision.calls, err)
	}
}

type failedReloadSession struct {
	*fakeSession
	calls int
}

func (s *failedReloadSession) Navigate(ctx context.Context, target string) error {
	s.calls++
	if s.calls > 1 {
		return errors.New("private navigation error")
	}
	return s.fakeSession.Navigate(ctx, target)
}

func TestReloadFailureRecordsOriginError(t *testing.T) {
	store, id := testStore(t)
	sess := &failedReloadSession{fakeSession: &fakeSession{state: browser.State{DocumentStatus: 520, Challenge: true}}}
	s := makeSolver(t, &fakeFactory{make: func(int) (browser.Session, error) { return sess, nil }}, nil, store, baseAccess(id, "waf"), nil)
	_, err := s.Solve(context.Background(), provider.ChallengeRequest{AccountID: id, Type: provider.ChallengeWAF, URL: "https://site.test/claim"})
	var f *ClassifiedError
	traces, e := store.ListChallengeTraces(context.Background(), id, time.Time{}, 100)
	if !errors.As(err, &f) || f.Category != "origin_http_520" || e != nil || len(traces) == 0 || traces[0].Status != "failed" || traces[0].Metadata["action"] != "reload" || traces[0].Metadata["error_category"] != "origin_http_520" {
		t.Fatalf("missing reload failure %v %+v %v", err, traces, e)
	}
}

func TestProxyScopeDirectUnboundAndAuthoritativeBound(t *testing.T) {
	ctx := context.Background()
	store, unboundID := testStore(t)

	boundUnhealthyID, err := store.CreateAccount(ctx, "bound-unhealthy", "newapi", "https://site.test")
	if err != nil {
		t.Fatal(err)
	}
	boundHealthyID, err := store.CreateAccount(ctx, "bound-healthy", "newapi", "https://site.test")
	if err != nil {
		t.Fatal(err)
	}
	boundDisabledID, err := store.CreateAccount(ctx, "bound-disabled", "newapi", "https://site.test")
	if err != nil {
		t.Fatal(err)
	}
	legacyDisabledID, err := store.CreateAccount(ctx, "legacy-disabled", "newapi", "https://site.test")
	if err != nil {
		t.Fatal(err)
	}

	unhealthyProxyID, err := store.CreateProxy(ctx, storage.Proxy{
		Name: "unhealthy-pool", URL: "http://127.0.0.1:7892", Enabled: true, FailureCount: 3, Healthy: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	healthyProxyID, err := store.CreateProxy(ctx, storage.Proxy{
		Name: "healthy-pool", URL: "http://127.0.0.1:9010", Enabled: true, Healthy: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	disabledProxyID, err := store.CreateProxy(ctx, storage.Proxy{
		Name: "disabled-pool", URL: "http://127.0.0.1:9011", Enabled: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateProxy(ctx, storage.Proxy{
		Name: "legacy-disabled-proxy", URL: "http://127.0.0.1:9012", AccountID: legacyDisabledID, Enabled: false,
	}); err != nil {
		t.Fatal(err)
	}

	bindAccount := func(accountID int64, name string, proxyID int64) {
		t.Helper()
		if err := store.UpdateAccount(ctx, accountID, storage.AccountInput{
			Name: name, SiteType: "newapi", BaseURL: "https://site.test", Enabled: true,
			AuthMode: "token", CheckInMode: "browser_action", CheckInAt: "09:00", Timezone: "Asia/Shanghai", ProxyID: proxyID,
		}); err != nil {
			t.Fatal(err)
		}
	}
	bindAccount(boundUnhealthyID, "bound-unhealthy", unhealthyProxyID)
	bindAccount(boundHealthyID, "bound-healthy", healthyProxyID)
	bindAccount(boundDisabledID, "bound-disabled", disabledProxyID)

	completedSession := func() *fakeSession {
		return &fakeSession{state: browser.State{
			URL: "https://site.test/console", Ready: true, DocumentStatus: http.StatusOK,
			Completed: true, Outcome: provider.CheckInOutcomeSucceeded, EvidenceLevel: provider.EvidenceNetwork,
		}}
	}

	// 1. Unbound account connects directly even when enabled+unhealthy and enabled+healthy unbound proxies exist.
	unboundFactory := &fakeFactory{make: func(int) (browser.Session, error) { return completedSession(), nil }}
	unboundSolver := makeSolver(t, unboundFactory, nil, store, baseAccess(unboundID, "browser_action"), nil)
	if candidates, err := unboundSolver.proxyCandidates(ctx, unboundID); err != nil || len(candidates) != 1 || candidates[0].ID != 0 {
		t.Fatalf("unbound account must resolve to direct: candidates=%+v err=%v", candidates, err)
	}
	if candidates, err := unboundSolver.proxyCandidates(ctx, 0); err != nil || len(candidates) != 1 || candidates[0].ID != 0 {
		t.Fatalf("accountID=0 must resolve to direct: candidates=%+v err=%v", candidates, err)
	}
	if _, err := unboundSolver.Solve(ctx, provider.ChallengeRequest{AccountID: unboundID, URL: "https://site.test/console"}); err != nil {
		t.Fatalf("unbound account direct solve failed: %v", err)
	}
	if len(unboundFactory.opens) != 1 || unboundFactory.opens[0].Proxy != nil {
		t.Fatalf("unbound account must open browser without proxy: opens=%+v", unboundFactory.opens)
	}

	// 2. Account explicitly bound to an unhealthy proxy must error and never open browser directly.
	unhealthyFactory := &fakeFactory{make: func(int) (browser.Session, error) { return completedSession(), nil }}
	unhealthySolver := makeSolver(t, unhealthyFactory, nil, store, baseAccess(boundUnhealthyID, "browser_action"), nil)
	if _, err := unhealthySolver.Solve(ctx, provider.ChallengeRequest{AccountID: boundUnhealthyID, URL: "https://site.test/console"}); err == nil || !strings.Contains(err.Error(), "禁止静默直连") {
		t.Fatalf("bound unhealthy proxy must reject silent direct: err=%v", err)
	}
	if len(unhealthyFactory.opens) != 0 {
		t.Fatalf("bound unhealthy proxy must not open browser: opens=%d", len(unhealthyFactory.opens))
	}

	// 3. Account explicitly bound to a disabled proxy must error and never open browser directly.
	disabledFactory := &fakeFactory{make: func(int) (browser.Session, error) { return completedSession(), nil }}
	disabledSolver := makeSolver(t, disabledFactory, nil, store, baseAccess(boundDisabledID, "browser_action"), nil)
	if _, err := disabledSolver.Solve(ctx, provider.ChallengeRequest{AccountID: boundDisabledID, URL: "https://site.test/console"}); err == nil {
		t.Fatal("bound disabled proxy must fail instead of falling back to direct")
	}
	if len(disabledFactory.opens) != 0 {
		t.Fatalf("bound disabled proxy must not open browser: opens=%d", len(disabledFactory.opens))
	}

	// 4. Legacy disabled per-account proxy must also refuse silent direct.
	legacyFactory := &fakeFactory{make: func(int) (browser.Session, error) { return completedSession(), nil }}
	legacySolver := makeSolver(t, legacyFactory, nil, store, baseAccess(legacyDisabledID, "browser_action"), nil)
	if _, err := legacySolver.Solve(ctx, provider.ChallengeRequest{AccountID: legacyDisabledID, URL: "https://site.test/console"}); err == nil || !strings.Contains(err.Error(), "禁止静默直连") {
		t.Fatalf("legacy disabled proxy must reject silent direct: err=%v", err)
	}
	if len(legacyFactory.opens) != 0 {
		t.Fatalf("legacy disabled proxy must not open browser: opens=%d", len(legacyFactory.opens))
	}

	// 5. Account explicitly bound to a healthy proxy uses that exact proxy.
	healthyFactory := &fakeFactory{make: func(int) (browser.Session, error) { return completedSession(), nil }}
	healthySolver := makeSolver(t, healthyFactory, nil, store, baseAccess(boundHealthyID, "browser_action"), nil)
	if _, err := healthySolver.Solve(ctx, provider.ChallengeRequest{AccountID: boundHealthyID, URL: "https://site.test/console"}); err != nil {
		t.Fatalf("bound healthy proxy solve failed: %v", err)
	}
	if len(healthyFactory.opens) != 1 || healthyFactory.opens[0].Proxy == nil || healthyFactory.opens[0].Proxy.URL != "http://127.0.0.1:9010" {
		t.Fatalf("bound healthy proxy was not passed to browser: opens=%+v", healthyFactory.opens)
	}
}

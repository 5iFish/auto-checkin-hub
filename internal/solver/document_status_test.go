package solver

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/browser"
	"github.com/5iFish/auto-checkin-hub/internal/llm"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

func TestMainDocumentNotFoundDuringInteraction(t *testing.T) {
	for _, tc := range []struct {
		name      string
		missingAt int
		login     bool
		decision  llm.Action
	}{
		{"active observation", 2, false, llm.ActionRetry},
		{"login transition", 3, true, llm.ActionRetry},
		{"after action", 3, false, llm.ActionClickMark},
		{"final verification", 3, false, llm.ActionRetry},
		{"last observation", 4, false, llm.ActionRetry},
	} {
		t.Run(tc.name, func(t *testing.T) {
			observations := 0
			session := &fakeSession{observe: func(f *fakeSession) browser.State {
				observations++
				if observations == tc.missingAt {
					// A previous successful response cannot make a missing document valid.
					return browser.State{URL: f.state.URL, DocumentStatus: 404, Completed: true}
				}
				return browser.State{URL: f.state.URL, DocumentStatus: 200, LoginRequired: tc.login}
			}}
			factory := &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}
			access := baseAccess(0, "browser_action")
			access.Logins = []Login{{Input: browser.LoginInput{Origin: "https://site.test"}}}
			vision := fixedVision{decision: llm.Decision{Action: tc.decision, MarkID: 1}}
			s := makeSolver(t, factory, vision, nil, access, func(o *Options) { o.MaxSteps = 1 })
			_, err := s.Solve(context.Background(), provider.ChallengeRequest{URL: "https://site.test/claim"})
			var classified *ClassifiedError
			if !errors.As(err, &classified) || classified.ErrorCategory() != "origin_http_404" || observations != tc.missingAt || !session.closed {
				t.Fatalf("observations=%d closed=%v err=%v", observations, session.closed, err)
			}
		})
	}
}

func TestOptionalResponse404DoesNotStopPage(t *testing.T) {
	session := &fakeSession{state: browser.State{URL: "https://site.test/claim", DocumentStatus: 200, NetworkEvidence: &browser.NetworkEvidence{StatusCode: 404, Path: "/optional"}}}
	session.execute = func(f *fakeSession, _ llm.Decision) error {
		f.state = browser.State{URL: "https://site.test/claim", Completed: true, Outcome: provider.CheckInOutcomeSucceeded, EvidenceLevel: provider.EvidenceNetwork}
		return nil
	}
	factory := &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}
	vision := fixedVision{decision: llm.Decision{Action: llm.ActionClickMark, MarkID: 1}}
	s := makeSolver(t, factory, vision, nil, baseAccess(0, "browser_action"), func(o *Options) { o.MaxSteps = 1 })
	result, err := s.Solve(context.Background(), provider.ChallengeRequest{URL: "https://site.test/claim"})
	if err != nil || len(session.actions) != 1 || !result.ActionCompleted || result.EvidenceLevel != provider.EvidenceNetwork || !session.closed {
		t.Fatalf("actions=%d closed=%v err=%v", len(session.actions), session.closed, err)
	}
}

type failedReturnSession struct {
	*fakeSession
	navigations int
}

func (s *failedReturnSession) Navigate(ctx context.Context, target string) error {
	s.navigations++
	if s.navigations > 1 {
		return errors.New("cannot navigate to " + target)
	}
	return s.fakeSession.Navigate(ctx, target)
}

func TestFailedReturnToCheckInPageStopsInteraction(t *testing.T) {
	session := &failedReturnSession{fakeSession: &fakeSession{state: browser.State{LoginRequired: true}}}
	session.fill = func(f *fakeSession, _ browser.LoginInput) {
		f.state = browser.State{URL: "https://site.test/home", Ready: true, DocumentStatus: 200}
	}
	factory := &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}
	access := baseAccess(0, "browser_action")
	access.Logins = []Login{{Input: browser.LoginInput{Origin: "https://site.test"}}}
	vision := &scriptedVision{fn: func(int) (llm.Decision, string, error) {
		t.Error("must not act on the home page when return navigation fails")
		return llm.Decision{Action: llm.ActionFailed}, "fixture", nil
	}}
	s := makeSolver(t, factory, vision, nil, access, nil)
	_, err := s.Solve(context.Background(), provider.ChallengeRequest{URL: "https://site.test/claim?value=neverlog"})
	var classified *ClassifiedError
	if !errors.As(err, &classified) || classified.ErrorCategory() != "checkin_navigation_failed" || classified.NonRetryable() || strings.Contains(err.Error(), "neverlog") || session.navigations != 2 || !session.closed {
		t.Fatalf("navigations=%d closed=%v error=%v", session.navigations, session.closed, err)
	}
}

func TestDocumentRouteLabels(t *testing.T) {
	const target = "https://site.test/custom/claim?value=hidden"
	for _, tc := range []struct{ current, expected string }{
		{"https://site.test/custom/claim#hidden", "target"},
		{"https://site.test/app/login?redirect=hidden", "login"},
		{"https://site.test/app/api/v1/auth/login?private=hidden", "login_api"},
		{"https://site.test/app/api/v1/auth/login/2fa", "login_api"},
		{"https://site.test/elsewhere/hidden", "other"},
	} {
		if label := documentRoute(tc.current, target); label != tc.expected {
			t.Errorf("route=%q want=%q", label, tc.expected)
		}
	}
}

func TestWAFGoalClearsOnHTTP401InPassivePhase(t *testing.T) {
	store, accountID := testStore(t)
	session := &fakeSession{
		state: browser.State{
			URL:            "https://site.test/api/user/self",
			Ready:          true,
			DocumentStatus: http.StatusUnauthorized,
		},
		cookies: []browser.Cookie{{Name: "acw_sc__v2", Value: "waf-cleared-cookie", Domain: "site.test", Path: "/"}},
	}
	vlmCalls := 0
	vision := &scriptedVision{fn: func(int) (llm.Decision, string, error) {
		vlmCalls++
		return llm.Decision{Action: llm.ActionRetry}, "deepseek", nil
	}}
	access := baseAccess(accountID, string(provider.ChallengeWAF))
	access.CredentialValues = map[string][]byte{"challenge_auto_verify": []byte("true")}
	var persisted Result
	s := makeSolver(t, &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}, vision, store, access, func(o *Options) {
		o.Persist = func(_ context.Context, _ Access, r Result) error {
			persisted = r
			return nil
		}
	})
	sol, err := s.Solve(context.Background(), provider.ChallengeRequest{AccountID: accountID, Type: provider.ChallengeWAF, URL: "https://site.test/api/user/self"})
	if err != nil {
		t.Fatalf("expected WAF 401 passive observation to clear challenge, got err=%v", err)
	}
	if vlmCalls != 0 {
		t.Fatalf("expected 0 VLM calls when WAF already cleared with 401, got %d", vlmCalls)
	}
	if sol.Cookies["session"] != "site-cookie" || len(persisted.Cookies) != 1 || persisted.Cookies[0].Name != "acw_sc__v2" {
		t.Fatalf("expected harvested cookies, got sol=%+v persisted=%+v", sol.Cookies, persisted.Cookies)
	}
	traces, err := store.ListChallengeTraces(context.Background(), accountID, time.Time{}, 10)
	if err != nil || len(traces) == 0 || traces[0].Status != "challenge_cleared" {
		t.Fatalf("expected challenge_cleared trace, got err=%v traces=%+v", err, traces)
	}
}

func TestWAFGoalClearsOnHTTP401AfterAction(t *testing.T) {
	store, accountID := testStore(t)
	sliderDragged := false
	session := &fakeSession{
		cookies: []browser.Cookie{{Name: "acw_sc__v2", Value: "after-slider", Domain: "site.test", Path: "/"}},
		observe: func(f *fakeSession) browser.State {
			if sliderDragged {
				return browser.State{
					URL:            "https://site.test/api/user/self",
					Ready:          true,
					DocumentStatus: http.StatusUnauthorized,
				}
			}
			return browser.State{
				URL:            "https://site.test/api/user/self",
				Ready:          true,
				Challenge:      true,
				ChallengePhase: "ready",
				DocumentStatus: http.StatusOK,
			}
		},
		execute: func(_ *fakeSession, d llm.Decision) error {
			if d.Action == llm.ActionDrag {
				sliderDragged = true
			}
			return nil
		},
	}
	vlmCalls := 0
	vision := &scriptedVision{fn: func(int) (llm.Decision, string, error) {
		vlmCalls++
		return llm.Decision{Action: llm.ActionDrag, X: 10, Y: 20, X2: 50, Y2: 20}, "deepseek", nil
	}}
	access := baseAccess(accountID, string(provider.ChallengeWAF))
	access.CredentialValues = map[string][]byte{"challenge_auto_verify": []byte("true")}
	s := makeSolver(t, &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}, vision, store, access, func(o *Options) {
		o.MaxSteps = 6
	})
	sol, err := s.Solve(context.Background(), provider.ChallengeRequest{AccountID: accountID, Type: provider.ChallengeWAF, URL: "https://site.test/api/user/self"})
	if err != nil {
		t.Fatalf("expected WAF to clear on 401 after slider drag, got err=%v", err)
	}
	if vlmCalls != 1 {
		t.Fatalf("expected exactly 1 VLM call (slider drag), got %d", vlmCalls)
	}
	if sol.Cookies["session"] != "site-cookie" {
		t.Fatalf("expected harvested cookie after drag, got %+v", sol.Cookies)
	}
}

func TestWAFGoalDoesNotClearOnHTTP401WhenChallengeActive(t *testing.T) {
	state := browser.State{
		URL:            "https://site.test/api/user/self",
		Ready:          true,
		PageObserved:   true,
		Challenge:      true,
		DocumentStatus: http.StatusUnauthorized,
	}
	if challengeCleared(state) {
		t.Fatal("must not treat active challenge as cleared even on HTTP 401")
	}
}

func TestStaticNonChallengeRetryLoopFailsFast(t *testing.T) {
	store, accountID := testStore(t)
	session := &fakeSession{
		state: browser.State{
			URL:            "https://site.test/console",
			Ready:          true,
			PageObserved:   true,
			DocumentStatus: http.StatusOK,
		},
	}
	vlmCalls := 0
	vision := &scriptedVision{fn: func(int) (llm.Decision, string, error) {
		vlmCalls++
		return llm.Decision{Action: llm.ActionRetry}, "deepseek", nil
	}}
	access := baseAccess(accountID, "browser_action")
	attempts := 0
	factory := &fakeFactory{make: func(int) (browser.Session, error) {
		attempts++
		return session, nil
	}}
	s := makeSolver(t, factory, vision, store, access, func(o *Options) {
		o.MaxSteps = 7
		o.MaxProxyAttempts = 3
	})
	_, err := s.Solve(context.Background(), provider.ChallengeRequest{AccountID: accountID, URL: "https://site.test/console"})
	var classified *ClassifiedError
	if !errors.As(err, &classified) || classified.ErrorCategory() != "static_retry_loop" || !classified.NonRetryable() {
		t.Fatalf("expected non-retryable static_retry_loop error, got err=%v", err)
	}
	if vlmCalls != maxConsecutiveStaticRetries {
		t.Fatalf("expected %d VLM calls before fail-fast, got %d", maxConsecutiveStaticRetries, vlmCalls)
	}
	if attempts != 1 {
		t.Fatalf("expected 1 attempt (no proxy retry on permanent static retry loop), got %d", attempts)
	}
}

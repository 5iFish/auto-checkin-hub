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
		cookies: []browser.Cookie{{Name: "cf_clearance", Value: "waf-cleared-cookie", Domain: "site.test", Path: "/"}},
	}
	vlmCalls := 0
	vision := &scriptedVision{fn: func(int) (llm.Decision, string, error) {
		vlmCalls++
		return llm.Decision{Action: llm.ActionRetry}, "deepseek", nil
	}}
	access := baseAccess(accountID, string(provider.ChallengeWAF))
	access.AutoVerify = true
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
	if sol.Cookies["session"] != "site-cookie" || len(persisted.Cookies) != 1 || persisted.Cookies[0].Name != "cf_clearance" {
		t.Fatalf("expected harvested cookies, got sol=%+v persisted=%+v", sol.Cookies, persisted.Cookies)
	}
	traces, err := store.ListChallengeTraces(context.Background(), accountID, time.Time{}, 10)
	if err != nil || len(traces) != 1 || traces[0].Status != "challenge_cleared" || traces[0].Metadata["step"] != float64(0) || traces[0].Metadata["http_status"] != float64(401) {
		t.Fatalf("expected challenge_cleared trace, got err=%v traces=%+v", err, traces)
	}
}

func TestWAFGoalClearsOnHTTP401AfterAction(t *testing.T) {
	store, accountID := testStore(t)
	sliderDragged := false
	session := &fakeSession{
		cookies: []browser.Cookie{{Name: "cf_clearance", Value: "after-slider", Domain: "site.test", Path: "/"}},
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
	access.AutoVerify = true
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
	if sol.Cookies["session"] != "site-cookie" || len(sol.CookieJar) != 1 || sol.CookieJar[0].Value != "after-slider" {
		t.Fatalf("expected harvested cookie after drag, got %+v", sol.Cookies)
	}
	traces, err := store.ListChallengeTraces(context.Background(), accountID, time.Time{}, 1)
	if err != nil || len(traces) != 1 || traces[0].Status != "challenge_cleared" || traces[0].Metadata["step"] != float64(2) || traces[0].Metadata["http_status"] != float64(401) {
		t.Fatalf("missing step 2 authorization result: %v %v", traces, err)
	}
}

func TestSecurityGoalPlainAuthorizationResponseNeedsNoVision(t *testing.T) {
	for _, kind := range []provider.ChallengeType{provider.ChallengeWAF, provider.ChallengeTurnstile} {
		for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
			session := &fakeSession{state: browser.State{Ready: true, DocumentStatus: status}}
			s := makeSolver(t, &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}, nil, nil, baseAccess(0, string(kind)), nil)
			sol, err := s.Solve(context.Background(), provider.ChallengeRequest{Type: kind, URL: "https://site.test/api/user/self"})
			if err != nil || sol.Cookies["session"] != "site-cookie" || sol.ActionCompleted || sol.ActionExecuted || sol.ActionOutcome != "" {
				t.Fatalf("%s %d did not hand off cookies only: %+v %v", kind, status, sol, err)
			}
		}
	}
	for _, state := range []browser.State{
		{DocumentStatus: 403, Ready: true, Challenge: true},
		{DocumentStatus: 401, Ready: true, LoginRequired: true},
		{DocumentStatus: 401, Ready: true, TOTPRequired: true},
		{DocumentStatus: 401},
	} {
		if canCollectChallenge("waf", true, state) {
			t.Fatalf("cleared blocked or loading state: %+v", state)
		}
	}
	if canCollectChallenge("browser_action", true, browser.State{DocumentStatus: 401, Ready: true}) {
		t.Fatal("authorization response must not confirm business actions")
	}
}

func TestManualWAFClearanceOnHTTP200HandsOffCookiesWithoutClaimingSuccess(t *testing.T) {
	session := &fakeSession{state: browser.State{
		URL: "https://site.test/api/user/self", Ready: true, PageObserved: true, DocumentStatus: http.StatusOK,
	}, cookies: []browser.Cookie{{Name: "cf_clearance", Value: "waf-cleared", Domain: "site.test", Path: "/"}}}
	s := makeSolver(t, &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}, nil, nil, baseAccess(0, string(provider.ChallengeWAF)), nil)
	sol, err := s.Solve(context.Background(), provider.ChallengeRequest{Type: provider.ChallengeWAF, URL: "https://site.test/api/user/self"})
	if err != nil || len(sol.CookieJar) != 1 || sol.CookieJar[0].Name != "cf_clearance" || sol.CookieJar[0].Value != "waf-cleared" || sol.ActionCompleted || sol.ActionExecuted || sol.ActionOutcome != "" {
		t.Fatalf("manual clearance should hand off cookies only, solution=%+v err=%v", sol, err)
	}
}

func TestWAFGoalDoesNotCollectHTTP200WithActiveOrUnobservedChallenge(t *testing.T) {
	for _, state := range []browser.State{
		{URL: "https://site.test/api/user/self", Ready: true, PageObserved: true, Challenge: true, DocumentStatus: http.StatusOK},
		{URL: "https://site.test/api/user/self", Ready: true, DocumentStatus: http.StatusOK},
	} {
		if canCollectChallenge("waf", false, state) {
			t.Fatalf("active or unobserved page must not clear challenge: %+v", state)
		}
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

type updatingPageSession struct {
	fakeSession
	snapshots int
}

func (s *updatingPageSession) Snapshot(ctx context.Context) (browser.Snapshot, error) {
	snap, err := s.fakeSession.Snapshot(ctx)
	s.snapshots++
	if s.snapshots == 1 {
		snap.SanitizedTree = "loading"
	} else {
		snap.SanitizedTree = "ready"
	}
	return snap, err
}

func TestRetryOnChangingSPAWaitsForStableSnapshot(t *testing.T) {
	session := &updatingPageSession{fakeSession: fakeSession{state: browser.State{Ready: true, DocumentStatus: http.StatusOK}}}
	vision := &scriptedVision{fn: func(int) (llm.Decision, string, error) { return llm.Decision{Action: llm.ActionRetry}, "test", nil }}
	s := makeSolver(t, &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}, vision, nil, baseAccess(0, "browser_action"), nil)
	_, err := s.Solve(context.Background(), provider.ChallengeRequest{URL: "https://site.test/console"})
	var classified *ClassifiedError
	if !errors.As(err, &classified) || classified.Category != "static_retry_loop" || session.snapshots != 3 {
		t.Fatalf("expected retry count to reset after page change, snapshots=%d err=%v", session.snapshots, err)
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

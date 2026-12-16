package solver

import (
	"context"
	"errors"
	"strings"
	"testing"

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

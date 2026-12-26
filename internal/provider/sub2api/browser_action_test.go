package sub2api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

func TestSub2APIBrowserActionMinimalPathStratifiedEvidence(t *testing.T) {
	tests := []struct {
		name          string
		balanceAfter  float64
		solution      provider.ChallengeSolution
		wantSucceeded bool
		wantOutcome   provider.CheckInOutcome
		wantEvidence  provider.EvidenceLevel
	}{
		{
			name:         "Tier 1 network succeeds without balance delta",
			balanceAfter: 1.0,
			solution: provider.ChallengeSolution{
				ActionCompleted: true,
				ActionExecuted:  true,
				ActionOutcome:   provider.CheckInOutcomeSucceeded,
				EvidenceLevel:   provider.EvidenceNetwork,
				EvidenceSummary: "network POST /api/v1/user/checkin (200)",
			},
			wantSucceeded: true,
			wantOutcome:   provider.CheckInOutcomeSucceeded,
			wantEvidence:  provider.EvidenceNetwork,
		},
		{
			name:         "Tier 2 DOM state succeeds without balance delta",
			balanceAfter: 1.0,
			solution: provider.ChallengeSolution{
				ActionCompleted: true,
				ActionExecuted:  true,
				ActionOutcome:   provider.CheckInOutcomeSucceeded,
				EvidenceLevel:   provider.EvidenceDOMState,
				EvidenceSummary: "check-in button disabled",
			},
			wantSucceeded: true,
			wantOutcome:   provider.CheckInOutcomeSucceeded,
			wantEvidence:  provider.EvidenceDOMState,
		},
		{
			name:         "Tier 2 already checked in",
			balanceAfter: 1.0,
			solution: provider.ChallengeSolution{
				ActionCompleted: true,
				ActionOutcome:   provider.CheckInOutcomeAlreadyCheckedIn,
				EvidenceLevel:   provider.EvidenceDOMState,
				EvidenceSummary: "already checked in",
			},
			wantSucceeded: true,
			wantOutcome:   provider.CheckInOutcomeAlreadyCheckedIn,
			wantEvidence:  provider.EvidenceDOMState,
		},
		{
			name:         "Tier 3 balance increase confirms unknown outcome",
			balanceAfter: 2.5,
			solution: provider.ChallengeSolution{
				ActionCompleted: false,
				ActionExecuted:  true,
				ActionOutcome:   provider.CheckInOutcomeUnknown,
				EvidenceLevel:   provider.EvidenceNone,
			},
			wantSucceeded: true,
			wantOutcome:   provider.CheckInOutcomeSucceeded,
			wantEvidence:  provider.EvidenceQuotaDelta,
		},
		{
			name:         "completion flag without a relevant action cannot promote an unrelated increase",
			balanceAfter: 2.5,
			solution:     provider.ChallengeSolution{ActionCompleted: true, ActionOutcome: provider.CheckInOutcomeUnknown},
			wantOutcome:  provider.CheckInOutcomeUnknown,
			wantEvidence: provider.EvidenceNone,
		},
		{
			name:         "no Tier 1/2/3 evidence yields unknown",
			balanceAfter: 1.0,
			solution: provider.ChallengeSolution{
				ActionCompleted: false,
				ActionExecuted:  true,
				ActionOutcome:   provider.CheckInOutcomeUnknown,
				EvidenceLevel:   provider.EvidenceNone,
			},
			wantSucceeded: false,
			wantOutcome:   provider.CheckInOutcomeUnknown,
			wantEvidence:  provider.EvidenceNone,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			afterPhase := false
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/v1/auth/me":
					bal := 1.0
					if afterPhase {
						bal = tc.balanceAfter
					}
					reply(w, map[string]any{"id": 1, "balance": bal})
				case "/api/v1/subscriptions/summary":
					reply(w, map[string]any{"subscriptions": []any{}})
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()

			p := New(server.Client())
			// Minimal config: ONLY config.checkin.page_path!
			session := testSession(server.URL, provider.Credentials{
				"access_token": []byte("tok"),
			})
			session.Account.CheckInMode = "browser_action"
			session.Account.Config.CheckIn.PagePath = "/dashboard"

			baseline, err := p.CaptureBrowserBaseline(context.Background(), session)
			if err != nil || baseline == nil || !baseline.Valid {
				t.Fatalf("expected valid in-memory baseline, got baseline=%+v err=%v", baseline, err)
			}
			req, err := p.BuildBrowserCheckInRequest(context.Background(), session, baseline)
			if err != nil || req.URL != server.URL+"/dashboard" || req.Metadata["action"] != "browser_action" {
				t.Fatalf("expected browser_action request targeting /dashboard, got req=%+v err=%v", req, err)
			}

			afterPhase = true
			ctx := provider.ContextWithChallenge(context.Background(), tc.solution)
			res, err := p.ReconcileBrowserCheckIn(ctx, session, baseline, tc.solution)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if res.Succeeded != tc.wantSucceeded || res.Outcome != tc.wantOutcome || res.EvidenceLevel != tc.wantEvidence {
				t.Fatalf("got %+v, want succeeded=%v outcome=%q evidence=%q", res, tc.wantSucceeded, tc.wantOutcome, tc.wantEvidence)
			}
		})
	}
}

func TestSub2APICheckInRejectsBrowserActionDirectCall(t *testing.T) {
	p := New(nil)
	session := testSession("https://site.test", provider.Credentials{"access_token": []byte("tok")})
	session.Account.CheckInMode = "browser_action"
	_, err := p.CheckIn(context.Background(), session)
	if err == nil || errors.Is(err, provider.ErrChallengeRequired) {
		t.Fatalf("CheckIn must reject browser_action instead of returning ErrChallengeRequired, got %v", err)
	}
}

func TestSub2APIBrowserActionPreservesSPAHashRoute(t *testing.T) {
	p := New(nil)
	for _, path := range []string{"/#/dashboard", "/#/custom/claim?tab=1", "/app/#/checkin"} {
		session := testSession("https://example.com", provider.Credentials{"access_token": []byte("tok")})
		session.Account.CheckInMode = "browser_action"
		session.Account.Config.CheckIn.PagePath = path
		req, err := p.BuildBrowserCheckInRequest(context.Background(), session, nil)
		if err != nil {
			t.Fatalf("BuildBrowserCheckInRequest(%q) failed: %v", path, err)
		}
		want := "https://example.com" + path
		if req.URL != want {
			t.Fatalf("BuildBrowserCheckInRequest(%q) URL = %q, want %q", path, req.URL, want)
		}
	}
	for _, bad := range []string{"/#", "/#//evil.com", "/#javascript:alert(1)"} {
		session := testSession("https://example.com", provider.Credentials{"access_token": []byte("tok")})
		session.Account.CheckInMode = "browser_action"
		session.Account.Config.CheckIn.PagePath = bad
		if _, err := p.BuildBrowserCheckInRequest(context.Background(), session, nil); err == nil {
			t.Fatalf("BuildBrowserCheckInRequest(%q) should fail", bad)
		}
	}
}

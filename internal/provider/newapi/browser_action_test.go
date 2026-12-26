package newapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/5iFish/auto-checkin-hub/internal/browser"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

func TestNewAPIBrowserActionMinimalPathStratifiedEvidence(t *testing.T) {
	tests := []struct {
		name          string
		quotaAfter    int64
		solution      provider.ChallengeSolution
		wantSucceeded bool
		wantOutcome   provider.CheckInOutcome
		wantEvidence  provider.EvidenceLevel
		wantReward    string
	}{
		{
			name:       "Tier 1 network succeeds even without quota increase",
			quotaAfter: 1000,
			solution: provider.ChallengeSolution{
				ActionCompleted: true,
				ActionExecuted:  true,
				ActionOutcome:   provider.CheckInOutcomeSucceeded,
				EvidenceLevel:   provider.EvidenceNetwork,
				EvidenceSummary: "network POST /api/user/checkin (200)",
			},
			wantSucceeded: true,
			wantOutcome:   provider.CheckInOutcomeSucceeded,
			wantEvidence:  provider.EvidenceNetwork,
		},
		{
			name:       "Tier 2 DOM state succeeds without quota increase",
			quotaAfter: 1000,
			solution: provider.ChallengeSolution{
				ActionCompleted: true,
				ActionExecuted:  true,
				ActionOutcome:   provider.CheckInOutcomeSucceeded,
				EvidenceLevel:   provider.EvidenceDOMState,
				EvidenceSummary: "button transitioned to checked-in",
			},
			wantSucceeded: true,
			wantOutcome:   provider.CheckInOutcomeSucceeded,
			wantEvidence:  provider.EvidenceDOMState,
		},
		{
			name:       "Tier 2 DOM state attaches Tier 3 reward bonus when quota increases",
			quotaAfter: 501000,
			solution: provider.ChallengeSolution{
				ActionCompleted: true,
				ActionExecuted:  true,
				ActionOutcome:   provider.CheckInOutcomeSucceeded,
				EvidenceLevel:   provider.EvidenceDOMState,
				EvidenceSummary: "button transitioned to checked-in",
			},
			wantSucceeded: true,
			wantOutcome:   provider.CheckInOutcomeSucceeded,
			wantEvidence:  provider.EvidenceDOMState,
			wantReward:    "$1.00",
		},
		{
			name:       "Tier 2 already checked in",
			quotaAfter: 1000,
			solution: provider.ChallengeSolution{
				ActionCompleted: true,
				ActionOutcome:   provider.CheckInOutcomeAlreadyCheckedIn,
				EvidenceLevel:   provider.EvidenceDOMState,
				EvidenceSummary: "initial page shows already checked in",
			},
			wantSucceeded: true,
			wantOutcome:   provider.CheckInOutcomeAlreadyCheckedIn,
			wantEvidence:  provider.EvidenceDOMState,
		},
		{
			name:       "Tier 3 quota delta confirms unknown browser outcome",
			quotaAfter: 251000,
			solution: provider.ChallengeSolution{
				ActionCompleted: false,
				ActionExecuted:  true,
				ActionOutcome:   provider.CheckInOutcomeUnknown,
				EvidenceLevel:   provider.EvidenceNone,
			},
			wantSucceeded: true,
			wantOutcome:   provider.CheckInOutcomeSucceeded,
			wantEvidence:  provider.EvidenceQuotaDelta,
			wantReward:    "$0.50",
		},
		{
			name:         "completion flag without a relevant action cannot promote an unrelated increase",
			quotaAfter:   251000,
			solution:     provider.ChallengeSolution{ActionCompleted: true, ActionOutcome: provider.CheckInOutcomeUnknown},
			wantOutcome:  provider.CheckInOutcomeUnknown,
			wantEvidence: provider.EvidenceNone,
		},
		{
			name:       "Tier 3 ignores unrelated quota increase after opening check-in history",
			quotaAfter: 251000,
			solution: provider.ChallengeSolution{
				ActionExecuted: browser.IsCheckInControl("button", "Check-in history"),
				ActionOutcome:  provider.CheckInOutcomeUnknown,
			},
			wantOutcome:  provider.CheckInOutcomeUnknown,
			wantEvidence: provider.EvidenceNone,
		},
		{
			name:       "Tier 3 rejects positive quota delta when no check-in action executed",
			quotaAfter: 251000,
			solution: provider.ChallengeSolution{
				ActionCompleted: false,
				ActionExecuted:  false,
				ActionOutcome:   provider.CheckInOutcomeUnknown,
				EvidenceLevel:   provider.EvidenceNone,
			},
			wantSucceeded: false,
			wantOutcome:   provider.CheckInOutcomeUnknown,
			wantEvidence:  provider.EvidenceNone,
		},
		{
			name:       "no Tier 1/2/3 evidence returns unknown and never succeeds",
			quotaAfter: 1000,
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
				case "/api/status":
					fmt.Fprint(w, envelopeJSON(map[string]any{"quota_per_unit": 500000}))
					return
				case "/api/user/self":
					quota := int64(1000)
					if afterPhase {
						quota = tc.quotaAfter
					}
					fmt.Fprint(w, envelopeJSON(map[string]any{"id": 7, "username": "u", "quota": quota, "used_quota": 0}))
					return
				default:
					http.NotFound(w, r)
					return
				}
			}))
			defer server.Close()

			p := New(server.Client())
			// Minimal config: ONLY config.checkin.page_path!
			session := testSession(server.URL, provider.Credentials{
				"access_token": []byte("tok"),
			})
			session.Account.CheckInMode = "browser_action"
			session.Account.Config.UserID = "7"
			session.Account.Config.CheckIn.PagePath = "/checkin"

			baseline, err := p.CaptureBrowserBaseline(context.Background(), session)
			if err != nil || baseline == nil || !baseline.Valid {
				t.Fatalf("expected valid in-memory baseline, got baseline=%+v err=%v", baseline, err)
			}
			req, err := p.BuildBrowserCheckInRequest(context.Background(), session, baseline)
			if err != nil || req.URL != server.URL+"/checkin" || req.Metadata["action"] != "browser_action" {
				t.Fatalf("expected browser_action request targeting /checkin, got req=%+v err=%v", req, err)
			}

			afterPhase = true
			ctx := provider.ContextWithChallenge(context.Background(), tc.solution)
			res, err := p.ReconcileBrowserCheckIn(ctx, session, baseline, tc.solution)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if res.Succeeded != tc.wantSucceeded || res.Outcome != tc.wantOutcome || res.EvidenceLevel != tc.wantEvidence || res.Reward != tc.wantReward {
				t.Fatalf("got %+v, want succeeded=%v outcome=%q evidence=%q reward=%q", res, tc.wantSucceeded, tc.wantOutcome, tc.wantEvidence, tc.wantReward)
			}
		})
	}
}

func TestNewAPIBrowserActionExpiredSessionProceedsToBrowserRelogin(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"success":false,"message":"unauthorized"}`)
	}))
	defer server.Close()

	p := New(server.Client())
	session := testSession(server.URL, provider.Credentials{
		"cookie": []byte("session=expired"),
	})
	session.Account.AuthMode = "cookie"
	session.Account.CheckInMode = "browser_action"
	session.Account.Config.CheckIn.PagePath = "/console"
	baseline, err := p.CaptureBrowserBaseline(context.Background(), session)
	if err != nil || baseline != nil {
		t.Fatalf("expired cookie session should proceed with nil baseline for browser relogin, got baseline=%+v err=%v", baseline, err)
	}
	req, err := p.BuildBrowserCheckInRequest(context.Background(), session, baseline)
	if err != nil || req.Metadata["action"] != "browser_action" || req.URL != server.URL+"/console" {
		t.Fatalf("expected browser_action request targeting /console, got req=%+v err=%v", req, err)
	}
}

func TestNewAPICheckInRejectsBrowserActionDirectCall(t *testing.T) {
	p := New(nil)
	session := testSession("https://site.test", provider.Credentials{"access_token": []byte("tok")})
	session.Account.CheckInMode = "browser_action"
	_, err := p.CheckIn(context.Background(), session)
	if err == nil || errors.Is(err, provider.ErrChallengeRequired) {
		t.Fatalf("CheckIn must reject browser_action instead of returning ErrChallengeRequired, got %v", err)
	}
}

func TestNewAPIBrowserActionPreservesSPAHashRoute(t *testing.T) {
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

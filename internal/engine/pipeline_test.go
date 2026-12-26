package engine

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/provider/newapi"
	"github.com/5iFish/auto-checkin-hub/internal/provider/sub2api"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

func TestExplicitBrowserActionPipelineConsistencyAndChallengeBudget(t *testing.T) {
	for _, siteType := range []provider.SiteType{provider.SiteNewAPI, provider.SiteSub2API} {
		t.Run(string(siteType), func(t *testing.T) {
			store := testEngineStore(t)
			ctx := context.Background()

			var wafSolved atomic.Bool
			var credited atomic.Bool
			site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !wafSolved.Load() {
					w.Header().Set("Cf-Mitigated", "challenge")
					w.WriteHeader(http.StatusForbidden)
					fmt.Fprint(w, "<html>cf-chl challenge-platform</html>")
					return
				}
				if siteType == provider.SiteNewAPI {
					switch r.URL.Path {
					case "/api/status":
						fmt.Fprint(w, `{"success":true,"data":{"quota_per_unit":500000}}`)
					case "/api/user/self":
						quota := int64(1000000)
						if credited.Load() {
							quota = 1500000
						}
						fmt.Fprintf(w, `{"success":true,"data":{"id":7,"username":"alice","quota":%d,"used_quota":0}}`, quota)
					default:
						http.NotFound(w, r)
					}
					return
				}
				switch r.URL.Path {
				case "/api/v1/auth/me":
					bal := 2.0
					if credited.Load() {
						bal = 3.0
					}
					fmt.Fprintf(w, `{"code":0,"data":{"id":7,"username":"alice","balance":%v}}`, bal)
				case "/api/v1/subscriptions/active", "/api/v1/subscriptions/summary":
					http.NotFound(w, r)
				default:
					http.NotFound(w, r)
				}
			}))
			defer site.Close()

			id, err := store.CreateAccountWithOptions(ctx, storage.AccountInput{
				Name:        "browser-consistent-" + string(siteType),
				SiteType:    string(siteType),
				BaseURL:     site.URL,
				Enabled:     true,
				AuthMode:    "token",
				CheckInMode: "browser_action",
				CheckInAt:   "09:00",
				Timezone:    "UTC",
				Config: storage.AccountConfig{
					UserID: "7",
					CheckIn: storage.CheckInConfig{
						PagePath: "/daily",
					},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := store.PutCredential(ctx, id, "access_token", []byte("tok"), 0); err != nil {
				t.Fatal(err)
			}

			var stages []string
			var browserActionAttempts atomic.Int32
			solver := solverFunc(func(_ context.Context, req provider.ChallengeRequest) (provider.ChallengeSolution, error) {
				action := req.Metadata["action"]
				if action == "browser_action" {
					stages = append(stages, "browser_action")
					// Even if the browser_action step hits a transient solver error first,
					// Stage 1 challenge recovery must not have eaten Stage 2's retry budget.
					if browserActionAttempts.Add(1) == 1 {
						return provider.ChallengeSolution{}, errors.New("transient browser hiccup")
					}
					credited.Store(true)
					return provider.ChallengeSolution{
						ActionExecuted: true,
						ActionOutcome:  provider.CheckInOutcomeUnknown,
						EvidenceLevel:  provider.EvidenceNone,
					}, nil
				}
				stages = append(stages, "preflight_waf")
				wafSolved.Store(true)
				return provider.ChallengeSolution{Cookies: map[string]string{"cf_clearance": "ok"}}, nil
			})

			var p provider.SiteProvider
			if siteType == provider.SiteNewAPI {
				p = newapi.New(site.Client())
			} else {
				p = sub2api.New(site.Client())
			}
			r := NewRunner(store, provider.NewRegistry(p), RunnerOptions{
				ChallengeSolver: solver,
				Sleeper:         noSleep,
				Random:          noRandom,
			})
			defer r.Close()

			job, err := r.Enqueue(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			done := awaitJobAnyTerminal(t, r, job.ID)
			if done.Status != JobSucceeded || done.EvidenceLevel != provider.EvidenceQuotaDelta {
				t.Fatalf("%s expected Tier-3 quota_delta success after preflight WAF recovery + browser retry, got %+v", siteType, done)
			}
			if len(stages) != 3 || stages[0] != "preflight_waf" || stages[1] != "browser_action" || stages[2] != "browser_action" {
				t.Fatalf("%s unexpected solver stages: %v", siteType, stages)
			}
			// Verify pure in-memory baseline was never persisted to credentials or runtime state.
			for _, forbidden := range []string{"browser_action_baseline", "browser_action_baseline_at", "browser_action_quota_before"} {
				if _, err := store.GetCredential(ctx, id, forbidden); err == nil {
					t.Fatalf("ephemeral key %q must never be persisted", forbidden)
				}
			}
		})
	}
}

func TestSub2APIRefreshDoesNotSilentlyCrossAuthModes(t *testing.T) {
	var oauthHits, loginHits atomic.Int32
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/auth/refresh":
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"code":401,"message":"refresh token expired"}`)
		case "/api/v1/auth/oauth/github/start":
			oauthHits.Add(1)
			fmt.Fprint(w, `{"code":0,"data":{"authorize_url":"https://github.com/login/oauth/authorize?state=s"}}`)
		case "/api/v1/auth/login":
			loginHits.Add(1)
			fmt.Fprint(w, `{"code":0,"data":{"access_token":"from-password"}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer site.Close()

	p := sub2api.New(site.Client())

	t.Run("token mode rejects failed refresh without jumping to oauth or password", func(t *testing.T) {
		session := provider.Session{
			Account: provider.SiteAccount{
				ID: 1, Name: "tok", SiteType: provider.SiteSub2API, BaseURL: site.URL,
				AuthMode: "token",
				Config:   provider.AccountConfig{OAuthProvider: "github"},
			},
			Credentials: provider.Credentials{
				"refresh_token": []byte("expired"),
				"username":      []byte("u"),
				"password":      []byte("p"),
			},
			Runtime: &provider.AccountRuntimeState{},
		}
		_, err := p.Refresh(context.Background(), session)
		if err == nil || errors.Is(err, provider.ErrChallengeRequired) {
			t.Fatalf("expected clear non-challenge error for token mode failed refresh, got %v", err)
		}
		if oauthHits.Load() != 0 || loginHits.Load() != 0 {
			t.Fatalf("token mode must not fall back to oauth (%d) or password (%d)", oauthHits.Load(), loginHits.Load())
		}
	})

	t.Run("cookie mode never jumps to oauth even if oauth_provider is set", func(t *testing.T) {
		session := provider.Session{
			Account: provider.SiteAccount{
				ID: 2, Name: "ck", SiteType: provider.SiteSub2API, BaseURL: site.URL,
				AuthMode: "cookie",
				Config:   provider.AccountConfig{OAuthProvider: "github"},
			},
			Credentials: provider.Credentials{"cookie": []byte("s=old")},
			Runtime:     &provider.AccountRuntimeState{},
		}
		_, err := p.Refresh(context.Background(), session)
		var challenge interface {
			ChallengeRequest() provider.ChallengeRequest
		}
		if !errors.Is(err, provider.ErrChallengeRequired) || !errors.As(err, &challenge) || challenge.ChallengeRequest().Metadata["action"] != "login" {
			t.Fatalf("cookie mode should request browser login renewal, got %v", err)
		}
		if oauthHits.Load() != 0 {
			t.Fatalf("cookie mode must never jump to oauth (hits=%d)", oauthHits.Load())
		}
	})
}

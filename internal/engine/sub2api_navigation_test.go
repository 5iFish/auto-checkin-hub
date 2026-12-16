package engine_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/browser"
	"github.com/5iFish/auto-checkin-hub/internal/config"
	"github.com/5iFish/auto-checkin-hub/internal/engine"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/provider/sub2api"
	"github.com/5iFish/auto-checkin-hub/internal/solver"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

// The fake site redirects a signed-out browser to /login and lands on /home
// after login. Only a visit to the configured page can yield check-in evidence.
type claimBrowser struct {
	solvedSession
	signedIn bool
	history  []string
	state    browser.State
	goal     browser.Goal
	origins  []string
}

func (b *claimBrowser) Open(_ context.Context, opts browser.OpenOptions) (browser.Session, error) {
	b.goal, b.origins = opts.Goal, opts.AllowedOrigins
	return b, nil
}

func (b *claimBrowser) Navigate(_ context.Context, target string) error {
	b.history = append(b.history, target)
	b.state = browser.State{URL: target, Ready: true}
	if !b.signedIn {
		b.state.URL, b.state.LoginRequired = b.site+"/login", true
	} else if target == b.site+"/custom/claim" {
		b.state.Completed = true
		b.state.Outcome = provider.CheckInOutcomeSucceeded
		b.state.EvidenceLevel = provider.EvidenceNetwork
	}
	return nil
}

func (b *claimBrowser) Observe(context.Context, browser.Goal) (browser.State, error) {
	return b.state, nil
}

func (b *claimBrowser) FillLogin(context.Context, browser.LoginInput) (bool, error) {
	b.signedIn = true
	b.state = browser.State{URL: b.site + "/home", Ready: true}
	return true, nil
}

func (b *claimBrowser) Cookies(context.Context, []string) ([]browser.Cookie, error) {
	u, _ := url.Parse(b.site)
	return []browser.Cookie{{Name: "clearance", Value: "rotated-clearance", Domain: u.Hostname(), Path: "/"}}, nil
}

func TestScheduledSub2APIPageNavigation(t *testing.T) {
	for _, tc := range []struct {
		name          string
		profileStatus int // 0 starts without a site session
		loginStatus   int
		body          string
		signedIn      bool
	}{
		{"login redirect", 0, 302, "", false},
		{"login HTML", 0, 200, "<html>login</html>", false},
		{"login forbidden HTML", 0, 403, "<html>challenge-platform</html>", false},
		{"login forbidden", 0, 403, "", false},
		{"login challenge JSON", 0, 403, `{"message":"challenge required"}`, false},
		{"login challenge envelope", 0, 200, `{"code":400,"message":"TURNSTILE_REQUIRED"}`, false},
		{"profile unauthorized then login challenge", 401, 403, `{"message":"challenge required"}`, false},
		{"profile redirect", 302, 0, "", false},
		{"profile HTML", 200, 0, "<html>login</html>", false},
		{"profile challenge", 403, 0, `{"message":"challenge required"}`, false},
		{"valid session", 200, 0, `{"id":1,"balance":1}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logins atomic.Int32
			site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var status int
				switch r.Method + " " + r.URL.Path {
				case "POST /api/v1/auth/login":
					logins.Add(1)
					status = tc.loginStatus
				case "GET /api/v1/auth/me":
					// A subsequent profile refresh can use the mock browser's session.
					if _, err := r.Cookie("clearance"); err == nil {
						io.WriteString(w, `{"id":1,"balance":1}`)
						return
					}
					status = tc.profileStatus
				case "GET /api/v1/subscriptions/active", "GET /api/v1/subscriptions/summary":
					http.NotFound(w, r)
					return
				}
				if status == 0 {
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
					http.NotFound(w, r)
					return
				}
				if status == http.StatusFound {
					w.Header().Set("Location", "https://untrusted.invalid/redirect")
				}
				w.WriteHeader(status)
				if status != http.StatusUnauthorized {
					io.WriteString(w, tc.body)
				}
			}))
			defer site.Close()
			ctx := context.Background()
			vault, err := storage.NewVault(bytes.Repeat([]byte{1}, 32))
			if err != nil {
				t.Fatal(err)
			}
			store, err := storage.Open(t.TempDir(), vault)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			id, err := store.CreateAccountWithOptions(ctx, storage.AccountInput{
				Name: "test", SiteType: string(provider.SiteSub2API), BaseURL: site.URL, Enabled: true,
				AuthMode: "password", CheckInMode: "browser_action",
			})
			if err != nil {
				t.Fatal(err)
			}
			values := map[string]string{
				"username": "test", "password": "fixture", "checkin_page_path": "/custom/claim",
				"checkin_response_url": "/api/claim/result", "checkin_path": "/api/legacy",
			}
			if tc.profileStatus != 0 {
				values["access_token"] = "fixture"
			}
			if !tc.signedIn {
				values["browser_action_baseline"] = "0"
				values["browser_action_baseline_at"] = time.Now().UTC().Format(time.RFC3339)
			}
			for name, value := range values {
				if _, err := store.PutCredential(ctx, id, name, []byte(value), 0); err != nil {
					t.Fatal(err)
				}
			}
			if err := store.SetAccountPlannedAt(ctx, id, time.Now().Add(-time.Minute)); err != nil {
				t.Fatal(err)
			}
			b := &claimBrowser{solvedSession: solvedSession{site: site.URL}, signedIn: tc.signedIn}
			noSleep := func(context.Context, time.Duration) error { return nil }
			s, err := solver.New(solver.Options{
				Browser: b, Store: store, Sleep: noSleep,
				Resolve: solver.StoreResolver(store), Persist: solver.StorePersister(store),
			})
			if err != nil {
				t.Fatal(err)
			}
			completed := make(chan engine.BatchSummary, 1)
			runner := engine.NewRunner(store, provider.NewRegistry(sub2api.New(site.Client())), engine.RunnerOptions{
				ChallengeSolver: s, Sleeper: noSleep,
				OnBatchComplete: func(_ context.Context, summary engine.BatchSummary) { completed <- summary },
			})
			defer runner.Close()
			scheduler := engine.NewScheduler(store, runner, config.ScheduleConfig{}, engine.SchedulerOptions{})
			if err := scheduler.Tick(ctx); err != nil {
				t.Fatal(err)
			}
			select {
			case batch := <-completed:
				page := site.URL + "/custom/claim"
				want := []string{page}
				if !tc.signedIn {
					want = append(want, page)
				}
				if !slices.Equal(b.history, want) || !slices.Equal(b.origins, []string{site.URL}) {
					t.Fatalf("navigations=%v want=%v allowed origins=%v", b.history, want, b.origins)
				}
				if b.goal.Kind != "browser_action" || b.goal.ResponseURL != site.URL+"/api/claim/result" {
					t.Fatalf("wrong browser goal %+v", b.goal)
				}
				if batch.Succeeded != 1 || batch.Jobs[0].EvidenceLevel != provider.EvidenceNetwork {
					t.Fatalf("missing page evidence: %+v", batch.Jobs)
				}
				if !tc.signedIn {
					baseline, err := store.GetCredential(ctx, id, "browser_action_baseline")
					if err != nil || len(baseline.Value) != 0 {
						t.Fatalf("failed preflight retained a prior allowance baseline: %v", err)
					}
				}
				if (tc.loginStatus != 0 && logins.Load() != 1) || (tc.loginStatus == 0 && logins.Load() != 0) {
					t.Fatalf("unexpected API login count %d", logins.Load())
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("scheduled check-in did not finish: %+v", runner.Jobs())
			}
		})
	}
}

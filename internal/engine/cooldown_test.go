package engine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/config"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/provider/newapi"
	"github.com/5iFish/auto-checkin-hub/internal/provider/sub2api"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

func aliyunBlock() error {
	return &newapi.ChallengeError{Challenge: provider.ChallengeRequest{Type: provider.ChallengeWAF, Metadata: map[string]string{"waf_marker": "aliyun_waf"}}}
}

func setPlan(t *testing.T, store *storage.Store, id int64, at time.Time) {
	t.Helper()
	if err := store.SetAccountPlannedAt(context.Background(), id, at); err != nil {
		t.Fatal(err)
	}
}

func checkPlan(t *testing.T, store *storage.Store, id int64, at time.Time) {
	t.Helper()
	a, err := store.GetAccount(context.Background(), id)
	if err != nil || a.PlannedAt == nil || !a.PlannedAt.Equal(at) {
		t.Fatalf("account %d plan %v, want %v, err=%v", id, a.PlannedAt, at, err)
	}
}

func checkBudget(t *testing.T, store *storage.Store, id int64, date string, count int) {
	t.Helper()
	state, _, err := store.GetAccountRuntimeState(context.Background(), id)
	if err != nil || state.WAFRetryDate != date || state.WAFRetryCount != count {
		t.Fatalf("account %d budget %q %d, want %q %d, err=%v", id, state.WAFRetryDate, state.WAFRetryCount, date, count, err)
	}
}

func runSlot(t *testing.T, s *Scheduler, id int64, want JobStatus) {
	t.Helper()
	if err := s.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	jobID := s.pending[id].id
	if jobID == "" {
		t.Fatalf("account %d slot not dispatched", id)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		job, ok := s.runner.GetJob(jobID)
		if ok && job.CompletedAt != nil {
			if job.Status != want {
				t.Fatalf("job status=%s want %s, err=%s", job.Status, want, job.Error)
			}
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("job %s did not complete", jobID)
}

func TestSchedulerStaggersOverdueAndNormalizesEgress(t *testing.T) {
	ctx := context.Background()
	store := testEngineStore(t)
	proxy, err := store.CreateProxy(ctx, storage.Proxy{Name: "test", URL: "http://127.0.0.1:9000", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	create := func(name, base string, proxyID int64) int64 {
		id, err := store.CreateAccountWithOptions(ctx, storage.AccountInput{Name: name, SiteType: "newapi", BaseURL: base, Enabled: true, ProxyID: proxyID, CheckInAt: "09:00", Timezone: "UTC"})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	first := create("first", "https://EXAMPLE.org:443/App///", 0)
	second := create("second", "https://example.org/App", 0)
	third := create("third", "https://example.org/App/", 0)
	otherProxy := create("proxy", "https://example.org/App", proxy)
	otherSite := create("site", "https://example.org/app", 0)
	clock := func() time.Time { return now }
	r := NewRunner(store, provider.NewRegistry(fakeProvider{run: func(context.Context, provider.Session) (provider.CheckInResult, error) {
		return provider.CheckInResult{Succeeded: true}, nil
	}}), RunnerOptions{Now: clock, Random: noRandom, Sleeper: noSleep})
	defer r.Close()
	s := NewScheduler(store, r, config.ScheduleConfig{MinSpacingMinutes: 20}, SchedulerOptions{Now: clock, Random: noRandom})
	if err := s.RescheduleAll(ctx); err != nil {
		t.Fatal(err)
	}
	tomorrow := now.Add(21 * time.Hour)
	for _, id := range []int64{first, otherProxy, otherSite} {
		checkPlan(t, store, id, tomorrow)
	}
	checkPlan(t, store, second, tomorrow.Add(20*time.Minute))
	checkPlan(t, store, third, tomorrow.Add(40*time.Minute))
	setPlan(t, store, first, now.Add(-time.Hour))
	setPlan(t, store, second, now.Add(-30*time.Minute))
	setPlan(t, store, third, now.Add(-time.Minute))
	runSlot(t, s, first, JobSucceeded)
	if len(r.Jobs()) != 1 {
		t.Fatal("overdue slots ran together")
	}
	checkPlan(t, store, second, now.Add(20*time.Minute))
	checkPlan(t, store, third, now.Add(40*time.Minute))
	now = now.Add(20 * time.Minute)
	runSlot(t, s, second, JobSucceeded)
	checkPlan(t, store, first, tomorrow)
	checkPlan(t, store, third, now.Add(20*time.Minute))
}

func TestAliyunBlockStopsAtProviderPreflight(t *testing.T) {
	for _, site := range []string{"newapi", "sub2api"} {
		for _, mode := range []string{"api", "browser_action"} {
			t.Run(site+"/"+mode, func(t *testing.T) {
				var hits atomic.Int32
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					hits.Add(1)
					w.Header().Set("Retry-After", "1200")
					w.WriteHeader(http.StatusForbidden)
					_, _ = w.Write([]byte(`<html><head><meta name="aliyun_waf_aa"></head></html>`))
				}))
				defer srv.Close()
				store := testEngineStore(t)
				ctx := context.Background()
				id, err := store.CreateAccountWithOptions(ctx, storage.AccountInput{Name: "blocked", SiteType: site, BaseURL: srv.URL, Enabled: true, CheckInMode: mode, Timezone: "UTC", Config: storage.AccountConfig{UserID: "7"}})
				if err != nil {
					t.Fatal(err)
				}
				if _, err := store.PutCredential(ctx, id, "access_token", []byte("test-token"), 0); err != nil {
					t.Fatal(err)
				}
				now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
				clock := func() time.Time { return now }
				setPlan(t, store, id, now)
				r := NewRunner(store, provider.NewRegistry(newapi.New(srv.Client()), sub2api.New(srv.Client())), RunnerOptions{Now: clock, Sleeper: noSleep, Random: noRandom})
				defer r.Close()
				s := NewScheduler(store, r, config.Default().Schedule, SchedulerOptions{Now: clock, Random: noRandom})
				runSlot(t, s, id, JobWAFCooldown)
				if hits.Load() != 1 {
					t.Fatalf("made %d requests while blocked", hits.Load())
				}
				checkPlan(t, store, id, now.Add(20*time.Minute))
			})
		}
	}
}

func TestWAFCooldownSafety(t *testing.T) {
	for _, scenario := range []string{"manual success", "interactive", "manual trigger", "too late", "restart next day", "persistence error", "updated settings", "success"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := context.Background()
			store := testEngineStore(t)
			id := addTestAccount(t, store)
			now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
			if scenario == "too late" {
				now = now.Add(3*time.Hour + 55*time.Minute)
			}
			clock := func() time.Time { return now }
			setPlan(t, store, id, now)
			var calls, solves atomic.Int32
			p := fakeProvider{run: func(ctx context.Context, session provider.Session) (provider.CheckInResult, error) {
				n := calls.Add(1)
				if scenario == "interactive" && n > 1 {
					return provider.CheckInResult{}, testChallenge{}
				}
				if scenario == "manual success" && provider.IsManualCheckIn(ctx) || scenario == "success" && n > 1 {
					return provider.CheckInResult{Succeeded: true}, nil
				}
				return provider.CheckInResult{}, aliyunBlock()
			}}
			solver := solverFunc(func(context.Context, provider.ChallengeRequest) (provider.ChallengeSolution, error) {
				solves.Add(1)
				return provider.ChallengeSolution{}, provider.ErrManualVerificationRequired
			})
			r := NewRunner(store, provider.NewRegistry(p), RunnerOptions{ChallengeSolver: solver, Now: clock, Sleeper: noSleep, Random: noRandom})
			defer r.Close()
			s := NewScheduler(store, r, config.Default().Schedule, SchedulerOptions{Now: clock, Random: noRandom})
			if scenario == "manual trigger" {
				job, err := r.Enqueue(ctx, id)
				if err != nil || awaitJob(t, r, job.ID).Status != JobNeedsChallenge || solves.Load() != 1 {
					t.Fatalf("manual fallback: %v", err)
				}
				checkPlan(t, store, id, now)
				checkBudget(t, store, id, "", 0)
				return
			}
			if scenario == "persistence error" {
				if _, err := store.DB().Exec(`CREATE TRIGGER fail_cooling BEFORE INSERT ON checkin_logs WHEN NEW.status='waf_cooldown' BEGIN SELECT RAISE(ABORT,'test failure'); END`); err != nil {
					t.Fatal(err)
				}
			}
			if scenario == "too late" || scenario == "persistence error" {
				runSlot(t, s, id, JobNeedsChallenge)
				checkPlan(t, store, id, now)
				checkBudget(t, store, id, "", 0)
				return
			}
			if scenario == "updated settings" {
				s.SetFallback(config.ScheduleConfig{WAFMaxDailyRetries: 1, WAFRetryDelaysMinutes: [3]int{5, 10, 20}})
				runSlot(t, s, id, JobWAFCooldown)
				now = now.Add(5 * time.Minute)
				checkPlan(t, store, id, now)
				runSlot(t, s, id, JobNeedsChallenge)
				checkPlan(t, store, id, now)
				return
			}
			runSlot(t, s, id, JobWAFCooldown)
			if solves.Load() != 0 {
				t.Fatal("cooldown should not open the solver")
			}
			switch scenario {
			case "restart next day":
				now = now.Add(5 * time.Hour)
				s = NewScheduler(store, r, config.Default().Schedule, SchedulerOptions{Now: clock, Random: noRandom})
				if err := s.initialize(ctx); err != nil {
					t.Fatal(err)
				}
				checkPlan(t, store, id, time.Date(2026, 12, 14, 1, 15, 0, 0, time.UTC))
			case "interactive":
				now = now.Add(15 * time.Minute)
				runSlot(t, s, id, JobNeedsChallenge)
				if solves.Load() != 1 {
					t.Fatal("expected interactive handoff")
				}
				checkPlan(t, store, id, now)
			case "manual success", "success":
				if scenario == "manual success" {
					now = now.Add(time.Minute)
					job, err := r.Enqueue(ctx, id)
					if err != nil || awaitJob(t, r, job.ID).Status != JobSucceeded {
						t.Fatalf("manual success: %v", err)
					}
					now = now.Add(14 * time.Minute)
				} else {
					now = now.Add(15 * time.Minute)
					runSlot(t, s, id, JobSucceeded)
				}
				if err := s.Tick(ctx); err != nil {
					t.Fatal(err)
				}
				if calls.Load() != 2 || len(r.Jobs()) != 2 {
					t.Fatal("successful check-in repeated")
				}
				checkPlan(t, store, id, time.Date(2026, 12, 14, 1, 15, 0, 0, time.UTC))
				checkBudget(t, store, id, "2026-12-13", 1)
			}
		})
	}
}

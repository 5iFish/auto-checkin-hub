package engine

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/config"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

func TestSchedulerStaggersSameSiteAndProxy(t *testing.T) {
	store := testEngineStore(t)
	ctx := context.Background()
	for _, name := range []string{"one", "two"} {
		if _, err := store.CreateAccountWithOptions(ctx, storage.AccountInput{
			Name: name, SiteType: "newapi", BaseURL: "https://same.example/", Enabled: true,
			AuthMode: "token", CheckInMode: "api", CheckInAt: "09:00", Timezone: "UTC",
		}); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	scheduler := NewScheduler(store, nil, config.ScheduleConfig{CheckInAt: "09:00", Timezone: "UTC", MinSpacingMinutes: 15}, SchedulerOptions{Now: func() time.Time { return now }, Random: noRandom})
	if err := scheduler.initialize(ctx); err != nil {
		t.Fatal(err)
	}
	accounts, err := store.ListAccounts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(accounts) != 2 || accounts[0].PlannedAt == nil || accounts[1].PlannedAt == nil {
		t.Fatalf("missing plans: %+v", accounts)
	}
	if accounts[1].PlannedAt.Sub(*accounts[0].PlannedAt) < 15*time.Minute {
		t.Fatalf("same egress plans are not staggered: %v and %v", accounts[0].PlannedAt, accounts[1].PlannedAt)
	}
}
func TestSchedulerStartupCatchupAndDailyDispatch(t *testing.T) {
	store := testEngineStore(t)
	id := addTestAccount(t, store)
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	calls := make(chan struct{}, 1)
	fake := fakeProvider{run: func(context.Context, provider.Session) (provider.CheckInResult, error) {
		calls <- struct{}{}
		return provider.CheckInResult{Succeeded: true, Message: "scheduled"}, nil
	}}
	runner := NewRunner(store, provider.NewRegistry(fake), RunnerOptions{Sleeper: noSleep, Random: noRandom})
	scheduler := NewScheduler(store, runner, config.ScheduleConfig{CheckInAt: "09:00", JitterMinutes: 0, Timezone: "UTC"}, SchedulerOptions{Now: func() time.Time { return now }, Random: noRandom})
	if err := scheduler.initialize(context.Background()); err != nil {
		t.Fatal(err)
	}
	account, err := store.GetAccount(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if account.PlannedAt == nil || account.PlannedAt.Before(now.Add(2*time.Minute)) || account.PlannedAt.After(now.Add(5*time.Minute)) {
		t.Fatalf("startup catch-up schedule outside 2-5 minutes: %+v", account.PlannedAt)
	}
	if err := store.SetAccountPlannedAt(context.Background(), id, now.Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := scheduler.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-calls:
	case <-time.After(time.Second):
		t.Fatal("due account was not dispatched")
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		jobs := runner.Jobs()
		if len(jobs) > 0 && (jobs[0].Status == JobSucceeded || jobs[0].Status == JobFailed) {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if err := scheduler.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	account, err = store.GetAccount(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if account.PlannedAt == nil || !account.PlannedAt.After(now) {
		t.Fatalf("next daily plan was not persisted: %+v", account.PlannedAt)
	}
}

func TestSchedulerMiddayScheduleNotSkippedByEarlierMorningCheckIn(t *testing.T) {
	shanghai := mustLocation("Asia/Shanghai")

	t.Run("09:47 manual checkin does not skip 12:30 schedule on 11:00 restart with nil planned_at", func(t *testing.T) {
		store := testEngineStore(t)
		ctx := context.Background()
		id, err := store.CreateAccountWithOptions(ctx, storage.AccountInput{
			Name: "chatflows", SiteType: "sub2api", BaseURL: "https://ai.chatflowsai.com",
			Enabled: true, AuthMode: "token", CheckInMode: "browser_action",
			CheckInAt: "12:30", JitterMinutes: 10, Timezone: "Asia/Shanghai",
		})
		if err != nil {
			t.Fatal(err)
		}
		morning := time.Date(2026, 12, 15, 9, 47, 0, 0, shanghai)
		if err := store.SaveCheckInRecord(ctx, id, storage.CheckInRecord{
			Status: "already_checked_in", Outcome: "already_checked_in",
			Message: "already checked in today", CheckedInAt: morning.UTC(),
		}); err != nil {
			t.Fatal(err)
		}
		restartAt := time.Date(2026, 12, 15, 11, 0, 0, 0, shanghai)
		sched := NewScheduler(store, nil, config.ScheduleConfig{CheckInAt: "09:00", Timezone: "Asia/Shanghai"}, SchedulerOptions{
			Now: func() time.Time { return restartAt }, Random: noRandom,
		})
		if err := sched.initialize(ctx); err != nil {
			t.Fatal(err)
		}
		acct, err := store.GetAccount(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		want := time.Date(2026, 12, 15, 12, 30, 0, 0, shanghai)
		if acct.PlannedAt == nil || !acct.PlannedAt.Equal(want.UTC()) {
			t.Fatalf("expected today's 12:30 CST schedule, got %v (want %v)", acct.PlannedAt, want)
		}
	})

	t.Run("09:47 manual checkin still triggers catchup after 12:30 window on 13:00 restart", func(t *testing.T) {
		for _, withPriorPlan := range []bool{false, true} {
			name := "nil-planned"
			if withPriorPlan {
				name = "existing-planned"
			}
			t.Run(name, func(t *testing.T) {
				store := testEngineStore(t)
				ctx := context.Background()
				id, err := store.CreateAccountWithOptions(ctx, storage.AccountInput{
					Name: "chatflows", SiteType: "sub2api", BaseURL: "https://ai.chatflowsai.com",
					Enabled: true, AuthMode: "token", CheckInMode: "browser_action",
					CheckInAt: "12:30", JitterMinutes: 10, Timezone: "Asia/Shanghai",
				})
				if err != nil {
					t.Fatal(err)
				}
				morning := time.Date(2026, 12, 15, 9, 47, 0, 0, shanghai)
				if err := store.SaveCheckInRecord(ctx, id, storage.CheckInRecord{
					Status: "already_checked_in", Outcome: "already_checked_in",
					Message: "already checked in today", CheckedInAt: morning.UTC(),
				}); err != nil {
					t.Fatal(err)
				}
				if withPriorPlan {
					planned := time.Date(2026, 12, 15, 12, 35, 0, 0, shanghai)
					if err := store.SetAccountPlannedAt(ctx, id, planned.UTC()); err != nil {
						t.Fatal(err)
					}
				}
				restartAt := time.Date(2026, 12, 15, 13, 0, 0, 0, shanghai)
				sched := NewScheduler(store, nil, config.ScheduleConfig{CheckInAt: "09:00", Timezone: "Asia/Shanghai"}, SchedulerOptions{
					Now: func() time.Time { return restartAt }, Random: noRandom,
				})
				if err := sched.initialize(ctx); err != nil {
					t.Fatal(err)
				}
				acct, err := store.GetAccount(ctx, id)
				if err != nil {
					t.Fatal(err)
				}
				wantCatchup := restartAt.Add(2 * time.Minute)
				if acct.PlannedAt == nil || !acct.PlannedAt.Equal(wantCatchup.UTC()) {
					t.Fatalf("expected immediate catchup at %v, got %v", wantCatchup, acct.PlannedAt)
				}
			})
		}
	})

	t.Run("normal 09:00 account completed at 09:05 does not duplicate on 10:00 restart", func(t *testing.T) {
		for _, withPriorPlan := range []bool{false, true} {
			name := "nil-planned"
			if withPriorPlan {
				name = "jittered-planned-0907"
			}
			t.Run(name, func(t *testing.T) {
				store := testEngineStore(t)
				ctx := context.Background()
				id, err := store.CreateAccountWithOptions(ctx, storage.AccountInput{
					Name: "normal", SiteType: "newapi", BaseURL: "https://normal.test",
					Enabled: true, AuthMode: "token", CheckInMode: "api",
					CheckInAt: "09:00", JitterMinutes: 10, Timezone: "Asia/Shanghai",
				})
				if err != nil {
					t.Fatal(err)
				}
				doneAt := time.Date(2026, 12, 15, 9, 5, 0, 0, shanghai)
				if err := store.SaveCheckInRecord(ctx, id, storage.CheckInRecord{
					Status: "succeeded", Outcome: "succeeded",
					Message: "ok", CheckedInAt: doneAt.UTC(),
				}); err != nil {
					t.Fatal(err)
				}
				if withPriorPlan {
					planned := time.Date(2026, 12, 15, 9, 7, 0, 0, shanghai)
					if err := store.SetAccountPlannedAt(ctx, id, planned.UTC()); err != nil {
						t.Fatal(err)
					}
				}
				restartAt := time.Date(2026, 12, 15, 10, 0, 0, 0, shanghai)
				sched := NewScheduler(store, nil, config.ScheduleConfig{CheckInAt: "09:00", Timezone: "Asia/Shanghai"}, SchedulerOptions{
					Now: func() time.Time { return restartAt }, Random: noRandom,
				})
				if err := sched.initialize(ctx); err != nil {
					t.Fatal(err)
				}
				acct, err := store.GetAccount(ctx, id)
				if err != nil {
					t.Fatal(err)
				}
				wantTomorrow := time.Date(2026, 12, 16, 9, 0, 0, 0, shanghai)
				if acct.PlannedAt == nil || !acct.PlannedAt.Equal(wantTomorrow.UTC()) {
					t.Fatalf("expected tomorrow 09:00 CST schedule (no duplicate), got %v want %v", acct.PlannedAt, wantTomorrow)
				}
			})
		}
	})
}

func TestMigratedLegacyResultGetsOneVerificationAndNoRestartRetry(t *testing.T) {
	store := testEngineStore(t)
	ctx := context.Background()
	id, err := store.CreateAccountWithOptions(ctx, storage.AccountInput{Name: "legacy", SiteType: "sub2api", BaseURL: "https://legacy.test", Enabled: true, CheckInMode: "browser_action", CheckInAt: "12:30", JitterMinutes: 0, Timezone: "Asia/Shanghai"})
	if err != nil {
		t.Fatal(err)
	}
	last := time.Date(2026, 12, 15, 12, 32, 39, 0, mustLocation("Asia/Shanghai"))
	if err := store.SaveCheckIn(ctx, id, "succeeded", "legacy no-evidence UI result", last.UTC()); err != nil {
		t.Fatal(err)
	}
	if err := store.SetAccountPlannedAt(ctx, id, time.Date(2026, 12, 16, 12, 30, 0, 0, mustLocation("Asia/Shanghai"))); err != nil {
		t.Fatal(err)
	}
	// Model the narrowly-scoped v6 migration result: preserve the old log,
	// move its account timestamp to last_attempt_at, and untrust the old state.
	if _, err := store.DB().ExecContext(ctx, `UPDATE accounts SET status='unknown', last_attempt_at=last_checkin_at, last_checkin_at=NULL, planned_at=NULL WHERE id=?`, id); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 15, 12, 45, 0, 0, mustLocation("Asia/Shanghai"))
	calls := 0
	fake := fakeProvider{siteType: provider.SiteSub2API, run: func(context.Context, provider.Session) (provider.CheckInResult, error) {
		calls++
		return provider.CheckInResult{Outcome: provider.CheckInOutcomeUnknown, Message: "attempted but unverified"}, nil
	}}
	runner := NewRunner(store, provider.NewRegistry(fake), RunnerOptions{Sleeper: noSleep, Random: noRandom})
	defer runner.Close()
	scheduler := NewScheduler(store, runner, config.ScheduleConfig{CheckInAt: "09:00", Timezone: "Asia/Shanghai"}, SchedulerOptions{Now: func() time.Time { return now }, Random: noRandom})
	if err := scheduler.initialize(ctx); err != nil {
		t.Fatal(err)
	}
	acct, err := store.GetAccount(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if acct.PlannedAt == nil || !acct.PlannedAt.Equal(now.Add(2*time.Minute)) {
		t.Fatalf("expected one startup catch-up verification: %v", acct.PlannedAt)
	}
	now = now.Add(2 * time.Minute)
	if err := scheduler.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		jobs := runner.Jobs()
		if len(jobs) > 0 && jobs[0].Status == JobUnknown {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if err := scheduler.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	acct, err = store.GetAccount(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if acct.PlannedAt == nil || !acct.PlannedAt.After(now.Add(12*time.Hour)) {
		t.Fatalf("attempted unknown result was not scheduled for a future cycle: %v", acct.PlannedAt)
	}
	// A process restart and repeated Tick must not turn unknown/attempted into a retry.
	restarted := NewScheduler(store, runner, config.ScheduleConfig{CheckInAt: "09:00", Timezone: "Asia/Shanghai"}, SchedulerOptions{Now: func() time.Time { return now.Add(time.Minute) }, Random: noRandom})
	if err := restarted.initialize(ctx); err != nil {
		t.Fatal(err)
	}
	if err := restarted.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("legacy verification repeated after terminal unknown attempt: calls=%d", calls)
	}
}
func TestSchedulerRestartDoesNotRetryAttemptedUnknownPlan(t *testing.T) {
	store := testEngineStore(t)
	ctx := context.Background()
	id := addTestAccount(t, store)
	now := time.Date(2026, 12, 15, 13, 0, 0, 0, time.UTC)
	plan := now.Add(-20 * time.Minute)
	attempt := now.Add(-10 * time.Minute)
	if _, err := store.DB().ExecContext(ctx, `UPDATE accounts SET status='unknown',last_attempt_at=?,last_attempt_planned_at=?,planned_at=? WHERE id=?`, attempt.Format(time.RFC3339Nano), plan.Format(time.RFC3339Nano), plan.Format(time.RFC3339Nano), id); err != nil {
		t.Fatal(err)
	}
	s := NewScheduler(store, nil, config.ScheduleConfig{CheckInAt: "09:00", Timezone: "UTC"}, SchedulerOptions{Now: func() time.Time { return now }, Random: noRandom})
	if err := s.initialize(ctx); err != nil {
		t.Fatal(err)
	}
	a, err := store.GetAccount(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if a.PlannedAt == nil || !a.PlannedAt.After(now) {
		t.Fatalf("attempted unknown plan was retried on restart: %v", a.PlannedAt)
	}
}

func TestManualAttemptDoesNotConsumeFutureSchedule(t *testing.T) {
	ctx := context.Background()
	store := testEngineStore(t)
	id := addTestAccount(t, store)
	tomorrow := time.Now().In(mustLocation("Asia/Shanghai")).AddDate(0, 0, 1)
	plan := time.Date(tomorrow.Year(), tomorrow.Month(), tomorrow.Day(), 9, 15, 0, 0, tomorrow.Location()).UTC()
	if err := store.SetAccountPlannedAt(ctx, id, plan); err != nil {
		t.Fatal(err)
	}
	runner := newTestRunner(store, fakeProvider{run: func(context.Context, provider.Session) (provider.CheckInResult, error) {
		return provider.CheckInResult{Succeeded: true, Message: "ok", CheckedAt: time.Now()}, nil
	}}, nil)
	defer runner.Close()
	job, err := runner.Enqueue(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if j := awaitJob(t, runner, job.ID); j.Status != JobSucceeded {
		t.Fatalf("manual: %+v", j)
	}
	a, err := store.GetAccount(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if a.LastAttemptPlannedAt != nil {
		t.Errorf("manual run consumed %v", a.LastAttemptPlannedAt)
	}
	// Also tolerate a stray future marker written before the fix.
	if _, err := store.DB().ExecContext(ctx, `UPDATE accounts SET last_attempt_planned_at=planned_at WHERE id=?`, id); err != nil {
		t.Fatal(err)
	}
	now := plan.Add(time.Minute)
	s := NewScheduler(store, runner, config.ScheduleConfig{}, SchedulerOptions{Now: func() time.Time { return now }, Random: noRandom})
	if err := s.initialize(ctx); err != nil {
		t.Fatal(err)
	}
	a, err = store.GetAccount(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if a.PlannedAt == nil || !a.PlannedAt.Equal(now.Add(2*time.Minute)) {
		t.Fatalf("lost tomorrow's slot: %v", a.PlannedAt)
	}
}

func TestScheduledFailureConsumesOnlyDispatchedPlan(t *testing.T) {
	ctx := context.Background()
	store := testEngineStore(t)
	id := addTestAccount(t, store)
	now := time.Now().UTC()
	plan := now.Add(-time.Minute)
	if err := store.SetAccountPlannedAt(ctx, id, plan); err != nil {
		t.Fatal(err)
	}
	account, err := store.GetAccount(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	runner := newTestRunner(store, fakeProvider{run: func(context.Context, provider.Session) (provider.CheckInResult, error) {
		return provider.CheckInResult{Message: "failed"}, nil
	}}, nil)
	defer runner.Close()
	jobs := runner.EnqueueBatch(ctx, []storage.Account{account})
	if len(jobs) != 1 || awaitJob(t, runner, jobs[0].ID).Status != JobFailed {
		t.Fatal("expected scheduled failure")
	}
	a, err := store.GetAccount(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if a.LastAttemptPlannedAt == nil || !a.LastAttemptPlannedAt.Equal(plan) {
		t.Fatal("missing scheduled attempt")
	}
	s := NewScheduler(store, runner, config.ScheduleConfig{}, SchedulerOptions{Now: func() time.Time { return now }, Random: noRandom})
	if err := s.initialize(ctx); err != nil {
		t.Fatal(err)
	}
	a, err = store.GetAccount(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	expected, err := s.nextFor(account, now)
	if err != nil {
		t.Fatal(err)
	}
	if a.PlannedAt == nil || !a.PlannedAt.Equal(expected) {
		t.Fatalf("retried completed plan: %v", a.PlannedAt)
	}
}

func TestScheduledPreflightFailureConsumesDispatchedPlan(t *testing.T) {
	ctx := context.Background()
	store := testEngineStore(t)
	id := addTestAccount(t, store)
	now := time.Now().UTC()
	plan := now.Add(-time.Minute)
	if err := store.SetAccountPlannedAt(ctx, id, plan); err != nil {
		t.Fatal(err)
	}
	account, err := store.GetAccount(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	runner := NewRunner(store, provider.NewRegistry(), RunnerOptions{Sleeper: noSleep, Random: noRandom})
	defer runner.Close()
	jobs := runner.EnqueueBatch(ctx, []storage.Account{account})
	if len(jobs) != 1 || awaitJob(t, runner, jobs[0].ID).Status != JobFailed {
		t.Fatal("expected provider-unavailable preflight failure")
	}
	account, err = store.GetAccount(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if account.LastAttemptPlannedAt == nil || !account.LastAttemptPlannedAt.Equal(plan) {
		t.Fatalf("preflight failure did not consume dispatched plan: %+v", account)
	}
}

func TestManualRunCrossingDueTimeDoesNotConsumeScheduledPlan(t *testing.T) {
	ctx := context.Background()
	store := testEngineStore(t)
	id, err := store.CreateAccountWithOptions(ctx, storage.AccountInput{Name: "crossing-manual", SiteType: "newapi", BaseURL: "http://127.0.0.1:8000", Enabled: true, AuthMode: "token", CheckInMode: "api", CheckInAt: "12:30", Timezone: "Asia/Shanghai"})
	if err != nil {
		t.Fatal(err)
	}
	loc := mustLocation("Asia/Shanghai")
	plan := time.Date(2026, 12, 16, 12, 30, 0, 0, loc).UTC()
	if err := store.SetAccountPlannedAt(ctx, id, plan); err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	runner := newTestRunner(store, fakeProvider{run: func(context.Context, provider.Session) (provider.CheckInResult, error) {
		if calls.Add(1) == 1 {
			close(started)
			<-release
			return provider.CheckInResult{Succeeded: true, Message: "manual result", CheckedAt: plan.Add(-time.Minute)}, nil
		}
		return provider.CheckInResult{Succeeded: true, Message: "scheduled result", CheckedAt: plan}, nil
	}}, nil)
	defer runner.Close()
	manual, err := runner.Enqueue(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	<-started
	now := plan
	scheduler := NewScheduler(store, runner, config.ScheduleConfig{}, SchedulerOptions{Now: func() time.Time { return now }, Random: noRandom})
	tickErr := scheduler.Tick(ctx)
	close(release)
	if tickErr != nil {
		t.Fatal(tickErr)
	}
	if job := awaitJob(t, runner, manual.ID); job.Status != JobSucceeded {
		t.Fatalf("manual run failed: %+v", job)
	}
	now = plan.Add(time.Minute)
	if err := scheduler.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	account, err := store.GetAccount(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if account.PlannedAt == nil || !account.PlannedAt.Equal(plan) {
		t.Fatalf("manual run consumed due scheduled slot: %+v", account.PlannedAt)
	}
	deadline := time.Now().Add(time.Second)
	for calls.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if calls.Load() != 2 {
		t.Fatalf("scheduled run did not dispatch after manual completion: calls=%d", calls.Load())
	}
}

func TestRunAllLateCompletionDoesNotSuppressRestartCatchup(t *testing.T) {
	ctx := context.Background()
	store := testEngineStore(t)
	id := addTestAccount(t, store)
	plan := time.Now().UTC().Add(time.Hour).Truncate(time.Minute)
	if err := store.SetAccountPlannedAt(ctx, id, plan); err != nil {
		t.Fatal(err)
	}
	runner := newTestRunner(store, fakeProvider{run: func(context.Context, provider.Session) (provider.CheckInResult, error) {
		return provider.CheckInResult{Succeeded: true, Message: "ok", CheckedAt: plan.Add(time.Minute)}, nil
	}}, nil)
	defer runner.Close()
	jobs, err := runner.RunAll(ctx)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("run all: %v %v", jobs, err)
	}
	if j := awaitJob(t, runner, jobs[0].ID); j.Status != JobSucceeded {
		t.Fatalf("manual run: %+v", j)
	}
	now := plan.Add(2 * time.Minute)
	sched := NewScheduler(store, runner, config.ScheduleConfig{}, SchedulerOptions{Now: func() time.Time { return now }, Random: noRandom})
	if err := sched.initialize(ctx); err != nil {
		t.Fatal(err)
	}
	a, err := store.GetAccount(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if a.PlannedAt == nil || !a.PlannedAt.Equal(now.Add(2*time.Minute)) {
		t.Fatalf("late manual result hid due plan: %v", a.PlannedAt)
	}
}

func TestManualRunStartedBeforePlanCompletingAfterPlanPreservesScheduledSlotAndRestart(t *testing.T) {
	ctx := context.Background()
	store := testEngineStore(t)
	id, err := store.CreateAccountWithOptions(ctx, storage.AccountInput{
		Name:        "manual-1229-to-1231",
		SiteType:    "newapi",
		BaseURL:     "http://127.0.0.1:8000",
		Enabled:     true,
		AuthMode:    "token",
		CheckInMode: "browser_action",
		CheckInAt:   "12:30",
		Timezone:    "Asia/Shanghai",
	})
	if err != nil {
		t.Fatal(err)
	}
	loc := mustLocation("Asia/Shanghai")
	t1229 := time.Date(2026, 12, 16, 12, 29, 0, 0, loc).UTC()
	t1230 := time.Date(2026, 12, 16, 12, 30, 0, 0, loc).UTC()
	t1231 := time.Date(2026, 12, 16, 12, 31, 0, 0, loc).UTC()
	t1232 := time.Date(2026, 12, 16, 12, 32, 0, 0, loc).UTC()
	if err := store.SetAccountPlannedAt(ctx, id, t1230); err != nil {
		t.Fatal(err)
	}

	var clockMu sync.Mutex
	currentTime := t1229
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return currentTime
	}
	setClock := func(ts time.Time) {
		clockMu.Lock()
		currentTime = ts
		clockMu.Unlock()
	}

	started := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	runner := NewRunner(store, provider.NewRegistry(fakeProvider{run: func(context.Context, provider.Session) (provider.CheckInResult, error) {
		n := calls.Add(1)
		if n == 1 {
			close(started)
			<-release
			// Simulates browser_action completing at 12:31 (after 12:30 planned_at) for a job started at 12:29.
			return provider.CheckInResult{Succeeded: true, Message: "manual browser_action ok", CheckedAt: t1231}, nil
		}
		return provider.CheckInResult{Succeeded: true, Message: "scheduled 12:30 ok", CheckedAt: t1232}, nil
	}}), RunnerOptions{Sleeper: noSleep, Random: noRandom, Now: nowFn})
	defer runner.Close()

	manualJob, err := runner.Enqueue(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	<-started

	sched := NewScheduler(store, runner, config.ScheduleConfig{}, SchedulerOptions{Now: nowFn, Random: noRandom})
	// 12:30 Tick while manual job is running must NOT track the manual job in s.pending.
	setClock(t1230)
	if err := sched.Tick(ctx); err != nil {
		t.Fatal(err)
	}

	// Manual job finishes at 12:31 with CheckedAt=12:31 (after 12:30).
	setClock(t1231)
	close(release)
	if j := awaitJob(t, runner, manualJob.ID); j.Status != JobSucceeded {
		t.Fatalf("manual job failed: %+v", j)
	}

	// Verify restart immediately after 12:31 does NOT treat the 12:29-started manual run as fulfilling 12:30.
	acctAfterManual, err := store.GetAccount(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if acctAfterManual.PlannedAt == nil || !acctAfterManual.PlannedAt.Equal(t1230) {
		t.Fatalf("expected planned_at to remain 12:30, got %v", acctAfterManual.PlannedAt)
	}
	if acctAfterManual.LastSuccessStartedAt == nil || !acctAfterManual.LastSuccessStartedAt.Equal(t1229) {
		t.Fatalf("expected LastSuccessStartedAt=12:29, got %v", acctAfterManual.LastSuccessStartedAt)
	}
	restartedBeforeSlot := NewScheduler(store, runner, config.ScheduleConfig{}, SchedulerOptions{Now: nowFn, Random: noRandom})
	if restartedBeforeSlot.doneForPlanned(acctAfterManual, t1230) {
		t.Fatal("restart doneForPlanned must not accept a 12:29-started manual run whose CheckedAt is 12:31")
	}

	// Next Tick at 12:31 dispatches the formal 12:30 scheduled job.
	if err := sched.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for calls.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected formal 12:30 scheduled job to run after 12:29 manual finished, calls=%d", calls.Load())
	}

	// Wait for the scheduled job to finish, then Tick advances planned_at to tomorrow 12:30 and never repeats.
	setClock(t1232)
	for time.Now().Before(deadline) {
		a, err := store.GetAccount(ctx, id)
		if err == nil && a.LastAttemptPlannedAt != nil && a.LastAttemptPlannedAt.Equal(t1230) && a.Status == "succeeded" {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if err := sched.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	acctAfterSched, err := store.GetAccount(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	tomorrow1230 := time.Date(2026, 12, 17, 12, 30, 0, 0, loc).UTC()
	if acctAfterSched.PlannedAt == nil || !acctAfterSched.PlannedAt.Equal(tomorrow1230) {
		t.Fatalf("expected planned_at to advance to tomorrow 12:30 (%v), got %v", tomorrow1230, acctAfterSched.PlannedAt)
	}
	// Repeating Tick and restart after formal completion must NOT trigger a 3rd run.
	if err := sched.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	restartedAfterSlot := NewScheduler(store, runner, config.ScheduleConfig{}, SchedulerOptions{Now: nowFn, Random: noRandom})
	if err := restartedAfterSlot.initialize(ctx); err != nil {
		t.Fatal(err)
	}
	if err := restartedAfterSlot.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 2 {
		t.Fatalf("formal scheduled run must not repeat after completion/restart: calls=%d", calls.Load())
	}
}

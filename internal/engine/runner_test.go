package engine

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/browser"
	"github.com/5iFish/auto-checkin-hub/internal/config"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

func TestRunnerAliyunWAFRetryBudgetResetsByAccountDay(t *testing.T) {
	ctx := context.Background()
	store := testEngineStore(t)
	id := addTestAccount(t, store)
	// Cross Shanghai midnight while both dates are still the same in UTC.
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	var calls, alerts atomic.Int32
	p := fakeProvider{run: func(context.Context, provider.Session) (provider.CheckInResult, error) {
		calls.Add(1)
		return provider.CheckInResult{}, aliyunBlock()
	}}
	r := NewRunner(store, provider.NewRegistry(p), RunnerOptions{Now: clock, Sleeper: noSleep, Random: noRandom, OnAlert: func(context.Context, storage.Account, string) { alerts.Add(1) }})
	defer r.Close()
	newScheduler := func() *Scheduler {
		return NewScheduler(store, r, config.Default().Schedule, SchedulerOptions{Now: clock, Random: noRandom})
	}
	s := newScheduler()
	setPlan(t, store, id, now)
	for i, delay := range []time.Duration{15 * time.Minute, 30 * time.Minute, time.Hour} {
		runSlot(t, s, id, JobWAFCooldown)
		want := now.Add(delay)
		checkPlan(t, store, id, want)
		checkBudget(t, store, id, "2026-12-13", i+1)
		if i == 1 {
			s = newScheduler()
			if err := s.initialize(ctx); err != nil {
				t.Fatal(err)
			}
			if err := s.RescheduleAll(ctx); err != nil {
				t.Fatal(err)
			}
		}
		// Jump straight to the first due tick on retry 1. An old pending
		// completion must not advance this slot to the next day.
		if i > 0 {
			now = want.Add(-time.Second)
			if err := s.Tick(ctx); err != nil {
				t.Fatal(err)
			}
			checkPlan(t, store, id, want)
		}
		if calls.Load() != int32(i+1) || alerts.Load() != 0 {
			t.Fatal("inline retry or premature alert")
		}
		now = want
	}
	runSlot(t, s, id, JobNeedsChallenge)
	checkBudget(t, store, id, "2026-12-13", 3)
	checkPlan(t, store, id, now)
	if err := s.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	checkPlan(t, store, id, time.Date(2026, 12, 14, 1, 15, 0, 0, time.UTC))
	traces, err := store.ListChallengeTraces(ctx, id, time.Time{}, 10)
	if err != nil || len(traces) != 1 || traces[0].Status != "manual_verification_required" || alerts.Load() != 1 || calls.Load() != 4 {
		t.Fatalf("missing manual fallback: traces=%d calls=%d alerts=%d err=%v", len(traces), calls.Load(), alerts.Load(), err)
	}
	now = time.Date(2026, 12, 13, 16, 1, 0, 0, time.UTC)
	setPlan(t, store, id, now)
	runSlot(t, s, id, JobWAFCooldown)
	checkBudget(t, store, id, "2026-12-14", 1)
	checkPlan(t, store, id, now.Add(15*time.Minute))
}

func TestRunnerPersistsFailedStatusWhenJobContextExpires(t *testing.T) {
	store := testEngineStore(t)
	id := addTestAccount(t, store)

	p := fakeProvider{run: func(ctx context.Context, _ provider.Session) (provider.CheckInResult, error) {
		<-ctx.Done()
		return provider.CheckInResult{}, ctx.Err()
	}}
	var alertSeen atomic.Int32
	r := NewRunner(store, provider.NewRegistry(p), RunnerOptions{
		Sleeper:    noSleep,
		Random:     noRandom,
		JobTimeout: 40 * time.Millisecond,
		OnAlert: func(ctx context.Context, acc storage.Account, msg string) {
			if ctx.Err() == nil && acc.ID == id && msg != "" {
				alertSeen.Add(1)
			}
		},
	})
	defer r.Close()

	job, err := r.Enqueue(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	finished := awaitJob(t, r, job.ID)
	if finished.Status != JobFailed {
		t.Fatalf("expected JobFailed after timeout, got %+v", finished)
	}

	acc, err := store.GetAccount(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if acc.Status != "failed" {
		t.Fatalf("account must not remain stuck in %q after job context timeout; want failed", acc.Status)
	}
	if acc.LastError == "" {
		t.Fatalf("expected non-empty last_error after job timeout")
	}
	logs, err := store.RecentCheckInLogs(context.Background(), id, time.Now())
	if err != nil || len(logs) != 1 || logs[0].Status != "failed" {
		t.Fatalf("expected failed check-in log persisted with detached context, got logs=%+v err=%v", logs, err)
	}
	if alertSeen.Load() != 1 {
		t.Fatalf("expected OnAlert called with non-expired context, got count=%d", alertSeen.Load())
	}
}

func TestRunnerRecoversStaleRunningAccountsOnStartup(t *testing.T) {
	store := testEngineStore(t)
	runningID := addTestAccount(t, store)
	succeededID, err := store.CreateAccountWithOptions(context.Background(), storage.AccountInput{
		Name: "healthy-account", SiteType: "newapi", BaseURL: "http://127.0.0.1:8001",
		Enabled: true, AuthMode: "token", CheckInMode: "api", CheckInAt: "09:00", Timezone: "Asia/Shanghai",
	})
	if err != nil {
		t.Fatal(err)
	}
	priorCheckIn := time.Date(2026, 12, 14, 12, 30, 0, 0, time.UTC)
	if err := store.SaveCheckInRecord(context.Background(), runningID, storage.CheckInRecord{
		Status: "succeeded", Outcome: "succeeded", Message: "yesterday", CheckedInAt: priorCheckIn,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.SetAccountStatus(context.Background(), runningID, "running", ""); err != nil {
		t.Fatal(err)
	}
	if err := store.SetAccountStatus(context.Background(), succeededID, "succeeded", ""); err != nil {
		t.Fatal(err)
	}

	r := NewRunner(store, provider.NewRegistry(fakeProvider{}), RunnerOptions{Sleeper: noSleep, Random: noRandom})
	defer r.Close()

	recovered, err := store.GetAccount(context.Background(), runningID)
	if err != nil {
		t.Fatal(err)
	}
	if recovered.Status != "failed" || recovered.LastError != staleRunningRecoveryReason {
		t.Fatalf("stale running account not recovered: %+v", recovered)
	}
	if recovered.LastCheckInAt == nil || !recovered.LastCheckInAt.Equal(priorCheckIn) {
		t.Fatalf("stale running recovery must NOT overwrite last_checkin_at: got %v want %v", recovered.LastCheckInAt, priorCheckIn)
	}
	if recovered.LastAttemptAt == nil || !recovered.LastAttemptAt.After(priorCheckIn) {
		t.Fatalf("stale running recovery must update last_attempt_at: got %v", recovered.LastAttemptAt)
	}
	logs, err := store.RecentCheckInLogs(context.Background(), runningID, time.Now())
	if err != nil || len(logs) == 0 || logs[0].Status != "failed" || logs[0].Outcome != "failed" || logs[0].Message != staleRunningRecoveryReason {
		t.Fatalf("expected failed recovery log recorded, got logs=%+v err=%v", logs, err)
	}

	untouched, err := store.GetAccount(context.Background(), succeededID)
	if err != nil {
		t.Fatal(err)
	}
	if untouched.Status != "succeeded" || untouched.LastError != "" {
		t.Fatalf("non-running account should stay untouched: %+v", untouched)
	}
}

func TestRunnerPersistsFailureLogWhenSetupContextExpires(t *testing.T) {
	store := testEngineStore(t)
	id := addTestAccount(t, store)
	r := NewRunner(store, provider.NewRegistry(fakeProvider{}), RunnerOptions{
		Sleeper:    noSleep,
		Random:     noRandom,
		JobTimeout: time.Nanosecond,
	})
	defer r.Close()

	job, err := r.Enqueue(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	finished := awaitJob(t, r, job.ID)
	if finished.Status != JobFailed {
		t.Fatalf("expected setup timeout to fail job, got %+v", finished)
	}
	logs, err := store.RecentCheckInLogs(context.Background(), id, time.Now())
	if err != nil || len(logs) != 1 || logs[0].Status != "failed" {
		t.Fatalf("expected setup failure to persist a failed check-in log, got logs=%+v err=%v", logs, err)
	}
}

func TestRunnerCapsRetriesOnSolverTimeout(t *testing.T) {
	store := testEngineStore(t)
	id := addTestAccount(t, store)

	var providerCalls atomic.Int32
	var solverCalls atomic.Int32
	p := fakeProvider{run: func(context.Context, provider.Session) (provider.CheckInResult, error) {
		providerCalls.Add(1)
		return provider.CheckInResult{}, typedTestChallenge{typeOf: provider.ChallengeOAuth}
	}}
	timeoutSolver := failingClassifiedSolver{err: context.DeadlineExceeded}
	countingSolver := solverFunc(func(ctx context.Context, req provider.ChallengeRequest) (provider.ChallengeSolution, error) {
		solverCalls.Add(1)
		return timeoutSolver.Solve(ctx, req)
	})
	r := NewRunner(store, provider.NewRegistry(p), RunnerOptions{
		ChallengeSolver: countingSolver,
		Sleeper:         noSleep,
		Random:          noRandom,
	})
	defer r.Close()

	job, err := r.Enqueue(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	finished := awaitJob(t, r, job.ID)
	if finished.Status != JobFailed {
		t.Fatalf("expected JobFailed, got %+v", finished)
	}
	// Browser solver timeout must NOT relaunch Chromium for attempt=2 inside the same job.
	if finished.Attempts != 1 || solverCalls.Load() != 1 || providerCalls.Load() != 1 {
		t.Fatalf("expected solver timeout to abort browser retries after 1 attempt, got attempts=%d solverCalls=%d providerCalls=%d",
			finished.Attempts, solverCalls.Load(), providerCalls.Load())
	}
	if !strings.Contains(finished.Error, "solver_timeout") {
		t.Fatalf("expected solver_timeout in error summary, got %q", finished.Error)
	}
	acc, err := store.GetAccount(context.Background(), id)
	if err != nil || acc.Status != "failed" {
		t.Fatalf("expected failed account status in DB, got acc=%+v err=%v", acc, err)
	}
}

func TestRunnerAbortsBrowserRetryOnTimeoutAndCrashInBrowserActionMode(t *testing.T) {
	cases := []struct {
		name        string
		solveErr    error
		wantContain string
	}{
		{
			name:        "context_deadline_exceeded",
			solveErr:    context.DeadlineExceeded,
			wantContain: "solver_timeout",
		},
		{
			name:        "classified_vlm_timeout",
			solveErr:    classifiedTestErr{category: "vlm_timeout", msg: "vision request timed out"},
			wantContain: "vlm_timeout",
		},
		{
			name:        "browser_open_failed",
			solveErr:    classifiedTestErr{category: "browser_open_failed", msg: "启动浏览器超时"},
			wantContain: "browser_open_failed",
		},
		{
			name:        "browser_unavailable",
			solveErr:    fmt.Errorf("open failed: %w", browser.ErrUnavailable),
			wantContain: "未找到",
		},
		{
			name:        "oom_killed",
			solveErr:    errors.New("chromium exited with signal: killed (exit status 137)"),
			wantContain: "signal: killed",
		},
		{
			name:        "syscall_enomem",
			solveErr:    fmt.Errorf("fork/exec chromium: %w", syscall.ENOMEM),
			wantContain: "memory",
		},
		{
			name:        "cdp_target_crashed",
			solveErr:    errors.New("page observe failed: target crashed"),
			wantContain: "target crashed",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := testEngineStore(t)
			ctx := context.Background()
			id, err := store.CreateAccountWithOptions(ctx, storage.AccountInput{
				Name: "browser-action-" + tc.name, SiteType: "sub2api", BaseURL: "https://site.test", Enabled: true,
				AuthMode: "password", CheckInMode: "browser_action", CheckInAt: "09:00", Timezone: "UTC",
			})
			if err != nil {
				t.Fatal(err)
			}
			var solverCalls atomic.Int32
			p := fakeBrowserCheckInProvider{
				fakeProvider: fakeProvider{siteType: provider.SiteSub2API},
				prepare: func(context.Context, provider.Session) (provider.ChallengeRequest, error) {
					return provider.ChallengeRequest{
						Site: provider.SiteSub2API, Type: provider.ChallengeUnknown,
						URL: "https://site.test/dashboard", Metadata: map[string]string{"action": "browser_action"},
					}, nil
				},
			}
			solver := solverFunc(func(context.Context, provider.ChallengeRequest) (provider.ChallengeSolution, error) {
				solverCalls.Add(1)
				return provider.ChallengeSolution{}, tc.solveErr
			})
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
			finished := awaitJob(t, r, job.ID)
			if finished.Status != JobFailed {
				t.Fatalf("expected JobFailed, got %+v", finished)
			}
			// Attempt 1 is CaptureBrowserBaseline; attempt 2 is the single browser solve (no relaunch).
			if finished.Attempts != 2 || solverCalls.Load() != 1 {
				t.Fatalf("expected no browser relaunch on %s: attempts=%d solverCalls=%d", tc.name, finished.Attempts, solverCalls.Load())
			}
			if !strings.Contains(strings.ToLower(finished.Error), strings.ToLower(tc.wantContain)) {
				t.Fatalf("expected error to contain %q, got %q", tc.wantContain, finished.Error)
			}
		})
	}
}

func TestRunnerStillRetriesNormalTransientSolverErrors(t *testing.T) {
	t.Run("browser_action transient error retries and succeeds", func(t *testing.T) {
		store := testEngineStore(t)
		ctx := context.Background()
		id, err := store.CreateAccountWithOptions(ctx, storage.AccountInput{
			Name: "browser-action-transient", SiteType: "sub2api", BaseURL: "https://site.test", Enabled: true,
			AuthMode: "password", CheckInMode: "browser_action", CheckInAt: "09:00", Timezone: "UTC",
		})
		if err != nil {
			t.Fatal(err)
		}
		var solverCalls atomic.Int32
		p := fakeBrowserCheckInProvider{
			fakeProvider: fakeProvider{siteType: provider.SiteSub2API},
			prepare: func(context.Context, provider.Session) (provider.ChallengeRequest, error) {
				return provider.ChallengeRequest{
					Site: provider.SiteSub2API, Type: provider.ChallengeUnknown,
					URL: "https://site.test/dashboard", Metadata: map[string]string{"action": "browser_action"},
				}, nil
			},
			finalize: func(context.Context, provider.Session, provider.ChallengeSolution) (provider.CheckInResult, error) {
				return provider.CheckInResult{
					Succeeded:     true,
					Outcome:       provider.CheckInOutcomeSucceeded,
					EvidenceLevel: provider.EvidenceNetwork,
					Message:       "checked in on retry",
				}, nil
			},
		}
		solver := solverFunc(func(context.Context, provider.ChallengeRequest) (provider.ChallengeSolution, error) {
			if solverCalls.Add(1) == 1 {
				return provider.ChallengeSolution{}, classifiedTestErr{category: "origin_http_520", msg: "origin returned HTTP 520"}
			}
			return provider.ChallengeSolution{
				ActionCompleted: true,
				ActionExecuted:  true,
				ActionOutcome:   provider.CheckInOutcomeSucceeded,
				EvidenceLevel:   provider.EvidenceNetwork,
			}, nil
		})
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
		finished := awaitJob(t, r, job.ID)
		// Attempt 1 is CaptureBrowserBaseline; attempts 2 and 3 are the initial failed solve and its retry.
		if finished.Status != JobSucceeded || finished.Attempts != 3 || solverCalls.Load() != 2 {
			t.Fatalf("expected transient origin_http_520 to retry and succeed: job=%+v solverCalls=%d", finished, solverCalls.Load())
		}
	})

	t.Run("challenge_recovery browser_open_failed aborts without relaunch", func(t *testing.T) {
		store := testEngineStore(t)
		id := addTestAccount(t, store)
		var providerCalls, solverCalls atomic.Int32
		p := fakeProvider{run: func(context.Context, provider.Session) (provider.CheckInResult, error) {
			providerCalls.Add(1)
			return provider.CheckInResult{}, typedTestChallenge{typeOf: provider.ChallengeOAuth}
		}}
		solver := solverFunc(func(context.Context, provider.ChallengeRequest) (provider.ChallengeSolution, error) {
			solverCalls.Add(1)
			return provider.ChallengeSolution{}, classifiedTestErr{category: "browser_open_failed", msg: "启动浏览器失败"}
		})
		r := NewRunner(store, provider.NewRegistry(p), RunnerOptions{
			ChallengeSolver: solver,
			Sleeper:         noSleep,
			Random:          noRandom,
		})
		defer r.Close()

		job, err := r.Enqueue(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		finished := awaitJob(t, r, job.ID)
		if finished.Status != JobFailed || finished.Attempts != 1 || providerCalls.Load() != 1 || solverCalls.Load() != 1 {
			t.Fatalf("expected browser_open_failed to stop after 1 attempt: job=%+v provider=%d solver=%d", finished, providerCalls.Load(), solverCalls.Load())
		}
		if !strings.Contains(finished.Error, "browser_open_failed") {
			t.Fatalf("expected browser_open_failed in error, got %q", finished.Error)
		}
	})
}

type fakeBrowserCheckInProvider struct {
	fakeProvider
	prepare  func(context.Context, provider.Session) (provider.ChallengeRequest, error)
	finalize func(context.Context, provider.Session, provider.ChallengeSolution) (provider.CheckInResult, error)
}

var _ provider.BrowserCheckInProvider = fakeBrowserCheckInProvider{}

func (p fakeBrowserCheckInProvider) CaptureBrowserBaseline(context.Context, provider.Session) (*provider.BrowserActionBaseline, error) {
	return &provider.BrowserActionBaseline{}, nil
}

func (p fakeBrowserCheckInProvider) BuildBrowserCheckInRequest(ctx context.Context, session provider.Session, _ *provider.BrowserActionBaseline) (provider.ChallengeRequest, error) {
	if p.prepare != nil {
		return p.prepare(ctx, session)
	}
	return provider.ChallengeRequest{}, nil
}

func (p fakeBrowserCheckInProvider) ReconcileBrowserCheckIn(ctx context.Context, session provider.Session, _ *provider.BrowserActionBaseline, solution provider.ChallengeSolution) (provider.CheckInResult, error) {
	if p.finalize != nil {
		return p.finalize(ctx, session, solution)
	}
	return provider.CheckInResult{Succeeded: true}, nil
}

type typedTestChallenge struct {
	typeOf provider.ChallengeType
}

func (typedTestChallenge) Error() string     { return "interactive challenge required" }
func (typedTestChallenge) Is(err error) bool { return err == provider.ErrChallengeRequired }
func (e typedTestChallenge) ChallengeRequest() provider.ChallengeRequest {
	return provider.ChallengeRequest{Site: provider.SiteNewAPI, Type: e.typeOf, URL: "https://site.test/checkin"}
}

func TestRunnerWAFChallengeIsPersistedPendingManual(t *testing.T) {
	store := testEngineStore(t)
	id := addTestAccount(t, store)
	var providerCalls, solverCalls atomic.Int32
	p := fakeProvider{run: func(context.Context, provider.Session) (provider.CheckInResult, error) {
		providerCalls.Add(1)
		return provider.CheckInResult{}, typedTestChallenge{typeOf: provider.ChallengeWAF}
	}}
	solver := solverFunc(func(context.Context, provider.ChallengeRequest) (provider.ChallengeSolution, error) {
		solverCalls.Add(1)
		return provider.ChallengeSolution{}, provider.ErrManualVerificationRequired
	})
	r := NewRunner(store, provider.NewRegistry(p), RunnerOptions{ChallengeSolver: solver, Sleeper: noSleep, Random: noRandom})
	defer r.Close()

	job, err := r.Enqueue(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	finished := awaitJob(t, r, job.ID)
	if finished.Status != JobNeedsChallenge || providerCalls.Load() != 1 || solverCalls.Load() != 1 {
		t.Fatalf("interactive WAF challenge should stop after one manual-verification result, job=%+v provider_calls=%d solver_calls=%d", finished, providerCalls.Load(), solverCalls.Load())
	}
	if !strings.Contains(finished.Error, "人工") || !strings.Contains(finished.Error, "未确认") {
		t.Fatalf("job status must say manual verification is pending and check-in unconfirmed, got %q", finished.Error)
	}
	account, err := store.GetAccount(context.Background(), id)
	if err != nil || account.Status != "challenge_required" || !strings.Contains(account.LastError, "未确认") {
		t.Fatalf("account state must remain pending manual verification, account=%+v err=%v", account, err)
	}
	logs, err := store.ListCheckInLogs(context.Background(), id, time.Time{})
	if err != nil || len(logs) != 1 || logs[0].Status != "challenge_required" || logs[0].Outcome != string(provider.CheckInOutcomeUnknown) || logs[0].EvidenceLevel != "none" || !strings.Contains(logs[0].Message, "未确认") {
		t.Fatalf("expected unconfirmed pending record, logs=%+v err=%v", logs, err)
	}
	traces, err := store.ListChallengeTraces(context.Background(), id, time.Time{}, 100)
	if err != nil || len(traces) != 1 || traces[0].Status != "manual_verification_required" || traces[0].ChallengeType != string(provider.ChallengeWAF) {
		t.Fatalf("expected manual verification audit trace, traces=%+v err=%v", traces, err)
	}
}

type browserActionTestChallenge struct{}

func (browserActionTestChallenge) Error() string     { return "browser action challenge" }
func (browserActionTestChallenge) Is(err error) bool { return err == provider.ErrChallengeRequired }
func (browserActionTestChallenge) ChallengeRequest() provider.ChallengeRequest {
	return provider.ChallengeRequest{Site: provider.SiteSub2API, Type: provider.ChallengeUnknown, URL: "https://site.test/dashboard", Metadata: map[string]string{"action": "browser_action"}}
}

func TestRunnerRefreshesUsageAfterPasswordBrowserAction(t *testing.T) {
	store := testEngineStore(t)
	ctx := context.Background()
	id, err := store.CreateAccountWithOptions(ctx, storage.AccountInput{
		Name: "password-browser-action", SiteType: "sub2api", BaseURL: "https://site.test", Enabled: true,
		AuthMode: "password", CheckInMode: "browser_action", CheckInAt: "09:00", Timezone: "UTC",
	})
	if err != nil {
		t.Fatal(err)
	}
	var profileCalls, usageCalls atomic.Int32
	p := fakeProvider{siteType: provider.SiteSub2API, run: func(ctx context.Context, _ provider.Session) (provider.CheckInResult, error) {
		if _, solved := provider.ChallengeFromContext(ctx); solved {
			return provider.CheckInResult{Succeeded: true, Outcome: provider.CheckInOutcomeSucceeded, EvidenceLevel: provider.EvidenceNetwork, Message: "verified browser action"}, nil
		}
		return provider.CheckInResult{}, browserActionTestChallenge{}
	}, profile: func(context.Context, provider.Session) (provider.AccountProfile, error) {
		profileCalls.Add(1)
		return provider.AccountProfile{UserID: "7", Username: "alice", Balance: "2.00", Quota: 2_000_000, CheckedAt: time.Now().UTC()}, nil
	}, usage: func(context.Context, provider.Session) (provider.UsageSnapshot, error) {
		usageCalls.Add(1)
		return provider.UsageSnapshot{Quota: 2_000_000, UsedQuota: 100_000, FetchedAt: time.Now().UTC()}, nil
	}}
	solver := solverFunc(func(_ context.Context, request provider.ChallengeRequest) (provider.ChallengeSolution, error) {
		if request.Metadata["action"] != "browser_action" {
			t.Fatalf("expected browser_action goal, got metadata=%v", request.Metadata)
		}
		return provider.ChallengeSolution{ActionCompleted: true, ActionExecuted: true, ActionOutcome: provider.CheckInOutcomeSucceeded, EvidenceLevel: provider.EvidenceNetwork}, nil
	})
	runner := NewRunner(store, provider.NewRegistry(p), RunnerOptions{ChallengeSolver: solver, Sleeper: noSleep, Random: noRandom})
	defer runner.Close()
	job, err := runner.Enqueue(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	finished := awaitJobAnyTerminal(t, runner, job.ID)
	if finished.Status != JobSucceeded {
		t.Fatalf("expected password/browser_action task to succeed, got %+v", finished)
	}
	if profileCalls.Load() == 0 || usageCalls.Load() == 0 {
		t.Fatalf("expected post-check-in profile and usage refresh, got profile=%d usage=%d", profileCalls.Load(), usageCalls.Load())
	}
	var cached map[string]any
	if _, ok, err := store.GetUsageCache(ctx, id, &cached); err != nil || !ok {
		t.Fatalf("expected refreshed usage cache, ok=%v err=%v", ok, err)
	}
	if cached["profile"] == nil || cached["usage"] == nil {
		t.Fatalf("expected profile and usage snapshot in cache, got %+v", cached)
	}
}

func TestRunnerDoesNotSolveChallengeWhenNoProviderRetryRemains(t *testing.T) {
	store := testEngineStore(t)
	id := addTestAccount(t, store)
	var providerCalls, solverCalls atomic.Int32
	p := fakeProvider{run: func(context.Context, provider.Session) (provider.CheckInResult, error) {
		call := providerCalls.Add(1)
		if call <= maxRetries {
			return provider.CheckInResult{}, errors.New("temporary upstream failure")
		}
		return provider.CheckInResult{}, typedTestChallenge{typeOf: provider.ChallengeOAuth}
	}}
	solver := solverFunc(func(context.Context, provider.ChallengeRequest) (provider.ChallengeSolution, error) {
		solverCalls.Add(1)
		return provider.ChallengeSolution{Code: "unused"}, nil
	})
	r := NewRunner(store, provider.NewRegistry(p), RunnerOptions{ChallengeSolver: solver, Sleeper: noSleep, Random: noRandom})
	defer r.Close()

	job, err := r.Enqueue(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	finished := awaitJob(t, r, job.ID)
	if finished.Status != JobFailed || providerCalls.Load() != maxRetries+1 || solverCalls.Load() != 0 {
		t.Fatalf("retry exhaustion without an interactive verification must fail without a manual-verification label, job=%+v provider_calls=%d solver_calls=%d", finished, providerCalls.Load(), solverCalls.Load())
	}
}

func TestRunnerDoesNotRepeatSolverAfterProviderRepeatsChallenge(t *testing.T) {
	store := testEngineStore(t)
	id := addTestAccount(t, store)
	var providerCalls, solverCalls atomic.Int32
	p := fakeProvider{run: func(context.Context, provider.Session) (provider.CheckInResult, error) {
		providerCalls.Add(1)
		return provider.CheckInResult{}, typedTestChallenge{typeOf: provider.ChallengeOAuth}
	}}
	solver := solverFunc(func(context.Context, provider.ChallengeRequest) (provider.ChallengeSolution, error) {
		solverCalls.Add(1)
		return provider.ChallengeSolution{Code: "one-use"}, nil
	})
	r := NewRunner(store, provider.NewRegistry(p), RunnerOptions{ChallengeSolver: solver, Sleeper: noSleep, Random: noRandom})
	defer r.Close()

	job, err := r.Enqueue(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	finished := awaitJob(t, r, job.ID)
	if finished.Status != JobNeedsChallenge || providerCalls.Load() != 2 || solverCalls.Load() != 1 {
		t.Fatalf("a repeated challenge after one solution must stop for manual verification, job=%+v provider_calls=%d solver_calls=%d", finished, providerCalls.Load(), solverCalls.Load())
	}
}

type metadataTestChallenge struct{ request provider.ChallengeRequest }

func (metadataTestChallenge) Error() string                                 { return "interactive challenge required" }
func (metadataTestChallenge) Is(err error) bool                             { return err == provider.ErrChallengeRequired }
func (e metadataTestChallenge) ChallengeRequest() provider.ChallengeRequest { return e.request }

func TestRunnerSolvesOAuthThenBrowserActionAsDistinctStages(t *testing.T) {
	store := testEngineStore(t)
	id := addTestAccount(t, store)
	var providerCalls, solverCalls atomic.Int32
	p := fakeProvider{run: func(ctx context.Context, _ provider.Session) (provider.CheckInResult, error) {
		switch providerCalls.Add(1) {
		case 1:
			return provider.CheckInResult{}, metadataTestChallenge{provider.ChallengeRequest{Site: provider.SiteNewAPI, Type: provider.ChallengeOAuth, URL: "https://idp.test/auth", Metadata: map[string]string{"action": "oauth", "provider": "github"}}}
		case 2:
			return provider.CheckInResult{}, metadataTestChallenge{provider.ChallengeRequest{Site: provider.SiteNewAPI, Type: provider.ChallengeUnknown, URL: "https://site.test/checkin", Metadata: map[string]string{"action": "browser_action"}}}
		default:
			return provider.CheckInResult{Succeeded: true, Message: "confirmed"}, nil
		}
	}}
	s := solverFunc(func(_ context.Context, req provider.ChallengeRequest) (provider.ChallengeSolution, error) {
		solverCalls.Add(1)
		switch req.Metadata["action"] {
		case "oauth":
			return provider.ChallengeSolution{Code: "oauth-code"}, nil
		case "browser_action":
			return provider.ChallengeSolution{ActionExecuted: true, ActionOutcome: provider.CheckInOutcomeUnknown, EvidenceLevel: provider.EvidenceNone}, nil
		default:
			t.Fatalf("unexpected challenge stage %+v", req)
			return provider.ChallengeSolution{}, nil
		}
	})
	r := NewRunner(store, provider.NewRegistry(p), RunnerOptions{ChallengeSolver: s, Sleeper: noSleep, Random: noRandom})
	defer r.Close()
	job, err := r.Enqueue(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	finished := awaitJob(t, r, job.ID)
	if finished.Status != JobSucceeded || providerCalls.Load() != 3 || solverCalls.Load() != 2 {
		t.Fatalf("OAuth and browser_action must both be solved before provider completion, job=%+v provider_calls=%d solver_calls=%d", finished, providerCalls.Load(), solverCalls.Load())
	}
}

func TestRunnerAllowsFreshOAuthStateAfterPreviousCodeWasConsumed(t *testing.T) {
	store := testEngineStore(t)
	id := addTestAccount(t, store)
	var providerCalls, solverCalls atomic.Int32
	p := fakeProvider{run: func(context.Context, provider.Session) (provider.CheckInResult, error) {
		switch providerCalls.Add(1) {
		case 1:
			return provider.CheckInResult{}, metadataTestChallenge{provider.ChallengeRequest{Site: provider.SiteNewAPI, Type: provider.ChallengeOAuth, URL: "https://idp.test/auth", Metadata: map[string]string{"action": "oauth", "provider": "github", "state": "state-one"}}}
		case 2:
			return provider.CheckInResult{}, metadataTestChallenge{provider.ChallengeRequest{Site: provider.SiteNewAPI, Type: provider.ChallengeOAuth, URL: "https://idp.test/auth", Metadata: map[string]string{"action": "oauth", "provider": "github", "state": "state-two"}}}
		default:
			return provider.CheckInResult{Succeeded: true}, nil
		}
	}}
	s := solverFunc(func(context.Context, provider.ChallengeRequest) (provider.ChallengeSolution, error) {
		solverCalls.Add(1)
		return provider.ChallengeSolution{Code: "one-time-code"}, nil
	})
	r := NewRunner(store, provider.NewRegistry(p), RunnerOptions{ChallengeSolver: s, Sleeper: noSleep, Random: noRandom})
	defer r.Close()
	job, err := r.Enqueue(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	finished := awaitJob(t, r, job.ID)
	if finished.Status != JobSucceeded || providerCalls.Load() != 3 || solverCalls.Load() != 2 {
		t.Fatalf("fresh state is a new OAuth stage, job=%+v provider=%d solver=%d", finished, providerCalls.Load(), solverCalls.Load())
	}
}

type solverFunc func(context.Context, provider.ChallengeRequest) (provider.ChallengeSolution, error)

func (f solverFunc) Solve(ctx context.Context, req provider.ChallengeRequest) (provider.ChallengeSolution, error) {
	return f(ctx, req)
}

func TestRunnerPersistsSucceededResultNearContextExpiry(t *testing.T) {
	store := testEngineStore(t)
	id := addTestAccount(t, store)

	p := fakeProvider{run: func(ctx context.Context, _ provider.Session) (provider.CheckInResult, error) {
		// Simulate provider returning success right as the outer job context expires.
		<-ctx.Done()
		return provider.CheckInResult{
			Succeeded: true,
			Outcome:   provider.CheckInOutcomeSucceeded,
			Message:   "completed at deadline",
		}, nil
	}}
	r := NewRunner(store, provider.NewRegistry(p), RunnerOptions{
		Sleeper:    noSleep,
		Random:     noRandom,
		JobTimeout: 250 * time.Millisecond,
	})
	defer r.Close()

	job, err := r.Enqueue(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	finished := awaitJob(t, r, job.ID)
	if finished.Status != JobSucceeded {
		t.Fatalf("expected JobSucceeded even when ctx expired right before persist, got %+v", finished)
	}
	acc, err := store.GetAccount(context.Background(), id)
	if err != nil || acc.Status != "succeeded" {
		t.Fatalf("expected succeeded account in DB, got acc=%+v err=%v", acc, err)
	}
	if errors.Is(context.Background().Err(), context.DeadlineExceeded) {
		t.Fatal("impossible")
	}
}

func TestRunnerKeepsOAuthSolver520WhenFreshStateExhaustsRetries(t *testing.T) {
	store := testEngineStore(t)
	id := addTestAccount(t, store)
	var calls atomic.Int32
	p := fakeProvider{run: func(context.Context, provider.Session) (provider.CheckInResult, error) {
		n := calls.Add(1)
		return provider.CheckInResult{}, metadataTestChallenge{provider.ChallengeRequest{Site: provider.SiteNewAPI, Type: provider.ChallengeOAuth, Metadata: map[string]string{"action": "oauth", "provider": "github", "state": fmt.Sprintf("state-%d", n)}}}
	}}
	solver := solverFunc(func(context.Context, provider.ChallengeRequest) (provider.ChallengeSolution, error) {
		return provider.ChallengeSolution{}, classifiedTestErr{category: "origin_http_520", msg: "provider returned HTTP 520"}
	})
	r := NewRunner(store, provider.NewRegistry(p), RunnerOptions{ChallengeSolver: solver, Sleeper: noSleep, Random: noRandom})
	defer r.Close()
	job, err := r.Enqueue(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	result := awaitJob(t, r, job.ID)
	if result.Status != JobFailed || !strings.Contains(result.Error, "origin_http_520") || strings.Contains(result.Error, "manual_verification_required") || calls.Load() != maxRetries+1 {
		t.Fatalf("lost OAuth solver error: %+v provider_calls=%d", result, calls.Load())
	}
	logs, err := store.ListCheckInLogs(context.Background(), id, time.Time{})
	if err != nil || len(logs) != 1 || !strings.Contains(logs[0].Message, "origin_http_520") || strings.Contains(logs[0].Message, "manual_verification_required") {
		t.Fatalf("stored result lost solver cause: %+v err=%v", logs, err)
	}
}

func TestRunnerDoesNotReuseSolverFailureAfterLaterSuccessfulSolve(t *testing.T) {
	store := testEngineStore(t)
	id := addTestAccount(t, store)
	var providerCalls, solverCalls atomic.Int32
	p := fakeProvider{run: func(context.Context, provider.Session) (provider.CheckInResult, error) {
		switch providerCalls.Add(1) {
		case 1:
			return provider.CheckInResult{}, typedTestChallenge{typeOf: provider.ChallengeWAF}
		case 2:
			return provider.CheckInResult{}, typedTestChallenge{typeOf: provider.ChallengeOAuth}
		case 3:
			return provider.CheckInResult{}, errors.New("temporary upstream failure")
		default:
			return provider.CheckInResult{}, typedTestChallenge{typeOf: provider.ChallengeTurnstile}
		}
	}}
	solver := solverFunc(func(context.Context, provider.ChallengeRequest) (provider.ChallengeSolution, error) {
		if solverCalls.Add(1) == 1 {
			return provider.ChallengeSolution{}, errors.New("stale solver diagnostic")
		}
		return provider.ChallengeSolution{Code: "solved"}, nil
	})
	r := NewRunner(store, provider.NewRegistry(p), RunnerOptions{ChallengeSolver: solver, Sleeper: noSleep, Random: noRandom})
	defer r.Close()
	job, err := r.Enqueue(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	finished := awaitJob(t, r, job.ID)
	if finished.Status != JobNeedsChallenge || finished.Error != manualVerificationMessage {
		t.Fatalf("terminal Turnstile challenge must remain pending manual verification, got %+v", finished)
	}
	if providerCalls.Load() != maxRetries+1 || solverCalls.Load() != 2 {
		t.Fatalf("unexpected challenge sequence calls provider=%d solver=%d", providerCalls.Load(), solverCalls.Load())
	}
	if strings.Contains(finished.Error, "stale solver diagnostic") {
		t.Fatalf("prior solver failure leaked into terminal challenge diagnostic: %q", finished.Error)
	}
	logs, err := store.ListCheckInLogs(context.Background(), id, time.Time{})
	if err != nil || len(logs) != 1 || logs[0].Status != string(JobNeedsChallenge) || logs[0].Outcome != string(provider.CheckInOutcomeUnknown) || logs[0].Message != manualVerificationMessage || strings.Contains(logs[0].Message, "stale solver diagnostic") {
		t.Fatalf("expected current challenge diagnostic without stale solver error, logs=%+v err=%v", logs, err)
	}
	traces, err := store.ListChallengeTraces(context.Background(), id, time.Time{}, 100)
	if err != nil || len(traces) != 1 || traces[0].ChallengeType != string(provider.ChallengeTurnstile) || traces[0].Metadata["error_category"] != "challenge_required" {
		t.Fatalf("expected terminal Turnstile trace to describe current challenge, traces=%+v err=%v", traces, err)
	}
}

func TestRunnerScopesSolverFailureAcrossNonChallengeAndChallengeTransitions(t *testing.T) {
	store := testEngineStore(t)
	id := addTestAccount(t, store)
	var calls atomic.Int32
	p := fakeProvider{run: func(context.Context, provider.Session) (provider.CheckInResult, error) {
		switch calls.Add(1) {
		case 1:
			return provider.CheckInResult{}, typedTestChallenge{typeOf: provider.ChallengeWAF}
		case 2, 3:
			return provider.CheckInResult{}, errors.New("temporary upstream error")
		default:
			return provider.CheckInResult{}, typedTestChallenge{typeOf: provider.ChallengeTurnstile}
		}
	}}
	solver := solverFunc(func(context.Context, provider.ChallengeRequest) (provider.ChallengeSolution, error) {
		return provider.ChallengeSolution{}, errors.New("stale WAF solver failure")
	})
	r := NewRunner(store, provider.NewRegistry(p), RunnerOptions{ChallengeSolver: solver, Sleeper: noSleep, Random: noRandom})
	defer r.Close()
	job, err := r.Enqueue(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	finished := awaitJob(t, r, job.ID)
	if finished.Status != JobNeedsChallenge || finished.Error != manualVerificationMessage || calls.Load() != maxRetries+1 {
		t.Fatalf("stale solver error crossed attempts/challenge types: %+v calls=%d", finished, calls.Load())
	}
}

func TestRunnerNeverPairsConsumedOAuthCodeWithFreshState(t *testing.T) {
	store := testEngineStore(t)
	id := addTestAccount(t, store)
	var providerCalls, solverCalls atomic.Int32
	p := fakeProvider{run: func(ctx context.Context, session provider.Session) (provider.CheckInResult, error) {
		switch providerCalls.Add(1) {
		case 1:
			return provider.CheckInResult{}, metadataTestChallenge{provider.ChallengeRequest{Site: provider.SiteNewAPI, Type: provider.ChallengeOAuth, Metadata: map[string]string{"action": "oauth", "provider": "github", "state": "state-one"}}}
		case 2:
			solution, _ := provider.ChallengeFromContext(ctx)
			if solution.Code != "code-one" || session.Runtime == nil || session.Runtime.OAuthState != "state-one" {
				return provider.CheckInResult{}, errors.New("initial code/state pair missing")
			}
			session.Runtime.OAuthState = "state-two"
			return provider.CheckInResult{}, metadataTestChallenge{provider.ChallengeRequest{Site: provider.SiteNewAPI, Type: provider.ChallengeOAuth, Metadata: map[string]string{"action": "oauth", "provider": "github", "state": "state-two"}}}
		default:
			solution, _ := provider.ChallengeFromContext(ctx)
			if solution.Code != "code-two" || session.Runtime == nil || session.Runtime.OAuthState != "state-two" {
				return provider.CheckInResult{}, errors.New("fresh code/state pair missing")
			}
			return provider.CheckInResult{Succeeded: true}, nil
		}
	}}
	s := solverFunc(func(_ context.Context, req provider.ChallengeRequest) (provider.ChallengeSolution, error) {
		n := solverCalls.Add(1)
		states := []string{"one", "two"}
		if int(n) > len(states) || req.Metadata["state"] != "state-"+states[n-1] {
			return provider.ChallengeSolution{}, fmt.Errorf("wrong requested state %q", req.Metadata["state"])
		}
		return provider.ChallengeSolution{Code: "code-" + states[n-1]}, nil
	})
	r := NewRunner(store, provider.NewRegistry(p), RunnerOptions{ChallengeSolver: s, Sleeper: noSleep, Random: noRandom})
	defer r.Close()
	job, err := r.Enqueue(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	finished := awaitJob(t, r, job.ID)
	if finished.Status != JobSucceeded || providerCalls.Load() != 3 || solverCalls.Load() != 2 {
		t.Fatalf("fresh OAuth pair failed: %+v providers=%d solvers=%d", finished, providerCalls.Load(), solverCalls.Load())
	}
}

func TestRunnerClearsConsumedOAuthCodeWhenNextStageFailsWithoutChallengeState(t *testing.T) {
	store := testEngineStore(t)
	id := addTestAccount(t, store)
	var calls, solves atomic.Int32
	p := fakeProvider{run: func(ctx context.Context, session provider.Session) (provider.CheckInResult, error) {
		switch calls.Add(1) {
		case 1:
			return provider.CheckInResult{}, metadataTestChallenge{provider.ChallengeRequest{Site: provider.SiteNewAPI, Type: provider.ChallengeOAuth, Metadata: map[string]string{"action": "oauth", "state": "first"}}}
		case 2:
			solution, _ := provider.ChallengeFromContext(ctx)
			if solution.Code != "one-use-code" {
				return provider.CheckInResult{}, errors.New("first OAuth code missing")
			}
			session.Runtime.OAuthState = "rotated-state"
			return provider.CheckInResult{}, errors.New("second OAuth stage failed before challenge metadata")
		default:
			if _, ok := provider.ChallengeFromContext(ctx); ok {
				return provider.CheckInResult{}, errors.New("consumed OAuth code replayed")
			}
			if session.Runtime == nil || session.Runtime.OAuthState != "rotated-state" {
				return provider.CheckInResult{}, errors.New("rotated OAuth state lost")
			}
			return provider.CheckInResult{Succeeded: true}, nil
		}
	}}
	solver := solverFunc(func(context.Context, provider.ChallengeRequest) (provider.ChallengeSolution, error) {
		solves.Add(1)
		return provider.ChallengeSolution{Code: "one-use-code"}, nil
	})
	r := NewRunner(store, provider.NewRegistry(p), RunnerOptions{ChallengeSolver: solver, Sleeper: noSleep, Random: noRandom})
	defer r.Close()
	job, err := r.Enqueue(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	finished := awaitJob(t, r, job.ID)
	if finished.Status != JobSucceeded || calls.Load() != 3 || solves.Load() != 1 {
		t.Fatalf("consumed code/state pairing was not cleared: %+v calls=%d solves=%d", finished, calls.Load(), solves.Load())
	}
}

type permanentTestError struct{ error }

func (permanentTestError) NonRetryable() bool { return true }

func TestRunnerDoesNotRetryJobAfterJoinedAuditFailure(t *testing.T) {
	store := testEngineStore(t)
	id := addTestAccount(t, store)
	var providerCalls, solverCalls atomic.Int32
	p := fakeProvider{run: func(context.Context, provider.Session) (provider.CheckInResult, error) {
		providerCalls.Add(1)
		return provider.CheckInResult{}, typedTestChallenge{typeOf: provider.ChallengeWAF}
	}}
	auditFailure := errors.New("audit write failed")
	solver := solverFunc(func(context.Context, provider.ChallengeRequest) (provider.ChallengeSolution, error) {
		solverCalls.Add(1)
		return provider.ChallengeSolution{}, errors.Join(classifiedTestErr{category: "origin_http_520", msg: "origin failed"}, permanentTestError{auditFailure})
	})
	r := NewRunner(store, provider.NewRegistry(p), RunnerOptions{ChallengeSolver: solver, Sleeper: noSleep, Random: noRandom})
	defer r.Close()
	job, err := r.Enqueue(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	finished := awaitJob(t, r, job.ID)
	if finished.Status != JobFailed || providerCalls.Load() != 1 || solverCalls.Load() != 1 || !strings.Contains(finished.Error, "origin_http_520") {
		t.Fatalf("joined audit error should fail closed without retry: %+v provider=%d solver=%d", finished, providerCalls.Load(), solverCalls.Load())
	}
}

func TestRunnerUsesInjectedClockForFailureAndChallengeCheckedInAt(t *testing.T) {
	fixedNow := time.Date(2026, 12, 16, 4, 5, 6, 0, time.UTC)
	clock := func() time.Time { return fixedNow }

	t.Run("challenge_required uses r.now().UTC()", func(t *testing.T) {
		store := testEngineStore(t)
		id := addTestAccount(t, store)
		p := fakeProvider{run: func(context.Context, provider.Session) (provider.CheckInResult, error) {
			return provider.CheckInResult{}, testChallenge{}
		}}
		r := NewRunner(store, provider.NewRegistry(p), RunnerOptions{Sleeper: noSleep, Random: noRandom, Now: clock})
		defer r.Close()
		job, err := r.Enqueue(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		if fin := awaitJob(t, r, job.ID); fin.Status != JobNeedsChallenge {
			t.Fatalf("expected JobNeedsChallenge, got %+v", fin)
		}
		logs, err := store.ListCheckInLogs(context.Background(), id, time.Time{})
		if err != nil || len(logs) != 1 || !logs[0].CheckedInAt.Equal(fixedNow) {
			t.Fatalf("expected challenge_required CheckedInAt=%v, got logs=%+v err=%v", fixedNow, logs, err)
		}
	})

	t.Run("failed after retries uses r.now().UTC()", func(t *testing.T) {
		store := testEngineStore(t)
		id := addTestAccount(t, store)
		p := fakeProvider{run: func(context.Context, provider.Session) (provider.CheckInResult, error) {
			return provider.CheckInResult{}, errors.New("upstream error")
		}}
		r := NewRunner(store, provider.NewRegistry(p), RunnerOptions{Sleeper: noSleep, Random: noRandom, Now: clock})
		defer r.Close()
		job, err := r.Enqueue(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		if fin := awaitJob(t, r, job.ID); fin.Status != JobFailed {
			t.Fatalf("expected JobFailed, got %+v", fin)
		}
		logs, err := store.ListCheckInLogs(context.Background(), id, time.Time{})
		if err != nil || len(logs) != 1 || !logs[0].CheckedInAt.Equal(fixedNow) {
			t.Fatalf("expected failed CheckedInAt=%v, got logs=%+v err=%v", fixedNow, logs, err)
		}
	})

	t.Run("preflight fail() uses r.now().UTC()", func(t *testing.T) {
		store := testEngineStore(t)
		id := addTestAccount(t, store)
		// Empty registry causes preflight r.fail() with "provider unavailable".
		r := NewRunner(store, provider.NewRegistry(), RunnerOptions{Sleeper: noSleep, Random: noRandom, Now: clock})
		defer r.Close()
		job, err := r.Enqueue(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		if fin := awaitJob(t, r, job.ID); fin.Status != JobFailed {
			t.Fatalf("expected JobFailed, got %+v", fin)
		}
		logs, err := store.ListCheckInLogs(context.Background(), id, time.Time{})
		if err != nil || len(logs) != 1 || !logs[0].CheckedInAt.Equal(fixedNow) {
			t.Fatalf("expected preflight fail CheckedInAt=%v, got logs=%+v err=%v", fixedNow, logs, err)
		}
	})
}

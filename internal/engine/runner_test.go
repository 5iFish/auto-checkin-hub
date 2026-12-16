package engine

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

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
		return provider.CheckInResult{}, testChallenge{}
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
	// Initial attempt + at most maxTimeoutRetries (1) retry = 2 total attempts instead of 4.
	if finished.Attempts != maxTimeoutRetries+1 || solverCalls.Load() != maxTimeoutRetries+1 {
		t.Fatalf("expected timeout retries capped at %d total attempts, got attempts=%d solverCalls=%d providerCalls=%d",
			maxTimeoutRetries+1, finished.Attempts, solverCalls.Load(), providerCalls.Load())
	}
	if !strings.Contains(finished.Error, "solver_timeout") {
		t.Fatalf("expected solver_timeout in error summary, got %q", finished.Error)
	}
	acc, err := store.GetAccount(context.Background(), id)
	if err != nil || acc.Status != "failed" {
		t.Fatalf("expected failed account status in DB, got acc=%+v err=%v", acc, err)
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

package engine

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/config"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

type fakeProvider struct {
	run      func(context.Context, provider.Session) (provider.CheckInResult, error)
	siteType provider.SiteType
	profile  func(context.Context, provider.Session) (provider.AccountProfile, error)
	usage    func(context.Context, provider.Session) (provider.UsageSnapshot, error)
}

func (p fakeProvider) Type() provider.SiteType {
	if p.siteType != "" {
		return p.siteType
	}
	return provider.SiteNewAPI
}
func (fakeProvider) Capabilities() provider.SiteCapabilities {
	return provider.SiteCapabilities{CheckIn: true}
}
func (fakeProvider) Validate(context.Context, provider.SiteAccount) error { return nil }
func (fakeProvider) TestConnection(context.Context, provider.Session) (provider.ConnectionInfo, error) {
	return provider.ConnectionInfo{}, nil
}
func (p fakeProvider) GetProfile(ctx context.Context, session provider.Session) (provider.AccountProfile, error) {
	if p.profile != nil {
		return p.profile(ctx, session)
	}
	return provider.AccountProfile{}, nil
}
func (p fakeProvider) CheckIn(ctx context.Context, session provider.Session) (provider.CheckInResult, error) {
	return p.run(ctx, session)
}
func (p fakeProvider) GetUsage(ctx context.Context, session provider.Session) (provider.UsageSnapshot, error) {
	if p.usage != nil {
		return p.usage(ctx, session)
	}
	return provider.UsageSnapshot{}, nil
}

type fakeSolver struct{}

func (fakeSolver) Solve(context.Context, provider.ChallengeRequest) (provider.ChallengeSolution, error) {
	return provider.ChallengeSolution{Token: "solved-token"}, nil
}

type testChallenge struct{}

func (testChallenge) Error() string     { return "interactive challenge" }
func (testChallenge) Is(err error) bool { return err == provider.ErrChallengeRequired }
func (testChallenge) ChallengeRequest() provider.ChallengeRequest {
	return provider.ChallengeRequest{Site: provider.SiteNewAPI, Type: provider.ChallengeTurnstile}
}

func testEngineStore(t *testing.T) *storage.Store {
	t.Helper()
	vault, err := storage.NewVault(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	store, err := storage.Open(t.TempDir(), vault)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}
func addTestAccount(t *testing.T, store *storage.Store) int64 {
	t.Helper()
	id, err := store.CreateAccountWithOptions(context.Background(), storage.AccountInput{Name: "sample", SiteType: "newapi", BaseURL: "http://127.0.0.1:8000", Enabled: true, AuthMode: "token", CheckInMode: "api", CheckInAt: "09:15", JitterMinutes: 3, Timezone: "Asia/Shanghai"})
	if err != nil {
		t.Fatal(err)
	}
	return id
}
func noSleep(context.Context, time.Duration) error  { return nil }
func noRandom(min, max time.Duration) time.Duration { return min }
func awaitJob(t *testing.T, r *Runner, id string) Job {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if job, ok := r.GetJob(id); ok && (job.Status == JobSucceeded || job.Status == JobFailed || job.Status == JobNeedsChallenge) {
			return job
		}
		time.Sleep(5 * time.Millisecond)
	}
	job, _ := r.GetJob(id)
	t.Fatalf("job did not finish: %+v", job)
	return Job{}
}
func newTestRunner(store *storage.Store, p provider.SiteProvider, solver provider.ChallengeSolver) *Runner {
	return NewRunner(store, provider.NewRegistry(p), RunnerOptions{ChallengeSolver: solver, Sleeper: noSleep, Random: noRandom})
}

func TestRunnerMergesConcurrentAccountCheckins(t *testing.T) {
	store := testEngineStore(t)
	id := addTestAccount(t, store)
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	var calls atomic.Int32
	p := fakeProvider{run: func(context.Context, provider.Session) (provider.CheckInResult, error) {
		calls.Add(1)
		started <- struct{}{}
		<-release
		return provider.CheckInResult{Succeeded: true, Message: "ok", CheckedAt: time.Now()}, nil
	}}
	r := newTestRunner(store, p, nil)
	first, err := r.Enqueue(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	<-started
	second, err := r.Enqueue(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if first.ID != second.ID {
		t.Fatalf("same-account enqueue should share a job: %s != %s", first.ID, second.ID)
	}
	close(release)
	job := awaitJob(t, r, first.ID)
	if job.Status != JobSucceeded || calls.Load() != 1 {
		t.Fatalf("expected one successful execution, job=%+v calls=%d", job, calls.Load())
	}
}

func TestRunnerAppliesBusinessRetryBudgetAndBackoff(t *testing.T) {
	store := testEngineStore(t)
	id := addTestAccount(t, store)
	var calls atomic.Int32
	delays := make(chan time.Duration, 4)
	p := fakeProvider{run: func(context.Context, provider.Session) (provider.CheckInResult, error) {
		if calls.Add(1) < 3 {
			return provider.CheckInResult{}, errors.New("temporary")
		}
		return provider.CheckInResult{Succeeded: true, Message: "ok"}, nil
	}}
	r := NewRunner(store, provider.NewRegistry(p), RunnerOptions{Sleeper: func(_ context.Context, d time.Duration) error { delays <- d; return nil }, Random: noRandom})
	job, err := r.Enqueue(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	finished := awaitJob(t, r, job.ID)
	if finished.Status != JobSucceeded || finished.Attempts != 3 || calls.Load() != 3 {
		t.Fatalf("unexpected retry result %+v calls=%d", finished, calls.Load())
	}
	if first := <-delays; first != 30*time.Second {
		t.Fatalf("first backoff=%s", first)
	}
	if second := <-delays; second != 120*time.Second {
		t.Fatalf("second backoff=%s", second)
	}
}

func TestRunnerHandsChallengeToSolverAndRecordsWithoutSolver(t *testing.T) {
	store := testEngineStore(t)
	id := addTestAccount(t, store)
	p := fakeProvider{run: func(ctx context.Context, _ provider.Session) (provider.CheckInResult, error) {
		solution, ok := provider.ChallengeFromContext(ctx)
		if !ok {
			return provider.CheckInResult{}, typedTestChallenge{typeOf: provider.ChallengeOAuth}
		}
		if solution.Token != "solved-token" {
			t.Errorf("wrong solution: %+v", solution)
		}
		return provider.CheckInResult{Succeeded: true, Message: "solved"}, nil
	}}
	r := newTestRunner(store, p, fakeSolver{})
	job, err := r.Enqueue(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if result := awaitJob(t, r, job.ID); result.Status != JobSucceeded {
		t.Fatalf("solver retry failed: %+v", result)
	}
	store2 := testEngineStore(t)
	id2 := addTestAccount(t, store2)
	r2 := newTestRunner(store2, fakeProvider{run: func(context.Context, provider.Session) (provider.CheckInResult, error) {
		return provider.CheckInResult{}, testChallenge{}
	}}, nil)
	job2, err := r2.Enqueue(context.Background(), id2)
	if err != nil {
		t.Fatal(err)
	}
	if result := awaitJob(t, r2, job2.ID); result.Status != JobNeedsChallenge {
		t.Fatalf("expected challenge status: %+v", result)
	}
	logs, err := store2.RecentCheckInLogs(context.Background(), id2, time.Now())
	if err != nil || len(logs) != 1 || logs[0].Status != "challenge_required" {
		t.Fatalf("challenge status should be in history: %+v err=%v", logs, err)
	}
}

func TestSchedulerPlansWithTimezoneAndCatchupWindow(t *testing.T) {
	store := testEngineStore(t)
	id := addTestAccount(t, store)
	account, err := store.GetAccount(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	fixed := time.Date(2026, 12, 13, 1, 0, 0, 0, time.UTC)
	scheduler := NewScheduler(store, nil, config.ScheduleConfig{CheckInAt: "09:00", Timezone: "Asia/Shanghai"}, SchedulerOptions{Now: func() time.Time { return fixed }, Random: noRandom})
	planned, err := scheduler.Plan(account, fixed)
	if err != nil {
		t.Fatal(err)
	}
	local := planned.In(mustLocation("Asia/Shanghai"))
	if local.Hour() != 9 || local.Minute() < 15 || local.Minute() > 18 {
		t.Fatalf("unexpected planned local time %s", local)
	}
	past := fixed.Add(-time.Hour)
	if err := store.SetAccountPlannedAt(context.Background(), id, past); err != nil {
		t.Fatal(err)
	}
	if err := scheduler.initialize(context.Background()); err != nil {
		t.Fatal(err)
	}
	updated, err := store.GetAccount(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if updated.PlannedAt == nil || updated.PlannedAt.Before(fixed.Add(2*time.Minute)) || updated.PlannedAt.After(fixed.Add(5*time.Minute)) {
		t.Fatalf("catch-up not distributed in 2-5 minute window: %v", updated.PlannedAt)
	}
}
func mustLocation(name string) *time.Location {
	location, err := time.LoadLocation(name)
	if err != nil {
		panic(err)
	}
	return location
}

type failingClassifiedSolver struct{ err error }

func (f failingClassifiedSolver) Solve(context.Context, provider.ChallengeRequest) (provider.ChallengeSolution, error) {
	return provider.ChallengeSolution{}, f.err
}

type classifiedTestErr struct{ category, msg string }

func (e classifiedTestErr) Error() string         { return e.category + ": " + e.msg }
func (e classifiedTestErr) ErrorCategory() string { return e.category }

func TestRunnerPreservesSanitizedSolverErrorSummary(t *testing.T) {
	store := testEngineStore(t)
	id := addTestAccount(t, store)
	if _, err := store.PutCredential(context.Background(), id, "oauth_cookie", []byte("super-secret-cookie"), 0); err != nil {
		t.Fatal(err)
	}
	p := fakeProvider{run: func(context.Context, provider.Session) (provider.CheckInResult, error) {
		return provider.CheckInResult{}, typedTestChallenge{typeOf: provider.ChallengeWAF}
	}}
	s := failingClassifiedSolver{err: classifiedTestErr{category: "vlm_max_tokens_exhausted", msg: "视觉模型输出被 max_tokens 截断"}}
	r := newTestRunner(store, p, s)
	job, err := r.Enqueue(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	finished := awaitJob(t, r, job.ID)
	if finished.Status != JobFailed {
		t.Fatalf("expected JobFailed, got %+v", finished)
	}
	if !strings.Contains(finished.Error, "vlm_max_tokens_exhausted") {
		t.Fatalf("runner swallowed classified solver error: %q", finished.Error)
	}
	// Ensure credentials inside arbitrary errors are still redacted.
	s2 := failingClassifiedSolver{err: errors.New("broken with super-secret-cookie?token=abc")}
	r2 := newTestRunner(store, p, s2)
	job2, err := r2.Enqueue(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	finished2 := awaitJob(t, r2, job2.ID)
	if strings.Contains(finished2.Error, "super-secret-cookie") || strings.Contains(finished2.Error, "token=abc") {
		t.Fatalf("runner leaked secret or query in error summary: %q", finished2.Error)
	}
}

package engine

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

func checkInAccount(t *testing.T, store *storage.Store, name, mode string) storage.Account {
	t.Helper()
	id, err := store.CreateAccountWithOptions(t.Context(), storage.AccountInput{
		Name: name, SiteType: "newapi", BaseURL: "https://example.org", Enabled: true, CheckInMode: mode,
	})
	if err != nil {
		t.Fatal(err)
	}
	account, err := store.GetAccount(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	return account
}

func TestBrowserJobsAcrossBatchesAndManualCheckIns(t *testing.T) {
	store := testEngineStore(t)
	first := checkInAccount(t, store, "first", "browser_action")
	second := checkInAccount(t, store, "second", "browser_action")
	api := checkInAccount(t, store, "api", "api")
	challenged := checkInAccount(t, store, "challenged", "api")
	otherStore := testEngineStore(t)
	manual := checkInAccount(t, otherStore, "manual", "browser_action")
	started := make(chan struct{})
	release := make(chan struct{})
	challengeRequested := make(chan struct{})
	completed := make(chan BatchSummary, 3)
	var busy atomic.Bool
	checkExclusive := func() {
		if busy.Swap(true) {
			t.Error("overlapping browser jobs")
		}
	}
	fake := fakeProvider{run: func(ctx context.Context, session provider.Session) (provider.CheckInResult, error) {
		switch session.Account.Name {
		case "first":
			checkExclusive()
			defer busy.Store(false)
			close(started)
			select {
			case <-release:
			case <-ctx.Done():
				return provider.CheckInResult{}, ctx.Err()
			}
		case "second", "manual":
			checkExclusive()
			defer busy.Store(false)
		case "challenged":
			if _, solved := provider.ChallengeFromContext(ctx); !solved {
				close(challengeRequested)
				return provider.CheckInResult{}, testChallenge{}
			}
		}
		return provider.CheckInResult{Succeeded: true}, nil
	}}
	options := RunnerOptions{
		Sleeper: noSleep, Random: noRandom,
		ChallengeSolver: solverFunc(func(context.Context, provider.ChallengeRequest) (provider.ChallengeSolution, error) {
			checkExclusive()
			defer busy.Store(false)
			return provider.ChallengeSolution{Token: "ok"}, nil
		}),
		OnBatchComplete: func(_ context.Context, summary BatchSummary) { completed <- summary },
	}
	runner := NewRunner(store, provider.NewRegistry(fake), options)
	defer runner.Close()
	other := NewRunner(otherStore, provider.NewRegistry(fake), options)
	defer other.Close()
	runner.EnqueueBatch(t.Context(), []storage.Account{first})
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("first browser job did not start")
	}
	jobs := runner.EnqueueBatch(t.Context(), []storage.Account{second, challenged, api})
	manualJob, err := other.Enqueue(t.Context(), manual.ID)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-challengeRequested:
	case <-time.After(3 * time.Second):
		t.Fatal("HTTP request blocked before the challenge")
	}
	if finished := awaitJob(t, runner, jobs[2].ID); finished.Status != JobSucceeded {
		t.Fatalf("API job failed while browser occupied: %+v", finished)
	}
	for owner, id := range map[*Runner]string{runner: jobs[0].ID, other: manualJob.ID} {
		if job, ok := owner.GetJob(id); !ok || job.Status != JobQueued || job.StartedAt != nil {
			t.Fatalf("browser job started while slot occupied: %+v", job)
		}
	}
	close(release)
	total := 0
	for range 3 {
		select {
		case batch := <-completed:
			if batch.Succeeded != len(batch.Jobs) {
				t.Fatalf("unexpected batch result: %+v", batch)
			}
			total += batch.Succeeded
		case <-time.After(3 * time.Second):
			t.Fatal("batch completion blocked")
		}
	}
	if total != 5 {
		t.Fatalf("completed %d jobs, want 5", total)
	}
}

func TestBrowserSlotReleasedAfterFailure(t *testing.T) {
	for _, failure := range []string{"error", "timeout", "panic"} {
		t.Run(failure, func(t *testing.T) {
			store := testEngineStore(t)
			first := checkInAccount(t, store, "first", "browser_action")
			next := checkInAccount(t, store, "next", "browser_action")
			fake := fakeProvider{run: func(ctx context.Context, session provider.Session) (provider.CheckInResult, error) {
				if session.Account.ID == next.ID {
					return provider.CheckInResult{Succeeded: true}, nil
				}
				switch failure {
				case "timeout":
					<-ctx.Done()
					return provider.CheckInResult{}, ctx.Err()
				case "panic":
					panic("sensitive details")
				default:
					return provider.CheckInResult{}, errors.New("check-in failed")
				}
			}}
			completed := make(chan BatchSummary, 2)
			releaseCallback := make(chan struct{})
			runner := NewRunner(store, provider.NewRegistry(fake), RunnerOptions{
				Sleeper: noSleep, Random: noRandom, JobTimeout: 250 * time.Millisecond,
				OnBatchComplete: func(_ context.Context, summary BatchSummary) {
					completed <- summary
					if summary.Failed > 0 {
						<-releaseCallback
					}
				},
			})
			defer runner.Close()
			defer close(releaseCallback)
			for _, account := range []storage.Account{first, next} {
				runner.EnqueueBatch(t.Context(), []storage.Account{account})
				select {
				case batch := <-completed:
					if account.ID == first.ID && batch.Failed != 1 || account.ID == next.ID && batch.Succeeded != 1 {
						t.Fatalf("unexpected batch after %s: %+v", failure, batch)
					}
					if failure == "panic" && account.ID == first.ID && batch.Jobs[0].Error != "check-in job panicked" {
						t.Fatalf("unexpected panic message: %q", batch.Jobs[0].Error)
					}
				case <-time.After(3 * time.Second):
					t.Fatalf("job blocked after %s", failure)
				}
			}
		})
	}
}

func TestCloseCancelsQueuedBrowserJob(t *testing.T) {
	store := testEngineStore(t)
	account := checkInAccount(t, store, "queued", "browser_action")
	completed := make(chan BatchSummary, 1)
	runner := NewRunner(store, provider.NewRegistry(fakeProvider{}), RunnerOptions{
		OnBatchComplete: func(_ context.Context, summary BatchSummary) { completed <- summary },
	})
	browserJobSlot <- struct{}{}
	defer func() { <-browserJobSlot }()
	runner.EnqueueBatch(t.Context(), []storage.Account{account})
	closed := make(chan struct{})
	go func() {
		runner.Close()
		close(closed)
	}()
	select {
	case <-closed:
		select {
		case batch := <-completed:
			if batch.Failed != 1 || batch.Jobs[0].StartedAt != nil || batch.Jobs[0].Error != context.Canceled.Error() {
				t.Fatalf("unexpected cancelled batch: %+v", batch)
			}
		default:
			t.Fatal("Close returned before batch completion")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Close blocked on a queued browser job")
	}
}

type browserActionPipelineStub struct {
	fakeProvider
	buildReq func(context.Context, provider.Session, *provider.BrowserActionBaseline) (provider.ChallengeRequest, error)
}

func (p browserActionPipelineStub) CaptureBrowserBaseline(context.Context, provider.Session) (*provider.BrowserActionBaseline, error) {
	return &provider.BrowserActionBaseline{}, nil
}

func (p browserActionPipelineStub) BuildBrowserCheckInRequest(ctx context.Context, session provider.Session, baseline *provider.BrowserActionBaseline) (provider.ChallengeRequest, error) {
	if p.buildReq != nil {
		return p.buildReq(ctx, session, baseline)
	}
	return provider.ChallengeRequest{
		Site:      session.Account.SiteType,
		Type:      provider.ChallengeUnknown,
		URL:       session.Account.BaseURL + "/checkin",
		ExpiresAt: time.Now().Add(10 * time.Minute),
		Metadata:  map[string]string{"action": "browser_action"},
	}, nil
}

func (p browserActionPipelineStub) ReconcileBrowserCheckIn(_ context.Context, _ provider.Session, _ *provider.BrowserActionBaseline, sol provider.ChallengeSolution) (provider.CheckInResult, error) {
	return provider.CheckInResult{
		Succeeded:     true,
		Outcome:       provider.CheckInOutcomeSucceeded,
		EvidenceLevel: sol.EvidenceLevel,
		Message:       "ok",
	}, nil
}

func TestBrowserSlotReleasedDuringBackoffAllowsOtherAccount(t *testing.T) {
	store := testEngineStore(t)
	accountA := checkInAccount(t, store, "browser-backoff-a", "browser_action")
	accountB := checkInAccount(t, store, "api-challenged-b", "api")

	var activeSolvers atomic.Int32
	var aAttempts atomic.Int32
	inBackoff := make(chan struct{})
	releaseBackoff := make(chan struct{})
	bSolved := make(chan struct{})

	prov := browserActionPipelineStub{
		fakeProvider: fakeProvider{run: func(ctx context.Context, session provider.Session) (provider.CheckInResult, error) {
			if session.Account.ID == accountB.ID {
				if _, ok := provider.ChallengeFromContext(ctx); !ok {
					return provider.CheckInResult{}, testChallenge{}
				}
				return provider.CheckInResult{Succeeded: true, Outcome: provider.CheckInOutcomeSucceeded}, nil
			}
			return provider.CheckInResult{Succeeded: true}, nil
		}},
	}

	runner := NewRunner(store, provider.NewRegistry(prov), RunnerOptions{
		Random: noRandom,
		Sleeper: func(ctx context.Context, delay time.Duration) error {
			// Global spacing uses short 1-3s sleeps; only block on retry backoff sleeps.
			if delay < 10*time.Second {
				return nil
			}
			select {
			case <-inBackoff:
			default:
				close(inBackoff)
			}
			select {
			case <-releaseBackoff:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		},
		ChallengeSolver: solverFunc(func(_ context.Context, req provider.ChallengeRequest) (provider.ChallengeSolution, error) {
			if activeSolvers.Add(1) > 1 {
				t.Error("concurrent browser solver execution violated single-slot constraint")
			}
			defer activeSolvers.Add(-1)
			if req.AccountID == accountA.ID {
				if aAttempts.Add(1) == 1 {
					return provider.ChallengeSolution{}, errors.New("temporary browser error")
				}
				return provider.ChallengeSolution{
					ActionOutcome: provider.CheckInOutcomeSucceeded,
					EvidenceLevel: provider.EvidenceNetwork,
				}, nil
			}
			close(bSolved)
			return provider.ChallengeSolution{Token: "ok"}, nil
		}),
	})
	defer runner.Close()

	jobA, err := runner.Enqueue(t.Context(), accountA.ID)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-inBackoff:
	case <-time.After(3 * time.Second):
		t.Fatal("account A did not enter retry backoff")
	}

	// While account A is sleeping in retry backoff, account B must be able to
	// acquire the browser slot, solve its challenge, and complete.
	jobB, err := runner.Enqueue(t.Context(), accountB.ID)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-bSolved:
	case <-time.After(3 * time.Second):
		t.Fatal("account B could not acquire browser slot during account A backoff sleep")
	}
	if finishedB := awaitJob(t, runner, jobB.ID); finishedB.Status != JobSucceeded {
		t.Fatalf("expected account B to succeed during A backoff, got %+v", finishedB)
	}

	close(releaseBackoff)
	if finishedA := awaitJob(t, runner, jobA.ID); finishedA.Status != JobSucceeded {
		t.Fatalf("expected account A to succeed after retry, got %+v", finishedA)
	}
	if aAttempts.Load() != 2 {
		t.Fatalf("expected 2 solver attempts for account A, got %d", aAttempts.Load())
	}
}

func TestSlotWaitDoesNotConsumeJobTimeoutAndRespectsClose(t *testing.T) {
	t.Run("queue wait does not exhaust execution budget", func(t *testing.T) {
		store := testEngineStore(t)
		acc := checkInAccount(t, store, "waf-queued", "api")

		challengeHit := make(chan struct{})
		prov := fakeProvider{run: func(ctx context.Context, _ provider.Session) (provider.CheckInResult, error) {
			if _, ok := provider.ChallengeFromContext(ctx); !ok {
				select {
				case <-challengeHit:
				default:
					close(challengeHit)
				}
				return provider.CheckInResult{}, testChallenge{}
			}
			return provider.CheckInResult{Succeeded: true, Outcome: provider.CheckInOutcomeSucceeded}, nil
		}}
		runner := NewRunner(store, provider.NewRegistry(prov), RunnerOptions{
			Sleeper:    noSleep,
			Random:     noRandom,
			JobTimeout: 120 * time.Millisecond,
			ChallengeSolver: solverFunc(func(ctx context.Context, _ provider.ChallengeRequest) (provider.ChallengeSolution, error) {
				if err := ctx.Err(); err != nil {
					return provider.ChallengeSolution{}, err
				}
				return provider.ChallengeSolution{Token: "ok"}, nil
			}),
		})
		defer runner.Close()

		// Hold the single browser slot longer than JobTimeout.
		releaseSlot, err := AcquireBrowserSlot(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		released := false
		defer func() {
			if !released {
				releaseSlot()
			}
		}()

		job, err := runner.Enqueue(t.Context(), acc.ID)
		if err != nil {
			t.Fatal(err)
		}
		select {
		case <-challengeHit:
		case <-time.After(3 * time.Second):
			t.Fatal("account did not hit challenge")
		}
		time.Sleep(220 * time.Millisecond)
		releaseSlot()
		released = true

		finished := awaitJob(t, runner, job.ID)
		if finished.Status != JobSucceeded {
			t.Fatalf("expected job to succeed after long slot queue wait, got %+v", finished)
		}
	})

	t.Run("close cancels api job waiting on browser slot", func(t *testing.T) {
		store := testEngineStore(t)
		acc := checkInAccount(t, store, "waf-close-cancel", "api")
		challengeHit := make(chan struct{})
		prov := fakeProvider{run: func(ctx context.Context, _ provider.Session) (provider.CheckInResult, error) {
			select {
			case <-challengeHit:
			default:
				close(challengeHit)
			}
			return provider.CheckInResult{}, testChallenge{}
		}}
		completed := make(chan BatchSummary, 1)
		runner := NewRunner(store, provider.NewRegistry(prov), RunnerOptions{
			Sleeper: noSleep,
			Random:  noRandom,
			ChallengeSolver: solverFunc(func(_ context.Context, _ provider.ChallengeRequest) (provider.ChallengeSolution, error) {
				t.Error("solver must not run while browser slot is occupied")
				return provider.ChallengeSolution{}, nil
			}),
			OnBatchComplete: func(_ context.Context, s BatchSummary) { completed <- s },
		})

		releaseSlot, err := AcquireBrowserSlot(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer releaseSlot()

		runner.EnqueueBatch(t.Context(), []storage.Account{acc})
		select {
		case <-challengeHit:
		case <-time.After(3 * time.Second):
			t.Fatal("account did not hit challenge")
		}
		// Give execute goroutine a moment to park in AcquireBrowserSlot.
		time.Sleep(30 * time.Millisecond)

		closed := make(chan struct{})
		go func() {
			runner.Close()
			close(closed)
		}()
		select {
		case <-closed:
			select {
			case batch := <-completed:
				if batch.Failed != 1 || batch.Jobs[0].Error != context.Canceled.Error() {
					t.Fatalf("expected canceled failure on Close, got %+v", batch)
				}
			default:
				t.Fatal("Close returned before batch callback")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("Close hung on challenge job waiting for browser slot")
		}
	})
}

func TestBrowserActionRetryRefreshesChallengeRequestTTL(t *testing.T) {
	store := testEngineStore(t)
	acc := checkInAccount(t, store, "retry-ttl", "browser_action")

	var nowNano atomic.Int64
	baseNow := time.Date(2026, 4, 26, 5, 0, 0, 0, time.UTC)
	nowNano.Store(baseNow.UnixNano())
	clock := func() time.Time { return time.Unix(0, nowNano.Load()).UTC() }

	var attempts atomic.Int32
	prov := browserActionPipelineStub{
		buildReq: func(_ context.Context, session provider.Session, _ *provider.BrowserActionBaseline) (provider.ChallengeRequest, error) {
			// Deliberately return a request anchored to the initial timestamp to verify
			// solveBrowserActionStep refreshes ExpiresAt relative to current time.
			return provider.ChallengeRequest{
				Site:      session.Account.SiteType,
				Type:      provider.ChallengeUnknown,
				URL:       session.Account.BaseURL + "/custom/daily-checkin",
				ExpiresAt: baseNow.Add(5 * time.Minute),
				Metadata:  map[string]string{"action": "browser_action"},
			}, nil
		},
	}

	runner := NewRunner(store, provider.NewRegistry(prov), RunnerOptions{
		Now:     clock,
		Sleeper: noSleep,
		Random:  noRandom,
		ChallengeSolver: solverFunc(func(_ context.Context, req provider.ChallengeRequest) (provider.ChallengeSolution, error) {
			cur := clock()
			if !req.ExpiresAt.After(cur) {
				return provider.ChallengeSolution{}, errors.New("交互请求已过期")
			}
			n := attempts.Add(1)
			if n < 3 {
				// Advance virtual clock beyond the original 5m TTL before next retry.
				nowNano.Store(cur.Add(8 * time.Minute).UnixNano())
				return provider.ChallengeSolution{}, errors.New("transient step budget exhausted")
			}
			return provider.ChallengeSolution{
				ActionOutcome: provider.CheckInOutcomeSucceeded,
				EvidenceLevel: provider.EvidenceNetwork,
			}, nil
		}),
	})
	defer runner.Close()

	job, err := runner.Enqueue(t.Context(), acc.ID)
	if err != nil {
		t.Fatal(err)
	}
	finished := awaitJob(t, runner, job.ID)
	if finished.Status != JobSucceeded {
		t.Fatalf("expected retry with refreshed ExpiresAt to succeed, got %+v", finished)
	}
	if attempts.Load() != 3 {
		t.Fatalf("expected 3 solver attempts, got %d", attempts.Load())
	}
}

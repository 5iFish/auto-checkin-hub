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

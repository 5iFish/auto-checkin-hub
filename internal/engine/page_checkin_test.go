package engine

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/config"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

func TestRunnerHandlesStratifiedOutcomesAndEvidenceMetadata(t *testing.T) {
	cases := []struct {
		name         string
		result       provider.CheckInResult
		wantJobStat  JobStatus
		wantAlready  bool
		wantLogStat  string
		wantLogSub   string
		wantBatchUnk int
	}{
		{
			name: "succeeded with network evidence",
			result: provider.CheckInResult{
				Succeeded:       true,
				Outcome:         provider.CheckInOutcomeSucceeded,
				EvidenceLevel:   provider.EvidenceNetwork,
				EvidenceSummary: "network POST /api/user/checkin (200)",
				Message:         "browser action check-in succeeded",
			},
			wantJobStat: JobSucceeded,
			wantLogStat: "succeeded",
			wantLogSub:  "[network]",
		},
		{
			name: "already checked in with dom_state evidence",
			result: provider.CheckInResult{
				Succeeded:       true,
				Outcome:         provider.CheckInOutcomeAlreadyCheckedIn,
				EvidenceLevel:   provider.EvidenceDOMState,
				EvidenceSummary: "initial page shows already checked in",
				Message:         "already checked in today",
			},
			wantJobStat: JobAlreadyCheckedIn,
			wantAlready: true,
			wantLogStat: "already_checked_in",
			wantLogSub:  "[dom_state]",
		},
		{
			name: "unknown outcome recorded cleanly without claiming success",
			result: provider.CheckInResult{
				Succeeded:       false,
				Outcome:         provider.CheckInOutcomeUnknown,
				EvidenceLevel:   provider.EvidenceNone,
				EvidenceSummary: "no verified evidence",
				Message:         "browser action completed without verified evidence",
			},
			wantJobStat:  JobUnknown,
			wantLogStat:  "unknown",
			wantLogSub:   "without verified evidence",
			wantBatchUnk: 1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := testEngineStore(t)
			id := addTestAccount(t, store)
			batchDone := make(chan BatchSummary, 1)
			p := fakeProvider{run: func(context.Context, provider.Session) (provider.CheckInResult, error) {
				return tc.result, nil
			}}
			r := NewRunner(store, provider.NewRegistry(p), RunnerOptions{
				Sleeper: noSleep,
				Random:  noRandom,
				OnBatchComplete: func(_ context.Context, s BatchSummary) {
					batchDone <- s
				},
			})
			defer r.Close()

			job, err := r.Enqueue(context.Background(), id)
			if err != nil {
				t.Fatal(err)
			}
			deadline := time.Now().Add(3 * time.Second)
			var final Job
			for time.Now().Before(deadline) {
				if j, ok := r.GetJob(job.ID); ok && (j.Status == JobSucceeded || j.Status == JobAlreadyCheckedIn || j.Status == JobUnknown || j.Status == JobFailed || j.Status == JobNeedsChallenge) {
					final = j
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
			if final.Status != tc.wantJobStat || final.Already != tc.wantAlready || final.Outcome != tc.result.Outcome || final.EvidenceLevel != tc.result.EvidenceLevel {
				t.Fatalf("unexpected job: %+v", final)
			}
			summary := <-batchDone
			if summary.Unknown != tc.wantBatchUnk {
				t.Fatalf("batch summary unknown=%d want=%d (%+v)", summary.Unknown, tc.wantBatchUnk, summary)
			}
			logs, err := store.RecentCheckInLogs(context.Background(), id, time.Now())
			if err != nil || len(logs) != 1 || logs[0].Status != tc.wantLogStat || !strings.Contains(logs[0].Message, tc.wantLogSub) {
				t.Fatalf("unexpected checkin logs: %+v err=%v", logs, err)
			}
		})
	}
}

func TestSchedulerClearsPendingAndReschedulesAfterJobUnknown(t *testing.T) {
	store := testEngineStore(t)
	id := addTestAccount(t, store)
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	calls := make(chan struct{}, 1)
	fake := fakeProvider{run: func(context.Context, provider.Session) (provider.CheckInResult, error) {
		calls <- struct{}{}
		return provider.CheckInResult{
			Succeeded:       false,
			Outcome:         provider.CheckInOutcomeUnknown,
			EvidenceLevel:   provider.EvidenceNone,
			EvidenceSummary: "no verified evidence",
			Message:         "browser action completed without verified evidence",
		}, nil
	}}
	runner := NewRunner(store, provider.NewRegistry(fake), RunnerOptions{Sleeper: noSleep, Random: noRandom})
	defer runner.Close()
	scheduler := NewScheduler(store, runner, config.ScheduleConfig{
		CheckInAt:     "09:00",
		JitterMinutes: 0,
		Timezone:      "UTC",
	}, SchedulerOptions{Now: func() time.Time { return now }, Random: noRandom})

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
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		jobs := runner.Jobs()
		if len(jobs) > 0 && jobs[0].Status == JobUnknown {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	jobs := runner.Jobs()
	if len(jobs) == 0 || jobs[0].Status != JobUnknown {
		t.Fatalf("expected job status JobUnknown, got %+v", jobs)
	}

	// Next tick must treat JobUnknown as terminal, clear s.pending, and schedule next day.
	if err := scheduler.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	scheduler.mu.Lock()
	_, stillPending := scheduler.pending[id]
	scheduler.mu.Unlock()
	if stillPending {
		t.Fatalf("scheduler kept account %d stuck in pending after JobUnknown", id)
	}
	account, err := store.GetAccount(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if account.PlannedAt == nil || !account.PlannedAt.After(now) {
		t.Fatalf("expected next day planned_at after JobUnknown, got %+v", account.PlannedAt)
	}
}

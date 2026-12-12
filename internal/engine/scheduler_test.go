package engine

import (
	"context"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/config"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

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

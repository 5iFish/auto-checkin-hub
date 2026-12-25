package account

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/config"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

func TestScheduledSyncIntervalReadsSavedPreference(t *testing.T) {
	ctx := context.Background()
	store := testSub2Store(t)
	service := NewService(store, provider.NewRegistry(), nil, nil, config.ScheduleConfig{})
	for _, seconds := range []int{0, 900, 1800, 3600, 7200} {
		if err := store.SetSetting(ctx, dashboardPreferencesSetting, scheduledSyncPreferences{AutoRefreshSeconds: seconds}); err != nil {
			t.Fatal(err)
		}
		interval, err := service.scheduledSyncInterval(ctx)
		if err != nil || interval != time.Duration(seconds)*time.Second {
			t.Fatalf("interval for saved %d seconds = %s, %v", seconds, interval, err)
		}
	}
	for _, seconds := range []int{-1, 2, 15, 30, 60, 300, 3601, 7201} {
		if err := store.SetSetting(ctx, dashboardPreferencesSetting, scheduledSyncPreferences{AutoRefreshSeconds: seconds}); err != nil {
			t.Fatal(err)
		}
		if _, err := service.scheduledSyncInterval(ctx); err == nil {
			t.Fatalf("expected invalid saved interval %d to fail", seconds)
		}
	}
}

func TestScheduledSyncLoopDisabledAndPeriodic(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var calls atomic.Int32
	var readCalls atomic.Int32
	notifyCh := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() {
		runScheduledSyncLoop(ctx, notifyCh, func(context.Context) (time.Duration, error) {
			readCalls.Add(1)
			return 0, nil
		}, func(context.Context, time.Duration) error {
			calls.Add(1)
			return nil
		})
		close(done)
	}()
	time.Sleep(40 * time.Millisecond)
	if calls.Load() != 0 {
		t.Fatalf("disabled scheduler started %d sync cycles", calls.Load())
	}
	if got := readCalls.Load(); got != 1 {
		t.Fatalf("event-driven idle scheduler should read interval once at startup, got %d reads", got)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("disabled scheduler did not stop")
	}

	cycleTimes := make(chan time.Time, 3)
	periodicCtx, stopPeriodic := context.WithCancel(context.Background())
	periodicDone := make(chan struct{})
	go func() {
		runScheduledSyncLoop(periodicCtx, make(chan struct{}, 1), func(context.Context) (time.Duration, error) {
			return 20 * time.Millisecond, nil
		}, func(_ context.Context, interval time.Duration) error {
			if interval != 20*time.Millisecond {
				t.Errorf("cycle received wrong configured interval: %s", interval)
			}
			cycleTimes <- time.Now()
			return nil
		})
		close(periodicDone)
	}()
	first := receiveCycleTime(t, cycleTimes)
	second := receiveCycleTime(t, cycleTimes)
	if second.Sub(first) < 15*time.Millisecond {
		t.Fatalf("cycles ran too close together for configured period: %s", second.Sub(first))
	}
	stopPeriodic()
	select {
	case <-periodicDone:
	case <-time.After(time.Second):
		t.Fatal("periodic scheduler did not stop")
	}
}

func TestScheduledSyncIntervalChangesCancelAndNeverOverlap(t *testing.T) {
	var interval atomic.Int64
	interval.Store(int64(30 * time.Millisecond))
	started := make(chan int, 4)
	notifyCh := make(chan struct{}, 1)
	trigger := func() {
		select {
		case notifyCh <- struct{}{}:
		default:
		}
	}
	var active atomic.Int32
	var maximum atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	var runCount atomic.Int32
	go func() {
		runScheduledSyncLoop(ctx, notifyCh, func(context.Context) (time.Duration, error) {
			return time.Duration(interval.Load()), nil
		}, func(ctx context.Context, _ time.Duration) error {
			current := active.Add(1)
			for previous := maximum.Load(); current > previous && !maximum.CompareAndSwap(previous, current); previous = maximum.Load() {
			}
			index := int(runCount.Add(1))
			started <- index
			<-ctx.Done()
			active.Add(-1)
			return ctx.Err()
		})
		close(done)
	}()
	if first := receiveCycleIndex(t, started); first != 1 {
		t.Fatalf("first cycle index = %d", first)
	}
	interval.Store(int64(10 * time.Millisecond))
	trigger()
	if second := receiveCycleIndex(t, started); second != 2 {
		t.Fatalf("second cycle index = %d", second)
	}
	interval.Store(0)
	trigger()
	deadline := time.After(time.Second)
	for active.Load() != 0 {
		select {
		case <-deadline:
			t.Fatal("disabling scheduler did not cancel active cycle")
		default:
			time.Sleep(time.Millisecond)
		}
	}
	time.Sleep(25 * time.Millisecond)
	if got := runCount.Load(); got != 2 {
		t.Fatalf("disabled scheduler started extra cycles: %d", got)
	}
	if got := maximum.Load(); got > 1 {
		t.Fatalf("sync cycles overlapped; maximum active = %d", got)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("scheduler did not stop after interval changes")
	}
}

func TestScheduledSyncLoopCancelsActiveCycleOnShutdown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan struct{}, 1)
	canceled := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() {
		runScheduledSyncLoop(ctx, make(chan struct{}, 1), func(context.Context) (time.Duration, error) {
			return 5 * time.Millisecond, nil
		}, func(ctx context.Context, _ time.Duration) error {
			started <- struct{}{}
			<-ctx.Done()
			canceled <- struct{}{}
			return ctx.Err()
		})
		close(done)
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("scheduler did not start a cycle")
	}
	cancel()
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("shutdown did not cancel the active cycle")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("scheduler did not finish after shutdown")
	}
}

func TestScheduledSyncDataIsolatesFailuresAndSkipsDisabledAccounts(t *testing.T) {
	ctx := context.Background()
	store := testSub2Store(t)
	testProvider := &scheduledSyncTestProvider{profileCalls: make(map[string]int)}
	service := NewService(store, provider.NewRegistry(testProvider), nil, nil)
	solver := &countingSyncChallengeSolver{}
	service.SetChallengeSolver(solver)

	ids := make(map[string]int64)
	for _, item := range []struct {
		name    string
		baseURL string
		enabled bool
	}{
		{name: "good", baseURL: "good", enabled: true},
		{name: "broken", baseURL: "broken", enabled: true},
		{name: "challenge", baseURL: "challenge", enabled: true},
		{name: "disabled", baseURL: "disabled", enabled: false},
	} {
		id, err := store.CreateAccountWithOptions(ctx, storage.AccountInput{
			Name: item.name, SiteType: string(provider.SiteNewAPI), BaseURL: item.baseURL,
			Enabled: item.enabled, AuthMode: "token", CheckInMode: "api",
		})
		if err != nil {
			t.Fatal(err)
		}
		ids[item.name] = id
	}
	if err := service.SyncScheduledData(ctx, 15*time.Second); err != nil {
		t.Fatalf("scheduled sync should isolate account failures: %v", err)
	}
	var cached Cache
	if _, ok, err := store.GetUsageCache(ctx, ids["good"], &cached); err != nil || !ok || cached.Profile == nil || cached.UsageStats == nil || len(cached.Models) != 1 {
		t.Fatalf("successful account caches were not refreshed: ok=%v cache=%+v err=%v", ok, cached, err)
	}
	for _, name := range []string{"broken", "challenge", "disabled"} {
		var cache Cache
		if _, ok, err := store.GetUsageCache(ctx, ids[name], &cache); err != nil || ok {
			t.Fatalf("account %q unexpectedly received a usage cache: ok=%v err=%v", name, ok, err)
		}
	}
	if testProvider.profileCalls["good"] != 1 || testProvider.profileCalls["broken"] != 1 || testProvider.profileCalls["challenge"] != 1 || testProvider.profileCalls["disabled"] != 0 {
		t.Fatalf("unexpected account refresh calls: %+v", testProvider.profileCalls)
	}
	if solver.calls.Load() != 0 {
		t.Fatalf("scheduled refresh invoked browser challenge solver %d times", solver.calls.Load())
	}
	for _, window := range []string{"24h", "7d", "30d"} {
		if _, ok, err := store.GetUsageSummaryCache(ctx, window, &provider.UsageSummary{}); err != nil || !ok {
			t.Fatalf("scheduled sync did not update %s summary cache: ok=%v err=%v", window, ok, err)
		}
	}
}

func TestScheduledSummaryCadenceBoundsLongWindowScans(t *testing.T) {
	interval := 15 * time.Second
	if got := scheduledSummaryCadence("24h", interval); got != 15*time.Minute {
		t.Fatalf("24h cadence = %s", got)
	}
	if got := scheduledSummaryCadence("7d", interval); got != 6*time.Hour {
		t.Fatalf("7d cadence = %s", got)
	}
	if got := scheduledSummaryCadence("30d", interval); got != 24*time.Hour {
		t.Fatalf("30d cadence = %s", got)
	}
	interval = time.Hour
	if got := scheduledSummaryCadence("24h", interval); got != interval {
		t.Fatalf("24h cadence should follow a longer account interval, got %s", got)
	}
	if got := scheduledSummaryCadence("7d", interval); got != 6*time.Hour {
		t.Fatalf("7d cadence = %s", got)
	}
	if got := scheduledSummaryCadence("30d", interval); got != 24*time.Hour {
		t.Fatalf("30d cadence = %s", got)
	}
}

func receiveCycleTime(t *testing.T, cycles <-chan time.Time) time.Time {
	t.Helper()
	select {
	case value := <-cycles:
		return value
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for scheduled sync")
		return time.Time{}
	}
}

func receiveCycleIndex(t *testing.T, cycles <-chan int) int {
	t.Helper()
	select {
	case value := <-cycles:
		return value
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for scheduled sync")
		return 0
	}
}

type scheduledSyncTestProvider struct {
	profileMu    sync.Mutex
	profileCalls map[string]int
}

func (*scheduledSyncTestProvider) Type() provider.SiteType { return provider.SiteNewAPI }
func (*scheduledSyncTestProvider) Capabilities() provider.SiteCapabilities {
	return provider.SiteCapabilities{}
}
func (*scheduledSyncTestProvider) Validate(context.Context, provider.SiteAccount) error { return nil }
func (*scheduledSyncTestProvider) TestConnection(context.Context, provider.Session) (provider.ConnectionInfo, error) {
	return provider.ConnectionInfo{}, nil
}
func (p *scheduledSyncTestProvider) GetProfile(_ context.Context, session provider.Session) (provider.AccountProfile, error) {
	p.profileMu.Lock()
	p.profileCalls[session.Account.BaseURL]++
	p.profileMu.Unlock()
	switch session.Account.BaseURL {
	case "broken":
		return provider.AccountProfile{}, errors.New("temporary provider error")
	case "challenge":
		return provider.AccountProfile{}, provider.ErrChallengeRequired
	default:
		return provider.AccountProfile{Username: session.Account.BaseURL, Quota: 10}, nil
	}
}
func (*scheduledSyncTestProvider) CheckIn(context.Context, provider.Session) (provider.CheckInResult, error) {
	return provider.CheckInResult{}, fmt.Errorf("check-in must not run during scheduled sync")
}
func (*scheduledSyncTestProvider) GetUsage(context.Context, provider.Session) (provider.UsageSnapshot, error) {
	return provider.UsageSnapshot{Quota: 10}, nil
}
func (*scheduledSyncTestProvider) GetUsageStats(context.Context, provider.Session) (provider.UsageStats, error) {
	return provider.UsageStats{FetchedAt: time.Now()}, nil
}
func (*scheduledSyncTestProvider) GetModels(context.Context, provider.Session) ([]string, error) {
	return []string{"test-model"}, nil
}
func (*scheduledSyncTestProvider) GetUsageSummary(context.Context, provider.Session, provider.UsageWindowQuery) (provider.SiteUsageSummary, error) {
	return provider.SiteUsageSummary{Totals: provider.UsageTotals{}, CostKnown: true}, nil
}

type countingSyncChallengeSolver struct {
	calls atomic.Int32
}

func (s *countingSyncChallengeSolver) Solve(context.Context, provider.ChallengeRequest) (provider.ChallengeSolution, error) {
	s.calls.Add(1)
	return provider.ChallengeSolution{}, errors.New("unexpected challenge solve")
}

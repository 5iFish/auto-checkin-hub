package engine

import (
	"context"
	"fmt"
	"math/rand"
	"sync"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/config"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

type SchedulerOptions struct {
	Now      func() time.Time
	Random   func(min, max time.Duration) time.Duration
	Interval time.Duration
}
type Scheduler struct {
	store    *storage.Store
	runner   *Runner
	mu       sync.RWMutex
	fallback config.ScheduleConfig
	now      func() time.Time
	random   func(time.Duration, time.Duration) time.Duration
	interval time.Duration
	pending  map[int64]string
}

func NewScheduler(store *storage.Store, runner *Runner, fallback config.ScheduleConfig, options SchedulerOptions) *Scheduler {
	now := options.Now
	if now == nil {
		now = time.Now
	}
	random := options.Random
	if random == nil {
		random = func(min, max time.Duration) time.Duration {
			if max <= min {
				return min
			}
			return min + time.Duration(rand.Int63n(int64(max-min)+1))
		}
	}
	interval := options.Interval
	if interval <= 0 {
		interval = 15 * time.Second
	}
	return &Scheduler{store: store, runner: runner, fallback: fallback, now: now, random: random, interval: interval, pending: make(map[int64]string)}
}
func (s *Scheduler) SetFallback(value config.ScheduleConfig) {
	s.mu.Lock()
	s.fallback = value
	s.mu.Unlock()
}
func (s *Scheduler) Run(ctx context.Context) error {
	if err := s.initialize(ctx); err != nil {
		return err
	}
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if err := s.Tick(ctx); err != nil {
				return err
			}
		}
	}
}

func (s *Scheduler) initialize(ctx context.Context) error {
	accounts, err := s.store.ListAccounts(ctx)
	if err != nil {
		return err
	}
	now := s.now().UTC()
	for _, account := range accounts {
		if !account.Enabled {
			continue
		}
		if account.PlannedAt == nil {
			planned, e := s.initialPlan(account, now)
			if e != nil {
				return e
			}
			if e := s.store.SetAccountPlannedAt(ctx, account.ID, planned); e != nil {
				return e
			}
			continue
		}
		if account.PlannedAt.Before(now) {
			if account.LastCheckInAt != nil && !account.LastCheckInAt.Before(*account.PlannedAt) {
				planned, e := s.nextFor(account, now)
				if e != nil {
					return e
				}
				if e := s.store.SetAccountPlannedAt(ctx, account.ID, planned); e != nil {
					return e
				}
				continue
			}
			catchup := now.Add(2*time.Minute + s.random(0, 3*time.Minute))
			if e := s.store.SetAccountPlannedAt(ctx, account.ID, catchup); e != nil {
				return e
			}
		}
	}
	return nil
}
func (s *Scheduler) Tick(ctx context.Context) error {
	now := s.now().UTC()
	due, err := s.store.DueAccounts(ctx, now)
	if err != nil {
		return err
	}
	ready := make([]storage.Account, 0, len(due))
	for _, account := range due {
		if !account.Enabled {
			continue
		}
		s.mu.Lock()
		jobID := s.pending[account.ID]
		if jobID != "" {
			job, exists := s.runner.GetJob(jobID)
			completed := !exists || job.Status == JobSucceeded || job.Status == JobAlreadyCheckedIn || job.Status == JobUnknown || job.Status == JobFailed || job.Status == JobNeedsChallenge
			if completed {
				delete(s.pending, account.ID)
			}
			s.mu.Unlock()
			if completed {
				planned, planErr := s.nextFor(account, now)
				if planErr != nil {
					return planErr
				}
				if setErr := s.store.SetAccountPlannedAt(ctx, account.ID, planned); setErr != nil {
					return setErr
				}
			}
			continue
		}
		s.mu.Unlock()
		ready = append(ready, account)
	}
	for _, job := range s.runner.EnqueueBatch(ctx, ready) {
		s.mu.Lock()
		s.pending[job.AccountID] = job.ID
		s.mu.Unlock()
	}
	return nil
}
func (s *Scheduler) RescheduleAll(ctx context.Context) error {
	accounts, err := s.store.ListAccounts(ctx)
	if err != nil {
		return err
	}
	now := s.now().UTC()
	for _, account := range accounts {
		if !account.Enabled {
			continue
		}
		planned, e := s.nextFor(account, now)
		if e != nil {
			return e
		}
		if e := s.store.SetAccountPlannedAt(ctx, account.ID, planned); e != nil {
			return e
		}
	}
	return nil
}
func (s *Scheduler) Plan(account storage.Account, now time.Time) (time.Time, error) {
	return s.nextFor(account, now)
}

func (s *Scheduler) initialPlan(account storage.Account, now time.Time) (time.Time, error) {
	s.mu.RLock()
	fallback := s.fallback
	s.mu.RUnlock()
	checkin := account.CheckInAt
	if checkin == "" {
		checkin = fallback.CheckInAt
	}
	parsed, err := time.Parse("15:04", checkin)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid account schedule time")
	}
	tz := account.Timezone
	if tz == "" {
		tz = fallback.Timezone
	}
	location, err := time.LoadLocation(tz)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid account timezone")
	}
	jitter := account.JitterMinutes
	if jitter < 0 {
		jitter = 0
	}
	if jitter > 1440 {
		jitter = 1440
	}
	localNow := now.In(location)
	today := time.Date(localNow.Year(), localNow.Month(), localNow.Day(), parsed.Hour(), parsed.Minute(), 0, 0, location)
	candidate := today.Add(s.random(0, time.Duration(jitter)*time.Minute))
	lastDoneToday := account.LastCheckInAt != nil && account.LastCheckInAt.In(location).Format("2006-01-02") == localNow.Format("2006-01-02")
	if !lastDoneToday && !candidate.After(localNow) {
		return now.Add(2*time.Minute + s.random(0, 3*time.Minute)), nil
	}
	if lastDoneToday {
		today = today.AddDate(0, 0, 1)
		candidate = today.Add(s.random(0, time.Duration(jitter)*time.Minute))
	}
	return candidate.UTC(), nil
}
func (s *Scheduler) nextFor(account storage.Account, now time.Time) (time.Time, error) {
	s.mu.RLock()
	fallback := s.fallback
	s.mu.RUnlock()
	checkin := account.CheckInAt
	if checkin == "" {
		checkin = fallback.CheckInAt
	}
	parsed, err := time.Parse("15:04", checkin)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid account schedule time")
	}
	tz := account.Timezone
	if tz == "" {
		tz = fallback.Timezone
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid account timezone")
	}
	jitter := account.JitterMinutes
	if jitter < 0 {
		jitter = 0
	}
	if jitter > 1440 {
		jitter = 1440
	}
	localNow := now.In(loc)
	base := time.Date(localNow.Year(), localNow.Month(), localNow.Day(), parsed.Hour(), parsed.Minute(), 0, 0, loc)
	if !base.After(localNow) {
		base = base.AddDate(0, 0, 1)
	}
	delay := time.Duration(0)
	if jitter > 0 {
		delay = s.random(0, time.Duration(jitter)*time.Minute)
	}
	return base.Add(delay).UTC(), nil
}
func (s *Scheduler) CatchUpDelay() time.Duration { return 2*time.Minute + s.random(0, 3*time.Minute) }

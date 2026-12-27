package engine

import (
	"context"
	"fmt"
	"math/rand"
	"net/url"
	"sort"
	"strings"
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
	store      *storage.Store
	runner     *Runner
	mu         sync.RWMutex
	fallback   config.ScheduleConfig
	now        func() time.Time
	random     func(time.Duration, time.Duration) time.Duration
	interval   time.Duration
	pending    map[int64]string
	minSpacing time.Duration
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
	fallback = config.NormalizeSchedule(fallback)
	return &Scheduler{store: store, runner: runner, fallback: fallback, now: now, random: random, interval: interval, pending: make(map[int64]string), minSpacing: time.Duration(fallback.MinSpacingMinutes) * time.Minute}
}
func (s *Scheduler) SetFallback(value config.ScheduleConfig) {
	s.mu.Lock()
	s.fallback = config.NormalizeSchedule(value)
	s.minSpacing = time.Duration(s.fallback.MinSpacingMinutes) * time.Minute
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
			// Any attempt at or after this plan consumes the slot, even when its
			// outcome is failed/unknown. Restart must not turn that attempt into
			// an automatic duplicate check-in.
			attemptedThisPlan := account.LastAttemptPlannedAt != nil && account.LastAttemptPlannedAt.Equal(*account.PlannedAt) && account.LastAttemptAt != nil && !account.LastAttemptAt.Before(*account.PlannedAt)
			if attemptedThisPlan || s.doneForPlanned(account, *account.PlannedAt) {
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
	return s.enforceSpacing(ctx)
}

// siteProxyKey uses a normalized base URL and proxy binding as the shared
// egress identity for anti-burst scheduling.
func siteProxyKey(account storage.Account) string {
	raw := strings.TrimSpace(account.BaseURL)
	if parsed, err := url.Parse(raw); err == nil && parsed.Host != "" {
		parsed.Scheme = strings.ToLower(parsed.Scheme)
		parsed.Host = strings.ToLower(parsed.Host)
		parsed.Path = strings.TrimRight(parsed.Path, "/")
		parsed.RawPath = strings.TrimRight(parsed.RawPath, "/")
		parsed.RawQuery, parsed.Fragment, parsed.User = "", "", nil
		raw = parsed.String()
	}
	return raw + "#proxy:" + fmt.Sprint(account.ProxyID)
}

func (s *Scheduler) enforceSpacing(ctx context.Context) error {
	if s.store == nil || s.minSpacing <= 0 {
		return nil
	}
	accounts, err := s.store.ListAccounts(ctx)
	if err != nil {
		return err
	}
	sort.SliceStable(accounts, func(i, j int) bool {
		if accounts[i].PlannedAt == nil {
			return false
		}
		if accounts[j].PlannedAt == nil {
			return true
		}
		if accounts[i].PlannedAt.Equal(*accounts[j].PlannedAt) {
			return accounts[i].ID < accounts[j].ID
		}
		return accounts[i].PlannedAt.Before(*accounts[j].PlannedAt)
	})
	last := make(map[string]time.Time)
	for _, account := range accounts {
		if !account.Enabled || account.PlannedAt == nil {
			continue
		}
		key := siteProxyKey(account)
		planned := *account.PlannedAt
		if prev, ok := last[key]; ok {
			minimum := prev.Add(s.minSpacing)
			if planned.Before(minimum) {
				planned = minimum
				if err := s.store.SetAccountPlannedAt(ctx, account.ID, planned); err != nil {
					return err
				}
			}
		}
		last[key] = planned
	}
	return nil
}

func (s *Scheduler) Tick(ctx context.Context) error {
	if err := s.enforceSpacing(ctx); err != nil {
		return err
	}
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
				// Runner may have persisted a WAF cooling retry plan while this
				// completion was in flight; never overwrite that plan with the
				// normal next-daily slot.
				current, getErr := s.store.GetAccount(ctx, account.ID)
				if getErr == nil && account.PlannedAt != nil && current.PlannedAt != nil && !current.PlannedAt.Equal(*account.PlannedAt) {
					continue
				}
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
		// A manual job returned by deduplication does not own the due slot.
		// Leave it due and try again on the next tick after that job finishes.
		if !job.scheduled {
			continue
		}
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
	return s.enforceSpacing(ctx)
}
func (s *Scheduler) Plan(account storage.Account, now time.Time) (time.Time, error) {
	return s.nextFor(account, now)
}

func (s *Scheduler) scheduleParams(account storage.Account) (hour, minute, jitter int, location *time.Location, err error) {
	s.mu.RLock()
	fallback := s.fallback
	s.mu.RUnlock()
	checkin := account.CheckInAt
	if checkin == "" {
		checkin = fallback.CheckInAt
	}
	parsed, err := time.Parse("15:04", checkin)
	if err != nil {
		return 0, 0, 0, nil, fmt.Errorf("invalid account schedule time")
	}
	tz := account.Timezone
	if tz == "" {
		tz = fallback.Timezone
	}
	location, err = time.LoadLocation(tz)
	if err != nil {
		return 0, 0, 0, nil, fmt.Errorf("invalid account timezone")
	}
	jitter = account.JitterMinutes
	if jitter < 0 {
		jitter = 0
	}
	if jitter > 1440 {
		jitter = 1440
	}
	return parsed.Hour(), parsed.Minute(), jitter, location, nil
}

// doneForPlanned reports whether account.LastCheckInAt already satisfies the
// scheduled run planned at plannedAt. When plannedAt falls within the account's
// additive jitter window [scheduledBase, scheduledBase+jitter], a check-in at or
// after scheduledBase satisfies that run; an earlier check-in on the same
// calendar day (e.g. a 09:47 manual run before a 12:00 reset when scheduled for
// 12:30) does not.
func (s *Scheduler) doneForPlanned(account storage.Account, plannedAt time.Time) bool {
	if account.LastCheckInAt == nil {
		return false
	}
	threshold := plannedAt
	if hour, minute, jitter, loc, err := s.scheduleParams(account); err == nil {
		localPlanned := plannedAt.In(loc)
		base := time.Date(localPlanned.Year(), localPlanned.Month(), localPlanned.Day(), hour, minute, 0, 0, loc)
		if base.After(localPlanned) {
			base = base.AddDate(0, 0, -1)
		}
		if localPlanned.Sub(base) <= time.Duration(jitter)*time.Minute {
			threshold = base
		}
	}
	return successSince(account, threshold)
}

// A result reconciled after a reset can still belong to the previous cycle.
// Legacy records without a start timestamp retain their original semantics.
func successSince(account storage.Account, threshold time.Time) bool {
	return account.LastCheckInAt != nil && !account.LastCheckInAt.Before(threshold) &&
		(account.LastSuccessStartedAt == nil || !account.LastSuccessStartedAt.Before(threshold))
}

func (s *Scheduler) initialPlan(account storage.Account, now time.Time) (time.Time, error) {
	hour, minute, jitter, location, err := s.scheduleParams(account)
	if err != nil {
		return time.Time{}, err
	}
	localNow := now.In(location)
	today := time.Date(localNow.Year(), localNow.Month(), localNow.Day(), hour, minute, 0, 0, location)
	candidate := today.Add(s.random(0, time.Duration(jitter)*time.Minute))
	// Only treat today's scheduled run as complete when last_checkin_at occurred
	// at or after today's scheduled base time (before additive jitter). Earlier
	// same-day runs (e.g. before a midday site reset) must not skip today's slot.
	lastDoneToday := successSince(account, today)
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
	hour, minute, jitter, loc, err := s.scheduleParams(account)
	if err != nil {
		return time.Time{}, err
	}
	localNow := now.In(loc)
	base := time.Date(localNow.Year(), localNow.Month(), localNow.Day(), hour, minute, 0, 0, loc)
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

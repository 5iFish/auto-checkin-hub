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

type scheduledJob struct {
	id   string
	plan time.Time
	key  string
}

type Scheduler struct {
	store    *storage.Store
	runner   *Runner
	mu       sync.Mutex
	pending  map[int64]scheduledJob
	policyMu sync.RWMutex
	fallback config.ScheduleConfig
	now      func() time.Time
	random   func(time.Duration, time.Duration) time.Duration
	interval time.Duration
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
	s := &Scheduler{store: store, runner: runner, now: now, random: random, interval: interval, pending: make(map[int64]scheduledJob)}
	s.SetFallback(fallback)
	return s
}

func (s *Scheduler) SetFallback(value config.ScheduleConfig) {
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	s.fallback = config.NormalizeSchedule(value)
	if s.runner != nil {
		s.runner.setRetryPolicy(s.fallback)
	}
}

func (s *Scheduler) policy() config.ScheduleConfig {
	s.policyMu.RLock()
	defer s.policyMu.RUnlock()
	return s.fallback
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

// Paths can be case-sensitive. Canonicalize the origin, default port and
// trailing slashes while retaining the site prefix and proxy binding.
func siteProxyKey(account storage.Account) string {
	raw := strings.TrimSpace(account.BaseURL)
	if parsed, err := url.Parse(raw); err == nil && parsed.Host != "" {
		parsed.Scheme = strings.ToLower(parsed.Scheme)
		host := strings.ToLower(parsed.Host)
		if parsed.Scheme == "https" {
			host = strings.TrimSuffix(host, ":443")
		} else if parsed.Scheme == "http" {
			host = strings.TrimSuffix(host, ":80")
		}
		raw = parsed.Scheme + "://" + host + strings.TrimRight(parsed.EscapedPath(), "/")
	}
	return raw + "#proxy:" + fmt.Sprint(account.ProxyID)
}

type planningMode int

const (
	startup planningMode = iota
	reschedule
	dispatch
)

func (s *Scheduler) initialize(ctx context.Context) error    { return s.schedule(ctx, startup) }
func (s *Scheduler) RescheduleAll(ctx context.Context) error { return s.schedule(ctx, reschedule) }
func (s *Scheduler) Tick(ctx context.Context) error          { return s.schedule(ctx, dispatch) }

// Resolve completed jobs before reading plans. A runner can persist a new
// slot before the next tick, even when that tick is much later than the retry.
func (s *Scheduler) schedule(ctx context.Context, mode planningMode) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC()
	spacing := time.Duration(s.policy().MinSpacingMinutes) * time.Minute
	type visit struct {
		accountID int64
		at        time.Time
	}
	last := make(map[string]visit)
	finished := make(map[int64]time.Time)
	for id, pending := range s.pending {
		if job, ok := s.runner.GetJob(pending.id); ok && job.CompletedAt == nil {
			last[pending.key] = visit{id, now}
			continue
		}
		finished[id] = pending.plan
		delete(s.pending, id)
	}
	accounts, err := s.store.ListAccounts(ctx)
	if err != nil {
		return err
	}
	candidates := make([]storage.Account, 0, len(accounts))
	for _, a := range accounts {
		if !a.Enabled || s.pending[a.ID].id != "" {
			continue
		}
		key := siteProxyKey(a)
		if at := a.LastAttemptAt; at != nil && !at.After(now) && at.After(last[key].at) {
			last[key] = visit{a.ID, *at}
		}
		plan, err := s.candidate(ctx, a, now, finished[a.ID], mode)
		if err != nil {
			return err
		}
		if a.PlannedAt == nil || !plan.Equal(*a.PlannedAt) {
			if err := s.store.SetAccountPlannedAt(ctx, a.ID, plan); err != nil {
				return err
			}
			a.PlannedAt = &plan
		}
		candidates = append(candidates, a)
	}
	// ListAccounts is ordered by ID, giving equal plans a stable tie-break.
	sort.SliceStable(candidates, func(i, j int) bool {
		return candidates[i].PlannedAt.Before(*candidates[j].PlannedAt)
	})
	var ready []storage.Account
	for _, a := range candidates {
		key := siteProxyKey(a)
		plan := *a.PlannedAt
		if prev, ok := last[key]; ok && prev.accountID != a.ID && plan.Before(prev.at.Add(spacing)) {
			plan = prev.at.Add(spacing)
			if err := s.store.SetAccountPlannedAt(ctx, a.ID, plan); err != nil {
				return err
			}
			a.PlannedAt = &plan
		}
		// Overdue plans share the real dispatch time. Keep the original slot
		// identity on the dispatched job so restart recovery can recognize it.
		if !plan.After(now) {
			plan = now
			ready = append(ready, a)
		}
		last[key] = visit{a.ID, plan}
	}
	if mode != dispatch || len(ready) == 0 {
		return nil
	}
	for i, job := range s.runner.EnqueueBatch(ctx, ready) {
		// Manual jobs returned by deduplication never own a scheduled slot.
		if job.scheduled {
			s.pending[job.AccountID] = scheduledJob{job.ID, *ready[i].PlannedAt, siteProxyKey(ready[i])}
		}
	}
	return nil
}

func (s *Scheduler) candidate(ctx context.Context, a storage.Account, now, finished time.Time, mode planningMode) (time.Time, error) {
	if a.PlannedAt == nil {
		if mode == dispatch {
			return now, nil
		}
		if mode == startup {
			return s.initialPlan(a, now)
		}
		return s.nextFor(a, now)
	}
	plan := *a.PlannedAt
	if finished.Equal(plan) || (a.LastAttemptPlannedAt != nil && a.LastAttemptPlannedAt.Equal(plan) && a.LastAttemptAt != nil && !a.LastAttemptAt.Before(plan)) {
		return s.nextFor(a, now)
	}
	if a.Status == string(JobWAFCooldown) && a.LastAttemptAt != nil {
		loc, err := time.LoadLocation(a.Timezone)
		if err != nil {
			return time.Time{}, err
		}
		if a.LastAttemptAt.In(loc).Format(time.DateOnly) == now.In(loc).Format(time.DateOnly) {
			return plan, nil
		}
		// An overnight outage must not replay yesterday's retry in addition
		// to today's daily slot. Restore normal startup/catch-up semantics.
		if err := s.store.SetAccountStatus(ctx, a.ID, "pending", ""); err != nil {
			return time.Time{}, err
		}
		return s.initialPlan(a, now)
	}
	if mode == reschedule || (!plan.After(now) && a.LastCheckInAt != nil && !a.LastCheckInAt.After(now) && s.doneForPlanned(a, plan)) {
		return s.nextFor(a, now)
	}
	if mode == startup && plan.Before(now) {
		return now.Add(s.CatchUpDelay()), nil
	}
	return plan, nil
}

func (s *Scheduler) Plan(account storage.Account, now time.Time) (time.Time, error) {
	return s.nextFor(account, now)
}

func (s *Scheduler) scheduleParams(account storage.Account) (hour, minute, jitter int, location *time.Location, err error) {
	fallback := s.policy()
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

// Spacing and cooldown may extend beyond jitter. A manual success after the
// local scheduled base satisfies that cycle, a pre-reset success does not.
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
		// A job started before a non-jittered slot and completed after it
		// can still belong to the previous cycle. Preserve that boundary.
		if localPlanned.Sub(base) <= time.Duration(jitter)*time.Minute ||
			(base.Day() == localPlanned.Day() && account.LastCheckInAt.Before(plannedAt)) {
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

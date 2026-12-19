package account

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

const (
	dashboardPreferencesSetting = "dashboard_preferences"
	syncControlInterval         = time.Second
	syncFailureLogInterval      = 5 * time.Minute
)

type scheduledSyncPreferences struct {
	AutoRefreshSeconds int `json:"auto_refresh_seconds"`
}

func (s *Service) RunScheduledSync(ctx context.Context) {
	runScheduledSyncLoop(ctx, syncControlInterval, s.scheduledSyncInterval, s.SyncScheduledData)
}

func (s *Service) scheduledSyncInterval(ctx context.Context) (time.Duration, error) {
	if s.store == nil {
		return 0, nil
	}
	var preferences scheduledSyncPreferences
	if _, err := s.store.GetSetting(ctx, dashboardPreferencesSetting, &preferences); err != nil {
		return 0, err
	}
	seconds := preferences.AutoRefreshSeconds
	if seconds == 0 {
		return 0, nil
	}
	switch seconds {
	case 900, 1800, 3600, 7200:
		return time.Duration(seconds) * time.Second, nil
	default:
		return 0, fmt.Errorf("invalid saved auto refresh interval %d seconds", seconds)
	}
}

func runScheduledSyncLoop(ctx context.Context, controlInterval time.Duration, readInterval func(context.Context) (time.Duration, error), cycle func(context.Context, time.Duration) error) {
	if controlInterval <= 0 {
		controlInterval = syncControlInterval
	}
	interval, err := readInterval(ctx)
	if err != nil {
		log.Printf("read scheduled usage sync interval: %v", err)
	}
	var nextRun time.Time
	if interval > 0 {
		nextRun = time.Now()
	}

	controlTicker := time.NewTicker(controlInterval)
	defer controlTicker.Stop()
	timer := time.NewTimer(time.Hour)
	if !timer.Stop() {
		<-timer.C
	}
	defer timer.Stop()

	var cycleCancel context.CancelFunc
	var cycleDone <-chan error
	var cycleStartedAt time.Time
	var lastReadError time.Time
	var lastCycleError time.Time
	for {
		var timerC <-chan time.Time
		if cycleDone == nil && interval > 0 {
			if nextRun.IsZero() {
				nextRun = time.Now().Add(interval)
			}
			delay := time.Until(nextRun)
			if delay < 0 {
				delay = 0
			}
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(delay)
			timerC = timer.C
		} else if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}

		select {
		case <-ctx.Done():
			if cycleCancel != nil {
				cycleCancel()
				<-cycleDone
			}
			return
		case <-controlTicker.C:
			updatedInterval, readErr := readInterval(ctx)
			if readErr != nil {
				if lastReadError.IsZero() || time.Since(lastReadError) >= syncFailureLogInterval {
					log.Printf("read scheduled usage sync interval: %v", readErr)
					lastReadError = time.Now()
				}
				continue
			}
			lastReadError = time.Time{}
			if updatedInterval == interval {
				continue
			}
			interval = updatedInterval
			if cycleCancel != nil {
				cycleCancel()
				nextRun = time.Time{}
			} else if interval > 0 {
				nextRun = time.Now().Add(interval)
			} else {
				nextRun = time.Time{}
			}
		case <-timerC:
			if interval <= 0 || cycleDone != nil {
				continue
			}
			cycleCtx, cancel := context.WithCancel(ctx)
			completed := make(chan error, 1)
			cycleCancel = cancel
			cycleDone = completed
			cycleStartedAt = time.Now()
			nextRun = time.Time{}
			cycleInterval := interval
			go func() {
				completed <- cycle(cycleCtx, cycleInterval)
			}()
		case cycleErr := <-cycleDone:
			if cycleCancel != nil {
				cycleCancel()
			}
			cycleCancel = nil
			cycleDone = nil
			if cycleErr != nil && !errors.Is(cycleErr, context.Canceled) && (lastCycleError.IsZero() || time.Since(lastCycleError) >= syncFailureLogInterval) {
				log.Printf("scheduled usage sync cycle failed: %s", safeUsageError(cycleErr))
				lastCycleError = time.Now()
			}
			if interval > 0 {
				nextRun = cycleStartedAt.Add(interval)
			}
		}
	}
}

func (s *Service) SyncScheduledData(ctx context.Context, interval time.Duration) (resultErr error) {
	started := time.Now()
	var accountsRefreshed, summariesRefreshed, failures int
	log.Printf("scheduled usage sync started interval=%s", interval)
	defer func() {
		log.Printf("scheduled usage sync finished duration=%s accounts=%d summaries=%d failures=%d", time.Since(started).Round(time.Millisecond), accountsRefreshed, summariesRefreshed, failures)
	}()

	accounts, err := s.store.ListAccounts(ctx)
	if err != nil {
		return fmt.Errorf("list accounts for scheduled sync: %w", err)
	}
	for _, account := range accounts {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !account.Enabled {
			continue
		}
		accountCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		cache, refreshErr := s.refresh(accountCtx, account.ID, nil, false)
		cancel()
		accountsRefreshed++
		if refreshErr != nil {
			failures++
			s.reportScheduledFailure("account", account.ID, safeUsageError(refreshErr))
			continue
		}
		for _, warning := range cache.Warnings {
			failures++
			s.reportScheduledFailure("account", account.ID, warning)
		}
	}

	for _, window := range []string{"24h", "7d", "30d"} {
		if err := ctx.Err(); err != nil {
			return err
		}
		cadence := scheduledSummaryCadence(window, interval)
		var cached provider.UsageSummary
		syncedAt, hit, cacheErr := s.store.GetUsageSummaryCache(ctx, window, &cached)
		if cacheErr != nil {
			failures++
			resultErr = errors.Join(resultErr, fmt.Errorf("read %s usage summary cache: %w", window, cacheErr))
			continue
		}
		if hit && time.Since(syncedAt) < cadence {
			continue
		}
		summary, summaryErr := s.UsageSummary(ctx, window, true)
		if summaryErr != nil {
			failures++
			s.reportScheduledFailure(window, 0, safeUsageError(summaryErr))
			resultErr = errors.Join(resultErr, fmt.Errorf("refresh %s usage summary: %w", window, summaryErr))
			continue
		}
		summariesRefreshed++
		for _, failed := range summary.Failed {
			failures++
			s.reportScheduledFailure(window, failed.AccountID, failed.Error)
		}
	}
	return resultErr
}

func scheduledSummaryCadence(window string, interval time.Duration) time.Duration {
	switch window {
	case "24h":
		return max(15*time.Minute, interval)
	case "7d":
		return 6 * time.Hour
	case "30d":
		return 24 * time.Hour
	default:
		return interval
	}
}

func (s *Service) reportScheduledFailure(scope string, accountID int64, message string) {
	key := fmt.Sprintf("%s:%d", scope, accountID)
	now := time.Now()
	s.syncLogMu.Lock()
	if s.syncFailureLogs == nil {
		s.syncFailureLogs = make(map[string]time.Time)
	}
	last, reported := s.syncFailureLogs[key]
	if reported && now.Sub(last) < syncFailureLogInterval {
		s.syncLogMu.Unlock()
		return
	}
	s.syncFailureLogs[key] = now
	s.syncLogMu.Unlock()
	if accountID == 0 {
		log.Printf("scheduled %s usage sync failed: %s", scope, strings.TrimSpace(message))
		return
	}
	log.Printf("scheduled %s sync failed for account %d: %s", scope, accountID, strings.TrimSpace(message))
}

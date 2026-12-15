package engine

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/config"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/provider/newapi"
	"github.com/5iFish/auto-checkin-hub/internal/provider/proxytest"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

func TestP0_7_ResolveCheckInOutcomeNeverUpgradesFailedMessageWithAlreadySubstring(t *testing.T) {
	cases := []struct {
		name string
		res  provider.CheckInResult
		want provider.CheckInOutcome
	}{
		{
			name: "failed with already checked substring stays failed",
			res:  provider.CheckInResult{Succeeded: false, Message: "failed to verify already checked status"},
			want: provider.CheckInOutcomeFailed,
		},
		{
			name: "explicit unknown with Succeeded=false stays unknown",
			res:  provider.CheckInResult{Succeeded: false, Outcome: provider.CheckInOutcomeUnknown, Message: "already checked cannot be confirmed"},
			want: provider.CheckInOutcomeUnknown,
		},
		{
			name: "succeeded with already checked message classifies as already_checked_in",
			res:  provider.CheckInResult{Succeeded: true, Message: "already checked in today"},
			want: provider.CheckInOutcomeAlreadyCheckedIn,
		},
		{
			name: "succeeded with explicit outcome preserves outcome",
			res:  provider.CheckInResult{Succeeded: true, Outcome: provider.CheckInOutcomeAlreadyCheckedIn, Message: "ok"},
			want: provider.CheckInOutcomeAlreadyCheckedIn,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := resolveCheckInOutcome(tc.res); got != tc.want {
				t.Fatalf("resolveCheckInOutcome(%+v) = %q, want %q", tc.res, got, tc.want)
			}
		})
	}
}

func TestP1_3_FailedAttemptDoesNotSkipRestartCatchup(t *testing.T) {
	store := testEngineStore(t)
	id := addTestAccount(t, store)
	ctx := context.Background()

	// Account had a failed attempt today at 09:05 UTC (and never succeeded today).
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	failedAt := time.Date(2026, 12, 15, 9, 5, 0, 0, time.UTC)
	if err := store.SaveCheckInRecord(ctx, id, storage.CheckInRecord{
		Status:      "failed",
		Outcome:     "failed",
		Message:     "transient upstream 502",
		CheckedInAt: failedAt,
	}); err != nil {
		t.Fatal(err)
	}
	acct, err := store.GetAccount(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if acct.LastCheckInAt != nil {
		t.Fatalf("failed attempt must leave last_checkin_at nil, got %v", acct.LastCheckInAt)
	}
	if acct.LastAttemptAt == nil || !acct.LastAttemptAt.Equal(failedAt) {
		t.Fatalf("failed attempt must set last_attempt_at=%v, got %v", failedAt, acct.LastAttemptAt)
	}

	// Simulate restart: new Scheduler initializes after 09:00 UTC scheduled time.
	scheduler := NewScheduler(store, nil, config.ScheduleConfig{
		CheckInAt:     "09:00",
		JitterMinutes: 0,
		Timezone:      "UTC",
	}, SchedulerOptions{Now: func() time.Time { return now }, Random: noRandom})
	if err := store.UpdateAccount(ctx, id, storage.AccountInput{
		Name: acct.Name, SiteType: acct.SiteType, BaseURL: acct.BaseURL, Enabled: true,
		AuthMode: acct.AuthMode, CheckInMode: acct.CheckInMode, CheckInAt: "09:00", JitterMinutes: 0, Timezone: "UTC",
	}); err != nil {
		t.Fatal(err)
	}
	if err := scheduler.initialize(ctx); err != nil {
		t.Fatal(err)
	}
	updated, err := store.GetAccount(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	// Must schedule today's catch-up within 2-5 minutes, NOT tomorrow!
	if updated.PlannedAt == nil || updated.PlannedAt.Before(now.Add(2*time.Minute)) || updated.PlannedAt.After(now.Add(5*time.Minute)) {
		t.Fatalf("expected restart catch-up within 2-5m after failed attempt, got planned_at=%v", updated.PlannedAt)
	}
}

func TestV4FailedAttemptDoesNotSuppressScheduledCatchupAfterUpgrade(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	db, err := sql.Open("sqlite", filepath.Join(dir, "hub.db"))
	if err != nil {
		t.Fatal(err)
	}
	// The v4 scheduler reads accounts, proxies and the check-in log. Seed the
	// exact 09:00 plan and 09:05 failed SaveCheckIn timestamp before opening v5.
	if _, err := db.ExecContext(ctx, `
		CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY);
		INSERT INTO schema_migrations VALUES(1),(2),(3),(4);
		CREATE TABLE proxies(id INTEGER PRIMARY KEY, name TEXT);
		CREATE TABLE accounts(id INTEGER PRIMARY KEY, name TEXT, site_type TEXT, base_url TEXT, enabled INTEGER,
			auth_mode TEXT, checkin_mode TEXT, checkin_at TEXT, jitter_minutes INTEGER, timezone TEXT, status TEXT,
			last_error TEXT, last_checkin_at TEXT, planned_at TEXT, proxy_id INTEGER, created_at TEXT, updated_at TEXT);
		CREATE TABLE checkin_logs(id INTEGER PRIMARY KEY, account_id INTEGER, status TEXT, message TEXT, checked_in_at TEXT, UNIQUE(account_id,checked_in_at));
		INSERT INTO accounts VALUES(1,'legacy','newapi','https://legacy.test',1,'token','api','09:00',0,'UTC','failed','timeout',
			'2026-12-15T09:05:00Z','2026-12-15T09:00:00Z',NULL,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP);
		INSERT INTO checkin_logs VALUES(1,1,'failed','timeout','2026-12-15T09:05:00Z');
	`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	vault, err := storage.NewVault(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	store, err := storage.Open(dir, vault)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	scheduler := NewScheduler(store, nil, config.ScheduleConfig{}, SchedulerOptions{Now: func() time.Time { return now }, Random: noRandom})
	if err := scheduler.initialize(ctx); err != nil {
		t.Fatal(err)
	}
	account, err := store.GetAccount(ctx, 1)
	if err != nil || account.LastCheckInAt != nil || account.LastAttemptAt == nil || !account.LastAttemptAt.Equal(now.Add(-55*time.Minute)) || account.PlannedAt == nil || !account.PlannedAt.Equal(now.Add(2*time.Minute)) {
		t.Fatalf("missed v4 catch-up: %+v err=%v", account, err)
	}
	var integrity string
	if err := store.DB().QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&integrity); err != nil || integrity != "ok" {
		t.Fatalf("integrity_check=%q err=%v", integrity, err)
	}
}

func TestP1_4_SchedulerTreatsAlreadyCheckedInAsTerminalAndRunnerAutoRefreshesCacheViaProxy(t *testing.T) {
	store := testEngineStore(t)
	ctx := context.Background()
	proxy := proxytest.NewHTTPProxy(t, "u", "p")
	proxyID, err := store.CreateProxy(ctx, storage.Proxy{Name: "p1", URL: proxy.URL, Username: "u", Password: "p", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}

	posts := 0
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Proxy-Used") != "1" {
			t.Errorf("request %s %s bypassed account-bound proxy", r.Method, r.URL.Path)
		}
		switch r.URL.Path {
		case "/api/status":
			fmt.Fprint(w, `{"success":true,"data":{"checkin_enabled":true,"quota_per_unit":500000}}`)
		case "/api/user/self":
			quota := int64(1000000)
			if posts > 0 {
				quota = 1500000
			}
			fmt.Fprint(w, fmt.Sprintf(`{"success":true,"data":{"id":7,"username":"alice","quota":%d,"used_quota":200000}}`, quota))
		case "/api/user/checkin":
			if r.Method == http.MethodGet {
				fmt.Fprint(w, fmt.Sprintf(`{"success":true,"data":{"enabled":true,"stats":{"checked_in_today":%v}}}`, posts > 0))
				return
			}
			posts++
			fmt.Fprint(w, `{"success":true,"data":{"checkin_date":"2026-12-15","quota_awarded":500000}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer site.Close()

	id, err := store.CreateAccountWithOptions(ctx, storage.AccountInput{
		Name: "auto-refresh", SiteType: "newapi", BaseURL: site.URL, Enabled: true,
		AuthMode: "token", CheckInMode: "api", CheckInAt: "09:00", JitterMinutes: 0, Timezone: "UTC", ProxyID: proxyID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutCredential(ctx, id, "access_token", []byte("tok"), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutCredential(ctx, id, "user_id", []byte("7"), 0); err != nil {
		t.Fatal(err)
	}

	// Pre-populate usage_cache with existing usage_stats and models that MUST be preserved.
	initialCache := map[string]any{
		"profile":     map[string]any{"user_id": "7", "username": "alice", "balance": "2.00", "quota": 1000000},
		"usage_stats": map[string]any{"last_24h": map[string]any{"requests": 9}},
		"models":      []string{"gpt-4o", "claude-sonnet-4"},
	}
	if err := store.SaveUsageCache(ctx, id, initialCache, time.Now().UTC().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}

	p := newapi.New(site.Client())
	runner := NewRunner(store, provider.NewRegistry(p), RunnerOptions{Sleeper: noSleep, Random: noRandom})
	defer runner.Close()

	// 1st run: check-in succeeds -> auto-refreshes profile/usage via proxy and preserves models & usage_stats.
	job1, err := runner.Enqueue(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	done1 := awaitJobAnyTerminal(t, runner, job1.ID)
	if done1.Status != JobSucceeded || done1.Reward != "$1.00" {
		t.Fatalf("expected JobSucceeded with $1.00 reward, got %+v", done1)
	}

	var cached map[string]any
	_, ok, err := store.GetUsageCache(ctx, id, &cached)
	if err != nil || !ok {
		t.Fatalf("usage cache missing after check-in: ok=%v err=%v", ok, err)
	}
	rawCached, _ := json.Marshal(cached)
	profileMap, _ := cached["profile"].(map[string]any)
	if profileMap == nil || profileMap["balance"] != "3.00" {
		t.Fatalf("usage_cache profile balance was not refreshed to 3.00: %s", rawCached)
	}
	modelsList, _ := cached["models"].([]any)
	if len(modelsList) != 2 {
		t.Fatalf("existing models cache was clobbered: %s", rawCached)
	}
	if cached["usage_stats"] == nil {
		t.Fatalf("existing usage_stats cache was clobbered: %s", rawCached)
	}
	if proxy.Requests() == 0 {
		t.Fatal("expected check-in + post-check-in refresh to flow through proxy")
	}

	logs, err := store.RecentCheckInLogs(ctx, id, time.Now().UTC())
	if err != nil || len(logs) != 1 {
		t.Fatalf("expected 1 checkin log, got %+v err=%v", logs, err)
	}
	if logs[0].QuotaBefore == nil || *logs[0].QuotaBefore != 1000000 || logs[0].QuotaAfter == nil || *logs[0].QuotaAfter != 1500000 || logs[0].Reward != "$1.00" {
		t.Fatalf("expected quota_before=1000000 quota_after=1500000 reward=$1.00, got %+v", logs[0])
	}

	// 2nd run via Scheduler: GET returns checked_in_today=true -> JobAlreadyCheckedIn is terminal & clears pending.
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	scheduler := NewScheduler(store, runner, config.ScheduleConfig{CheckInAt: "09:00", JitterMinutes: 0, Timezone: "UTC"}, SchedulerOptions{Now: func() time.Time { return now }, Random: noRandom})
	if err := store.SetAccountPlannedAt(ctx, id, now.Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := scheduler.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	var job2 Job
	for time.Now().Before(deadline) {
		for _, j := range runner.Jobs() {
			if j.ID != job1.ID && j.Status == JobAlreadyCheckedIn {
				job2 = j
				break
			}
		}
		if job2.ID != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if job2.Status != JobAlreadyCheckedIn || !job2.Already {
		t.Fatalf("expected JobAlreadyCheckedIn, got %+v", job2)
	}
	if err := scheduler.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	scheduler.mu.Lock()
	_, stillPending := scheduler.pending[id]
	scheduler.mu.Unlock()
	if stillPending {
		t.Fatal("scheduler did not clear pending after JobAlreadyCheckedIn")
	}
	acct, err := store.GetAccount(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if acct.Status != "already_checked_in" {
		t.Fatalf("expected account.Status=already_checked_in, got %q", acct.Status)
	}
}

func awaitJobAnyTerminal(t *testing.T, r *Runner, id string) Job {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if job, ok := r.GetJob(id); ok && (job.Status == JobSucceeded || job.Status == JobAlreadyCheckedIn || job.Status == JobUnknown || job.Status == JobFailed || job.Status == JobNeedsChallenge) {
			return job
		}
		time.Sleep(5 * time.Millisecond)
	}
	job, _ := r.GetJob(id)
	t.Fatalf("job did not finish: %+v", job)
	return Job{}
}

type mutatingRefreshErrorProvider struct{ fakeProvider }

func (p mutatingRefreshErrorProvider) GetProfile(ctx context.Context, session provider.Session) (provider.AccountProfile, error) {
	if solution, ok := provider.ChallengeFromContext(ctx); ok && solution.Code != "" {
		return provider.AccountProfile{}, errors.New("consumed OAuth code replayed")
	}
	session.Credentials["rotated_during_failed_refresh"] = []byte("durable")
	return provider.AccountProfile{}, errors.New("simulated profile refresh failure")
}

func TestRefreshErrorStillFlushesRotatedSnapshot(t *testing.T) {
	store := testEngineStore(t)
	ctx := context.Background()
	id := addTestAccount(t, store)
	if _, err := store.PutCredential(ctx, id, "access_token", []byte("original"), 0); err != nil {
		t.Fatal(err)
	}
	p := mutatingRefreshErrorProvider{fakeProvider{run: func(ctx context.Context, session provider.Session) (provider.CheckInResult, error) {
		if solution, ok := provider.ChallengeFromContext(ctx); !ok || solution.Code == "" {
			return provider.CheckInResult{}, wrappedChallengeForRunner{}
		}
		session.Credentials["oauth_state"] = nil
		return provider.CheckInResult{Succeeded: true, Outcome: provider.CheckInOutcomeSucceeded, Message: "check-in succeeded", CheckedAt: time.Now()}, nil
	}}}
	r := NewRunner(store, provider.NewRegistry(p), RunnerOptions{ChallengeSolver: oneUseSolver{}, Sleeper: noSleep, Random: noRandom})
	defer r.Close()
	job, err := r.Enqueue(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	result := awaitJobAnyTerminal(t, r, job.ID)
	if result.Status != JobSucceeded {
		t.Fatalf("check-in should survive profile refresh error: %+v", result)
	}
	credential, err := store.GetCredential(ctx, id, "rotated_during_failed_refresh")
	if err != nil || string(credential.Value) != "durable" {
		t.Fatalf("refresh-error credential rotation was not durably flushed: %+v err=%v", credential, err)
	}
}

type oneUseSolver struct{}

func (oneUseSolver) Solve(_ context.Context, req provider.ChallengeRequest) (provider.ChallengeSolution, error) {
	if req.AccountID == 0 || req.Metadata["state"] != "pending" {
		return provider.ChallengeSolution{}, errors.New("wrapped challenge metadata missing")
	}
	return provider.ChallengeSolution{Code: "one-use"}, nil
}

type wrappedChallengeForRunner struct{}

func (wrappedChallengeForRunner) RotatedCredentials() provider.Credentials {
	return provider.Credentials{"rotated": []byte("saved")}
}

func (wrappedChallengeForRunner) Error() string { return "wrapped interactive challenge" }
func (wrappedChallengeForRunner) Unwrap() error { return testChallenge{} }
func (wrappedChallengeForRunner) ChallengeRequest() provider.ChallengeRequest {
	return provider.ChallengeRequest{Site: provider.SiteNewAPI, Type: provider.ChallengeOAuth, Metadata: map[string]string{"state": "pending"}}
}

func TestRunnerFindsWrappedChallengeAndRetryAfter(t *testing.T) {
	store := testEngineStore(t)
	ctx := context.Background()
	id := addTestAccount(t, store)
	var calls atomic.Int32
	p := fakeProvider{run: func(ctx context.Context, session provider.Session) (provider.CheckInResult, error) {
		if calls.Add(1) == 1 {
			return provider.CheckInResult{}, fmt.Errorf("provider wrapper: %w", wrappedChallengeForRunner{})
		}
		solution, solved := provider.ChallengeFromContext(ctx)
		if !solved || solution.Code != "one-use" || string(session.Credentials["oauth_state"]) != "pending" || string(session.Credentials["rotated"]) != "saved" {
			return provider.CheckInResult{}, errors.New("wrapped challenge not solved or rotation lost")
		}
		return provider.CheckInResult{Succeeded: true, Outcome: provider.CheckInOutcomeSucceeded, Message: "ok", CheckedAt: time.Now()}, nil
	}}
	r := NewRunner(store, provider.NewRegistry(p), RunnerOptions{ChallengeSolver: oneUseSolver{}, Sleeper: noSleep, Random: noRandom})
	defer r.Close()
	job, err := r.Enqueue(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	result := awaitJobAnyTerminal(t, r, job.ID)
	if result.Status != JobSucceeded || calls.Load() != 2 {
		t.Fatalf("errors.As did not find wrapped challenge: %+v calls=%d", result, calls.Load())
	}
	wrapped := fmt.Errorf("provider wrapper: %w", retryAfterTestError{delay: 180 * time.Second})
	if got := retryDelay(1, wrapped, noRandom); got != 180*time.Second {
		t.Fatalf("errors.As lost wrapped Retry-After: got %s", got)
	}
}

type retryAfterTestError struct{ delay time.Duration }

func (e retryAfterTestError) Error() string                     { return "rate limited" }
func (e retryAfterTestError) RetryAfterDuration() time.Duration { return e.delay }

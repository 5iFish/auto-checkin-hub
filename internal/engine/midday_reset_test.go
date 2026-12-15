package engine_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/browser"
	"github.com/5iFish/auto-checkin-hub/internal/browser/agentbrowser"
	"github.com/5iFish/auto-checkin-hub/internal/config"
	"github.com/5iFish/auto-checkin-hub/internal/engine"
	"github.com/5iFish/auto-checkin-hub/internal/llm"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/provider/sub2api"
	"github.com/5iFish/auto-checkin-hub/internal/solver"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

// middayResetBrowser models a Sub2API browser_action page (such as ChatFlowsAI
// /custom/daily-checkin) whose daily cycle resets at 12:00 CST and whose button
// inside an embedded view triggers same-origin POST /api/checkin (200).
type middayResetBrowser struct {
	mu           sync.Mutex
	site         string
	goal         browser.Goal
	origins      []string
	navHistory   []string
	afterReset   bool
	clicked      bool
	networkEv    *browser.NetworkEvidence
	postCheckins int
	onCheckIn    func()
	now          func() time.Time
}

func (b *middayResetBrowser) Open(_ context.Context, opts browser.OpenOptions) (browser.Session, error) {
	b.mu.Lock()
	b.goal = opts.Goal
	b.origins = append([]string(nil), opts.AllowedOrigins...)
	b.clicked = false
	b.networkEv = nil
	b.mu.Unlock()
	return b, nil
}
func (b *middayResetBrowser) Close() error                                       { return nil }
func (b *middayResetBrowser) SetCookies(context.Context, []browser.Cookie) error { return nil }
func (b *middayResetBrowser) Cookies(context.Context, []string) ([]browser.Cookie, error) {
	return nil, nil
}
func (b *middayResetBrowser) Navigate(_ context.Context, target string) error {
	b.mu.Lock()
	b.navHistory = append(b.navHistory, target)
	b.mu.Unlock()
	return nil
}
func (b *middayResetBrowser) Observe(_ context.Context, _ browser.Goal) (browser.State, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	state := browser.State{
		URL:            b.site + "/custom/daily-checkin",
		Ready:          true,
		DocumentStatus: http.StatusOK,
	}
	if b.networkEv != nil && b.networkEv.Matched {
		state.Completed = true
		state.Outcome = b.networkEv.Outcome
		state.EvidenceLevel = provider.EvidenceNetwork
		state.EvidenceSummary = b.networkEv.Summary
	}
	return state, nil
}
func (b *middayResetBrowser) Snapshot(context.Context) (browser.Snapshot, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	captured := b.now().UTC()
	if !b.afterReset {
		return browser.Snapshot{
			Image:    []byte("png"),
			MIMEType: "image/png",
			Engine:   agentbrowser.EngineName,
			DOMState: &browser.DOMSnapshot{
				URL:        b.site + "/custom/daily-checkin",
				BodyText:   "每日签到\n本轮已签到\n下次重置 12:00",
				Timezone:   "Asia/Shanghai",
				CapturedAt: captured,
			},
		}, nil
	}
	return browser.Snapshot{
		Image:    []byte("png"),
		MIMEType: "image/png",
		Engine:   agentbrowser.EngineName,
		Refs:     []llm.SnapshotRef{{ID: "e1", Role: "button", Name: "立即签到"}},
		DOMState: &browser.DOMSnapshot{
			URL:        b.site + "/custom/daily-checkin",
			Refs:       []agentbrowser.Ref{{ID: "e1", Role: "button", Name: "立即签到"}},
			BodyText:   "每日签到\n点击下方按钮领取本轮额度\n下次重置 12:00",
			Timezone:   "Asia/Shanghai",
			CapturedAt: captured,
		},
	}, nil
}
func (b *middayResetBrowser) CaptureDOMState(_ context.Context, _ browser.Goal) (*browser.DOMSnapshot, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return &browser.DOMSnapshot{
		URL:        b.site + "/custom/daily-checkin",
		BodyText:   "每日签到\n签到成功",
		Timezone:   "Asia/Shanghai",
		CapturedAt: b.now().UTC().Add(time.Second),
	}, nil
}
func (b *middayResetBrowser) Execute(_ context.Context, d llm.Decision) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if d.Action != llm.ActionClickRef || d.Ref != "@e1" {
		return nil
	}
	b.clicked = true
	b.postCheckins++
	if b.onCheckIn != nil {
		b.onCheckIn()
	}
	// Evaluate the exact same-origin POST /api/checkin 200 payload through real Tier 1 verifier.
	ev := browser.EvaluateNetworkResponse(
		b.goal,
		b.origins,
		http.MethodPost,
		b.site+"/api/checkin",
		http.StatusOK,
		[]byte(`{"success":true,"message":"签到成功","data":{"reward":1.5,"checked_in_today":true}}`),
	)
	b.networkEv = &ev
	return nil
}
func (b *middayResetBrowser) FillLogin(context.Context, browser.LoginInput) (bool, error) {
	return false, nil
}
func (b *middayResetBrowser) Reload(context.Context) error { return nil }

type clickCheckInVision struct {
	calls atomic.Int32
}

func (v *clickCheckInVision) Decide(context.Context, llm.DecisionRequest) (llm.Decision, string, error) {
	v.calls.Add(1)
	return llm.Decision{Action: llm.ActionClickRef, Ref: "@e1"}, "test-vlm", nil
}

func TestChatFlowsAIMiddayResetSameCalendarDayManualAndScheduled(t *testing.T) {
	shanghai, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	morning0947 := time.Date(2026, 12, 15, 9, 47, 0, 0, shanghai)
	afternoon1225 := time.Date(2026, 12, 15, 12, 25, 0, 0, shanghai)
	scheduled1230 := time.Date(2026, 12, 15, 12, 30, 0, 0, shanghai)

	for _, afternoonTrigger := range []string{"manual", "scheduled"} {
		t.Run(afternoonTrigger, func(t *testing.T) {
			ctx := context.Background()
			var balanceMicro atomic.Int64
			balanceMicro.Store(1_000_000) // $1.00 before afternoon check-in

			site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/v1/auth/me":
					bal := float64(balanceMicro.Load()) / 1e6
					_ = json.NewEncoder(w).Encode(map[string]any{
						"code": 0,
						"data": map[string]any{"id": 5, "username": "chatflows", "balance": bal},
					})
				case "/api/v1/subscriptions/active", "/api/v1/subscriptions/summary":
					http.NotFound(w, r)
				default:
					http.NotFound(w, r)
				}
			}))
			defer site.Close()

			vault, err := storage.NewVault(bytes.Repeat([]byte{7}, 32))
			if err != nil {
				t.Fatal(err)
			}
			store, err := storage.Open(t.TempDir(), vault)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()

			id, err := store.CreateAccountWithOptions(ctx, storage.AccountInput{
				Name:          "ChatFlowsAI",
				SiteType:      string(provider.SiteSub2API),
				BaseURL:       site.URL,
				Enabled:       true,
				AuthMode:      "token",
				CheckInMode:   "browser_action",
				CheckInAt:     "12:30",
				JitterMinutes: 0,
				Timezone:      "Asia/Shanghai",
			})
			if err != nil {
				t.Fatal(err)
			}
			for k, v := range map[string]string{
				"access_token":      "fixture-token",
				"checkin_page_path": "/custom/daily-checkin",
			} {
				if _, err := store.PutCredential(ctx, id, k, []byte(v), 0); err != nil {
					t.Fatal(err)
				}
			}

			currentTime := morning0947
			nowFn := func() time.Time { return currentTime }
			noSleep := func(context.Context, time.Duration) error { return nil }
			noRand := func(min, _ time.Duration) time.Duration { return min }

			b := &middayResetBrowser{
				site: site.URL,
				now:  nowFn,
				onCheckIn: func() {
					balanceMicro.Store(2_500_000) // +$1.50
				},
			}
			vision := &clickCheckInVision{}
			s, err := solver.New(solver.Options{
				Browser: b,
				Vision:  vision,
				Store:   store,
				Sleep:   noSleep,
				Now:     nowFn,
				Resolve: solver.StoreResolver(store),
				Persist: solver.StorePersister(store),
			})
			if err != nil {
				t.Fatal(err)
			}
			batchCh := make(chan engine.BatchSummary, 4)
			runner := engine.NewRunner(store, provider.NewRegistry(sub2api.New(site.Client())), engine.RunnerOptions{
				ChallengeSolver: s,
				Sleeper:         noSleep,
				Random:          noRand,
				OnBatchComplete: func(_ context.Context, summary engine.BatchSummary) {
					batchCh <- summary
				},
			})
			defer runner.Close()

			// Step 1: Morning 09:47 CST -> page displays "本轮已签到 / 下次重置 12:00".
			job1, err := runner.Enqueue(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			var morningBatch engine.BatchSummary
			select {
			case morningBatch = <-batchCh:
			case <-time.After(5 * time.Second):
				t.Fatalf("morning job %s timed out", job1.ID)
			}
			if morningBatch.Already != 1 || len(morningBatch.Jobs) != 1 || morningBatch.Jobs[0].Status != engine.JobAlreadyCheckedIn {
				t.Fatalf("expected morning already_checked_in, got %+v", morningBatch)
			}
			if vision.calls.Load() != 0 {
				t.Fatalf("morning pre-action already_checked_in should use 0 VLM calls, got %d", vision.calls.Load())
			}

			// Anchor account's last_checkin_at at 09:47 CST (and keep today's last_checkin_date
			// credential written by the morning run) to verify afternoon execution is NOT skipped.
			if err := store.SaveCheckInRecord(ctx, id, storage.CheckInRecord{
				Status:        "already_checked_in",
				Outcome:       "already_checked_in",
				Message:       "already checked in today [dom_state]",
				EvidenceLevel: string(provider.EvidenceDOMState),
				CheckedInAt:   morning0947.UTC(),
			}); err != nil {
				t.Fatal(err)
			}

			// Step 2: 12:00 CST site resets.
			b.mu.Lock()
			b.afterReset = true
			b.mu.Unlock()

			if afternoonTrigger == "manual" {
				currentTime = afternoon1225
				job2, err := runner.Enqueue(ctx, id)
				if err != nil {
					t.Fatal(err)
				}
				select {
				case batch := <-batchCh:
					if batch.Succeeded != 1 || len(batch.Jobs) != 1 || batch.Jobs[0].Status != engine.JobSucceeded || batch.Jobs[0].EvidenceLevel != provider.EvidenceNetwork {
						t.Fatalf("manual afternoon run failed: job=%s batch=%+v", job2.ID, batch)
					}
				case <-time.After(5 * time.Second):
					t.Fatalf("afternoon manual job %s timed out", job2.ID)
				}
			} else {
				// Simulate container restart at 11:00 CST before the 12:30 CST schedule
				// (with planned_at=nil, forcing Scheduler.initialPlan via Run/initialize).
				currentTime = time.Date(2026, 12, 15, 11, 0, 0, 0, shanghai)
				scheduler := engine.NewScheduler(store, runner, config.ScheduleConfig{
					CheckInAt: "12:30", JitterMinutes: 0, Timezone: "Asia/Shanghai",
				}, engine.SchedulerOptions{
					Now:      nowFn,
					Random:   noRand,
					Interval: time.Hour,
				})
				runCtx, cancelRun := context.WithCancel(ctx)
				doneRun := make(chan error, 1)
				go func() { doneRun <- scheduler.Run(runCtx) }()
				// Wait briefly for initialize() to persist planned_at.
				deadline := time.Now().Add(2 * time.Second)
				var planned time.Time
				for time.Now().Before(deadline) {
					acct, err := store.GetAccount(ctx, id)
					if err == nil && acct.PlannedAt != nil {
						planned = *acct.PlannedAt
						break
					}
					time.Sleep(5 * time.Millisecond)
				}
				cancelRun()
				<-doneRun
				if !planned.Equal(scheduled1230.UTC()) {
					t.Fatalf("11:00 CST restart must keep today's 12:30 CST schedule, got planned_at=%s want=%s",
						planned.In(shanghai), scheduled1230)
				}

				// Advance clock to 12:30 CST and trigger Scheduler.Tick().
				currentTime = scheduled1230
				if err := scheduler.Tick(ctx); err != nil {
					t.Fatal(err)
				}
				select {
				case batch := <-batchCh:
					if batch.Succeeded != 1 || len(batch.Jobs) != 1 || batch.Jobs[0].Status != engine.JobSucceeded || batch.Jobs[0].EvidenceLevel != provider.EvidenceNetwork {
						t.Fatalf("scheduled 12:30 CST run failed: %+v", batch)
					}
				case <-time.After(5 * time.Second):
					t.Fatalf("scheduled 12:30 CST run was skipped or timed out")
				}
			}

			// Verify page was navigated in BOTH morning and afternoon, POST /api/checkin ran once,
			// and account & usage cache reflect the post-reset check-in.
			b.mu.Lock()
			navCount := len(b.navHistory)
			postCount := b.postCheckins
			b.mu.Unlock()
			if navCount != 2 || postCount != 1 {
				t.Fatalf("expected 2 navigations to /custom/daily-checkin and 1 POST /api/checkin, got nav=%d post=%d", navCount, postCount)
			}
			acct, err := store.GetAccount(ctx, id)
			if err != nil || acct.Status != "succeeded" {
				t.Fatalf("expected succeeded account after afternoon reset check-in, got %+v err=%v", acct, err)
			}
			var cache map[string]any
			_, ok, err := store.GetUsageCache(ctx, id, &cache)
			if err != nil || !ok {
				t.Fatalf("expected usage cache refreshed after afternoon check-in, ok=%v err=%v", ok, err)
			}
			profileMap, _ := cache["profile"].(map[string]any)
			if profileMap == nil || profileMap["balance"] != "2.5" || profileMap["quota"] != float64(2_500_000) {
				t.Fatalf("expected refreshed balance 2.5 (quota 2500000) in usage_cache, got %+v", profileMap)
			}
			logs, err := store.RecentCheckInLogs(ctx, id, time.Now())
			if err != nil {
				t.Fatalf("RecentCheckInLogs failed: %v", err)
			}
			var succeededLog *storage.CheckInLog
			for i := range logs {
				if logs[i].Outcome == "succeeded" && logs[i].EvidenceLevel == string(provider.EvidenceNetwork) {
					succeededLog = &logs[i]
					break
				}
			}
			if succeededLog == nil {
				t.Fatalf("expected succeeded network check-in log persisted, got logs=%+v", logs)
			}
			if succeededLog.QuotaBefore == nil || *succeededLog.QuotaBefore != 1_000_000 || succeededLog.QuotaAfter == nil || *succeededLog.QuotaAfter != 2_500_000 || succeededLog.Reward != "1.5" {
				t.Fatalf("expected quota_before=1000000 quota_after=2500000 reward=1.5 in log, got %+v", *succeededLog)
			}
		})
	}
}

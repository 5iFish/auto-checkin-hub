package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/account"
	"github.com/5iFish/auto-checkin-hub/internal/auth"
	"github.com/5iFish/auto-checkin-hub/internal/browser"
	"github.com/5iFish/auto-checkin-hub/internal/config"
	"github.com/5iFish/auto-checkin-hub/internal/engine"
	"github.com/5iFish/auto-checkin-hub/internal/llm"
	"github.com/5iFish/auto-checkin-hub/internal/notify"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/provider/newapi"
	"github.com/5iFish/auto-checkin-hub/internal/provider/sub2api"
	"github.com/5iFish/auto-checkin-hub/internal/solver"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
	"github.com/5iFish/auto-checkin-hub/internal/web"
)

func main() {
	configPath := flag.String("config", "config.yaml", "path to YAML configuration file")
	healthcheck := flag.Bool("healthcheck", false, "检查本地 HTTP 服务健康状态并退出")
	flag.Parse()
	if *healthcheck {
		if err := checkHealth(*configPath); err != nil {
			log.Print(err)
			os.Exit(1)
		}
		return
	}
	if err := run(*configPath); err != nil {
		log.Printf("server stopped: %v", err)
		os.Exit(1)
	}
}

func checkHealth(configPath string) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}
	host, port, err := net.SplitHostPort(cfg.Server.Addr)
	if err != nil {
		return err
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	client := &http.Client{Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Get("http://" + net.JoinHostPort(host, port) + "/api/v1/health")
	if err != nil {
		return errors.New("HTTP healthcheck failed")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return errors.New("HTTP healthcheck failed")
	}
	return nil
}

func run(configPath string) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}
	vault, err := storage.LoadOrCreateVault(cfg.DataDir, cfg.MasterKey)
	if err != nil {
		return err
	}
	store, err := storage.Open(cfg.DataDir, vault)
	if err != nil {
		return err
	}
	defer func() {
		if err := store.Close(); err != nil {
			log.Printf("close storage: %v", err)
		}
	}()
	authenticator, err := auth.New(auth.Config{
		AdminToken:    cfg.Auth.AdminToken,
		AdminPassword: cfg.Auth.AdminPassword,
		SessionKey:    vault.DeriveKey("session-signing"),
	})
	if err != nil {
		return fmt.Errorf("initialize console authentication (set ACH_AUTH_ADMIN_TOKEN or ACH_AUTH_ADMIN_PASSWORD): %w", err)
	}

	newAPIProvider := newapi.New(nil)
	registry := provider.NewRegistry(newAPIProvider, sub2api.New(nil))
	vision := storeVision{store: store, options: llm.Options{Timeout: cfg.Solver.VLMTimeout, MaxTokens: cfg.Solver.VLMMaxTokens}}
	cleanupDeprecatedAutoResidentSetting(context.Background(), store)
	browserManager := browser.NewManager(browser.Config{
		DataDir:             cfg.DataDir,
		Binary:              cfg.Browser.Binary,
		Headful:             cfg.Browser.Headful,
		Stealth:             cfg.Browser.Stealth,
		DisableGPU:          cfg.Browser.DisableGPU,
		FingerprintPlatform: cfg.Browser.FingerprintPlatform,
		ResidentIdleTTL:     cfg.Browser.ResidentIdleTTL,
		LoadResidentState: func(accountID int64) ([]byte, error) {
			rt, _, err := store.GetAccountRuntimeState(context.Background(), accountID)
			if err != nil || len(rt.ResidentState) == 0 {
				return nil, err
			}
			return append([]byte(nil), rt.ResidentState...), nil
		},
		SaveResidentState: func(accountID int64, state []byte) error {
			return store.UpdateAccountRuntimeState(context.Background(), accountID, func(rt *storage.AccountRuntimeState) {
				if len(state) == 0 {
					rt.ResidentState = nil
					return
				}
				rt.ResidentState = append(json.RawMessage(nil), state...)
				if cookies := browser.DecodeResidentCookies(state); len(cookies) > 0 {
					rt.BrowserCookies = cookies
				}
			})
		},
		ClearResidentState: func(accountID int64) error {
			return store.ClearAccountBrowserRuntimeState(context.Background(), accountID)
		},
	})
	defer func() {
		if err := browserManager.Close(); err != nil {
			log.Printf("close persistent browsers: %v", err)
		}
	}()
	retainScreenshots, err := resolveEffectiveEvidenceScreenshots(context.Background(), store, cfg.Evidence.SaveScreenshots)
	if err != nil {
		return err
	}
	challengeSolver, err := solver.New(solver.Options{
		Browser:                     browserManager,
		Vision:                      vision,
		Store:                       store,
		Resolve:                     solver.StoreResolver(store),
		Persist:                     solver.StorePersister(store),
		Timeout:                     cfg.Solver.Timeout,
		SaveScreenshots:             retainScreenshots,
		ChallengeTraceRetentionDays: cfg.Evidence.ChallengeTraceRetentionDays,
		ChallengeTraceMaxRows:       cfg.Evidence.ChallengeTraceMaxRows,
	})
	if err != nil {
		return fmt.Errorf("initialize challenge solver: %w", err)
	}
	notifications := notify.New(store, nil)
	runner := engine.NewRunner(store, registry, engine.RunnerOptions{
		ChallengeSolver: challengeSolver,
		OnBatchComplete: func(ctx context.Context, summary engine.BatchSummary) {
			header := fmt.Sprintf("每日签到汇总：成功 %d，已签到 %d，失败 %d", summary.Succeeded, summary.Already, summary.Failed)
			if summary.Unknown > 0 || summary.ChallengeRequired > 0 {
				header = fmt.Sprintf("每日签到汇总：成功 %d，已签到 %d，待人工验证 %d，未确认 %d，失败 %d", summary.Succeeded, summary.Already, summary.ChallengeRequired, summary.Unknown, summary.Failed)
			}
			if summary.Cooling > 0 {
				header += fmt.Sprintf("，等待补签 %d", summary.Cooling)
			}
			lines := []string{header}
			for _, job := range summary.Jobs {
				if job.Status == engine.JobWAFCooldown {
					lines = append(lines, fmt.Sprintf("账号 #%d %s", job.AccountID, job.Message))
					continue
				}
				if job.Status == engine.JobNeedsChallenge {
					lines = append(lines, fmt.Sprintf("账号 #%d 待人工验证：请打开控制台点击「启动人工接管」完成验证", job.AccountID))
					continue
				}
				if job.Reward == "" {
					continue
				}
				reward := formatNotificationReward(job.Reward)
				if job.Already || job.Status == engine.JobAlreadyCheckedIn {
					lines = append(lines, fmt.Sprintf("账号 #%d 今日已签（已入账：%s）", job.AccountID, reward))
				} else {
					lines = append(lines, fmt.Sprintf("账号 #%d 奖励增量：%s", job.AccountID, reward))
				}
			}
			if err := notifications.Send(ctx, strings.Join(lines, "\n")); err != nil {
				log.Printf("send daily notification: %v", err)
			}
		},
		OnAlert: func(ctx context.Context, account storage.Account, message string) {
			if err := notifications.Send(ctx, fmt.Sprintf("异常告警：账号 %s (#%d)：%s", account.Name, account.ID, message)); err != nil {
				log.Printf("send check-in alert: %v", err)
			}
		},
	})
	defer runner.Close()
	effectiveSchedule, err := resolveEffectiveSchedule(context.Background(), store, cfg.Schedule)
	if err != nil {
		return err
	}
	scheduler := engine.NewScheduler(store, runner, effectiveSchedule, engine.SchedulerOptions{})
	accounts := account.NewService(store, registry, runner, scheduler, effectiveSchedule)
	accounts.SetChallengeSolver(challengeSolver)
	prepareTakeover := func(ctx context.Context, accountID int64, preferredURL string) error {
		opts, cookies, targetURL, err := solver.BuildTakeoverSpec(ctx, store, accountID, preferredURL)
		if err != nil {
			return err
		}
		return browserManager.ResumeTakeover(ctx, opts, cookies, targetURL, false, false)
	}
	server := &http.Server{
		Addr: cfg.Server.Addr,
		Handler: web.NewWithOptions(
			cfg, store, authenticator, registry.All(), accounts, browserManager, notifications,
			web.WithEvidencePreferencesCallback(challengeSolver.SetSaveScreenshots),
			web.WithTakeoverPreparer(prepareTakeover),
			web.WithBrowserSlotAcquirer(engine.AcquireBrowserSlot),
		),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	usageSyncDone := make(chan struct{})
	go func() {
		defer close(usageSyncDone)
		accounts.RunScheduledSync(ctx)
	}()
	defer func() {
		stop()
		<-usageSyncDone
	}()
	go func() {
		cleanup := func() {
			if count, err := store.CleanupChallengeTracesWithLimits(ctx, time.Now().UTC(), cfg.Evidence.ChallengeTraceRetentionDays, cfg.Evidence.ChallengeTraceMaxRows); err != nil {
				log.Printf("cleanup challenge audit traces: %v", err)
			} else if count > 0 {
				log.Printf("removed %d expired challenge audit traces", count)
			}
		}
		cleanup()
		ticker := time.NewTicker(24 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				cleanup()
			}
		}
	}()
	go func() {
		if err := scheduler.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
			log.Printf("scheduler stopped: %v", err)
		}
	}()
	serveErr := make(chan error, 1)
	go func() {
		log.Printf("Auto Checkin Hub %s listening on %s", web.Version, cfg.Server.Addr)
		serveErr <- server.ListenAndServe()
	}()
	select {
	case err := <-serveErr:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("HTTP server: %w", err)
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			_ = server.Close()
			return fmt.Errorf("graceful HTTP shutdown: %w", err)
		}
		if err := <-serveErr; !errors.Is(err, http.ErrServerClosed) && err != nil {
			return fmt.Errorf("HTTP server stopped during shutdown: %w", err)
		}
		log.Printf("HTTP server stopped gracefully")
		return nil
	}
}

func cleanupDeprecatedAutoResidentSetting(ctx context.Context, store *storage.Store) {
	if store == nil {
		return
	}
	deleted, err := store.DeleteSetting(ctx, "browser.auto_resident_account_ids")
	if err != nil {
		log.Printf("cleanup deprecated browser.auto_resident_account_ids failed: %v", err)
		return
	}
	if deleted {
		log.Printf("removed deprecated browser.auto_resident_account_ids setting; resident sessions are promoted on-demand only")
	}
}

func resolveEffectiveEvidenceScreenshots(ctx context.Context, store *storage.Store, fallback bool) (bool, error) {
	if store == nil {
		return fallback, nil
	}
	var saved storage.EvidencePreferences
	found, err := store.GetSetting(ctx, storage.EvidencePreferencesSettingKey, &saved)
	if err != nil {
		return false, fmt.Errorf("load saved evidence preferences: %w", err)
	}
	if !found {
		return fallback, nil
	}
	return saved.RetainRedactedScreenshots, nil
}

func resolveEffectiveSchedule(ctx context.Context, store *storage.Store, fallback config.ScheduleConfig) (config.ScheduleConfig, error) {
	if store == nil {
		return fallback, nil
	}
	var saved config.ScheduleConfig
	found, err := store.GetSetting(ctx, "schedule", &saved)
	if err != nil {
		return config.ScheduleConfig{}, fmt.Errorf("load saved schedule: %w", err)
	}
	if !found {
		return fallback, nil
	}
	if _, err := time.Parse("15:04", saved.CheckInAt); err != nil {
		return config.ScheduleConfig{}, fmt.Errorf("invalid saved schedule.checkin_at: %w", err)
	}
	if saved.JitterMinutes < 0 || saved.JitterMinutes > 1440 {
		return config.ScheduleConfig{}, errors.New("invalid saved schedule.jitter_minutes")
	}
	if _, err := time.LoadLocation(saved.Timezone); err != nil {
		return config.ScheduleConfig{}, fmt.Errorf("invalid saved schedule.timezone: %w", err)
	}
	saved = saved.WithLimitsFrom(fallback)
	if err := config.NormalizeSchedule(saved).ValidateLimits(); err != nil {
		return config.ScheduleConfig{}, fmt.Errorf("invalid saved schedule: %w", err)
	}
	return saved, nil
}

func formatNotificationReward(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if strings.HasPrefix(trimmed, "$") || strings.Contains(strings.ToLower(trimmed), "quota") || strings.Contains(strings.ToLower(trimmed), "usd") {
		return trimmed
	}
	return "$" + trimmed
}

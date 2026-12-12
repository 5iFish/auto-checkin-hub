package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/account"
	"github.com/5iFish/auto-checkin-hub/internal/auth"
	"github.com/5iFish/auto-checkin-hub/internal/config"
	"github.com/5iFish/auto-checkin-hub/internal/engine"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/provider/newapi"
	"github.com/5iFish/auto-checkin-hub/internal/provider/sub2api"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
	"github.com/5iFish/auto-checkin-hub/internal/web"
)

func main() {
	configPath := flag.String("config", "config.yaml", "path to YAML configuration file")
	flag.Parse()
	if err := run(*configPath); err != nil {
		log.Printf("server stopped: %v", err)
		os.Exit(1)
	}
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
	runner := engine.NewRunner(store, registry, engine.RunnerOptions{})
	scheduler := engine.NewScheduler(store, runner, cfg.Schedule, engine.SchedulerOptions{})
	accounts := account.NewService(store, registry, runner, scheduler, cfg.Schedule)
	server := &http.Server{
		Addr:              cfg.Server.Addr,
		Handler:           web.NewWithAccounts(cfg, store, authenticator, registry.All(), accounts),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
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

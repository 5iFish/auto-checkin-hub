package account

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/engine"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

type challengeOnceProvider struct {
	challengeIssued atomic.Bool
}

func (p *challengeOnceProvider) Type() provider.SiteType { return provider.SiteNewAPI }
func (p *challengeOnceProvider) Capabilities() provider.SiteCapabilities {
	return provider.SiteCapabilities{CheckIn: true, Usage: true, TokenAuth: true}
}
func (p *challengeOnceProvider) Validate(context.Context, provider.SiteAccount) error { return nil }
func (p *challengeOnceProvider) TestConnection(context.Context, provider.Session) (provider.ConnectionInfo, error) {
	return provider.ConnectionInfo{}, nil
}
func (p *challengeOnceProvider) CheckIn(context.Context, provider.Session) (provider.CheckInResult, error) {
	return provider.CheckInResult{}, nil
}

type testChallengeError struct {
	req provider.ChallengeRequest
}

func (e testChallengeError) Error() string                               { return "challenge required" }
func (e testChallengeError) Unwrap() error                               { return provider.ErrChallengeRequired }
func (e testChallengeError) ChallengeRequest() provider.ChallengeRequest { return e.req }

func (p *challengeOnceProvider) GetProfile(ctx context.Context, session provider.Session) (provider.AccountProfile, error) {
	if _, ok := provider.ChallengeFromContext(ctx); !ok && !p.challengeIssued.Swap(true) {
		return provider.AccountProfile{}, testChallengeError{req: provider.ChallengeRequest{
			Type: provider.ChallengeWAF,
			URL:  session.Account.BaseURL + "/api/user/self",
		}}
	}
	return provider.AccountProfile{Username: "alice", Quota: 500000, Balance: "1.00"}, nil
}
func (p *challengeOnceProvider) GetUsage(context.Context, provider.Session) (provider.UsageSnapshot, error) {
	return provider.UsageSnapshot{}, nil
}

type blockingTestSolver struct {
	entered chan struct{}
	calls   atomic.Int32
}

func (s *blockingTestSolver) Solve(_ context.Context, _ provider.ChallengeRequest) (provider.ChallengeSolution, error) {
	s.calls.Add(1)
	if s.entered != nil {
		select {
		case s.entered <- struct{}{}:
		default:
		}
	}
	return provider.ChallengeSolution{Cookies: map[string]string{"cf_clearance": "ok"}}, nil
}

func TestRefreshChallengeSolvingSerializesWithEngineBrowserSlot(t *testing.T) {
	ctx := context.Background()
	store := testSub2Store(t)
	prov := &challengeOnceProvider{}
	registry := provider.NewRegistry(prov)
	service := NewService(store, registry, nil, nil)
	solver := &blockingTestSolver{entered: make(chan struct{}, 2)}
	service.SetChallengeSolver(solver)

	view, err := service.Create(ctx, Input{
		Name:     "slot-serialized-refresh",
		SiteType: provider.SiteNewAPI,
		BaseURL:  "https://slot.example.test",
		Secrets:  map[string]string{"pat": "tok"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Hold the process-wide browser slot as if a check-in job is actively running Chromium.
	releaseSlot, err := engine.AcquireBrowserSlot(ctx)
	if err != nil {
		t.Fatalf("AcquireBrowserSlot failed: %v", err)
	}
	released := false
	defer func() {
		if !released {
			releaseSlot()
		}
	}()

	// A Refresh whose context expires while waiting for the browser slot must abort without calling Solve.
	shortCtx, cancel := context.WithTimeout(ctx, 80*time.Millisecond)
	defer cancel()
	if _, err := service.Refresh(shortCtx, view.ID); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected Refresh to fail with DeadlineExceeded while browser slot held, got: %v", err)
	}
	if solver.calls.Load() != 0 {
		t.Fatalf("solver.Solve must not run while engine browser slot is held, got %d calls", solver.calls.Load())
	}

	// Reset challenge trigger and start Refresh concurrently while slot is still held.
	prov.challengeIssued.Store(false)
	done := make(chan error, 1)
	go func() {
		_, refreshErr := service.Refresh(ctx, view.ID)
		done <- refreshErr
	}()

	select {
	case <-solver.entered:
		t.Fatal("solver.Solve entered before browser slot was released")
	case <-time.After(100 * time.Millisecond):
	}

	// Release slot: Refresh must now acquire the slot, solve the challenge, complete, and release the slot.
	releaseSlot()
	released = true

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Refresh failed after browser slot released: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Refresh after browser slot released")
	}
	if solver.calls.Load() != 1 {
		t.Fatalf("expected exactly 1 Solve call, got %d", solver.calls.Load())
	}

	// Verify Refresh released the browser slot afterwards.
	recheckCtx, recheckCancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer recheckCancel()
	releaseAfter, err := engine.AcquireBrowserSlot(recheckCtx)
	if err != nil {
		t.Fatalf("browser slot was not released after Refresh completed: %v", err)
	}
	releaseAfter()
}

type expiringChallengeProvider struct {
	challengeOnceProvider
	ttl time.Duration
}

func (p *expiringChallengeProvider) GetProfile(ctx context.Context, session provider.Session) (provider.AccountProfile, error) {
	if _, ok := provider.ChallengeFromContext(ctx); !ok && !p.challengeIssued.Swap(true) {
		return provider.AccountProfile{}, testChallengeError{req: provider.ChallengeRequest{
			Type:      provider.ChallengeWAF,
			URL:       session.Account.BaseURL + "/api/user/self",
			ExpiresAt: time.Now().Add(p.ttl),
		}}
	}
	return provider.AccountProfile{Username: "alice", Quota: 500000, Balance: "1.00"}, nil
}

type expiryCheckingSolver struct {
	expired atomic.Bool
}

func (s *expiryCheckingSolver) Solve(_ context.Context, req provider.ChallengeRequest) (provider.ChallengeSolution, error) {
	if !req.ExpiresAt.IsZero() && !req.ExpiresAt.After(time.Now()) {
		s.expired.Store(true)
		return provider.ChallengeSolution{}, errors.New("交互请求已过期")
	}
	return provider.ChallengeSolution{Cookies: map[string]string{"cf_clearance": "ok"}}, nil
}

func TestRefreshRefreshesChallengeRequestTTLAfterSlotWait(t *testing.T) {
	ctx := context.Background()
	store := testSub2Store(t)
	prov := &expiringChallengeProvider{ttl: 50 * time.Millisecond}
	service := NewService(store, provider.NewRegistry(prov), nil, nil)
	solver := &expiryCheckingSolver{}
	service.SetChallengeSolver(solver)

	view, err := service.Create(ctx, Input{
		Name:     "slot-ttl-refresh",
		SiteType: provider.SiteNewAPI,
		BaseURL:  "https://slot-ttl.example.test",
		Secrets:  map[string]string{"pat": "tok"},
	})
	if err != nil {
		t.Fatal(err)
	}

	releaseSlot, err := engine.AcquireBrowserSlot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := service.Refresh(ctx, view.ID)
		done <- err
	}()
	// Wait longer than the initial 50ms request TTL while holding the browser slot.
	time.Sleep(110 * time.Millisecond)
	releaseSlot()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("expected Refresh to succeed with refreshed challenge TTL, got: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Refresh")
	}
	if solver.expired.Load() {
		t.Fatal("Refresh passed an expired ChallengeRequest to solver after waiting on browser slot")
	}
}

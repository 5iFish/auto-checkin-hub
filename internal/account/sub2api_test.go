package account

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/provider/newapi"
	"github.com/5iFish/auto-checkin-hub/internal/provider/sub2api"
	"github.com/5iFish/auto-checkin-hub/internal/solver"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

func testSub2Store(t *testing.T) *storage.Store {
	t.Helper()
	vault, err := storage.NewVault(bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	store, err := storage.Open(t.TempDir(), vault)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

type manualRefreshSolver struct{}

func (manualRefreshSolver) Solve(context.Context, provider.ChallengeRequest) (provider.ChallengeSolution, error) {
	return provider.ChallengeSolution{}, &solver.ClassifiedError{Category: "manual_verification_required", Message: "网站交互验证待人工处理，签到结果尚未确认"}
}

func TestRefreshPreservesManualVerificationErrorClassification(t *testing.T) {
	ctx := context.Background()
	store := testSub2Store(t)
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("cf-chl challenge-platform"))
	}))
	defer site.Close()
	id, err := store.CreateAccountWithOptions(ctx, storage.AccountInput{Name: "refresh", SiteType: string(provider.SiteNewAPI), BaseURL: site.URL, Enabled: true, AuthMode: "token", CheckInMode: "api"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutCredential(ctx, id, "access_token", []byte("local-access-token"), 0); err != nil {
		t.Fatal(err)
	}
	service := NewService(store, provider.NewRegistry(newapi.New(nil)), nil, nil)
	service.SetChallengeSolver(manualRefreshSolver{})
	_, err = service.Refresh(ctx, id)
	if !errors.Is(err, provider.ErrManualVerificationRequired) || strings.Contains(err.Error(), "签到") || !strings.Contains(err.Error(), "刷新") {
		t.Fatalf("refresh should retain manual-verification classification without check-in messaging: %v", err)
	}
}

type challengeRefreshProvider struct {
	provider.SiteProvider
	stage string
}

func (challengeRefreshProvider) Type() provider.SiteType { return provider.SiteNewAPI }
func (challengeRefreshProvider) GetProfile(context.Context, provider.Session) (provider.AccountProfile, error) {
	return provider.AccountProfile{UserID: "7", Username: "user", Quota: 100}, nil
}
func (challengeRefreshProvider) GetUsage(context.Context, provider.Session) (provider.UsageSnapshot, error) {
	return provider.UsageSnapshot{}, nil
}
func (p challengeRefreshProvider) GetUsageStats(context.Context, provider.Session) (provider.UsageStats, error) {
	if p.stage == "stats" {
		return provider.UsageStats{}, refreshStageChallenge()
	}
	return provider.UsageStats{}, nil
}
func (p challengeRefreshProvider) GetModels(context.Context, provider.Session) ([]string, error) {
	if p.stage == "models" {
		return nil, refreshStageChallenge()
	}
	return []string{}, nil
}
func refreshStageChallenge() error {
	return &newapi.ChallengeError{Challenge: provider.ChallengeRequest{Site: provider.SiteNewAPI, Type: provider.ChallengeWAF, URL: "https://site.test"}}
}

func TestRefreshPreservesManualVerificationFromStatsAndModelsStages(t *testing.T) {
	ctx := context.Background()
	for _, stage := range []string{"stats", "models"} {
		t.Run(stage, func(t *testing.T) {
			store := testSub2Store(t)
			id, err := store.CreateAccountWithOptions(ctx, storage.AccountInput{Name: "refresh", SiteType: string(provider.SiteNewAPI), BaseURL: "https://site.test", Enabled: true, AuthMode: "token", CheckInMode: "api"})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := store.PutCredential(ctx, id, "access_token", []byte("secret-access-token"), 0); err != nil {
				t.Fatal(err)
			}
			service := NewService(store, provider.NewRegistry(challengeRefreshProvider{stage: stage}), nil, nil)
			service.SetChallengeSolver(manualRefreshSolver{})
			_, err = service.Refresh(ctx, id)
			if !errors.Is(err, provider.ErrManualVerificationRequired) || strings.Contains(err.Error(), "签到") || !strings.Contains(err.Error(), "刷新") {
				t.Fatalf("%s refresh must preserve manual-verification classification: %v", stage, err)
			}
		})
	}
}

func TestSub2APICredentialsCASPersistEvenAfterDownstreamFailure(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprint(fail), func(t *testing.T) {
			site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var data any
				switch r.URL.Path {
				case "/api/v1/auth/refresh":
					data = map[string]any{"access_token": "new-access", "refresh_token": "new-refresh", "expires_in": 3600}
				case "/api/v1/auth/me":
					if fail {
						w.WriteHeader(500)
						return
					}
					data = map[string]any{"id": 1, "balance": "1.25"}
				default:
					http.NotFound(w, r)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": data})
			}))
			defer site.Close()
			store := testSub2Store(t)
			service := NewService(store, provider.NewRegistry(sub2api.New(site.Client())), nil, nil)
			a, err := service.Create(context.Background(), Input{Name: "sub2", SiteType: provider.SiteSub2API, BaseURL: site.URL, Secrets: map[string]string{"access_token": "old-access", "refresh_token": "old-refresh"}})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := store.PutAccountRuntimeStateCAS(context.Background(), a.ID, storage.AccountRuntimeState{AccessExpiresAt: time.Now().Add(-time.Minute).Unix()}, 0); err != nil {
				t.Fatal(err)
			}
			cache, err := service.Refresh(context.Background(), a.ID)
			if fail && err == nil || !fail && err != nil {
				t.Fatalf("refresh: %+v %v", cache, err)
			}
			for key, want := range map[string]string{"access_token": "new-access", "refresh_token": "new-refresh"} {
				stored, err := store.GetCredential(context.Background(), a.ID, key)
				if err != nil || string(stored.Value) != want || stored.Version != 2 {
					t.Fatalf("CAS persistence for %s: version=%d err=%v", key, stored.Version, err)
				}
			}
		})
	}
}

func TestSub2APIRotationRejectsStaleCAS(t *testing.T) {
	store := testSub2Store(t)
	var id int64
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/auth/refresh":
			_, err := store.PutCredential(context.Background(), id, "refresh_token", []byte("other-session"), 1)
			if err != nil {
				t.Error(err)
			}
			fmt.Fprint(w, `{"code":0,"data":{"access_token":"our-new-access","refresh_token":"our-new-refresh","expires_in":3600}}`)
		case "/api/v1/auth/me":
			fmt.Fprint(w, `{"code":0,"data":{"id":1,"balance":1}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer site.Close()
	service := NewService(store, provider.NewRegistry(sub2api.New(site.Client())), nil, nil)
	a, err := service.Create(context.Background(), Input{Name: "sub2", SiteType: provider.SiteSub2API, BaseURL: site.URL, Secrets: map[string]string{"access_token": "old", "refresh_token": "old-refresh"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutAccountRuntimeStateCAS(context.Background(), a.ID, storage.AccountRuntimeState{AccessExpiresAt: 1}, 0); err != nil {
		t.Fatal(err)
	}
	id = a.ID
	_, err = service.Refresh(context.Background(), id)
	if !errors.Is(err, storage.ErrVersionConflict) {
		t.Fatalf("expected CAS conflict: %v", err)
	}
	access, _ := store.GetCredential(context.Background(), id, "access_token")
	refresh, _ := store.GetCredential(context.Background(), id, "refresh_token")
	if string(access.Value) != "old" || string(refresh.Value) != "other-session" {
		t.Fatal("CAS bundle partially persisted or overwrote concurrent credentials")
	}
}

func TestSub2APIAccountBindingValidation(t *testing.T) {
	service := NewService(testSub2Store(t), provider.NewRegistry(sub2api.New(nil)), nil, nil)
	for _, input := range []Input{
		{Name: "refresh-only", AuthMode: "token", Secrets: map[string]string{"refresh_token": "refresh"}},
		{Name: "email", AuthMode: "password", Secrets: map[string]string{"email": "person@example.test", "password": "secret"}},
		{Name: "browser", AuthMode: "token", CheckInMode: "browser_action", Config: &storage.AccountConfig{CheckIn: storage.CheckInConfig{APIPath: "/custom"}}, Secrets: map[string]string{"access_token": "token"}},
	} {
		input.SiteType = provider.SiteSub2API
		input.BaseURL = "https://example.test"
		if _, err := service.Create(context.Background(), input); err != nil {
			t.Errorf("binding %s: %v", input.Name, err)
		}
	}
	_, err := service.Create(context.Background(), Input{
		Name: "invalid", SiteType: provider.SiteSub2API, BaseURL: "https://example.test",
		Config:  &storage.AccountConfig{CheckIn: storage.CheckInConfig{APIPath: "//evil.test/"}},
		Secrets: map[string]string{"access_token": "token"},
	})
	if err == nil {
		t.Fatal("untrusted check-in path accepted")
	}
}

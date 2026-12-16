package engine

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/browser"
	"github.com/5iFish/auto-checkin-hub/internal/llm"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/provider/proxytest"
	"github.com/5iFish/auto-checkin-hub/internal/solver"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

func TestRunnerUsesAccountBoundProxy(t *testing.T) {
	ctx := context.Background()
	store := testEngineStore(t)
	id := addTestAccount(t, store)
	proxy := proxytest.NewHTTPProxy(t, "user", "pass")
	proxyID, err := store.CreateProxy(ctx, storage.Proxy{Name: "bound", URL: proxy.URL, Username: "user", Password: "pass", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateAccount(ctx, id, storage.AccountInput{
		Name: "sample", SiteType: "newapi", BaseURL: "http://127.0.0.1:8000", Enabled: true,
		AuthMode: "token", CheckInMode: "api", CheckInAt: "09:15", JitterMinutes: 3, Timezone: "Asia/Shanghai", ProxyID: proxyID,
	}); err != nil {
		t.Fatal(err)
	}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Proxy-Used") != "1" {
			t.Error("engine request bypassed the account-bound proxy")
		}
		fmt.Fprint(w, "ok")
	}))
	defer target.Close()
	p := fakeProvider{run: func(ctx context.Context, _ provider.Session) (provider.CheckInResult, error) {
		client := provider.ApplyProxyTransport(ctx, &http.Client{Timeout: 5 * time.Second})
		response, err := client.Get(target.URL)
		if err != nil {
			return provider.CheckInResult{}, err
		}
		_ = response.Body.Close()
		return provider.CheckInResult{Succeeded: true, Message: "proxied", CheckedAt: time.Now()}, nil
	}}
	runner := newTestRunner(store, p, nil)
	job, err := runner.Enqueue(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	finished := awaitJob(t, runner, job.ID)
	if finished.Status != JobSucceeded || proxy.Requests() == 0 {
		t.Fatalf("bound proxy was not used: job=%+v requests=%d", finished, proxy.Requests())
	}
}

type proxyScopeChallenge struct{ testChallenge }

func (proxyScopeChallenge) ChallengeRequest() provider.ChallengeRequest {
	return provider.ChallengeRequest{
		Site:     provider.SiteNewAPI,
		URL:      "https://site.test/console",
		Metadata: map[string]string{"action": "browser_action"},
	}
}

type proxyScopeBrowser struct {
	mu    sync.Mutex
	opens []browser.OpenOptions
}

func (b *proxyScopeBrowser) Open(_ context.Context, opts browser.OpenOptions) (browser.Session, error) {
	b.mu.Lock()
	b.opens = append(b.opens, opts)
	b.mu.Unlock()
	return &proxyScopeSession{}, nil
}

func (b *proxyScopeBrowser) snapshotOpens() []browser.OpenOptions {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]browser.OpenOptions(nil), b.opens...)
}

type proxyScopeSession struct{}

func (*proxyScopeSession) Navigate(context.Context, string) error              { return nil }
func (*proxyScopeSession) SetCookies(context.Context, []browser.Cookie) error  { return nil }
func (*proxyScopeSession) Snapshot(context.Context) (browser.Snapshot, error)  { return browser.Snapshot{}, nil }
func (*proxyScopeSession) Execute(context.Context, llm.Decision) error         { return nil }
func (*proxyScopeSession) FillLogin(context.Context, browser.LoginInput) (bool, error) {
	return false, nil
}
func (*proxyScopeSession) Cookies(context.Context, []string) ([]browser.Cookie, error) {
	return nil, nil
}
func (*proxyScopeSession) Close() error { return nil }
func (*proxyScopeSession) Observe(context.Context, browser.Goal) (browser.State, error) {
	return browser.State{
		URL:             "https://site.test/console",
		Ready:           true,
		DocumentStatus:  http.StatusOK,
		Completed:       true,
		Outcome:         provider.CheckInOutcomeSucceeded,
		EvidenceLevel:   provider.EvidenceNetwork,
		EvidenceSummary: "verified",
	}, nil
}

func TestRunnerProxyScopeIsolation(t *testing.T) {
	ctx := context.Background()
	store := testEngineStore(t)

	healthyProxy := proxytest.NewHTTPProxy(t, "u", "p")
	unhealthyProxy := proxytest.NewHTTPProxy(t, "u2", "p2")

	unhealthyProxyID, err := store.CreateProxy(ctx, storage.Proxy{
		Name: "unhealthy-pool", URL: unhealthyProxy.URL, Username: "u2", Password: "p2",
		Enabled: true, FailureCount: 3, Healthy: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	healthyProxyID, err := store.CreateProxy(ctx, storage.Proxy{
		Name: "healthy-pool", URL: healthyProxy.URL, Username: "u", Password: "p",
		Enabled: true, Healthy: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	disabledProxyID, err := store.CreateProxy(ctx, storage.Proxy{
		Name: "disabled-pool", URL: healthyProxy.URL, Username: "u", Password: "p",
		Enabled: false,
	})
	if err != nil {
		t.Fatal(err)
	}

	createAcc := func(name string, proxyID int64) int64 {
		t.Helper()
		id, createErr := store.CreateAccountWithOptions(ctx, storage.AccountInput{
			Name: name, SiteType: "newapi", BaseURL: "https://site.test", Enabled: true,
			AuthMode: "token", CheckInMode: "browser_action", CheckInAt: "09:00", Timezone: "Asia/Shanghai", ProxyID: proxyID,
		})
		if createErr != nil {
			t.Fatal(createErr)
		}
		return id
	}
	unboundID := createAcc("unbound-direct", 0)
	boundUnhealthyID := createAcc("bound-unhealthy", unhealthyProxyID)
	boundHealthyID := createAcc("bound-healthy", healthyProxyID)
	boundDisabledID := createAcc("bound-disabled", disabledProxyID)

	var directHits, proxiedHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Proxy-Used") == "1" {
			proxiedHits.Add(1)
		} else {
			directHits.Add(1)
		}
		fmt.Fprint(w, "ok")
	}))
	defer target.Close()

	browserFactory := &proxyScopeBrowser{}
	challengeSolver, err := solver.New(solver.Options{
		Browser: browserFactory,
		Store:   store,
		Sleep:   noSleep,
		Resolve: func(_ context.Context, req provider.ChallengeRequest) (solver.Access, error) {
			return solver.Access{
				AccountID:      req.AccountID,
				ProfileKey:     fmt.Sprintf("acc-%d", req.AccountID),
				AllowedOrigins: []string{"https://site.test"},
				Goal:           browser.Goal{Kind: "browser_action"},
			}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	p := fakeProvider{run: func(ctx context.Context, _ provider.Session) (provider.CheckInResult, error) {
		if solution, ok := provider.ChallengeFromContext(ctx); ok && solution.ActionCompleted {
			return provider.CheckInResult{
				Succeeded:     true,
				Outcome:       solution.ActionOutcome,
				EvidenceLevel: solution.EvidenceLevel,
				Message:       "browser ok",
				CheckedAt:     time.Now(),
			}, nil
		}
		client := provider.ApplyProxyTransport(ctx, &http.Client{Timeout: 5 * time.Second})
		resp, reqErr := client.Get(target.URL)
		if reqErr != nil {
			return provider.CheckInResult{}, reqErr
		}
		_ = resp.Body.Close()
		return provider.CheckInResult{}, proxyScopeChallenge{}
	}}
	runner := newTestRunner(store, p, challengeSolver)
	defer runner.Close()

	// 1. Unbound account succeeds directly on both HTTP and browser despite unhealthy/healthy unbound proxies.
	job, err := runner.Enqueue(ctx, unboundID)
	if err != nil {
		t.Fatal(err)
	}
	finished := awaitJob(t, runner, job.ID)
	opens := browserFactory.snapshotOpens()
	if finished.Status != JobSucceeded || directHits.Load() != 1 || proxiedHits.Load() != 0 || healthyProxy.Requests() != 0 || unhealthyProxy.Requests() != 0 || len(opens) != 1 || opens[0].Proxy != nil {
		t.Fatalf("unbound account did not stay direct: job=%+v direct=%d proxied=%d opens=%+v", finished, directHits.Load(), proxiedHits.Load(), opens)
	}

	// 2. Account explicitly bound to an unhealthy proxy fails in solver and never opens browser directly.
	job, err = runner.Enqueue(ctx, boundUnhealthyID)
	if err != nil {
		t.Fatal(err)
	}
	finished = awaitJob(t, runner, job.ID)
	opens = browserFactory.snapshotOpens()
	if finished.Status != JobFailed || !strings.Contains(finished.Error, "禁止静默直连") || len(opens) != 1 {
		t.Fatalf("bound unhealthy proxy must fail without silent direct browser open: job=%+v opens=%d", finished, len(opens))
	}

	// 3. Account explicitly bound to a disabled proxy fails before HTTP or browser calls.
	beforeHits := directHits.Load() + proxiedHits.Load()
	job, err = runner.Enqueue(ctx, boundDisabledID)
	if err != nil {
		t.Fatal(err)
	}
	finished = awaitJob(t, runner, job.ID)
	if finished.Status != JobFailed || directHits.Load()+proxiedHits.Load() != beforeHits || len(browserFactory.snapshotOpens()) != 1 {
		t.Fatalf("bound disabled proxy must fail before network/browser calls: job=%+v", finished)
	}

	// 4. Account explicitly bound to a healthy proxy uses that proxy for both HTTP and browser.
	job, err = runner.Enqueue(ctx, boundHealthyID)
	if err != nil {
		t.Fatal(err)
	}
	finished = awaitJob(t, runner, job.ID)
	opens = browserFactory.snapshotOpens()
	if finished.Status != JobSucceeded || healthyProxy.Requests() == 0 || len(opens) != 2 || opens[1].Proxy == nil || opens[1].Proxy.URL != healthyProxy.URL {
		t.Fatalf("bound healthy proxy was not used end-to-end: job=%+v healthyReqs=%d opens=%+v", finished, healthyProxy.Requests(), opens)
	}
}

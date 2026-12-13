package engine_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/account"
	"github.com/5iFish/auto-checkin-hub/internal/browser"
	"github.com/5iFish/auto-checkin-hub/internal/engine"
	"github.com/5iFish/auto-checkin-hub/internal/llm"
	"github.com/5iFish/auto-checkin-hub/internal/notify"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/provider/newapi"
	"github.com/5iFish/auto-checkin-hub/internal/provider/sub2api"
	"github.com/5iFish/auto-checkin-hub/internal/solver"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

type solvedBrowser struct {
	site  string
	opens atomic.Int32
}

func (b *solvedBrowser) Open(_ context.Context, options browser.OpenOptions) (browser.Session, error) {
	b.opens.Add(1)
	return &solvedSession{site: b.site}, nil
}

type solvedSession struct{ site string }

func (s *solvedSession) Navigate(context.Context, string) error             { return nil }
func (s *solvedSession) SetCookies(context.Context, []browser.Cookie) error { return nil }
func (s *solvedSession) Observe(context.Context, browser.Goal) (browser.State, error) {
	return browser.State{URL: s.site, Ready: true, Completed: true}, nil
}
func (s *solvedSession) Snapshot(context.Context) (browser.Snapshot, error) {
	return browser.Snapshot{}, nil
}
func (s *solvedSession) Execute(context.Context, llm.Decision) error { return nil }
func (s *solvedSession) FillLogin(context.Context, browser.LoginInput) (bool, error) {
	return false, nil
}
func (s *solvedSession) Cookies(context.Context, []string) ([]browser.Cookie, error) {
	u, _ := url.Parse(s.site)
	return []browser.Cookie{{Name: "clearance", Value: "rotated-clearance", Domain: u.Hostname(), Path: "/"}}, nil
}
func (s *solvedSession) Close() error { return nil }

func TestHTTPChallengeSolverVaultCheckInNotification(t *testing.T) {
	for _, siteType := range []provider.SiteType{provider.SiteNewAPI, provider.SiteSub2API} {
		t.Run(string(siteType), func(t *testing.T) {
			vault, _ := storage.NewVault(bytes.Repeat([]byte{4}, 32))
			store, err := storage.Open(t.TempDir(), vault)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			ctx := context.Background()
			var posts atomic.Int32
			site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !strings.Contains(r.Header.Get("Cookie"), "clearance=rotated-clearance") {
					w.WriteHeader(403)
					io.WriteString(w, "<html>cf-chl challenge-platform</html>")
					return
				}
				var data any
				switch r.URL.Path {
				case "/api/user/self":
					data = map[string]any{"id": 1, "username": "test", "quota": 100}
				case "/api/v1/auth/me":
					data = map[string]any{"id": 1, "username": "test", "balance": 1}
				case "/api/user/checkin", "/api/v1/user/checkin":
					if r.Method == "POST" {
						posts.Add(1)
						data = map[string]any{"quota_awarded": 10, "reward": 10}
					} else {
						data = map[string]any{"enabled": true, "stats": map[string]bool{"checked_in_today": false}, "checked_in_today": false}
					}
				default:
					http.NotFound(w, r)
					return
				}
				json.NewEncoder(w).Encode(map[string]any{"success": true, "data": data})
			}))
			defer site.Close()
			id, err := store.CreateAccount(ctx, "integration", string(siteType), site.URL)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := store.PutCredential(ctx, id, "access_token", []byte("test-token"), 0); err != nil {
				t.Fatal(err)
			}
			delivered := make(chan struct{}, 2)
			sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				data, _ := io.ReadAll(r.Body)
				if !bytes.Contains(data, []byte("成功 1")) {
					t.Errorf("unexpected notification %s", data)
				}
				delivered <- struct{}{}
				io.WriteString(w, `{}`)
			}))
			defer sink.Close()
			_, err = store.CreateNotifyChannel(ctx, storage.NotifyChannel{Name: "sink", Type: "webhook", Enabled: true, Secrets: map[string]string{"webhook_url": sink.URL}})
			if err != nil {
				t.Fatal(err)
			}
			factory := &solvedBrowser{site: site.URL}
			challengeSolver, err := solver.New(solver.Options{Browser: factory, Store: store, Resolve: solver.StoreResolver(store), Persist: solver.StorePersister(store), PollInterval: time.Millisecond})
			if err != nil {
				t.Fatal(err)
			}
			notifier := notify.New(store, sink.Client())
			var p provider.SiteProvider = newapi.New(site.Client())
			if siteType == provider.SiteSub2API {
				p = sub2api.New(site.Client())
			}
			runner := engine.NewRunner(store, provider.NewRegistry(p), engine.RunnerOptions{ChallengeSolver: challengeSolver, Sleeper: func(context.Context, time.Duration) error { return nil }, OnBatchComplete: func(ctx context.Context, summary engine.BatchSummary) {
				if summary.Succeeded != 1 || len(summary.Jobs) != 1 || summary.Jobs[0].Reward == "" {
					t.Errorf("bad summary %+v", summary)
				}
				if err := notifier.Send(ctx, "成功 1，已签 0，失败 0"); err != nil {
					t.Error(err)
				}
			}})
			jobs, err := runner.RunAll(ctx)
			if err != nil || len(jobs) != 1 {
				t.Fatalf("jobs=%v err=%v", jobs, err)
			}
			select {
			case <-delivered:
			case <-time.After(5 * time.Second):
				t.Fatalf("notification not delivered; jobs=%+v", runner.Jobs())
			}
			if factory.opens.Load() != 1 || posts.Load() != 1 {
				t.Fatalf("opens=%d posts=%d", factory.opens.Load(), posts.Load())
			}
			record, err := store.GetCredential(ctx, id, "cookie")
			if err != nil || !strings.Contains(string(record.Value), "rotated-clearance") {
				t.Fatalf("cookie not persisted: %v", err)
			}
			traces, err := store.ListChallengeTraces(ctx, id, time.Time{}, 100)
			if err != nil || len(traces) == 0 || traces[0].AccountID != id {
				t.Fatalf("trace missing: %v", err)
			}
			// 刷新链路使用同一 Solver：清空 Cookie 后自动回写，CAS 不冲突。
			if _, err := store.PutCredential(ctx, id, "cookie", nil, record.Version); err != nil {
				t.Fatal(err)
			}
			service := account.NewService(store, provider.NewRegistry(p), runner, nil)
			service.SetChallengeSolver(challengeSolver)
			if _, err := service.Refresh(ctx, id); err != nil {
				t.Fatal(err)
			}
			if factory.opens.Load() < 2 {
				t.Fatal("account refresh did not solve challenge")
			}
		})
	}
}

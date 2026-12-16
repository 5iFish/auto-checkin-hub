package engine_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/browser"
	"github.com/5iFish/auto-checkin-hub/internal/engine"
	"github.com/5iFish/auto-checkin-hub/internal/llm"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/provider/newapi"
	"github.com/5iFish/auto-checkin-hub/internal/provider/sub2api"
	"github.com/5iFish/auto-checkin-hub/internal/solver"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

type solvedBrowser struct {
	site        string
	opens       atomic.Int32
	cookieReads atomic.Int32
}

func (b *solvedBrowser) Open(_ context.Context, options browser.OpenOptions) (browser.Session, error) {
	b.opens.Add(1)
	return &solvedSession{site: b.site, cookieReads: &b.cookieReads}, nil
}

type solvedSession struct {
	site        string
	cookieReads *atomic.Int32
}

func (s *solvedSession) Navigate(context.Context, string) error             { return nil }
func (s *solvedSession) SetCookies(context.Context, []browser.Cookie) error { return nil }
func (s *solvedSession) Observe(context.Context, browser.Goal) (browser.State, error) {
	return browser.State{URL: s.site, Ready: true, Challenge: true}, nil
}
func (s *solvedSession) Snapshot(context.Context) (browser.Snapshot, error) {
	return browser.Snapshot{}, nil
}
func (s *solvedSession) Execute(context.Context, llm.Decision) error { return nil }
func (s *solvedSession) FillLogin(context.Context, browser.LoginInput) (bool, error) {
	return false, nil
}
func (s *solvedSession) Cookies(context.Context, []string) ([]browser.Cookie, error) {
	if s.cookieReads != nil {
		s.cookieReads.Add(1)
	}
	return nil, nil
}
func (s *solvedSession) Close() error { return nil }

func TestHTTPChallengeStopsForManualVerification(t *testing.T) {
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
			var requests atomic.Int32
			site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.Method == http.MethodPost {
					posts.Add(1)
				}
				w.WriteHeader(http.StatusForbidden)
				io.WriteString(w, "<html>cf-chl challenge-platform</html>")
			}))
			defer site.Close()
			id, err := store.CreateAccount(ctx, "integration", string(siteType), site.URL)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := store.PutCredential(ctx, id, "access_token", []byte("test-token"), 0); err != nil {
				t.Fatal(err)
			}
			factory := &solvedBrowser{site: site.URL}
			challengeSolver, err := solver.New(solver.Options{Browser: factory, Store: store, Resolve: solver.StoreResolver(store), Persist: solver.StorePersister(store), PollInterval: time.Millisecond})
			if err != nil {
				t.Fatal(err)
			}
			var p provider.SiteProvider = newapi.New(site.Client())
			if siteType == provider.SiteSub2API {
				p = sub2api.New(site.Client())
			}
			runner := engine.NewRunner(store, provider.NewRegistry(p), engine.RunnerOptions{ChallengeSolver: challengeSolver, Sleeper: func(context.Context, time.Duration) error { return nil }, OnBatchComplete: func(ctx context.Context, summary engine.BatchSummary) {
				if summary.Succeeded != 0 || summary.Failed != 1 || len(summary.Jobs) != 1 || summary.Jobs[0].Status != engine.JobNeedsChallenge || summary.Jobs[0].EvidenceLevel != provider.EvidenceNone {
					t.Errorf("bad summary %+v", summary)
				}
			}})
			jobs, err := runner.RunAll(ctx)
			if err != nil || len(jobs) != 1 {
				t.Fatalf("jobs=%v err=%v", jobs, err)
			}
			deadline := time.Now().Add(5 * time.Second)
			for {
				job, ok := runner.GetJob(jobs[0].ID)
				if ok && job.Status == engine.JobNeedsChallenge {
					break
				}
				if time.Now().After(deadline) {
					runner.Close()
					t.Fatalf("challenge job did not reach a terminal status: %+v", runner.Jobs())
				}
				time.Sleep(time.Millisecond)
			}
			runner.Close()
			if factory.opens.Load() != 1 || factory.cookieReads.Load() != 0 || posts.Load() != 0 || requests.Load() == 0 {
				t.Fatalf("opens=%d cookie_reads=%d posts=%d requests=%d", factory.opens.Load(), factory.cookieReads.Load(), posts.Load(), requests.Load())
			}
			if _, err := store.GetCredential(ctx, id, "cookie"); err == nil {
				t.Fatalf("challenge cookie was persisted: %v", err)
			}
			traces, err := store.ListChallengeTraces(ctx, id, time.Time{}, 100)
			if err != nil || len(traces) == 0 || traces[0].AccountID != id {
				t.Fatalf("trace missing: %v", err)
			}
		})
	}
}

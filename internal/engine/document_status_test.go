package engine

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/browser"
	"github.com/5iFish/auto-checkin-hub/internal/llm"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/solver"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

const missingDocumentURL = "https://site.test/private-path/claim?value=neverlog#sensitive-fragment"

type missingPageRequest struct{ testChallenge }

func (missingPageRequest) ChallengeRequest() provider.ChallengeRequest {
	return provider.ChallengeRequest{Site: provider.SiteNewAPI, URL: missingDocumentURL, Metadata: map[string]string{"action": "browser_action"}}
}

type documentProbe struct {
	browser.Session
	opens, navigations, snapshots, models int
}

func (p *documentProbe) Open(context.Context, browser.OpenOptions) (browser.Session, error) {
	p.opens++
	return p, nil
}
func (p *documentProbe) Close() error                                       { return nil }
func (p *documentProbe) SetCookies(context.Context, []browser.Cookie) error { return nil }
func (p *documentProbe) Navigate(context.Context, string) error {
	p.navigations++
	return nil
}
func (p *documentProbe) Observe(context.Context, browser.Goal) (browser.State, error) {
	return browser.State{URL: missingDocumentURL, Ready: true, DocumentStatus: 404}, nil
}
func (p *documentProbe) Snapshot(context.Context) (browser.Snapshot, error) {
	p.snapshots++
	return browser.Snapshot{}, nil
}
func (p *documentProbe) Decide(context.Context, llm.DecisionRequest) (llm.Decision, string, error) {
	p.models++
	return llm.Decision{Action: llm.ActionFailed}, "fixture", nil
}

func TestMissingMainDocumentStopsJob(t *testing.T) {
	ctx := context.Background()
	store := testEngineStore(t)
	id := addTestAccount(t, store)
	// A missing page should consume neither another proxy nor another job attempt.
	proxyID, err := store.CreateProxy(ctx, storage.Proxy{Name: "first", URL: "http://first.test:8080", Enabled: true, Healthy: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateAccount(ctx, id, storage.AccountInput{
		Name: "doc-status-account", SiteType: "newapi", BaseURL: "https://site.test", Enabled: true,
		AuthMode: "token", CheckInMode: "browser_action", CheckInAt: "09:00", Timezone: "Asia/Shanghai", ProxyID: proxyID,
	}); err != nil {
		t.Fatal(err)
	}
	p := new(documentProbe)
	s, err := solver.New(solver.Options{
		Browser: p, Vision: p, Sleep: noSleep, Store: store,
		Resolve: func(context.Context, provider.ChallengeRequest) (solver.Access, error) {
			return solver.Access{
				AccountID: id, ProfileKey: "fixture", AllowedOrigins: []string{"https://site.test"},
				Goal: browser.Goal{Kind: "browser_action"},
			}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	r := newTestRunner(store, fakeProvider{run: func(context.Context, provider.Session) (provider.CheckInResult, error) {
		return provider.CheckInResult{}, missingPageRequest{}
	}}, s)
	defer r.Close()
	job, err := r.Enqueue(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	final := awaitJob(t, r, job.ID)
	if final.Status != JobFailed || final.Attempts != 1 || p.opens != 1 || p.navigations != 1 || p.snapshots != 0 || p.models != 0 || !strings.Contains(final.Error, "HTTP 404") {
		t.Fatalf("status=%s attempts=%d opens=%d navigations=%d snapshots=%d models=%d error=%q", final.Status, final.Attempts, p.opens, p.navigations, p.snapshots, p.models, final.Error)
	}
	logs, err := store.RecentCheckInLogs(ctx, id, time.Now())
	if err != nil || len(logs) != 1 || logs[0].Status != "failed" || logs[0].Message != final.Error {
		t.Fatalf("check-in history: %+v err=%v", logs, err)
	}
	traces, err := store.ListChallengeTraces(ctx, id, time.Time{}, 10)
	if err != nil || len(traces) != 1 || traces[0].Status != "failed" {
		t.Fatalf("expected one failed document trace: %+v err=%v", traces, err)
	}
	meta := traces[0].Metadata
	if meta["http_status"] != float64(404) || meta["route"] != "target" || meta["phase"] != "passive" || meta["error_category"] != "origin_http_404" {
		t.Fatalf("missing document diagnostics: %+v", meta)
	}
	for _, part := range []string{"site.test", "private-path", "neverlog", "sensitive-fragment"} {
		if strings.Contains(final.Error+fmt.Sprint(meta), part) {
			t.Fatalf("diagnostics leaked %q", part)
		}
	}
}

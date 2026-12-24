package browser

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/browser/agentbrowser"
	"github.com/5iFish/auto-checkin-hub/internal/llm"
	"github.com/go-rod/rod/lib/launcher"
)

func TestRodSharedPoolContextIsolationAndLifecycle(t *testing.T) {
	bin, found := launcher.LookPath()
	if !found {
		t.Skip("没有系统 Chrome/Chromium/Edge")
	}
	if _, err := agentbrowser.ResolveBinary(""); err != nil {
		t.Skip("没有本机 agent-browser CLI")
	}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/user/checkin" && r.Method == http.MethodPost {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"success":true,"data":{"quota_awarded":500}}`)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<html><body><button id="checkin" style="position:absolute;left:100px;top:150px" onclick="fetch('/api/user/checkin',{method:'POST'}).then(()=>{this.textContent='今日已签到';this.disabled=true})">立即签到</button></body></html>`)
	}))
	defer site.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	manager := NewManager(Config{DataDir: t.TempDir(), Binary: bin, Stealth: true})
	defer manager.Close()
	allowed := []string{site.URL}
	open := func(accountID int64) (Session, error) {
		return manager.Open(ctx, OpenOptions{
			AccountID:      accountID,
			ProfileKey:     fmt.Sprintf("account:%d", accountID),
			AllowedOrigins: allowed,
			Goal:           Goal{Kind: "browser_action"},
		})
	}
	a, err := open(4)
	if err != nil {
		t.Fatal(err)
	}
	b, err := open(8)
	if err != nil {
		_ = a.Close()
		t.Fatal(err)
	}
	ra, rb := testRodSession(a), testRodSession(b)
	if ra.pool == nil || ra.pool != rb.pool {
		t.Fatalf("ordinary accounts did not share one Chromium pool: a=%p b=%p", ra.pool, rb.pool)
	}
	if ra.browser.BrowserContextID == "" || rb.browser.BrowserContextID == "" || ra.browser.BrowserContextID == rb.browser.BrowserContextID {
		t.Fatalf("accounts did not receive isolated BrowserContexts: a=%q b=%q", ra.browser.BrowserContextID, rb.browser.BrowserContextID)
	}

	if err := a.SetCookies(ctx, []Cookie{{Name: "only-account-4", Value: "isolated", Domain: "127.0.0.1", Path: "/"}}); err != nil {
		_ = a.Close()
		_ = b.Close()
		t.Fatal(err)
	}
	if err := a.Navigate(ctx, site.URL); err != nil {
		_ = a.Close()
		_ = b.Close()
		t.Fatal(err)
	}
	if err := b.Navigate(ctx, site.URL); err != nil {
		_ = a.Close()
		_ = b.Close()
		t.Fatal(err)
	}
	bCookies, err := b.Cookies(ctx, allowed)
	if err != nil {
		_ = a.Close()
		_ = b.Close()
		t.Fatal(err)
	}
	for _, cookie := range bCookies {
		if cookie.Name == "only-account-4" {
			t.Fatalf("shared pool leaked account 4 cookie into account 8 context: %+v", bCookies)
		}
	}

	checkIn := func(session Session) {
		t.Helper()
		state, observeErr := session.Observe(ctx, Goal{Kind: "browser_action"})
		if observeErr != nil {
			t.Fatal(observeErr)
		}
		if !state.Ready || state.Challenge || !state.PageObserved {
			t.Fatalf("ordinary shared-pool page observation failed: %+v", state)
		}
		shot, snapshotErr := session.Snapshot(ctx)
		if snapshotErr != nil {
			t.Fatal(snapshotErr)
		}
		refID := ""
		for _, ref := range shot.Refs {
			if strings.Contains(ref.Name, "立即签到") {
				refID = ref.ID
				break
			}
		}
		if refID == "" {
			t.Fatalf("shared-pool snapshot did not expose check-in control: %+v", shot.Refs)
		}
		if executeErr := session.Execute(ctx, llm.Decision{Action: llm.ActionClickRef, Ref: "@" + refID}); executeErr != nil {
			t.Fatal(executeErr)
		}
		for i := 0; i < 30; i++ {
			state, observeErr = session.Observe(ctx, Goal{Kind: "browser_action"})
			if observeErr != nil {
				t.Fatal(observeErr)
			}
			if state.Completed && state.EvidenceLevel == "network" {
				return
			}
			if sleepErr := Sleep(ctx, 50*time.Millisecond); sleepErr != nil {
				t.Fatal(sleepErr)
			}
		}
		t.Fatalf("shared-pool check-in did not complete with network evidence: %+v", state)
	}
	checkIn(a)
	checkIn(b)

	if err := a.Close(); err != nil {
		_ = b.Close()
		t.Fatal(err)
	}
	if !launcherProcessExists(rb.pool.launcher.PID()) {
		_ = b.Close()
		t.Fatal("closing one shared-pool session stopped Chromium")
	}
	if _, err := b.Observe(ctx, Goal{Kind: "browser_action"}); err != nil {
		_ = b.Close()
		t.Fatal(err)
	}
	if _, err := b.Snapshot(ctx); err != nil {
		_ = b.Close()
		t.Fatalf("remaining shared-pool session lost Snapshot after another session closed: %v", err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestRodSharedPoolPromotionAllowsFreshPool(t *testing.T) {
	bin, found := launcher.LookPath()
	if !found {
		t.Skip("没有系统 Chrome/Chromium/Edge")
	}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<html><body>ready</body></html>`)
	}))
	defer site.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	manager := NewManager(Config{DataDir: t.TempDir(), Binary: bin, Stealth: true})
	defer manager.Close()
	open := func(accountID int64) (Session, error) {
		return manager.Open(ctx, OpenOptions{
			AccountID:      accountID,
			ProfileKey:     fmt.Sprintf("account:%d", accountID),
			AllowedOrigins: []string{site.URL},
			Goal:           Goal{Kind: "browser_action"},
		})
	}

	first, err := open(61)
	if err != nil {
		t.Fatal(err)
	}
	firstRod := testRodSession(first)
	if firstRod.pool == nil || firstRod.pool.profilePath == "" {
		_ = first.Close()
		t.Fatal("shared pool did not own a temporary profile")
	}
	firstPool := firstRod.pool
	pinnedProfile := firstPool.profilePath
	if err := first.Navigate(ctx, site.URL); err != nil {
		_ = first.Close()
		t.Fatal(err)
	}
	if err := first.(interface{ PromoteResident(State) error }).PromoteResident(State{Challenge: true}); err != nil {
		_ = first.Close()
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(pinnedProfile); err != nil {
		t.Fatalf("promoted resident profile disappeared: %v", err)
	}

	second, err := open(62)
	if err != nil {
		t.Fatal(err)
	}
	secondRod := testRodSession(second)
	if secondRod.pool == nil || secondRod.pool == firstPool {
		_ = second.Close()
		t.Fatal("ordinary account did not receive a fresh shared pool")
	}
	secondProfile := secondRod.pool.profilePath
	if secondProfile == "" || secondProfile == pinnedProfile {
		_ = second.Close()
		t.Fatalf("fresh shared pool reused the pinned profile: %q", secondProfile)
	}
	if err := second.Navigate(ctx, site.URL); err != nil {
		_ = second.Close()
		t.Fatal(err)
	}
	if err := second.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(secondProfile); !os.IsNotExist(err) {
		t.Fatalf("fresh shared pool profile was not cleaned up: %v", err)
	}

	if err := manager.ResetPersistent(61); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(pinnedProfile); !os.IsNotExist(err) {
		t.Fatalf("promoted resident profile was not cleaned up on reset: %v", err)
	}
}

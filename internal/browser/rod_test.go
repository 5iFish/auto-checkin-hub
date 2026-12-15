package browser

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-rod/rod/lib/launcher"
)

func TestBuildLauncherDisablesComponentDownloadsAndPreservesStealth(t *testing.T) {
	l := buildLauncher(context.Background(), "/usr/bin/chromium", t.TempDir(), false, true, "")
	args := l.FormatArgs()
	joined := strings.Join(args, " ")

	for _, flag := range []string{
		"--disable-component-update",
		"--disable-background-networking",
		"--no-first-run",
		"--disable-default-apps",
		"--disable-sync",
		"--metrics-recording-only",
		"--disable-blink-features=AutomationControlled",
	} {
		if !strings.Contains(joined, flag) {
			t.Fatalf("launcher args missing expected flag %q: %s", flag, joined)
		}
	}
	if strings.Contains(joined, "enable-automation") {
		t.Fatalf("stealth mode must remove enable-automation flag: %s", joined)
	}
}

func TestRodNavigateSubTimeoutProceedsWhenDocumentInteractive(t *testing.T) {
	bin, found := launcher.LookPath()
	if !found {
		t.Skip("没有系统 Chrome/Chromium/Edge")
	}

	releaseSlowAsset := make(chan struct{})
	defer close(releaseSlowAsset)

	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow-img" {
			// Hold image open so window.onload never fires within the short navigate sub-timeout.
			select {
			case <-releaseSlowAsset:
			case <-r.Context().Done():
			case <-time.After(15 * time.Second):
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<!doctype html><html><body><button id="checkin">立即签到</button><img src="/slow-img"></body></html>`)
	}))
	defer site.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	m := NewManager(Config{
		DataDir:         t.TempDir(),
		Binary:          bin,
		Stealth:         true,
		NavigateTimeout: 2 * time.Second,
	})
	session, err := m.Open(ctx, OpenOptions{
		ProfileKey:     "nav-subtimeout",
		AllowedOrigins: []string{site.URL},
		Goal:           Goal{Kind: "browser_action"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()

	start := time.Now()
	if err := session.Navigate(ctx, site.URL); err != nil {
		t.Fatalf("Navigate should proceed when DOM is interactive despite stalled subresource, got err=%v", err)
	}
	elapsed := time.Since(start)
	if elapsed > 12*time.Second {
		t.Fatalf("Navigate blocked too long despite 2s sub-timeout: %s", elapsed)
	}

	state, err := session.Observe(ctx, Goal{Kind: "browser_action"})
	if err != nil {
		t.Fatalf("Observe after interactive Navigate fallback failed: %v", err)
	}
	if !state.Ready || !strings.HasPrefix(state.URL, site.URL) {
		t.Fatalf("unexpected state after interactive fallback: %+v", state)
	}
}

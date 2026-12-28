package browser

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/launcher/flags"
	"github.com/go-rod/rod/lib/proto"
)

func testRodSession(session Session) *rodSession {
	switch current := session.(type) {
	case *rodSession:
		return current
	case *managedSession:
		if rod, ok := current.Session.(*rodSession); ok {
			return rod
		}
	case *persistentLease:
		if rod, ok := current.Session.(*rodSession); ok {
			return rod
		}
	}
	panic("browser session does not expose a rod session")
}

func TestBuildLauncherHeadful(t *testing.T) {
	for _, headful := range []bool{false, true} {
		launch := buildLauncher(t.Context(), launcherOptions{
			Bin:                 "/usr/bin/chromium",
			UserDataDir:         t.TempDir(),
			Headful:             headful,
			StealthMode:         true,
			FingerprintSeed:     42424,
			FingerprintPlatform: "windows",
		})
		if launch.Has(flags.Headless) == headful {
			t.Fatalf("headful=%v, unexpected Chromium flags %v", headful, launch.FormatArgs())
		}
		wantXVFB := headful && runtime.GOOS == "linux"
		if launch.Has(flags.XVFB) != wantXVFB || wantXVFB && launch.Get(flags.XVFB) != "-a" {
			t.Fatalf("headful=%v, unexpected xvfb-run setting %q", headful, launch.Get(flags.XVFB))
		}
		if wantXVFB {
			wantFlags := []string{"-a", "-s", "-screen 0 1280x960x24"}
			if got, ok := launch.GetFlags(flags.XVFB); !ok || !reflect.DeepEqual(got, wantFlags) {
				t.Fatalf("headful=%v, unexpected xvfb-run args: ok=%t got %v want %v", headful, ok, got, wantFlags)
			}
		}
	}
}

func TestHeadfulChromiumUnderXVFB(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux")
	}
	for _, executable := range []string{"Xvfb", "xvfb-run"} {
		if _, err := exec.LookPath(executable); err != nil {
			t.Skip(err)
		}
	}
	bin, found := launcher.LookPath()
	if !found {
		t.Skip("requires Chromium")
	}
	t.Setenv("DISPLAY", "")
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	manager := NewManager(Config{DataDir: t.TempDir(), Binary: bin, Headful: true})
	session, err := manager.Open(ctx, OpenOptions{ProfileKey: "headful", AllowedOrigins: []string{"https://example.org"}})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	version, err := (proto.BrowserGetVersion{}).Call(testRodSession(session).browser)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(version.UserAgent, "Headless") {
		t.Fatalf("unexpected headless browser %s", version.UserAgent)
	}
	t.Logf("headful browser via xvfb-run: %s", version.UserAgent)
}

func TestBuildLauncherDisablesComponentDownloadsAndPreservesStealth(t *testing.T) {
	l := buildLauncher(context.Background(), launcherOptions{
		Bin:                 "/usr/bin/chromium",
		UserDataDir:         t.TempDir(),
		Headful:             false,
		StealthMode:         true,
		FingerprintSeed:     54321,
		FingerprintPlatform: "windows",
	})
	args := l.FormatArgs()
	joined := strings.Join(args, " ")

	for _, flag := range []string{
		"--window-size=1296,960",
		"--disable-component-update",
		"--disable-background-networking",
		"--no-first-run",
		"--disable-default-apps",
		"--disable-sync",
		"--metrics-recording-only",
		"--js-flags=--max-old-space-size=256",
		"--renderer-process-limit=1",
		"--disable-extensions",
		"--disk-cache-size=33554432",
		"--media-cache-size=16777216",
		"--disable-background-timer-throttling",
		"--disable-renderer-backgrounding",
		"--disable-blink-features=AutomationControlled",
		"--fingerprint=54321",
		"--fingerprint-platform=windows",
	} {
		if !strings.Contains(joined, flag) {
			t.Fatalf("launcher args missing expected flag %q: %s", flag, joined)
		}
	}
	for _, forbidden := range []string{
		"enable-automation",
		"enable-unsafe-swiftshader",
		"--disable-software-rasterizer",
		"--disable-gpu",
	} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("launcher must not pass %q: %s", forbidden, joined)
		}
	}
	for _, flag := range []string{"--user-agent", "--lang", "--accept-lang", "--timezone"} {
		if strings.Contains(joined, flag) {
			t.Fatalf("launcher must preserve Chromium's native fingerprint instead of setting %q: %s", flag, joined)
		}
	}
}

func TestBuildLauncherFingerprintOffRollback(t *testing.T) {
	platform := resolveFingerprintPlatform("off", "linux")
	if platform != "" {
		t.Fatalf("expected off to resolve to empty platform, got %q", platform)
	}
	l := buildLauncher(context.Background(), launcherOptions{
		Bin:                 "/usr/bin/chromium",
		UserDataDir:         t.TempDir(),
		Headful:             false,
		StealthMode:         true,
		FingerprintSeed:     0,
		FingerprintPlatform: platform,
	})
	joined := strings.Join(l.FormatArgs(), " ")
	for _, forbidden := range []string{"--fingerprint=", "--fingerprint-platform=", "enable-unsafe-swiftshader", "enable-automation"} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("rollback mode (off) must omit %q: %s", forbidden, joined)
		}
	}
	if !strings.Contains(joined, "--disable-blink-features=AutomationControlled") {
		t.Fatalf("rollback mode must still preserve stealth flag: %s", joined)
	}
}

func TestPrepareProfileDirectoryEnforcesPrivatePermissions(t *testing.T) {
	path := t.TempDir() + "/profiles/account"
	if err := os.MkdirAll(path, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0755); err != nil {
		t.Fatal(err)
	}
	if err := prepareProfileDirectory(path); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0700 {
		t.Fatalf("profile permissions = %04o, want 0700", got)
	}
}

func TestResetObservedPageEvidenceDisarmsActionsBeforeNavigationRequests(t *testing.T) {
	s := &rodSession{actionArmed: true, documentStatus: http.StatusOK, networkEvidence: &NetworkEvidence{Method: http.MethodPost, Path: "/checkin"}}
	s.resetObservedPageEvidence()
	if s.actionArmed || s.documentStatus != 0 || s.networkEvidence != nil {
		t.Fatalf("navigation retained pre-navigation action authorization or evidence: armed=%v status=%d evidence=%+v", s.actionArmed, s.documentStatus, s.networkEvidence)
	}
	// XHR/fetch observations from the newly loaded page are ignored until a
	// fresh user action arms network evidence collection.
	if s.actionArmed {
		t.Fatal("automatic post-navigation requests could count as action evidence")
	}
	for _, typ := range []proto.NetworkResourceType{proto.NetworkResourceTypeFetch, proto.NetworkResourceTypeXHR} {
		if shouldCaptureActionNetworkEvidence(s.actionArmed, typ) {
			t.Fatalf("automatic post-navigation %s must not be captured as action evidence", typ)
		}
		if !shouldCaptureActionNetworkEvidence(true, typ) {
			t.Fatalf("fresh post-action %s should be eligible for evidence", typ)
		}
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

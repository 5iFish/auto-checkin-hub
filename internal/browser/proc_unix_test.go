//go:build unix

package browser

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/cdp"
)

func TestTerminateBrowserProcessKillsDetachedGrandchildInSamePGID(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh unavailable")
	}
	// Spawn a leader process in its own PGID that forks a long-lived grandchild
	// and exits immediately — mirroring xvfb-run exiting while Xvfb/Chromium stay alive.
	cmd := exec.Command(sh, "-c", "sleep 60 & echo $!")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper process: %v", err)
	}
	pgid := cmd.Process.Pid
	defer func() {
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
	}()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("wait leader exit: %v", err)
	}
	// Leader PID is gone, yet the process group must still be alive because of sleep 60.
	if err := syscall.Kill(-pgid, 0); err != nil {
		t.Fatalf("expected process group %d to remain alive after leader exited: %v", pgid, err)
	}

	if err := terminateBrowserProcess(pgid, "", 40*time.Millisecond, 3*time.Second); err != nil {
		t.Fatalf("terminateBrowserProcess failed: %v", err)
	}
	if err := syscall.Kill(-pgid, 0); err != syscall.ESRCH {
		t.Fatalf("expected process group %d to be ESRCH after kill, got: %v", pgid, err)
	}
}

func TestTerminateBrowserProcessKillsResidualPIDOutsidePGID(t *testing.T) {
	procRoot := t.TempDir()
	profileDir := "/data/profiles/account-abc"
	writeProc := func(pid int, args ...string) {
		dir := filepath.Join(procRoot, strconv.Itoa(pid))
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
		var data []byte
		for _, arg := range args {
			data = append(data, []byte(arg)...)
			data = append(data, 0)
		}
		if err := os.WriteFile(filepath.Join(dir, "cmdline"), data, 0644); err != nil {
			t.Fatal(err)
		}
	}

	// Exact inline and split-arg matches must be killed; prefix match and selfPID must not.
	writeProc(1001, "/usr/bin/chromium", "--user-data-dir="+profileDir, "--headless")
	writeProc(1002, "/usr/bin/chromium", "--user-data-dir", profileDir+"/", "--type=renderer")
	writeProc(1003, "/usr/bin/chromium", "--user-data-dir="+profileDir+"-other")
	writeProc(2000, "/usr/bin/chromium", "--user-data-dir="+profileDir)

	var mu sync.Mutex
	killedPIDs := map[int]int{}
	killedPGID := false
	pgAlive := true

	ops := processOps{
		procRoot:   procRoot,
		selfPID:    2000,
		pollPeriod: 5 * time.Millisecond,
		now:        time.Now,
		checkPGID: func(int) bool {
			mu.Lock()
			defer mu.Unlock()
			return pgAlive
		},
		killPGID: func(_ int, sig syscall.Signal) error {
			if sig != syscall.SIGKILL {
				t.Errorf("unexpected pgid signal %v", sig)
			}
			mu.Lock()
			killedPGID = true
			pgAlive = false
			mu.Unlock()
			return nil
		},
		killPID: func(pid int, sig syscall.Signal) error {
			if sig != syscall.SIGKILL {
				t.Errorf("unexpected pid signal %v", sig)
			}
			mu.Lock()
			killedPIDs[pid]++
			mu.Unlock()
			_ = os.RemoveAll(filepath.Join(procRoot, strconv.Itoa(pid)))
			return nil
		},
	}

	if err := terminateBrowserProcessWithOps(ops, 9999, profileDir, 15*time.Millisecond, time.Second); err != nil {
		t.Fatalf("terminateBrowserProcessWithOps failed: %v", err)
	}
	if !killedPGID {
		t.Fatal("expected SIGKILL to process group")
	}
	if killedPIDs[1001] == 0 || killedPIDs[1002] == 0 {
		t.Fatalf("expected residual PIDs 1001 and 1002 to be killed, got %v", killedPIDs)
	}
	if killedPIDs[1003] != 0 || killedPIDs[2000] != 0 {
		t.Fatalf("prefix-only PID 1003 or selfPID 2000 must not be killed: %v", killedPIDs)
	}

	// If a residual PID refuses to die, terminateBrowserProcessWithOps must return an error.
	writeProc(3001, "/usr/bin/chromium", "--user-data-dir="+profileDir)
	stuckOps := processOps{
		procRoot:   procRoot,
		selfPID:    2000,
		pollPeriod: 5 * time.Millisecond,
		now:        time.Now,
		checkPGID:  func(int) bool { return false },
		killPGID:   func(int, syscall.Signal) error { return nil },
		killPID:    func(int, syscall.Signal) error { return nil },
	}
	if err := terminateBrowserProcessWithOps(stuckOps, 0, profileDir, 0, 25*time.Millisecond); err == nil {
		t.Fatal("expected error when residual profile process refuses to exit")
	}
}

func TestEnvWithTempDirReplacesOrAppendsTMPDIR(t *testing.T) {
	base := []string{"PATH=/usr/bin", "TMPDIR=/tmp", "HOME=/root"}
	got := envWithTempDir(base, "/tmp/ach-xvfb-123")
	want := []string{"PATH=/usr/bin", "TMPDIR=/tmp/ach-xvfb-123", "HOME=/root"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("replace TMPDIR mismatch: got %v want %v", got, want)
	}
	if base[1] != "TMPDIR=/tmp" {
		t.Fatal("envWithTempDir must not mutate input slice")
	}

	noTmp := []string{"PATH=/usr/bin"}
	got2 := envWithTempDir(noTmp, "/tmp/ach-xvfb-456")
	want2 := []string{"PATH=/usr/bin", "TMPDIR=/tmp/ach-xvfb-456"}
	if !reflect.DeepEqual(got2, want2) {
		t.Fatalf("append TMPDIR mismatch: got %v want %v", got2, want2)
	}
}

type hangingCDPClient struct{}

func (hangingCDPClient) Event() <-chan *cdp.Event { return nil }

func (hangingCDPClient) Call(ctx context.Context, _, _ string, _ interface{}) ([]byte, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestRodSessionCloseEscalatesImmediatelyWhenGracefulCloseTimesOut(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh unavailable")
	}

	cmd := exec.Command(sh, "-c", "sleep 60 & echo $!")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper process: %v", err)
	}
	pgid := cmd.Process.Pid
	defer func() { _ = syscall.Kill(-pgid, syscall.SIGKILL) }()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("wait leader exit: %v", err)
	}
	if err := syscall.Kill(-pgid, 0); err != nil {
		t.Fatalf("expected process group %d alive: %v", pgid, err)
	}

	origGraceful := gracefulBrowserCloseTimeout
	origTerminate := terminateBrowserProcessFn
	gracefulBrowserCloseTimeout = 80 * time.Millisecond
	var observedGracefulWait time.Duration = -1
	var observedPGID int
	terminateBrowserProcessFn = func(pid int, profileDir string, gracefulWait, forceWait time.Duration) error {
		observedPGID = pid
		observedGracefulWait = gracefulWait
		return origTerminate(pid, profileDir, gracefulWait, forceWait)
	}
	t.Cleanup(func() {
		gracefulBrowserCloseTimeout = origGraceful
		terminateBrowserProcessFn = origTerminate
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Simulate an unresponsive CDP browser whose Browser.close blocks until gracefulBrowserCloseTimeout expires.
	b := rod.New().Client(hangingCDPClient{})
	session := &rodSession{
		browser:     b,
		cancel:      cancel,
		pgid:        pgid,
		userDataDir: filepath.Join(t.TempDir(), "profile-hung"),
	}

	start := time.Now()
	if err := session.Close(); err != nil {
		t.Fatalf("session.Close() failed: %v", err)
	}
	elapsed := time.Since(start)
	if ctx.Err() == nil {
		t.Fatal("expected session cancel func to be called")
	}
	if observedPGID != pgid {
		t.Fatalf("terminateBrowserProcess pgid = %d, want %d", observedPGID, pgid)
	}
	if observedGracefulWait != 0 {
		t.Fatalf("expected immediate SIGKILL escalation (gracefulWait=0) after graceful close error, got %s", observedGracefulWait)
	}
	if elapsed > 1200*time.Millisecond {
		t.Fatalf("Close() waited too long after graceful close failure: %s", elapsed)
	}
	if err := syscall.Kill(-pgid, 0); err != syscall.ESRCH {
		t.Fatalf("expected process group %d reaped (ESRCH), got %v", pgid, err)
	}
}

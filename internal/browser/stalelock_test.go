package browser

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func withStaleLockHooks(t *testing.T, hostname string, lookup func(string) ([]string, error), kill func(int) error) {
	t.Helper()
	oldHost, oldLookup, oldKill := staleLockHostname, staleLockLookup, staleLockKill
	staleLockHostname = func() (string, error) { return hostname, nil }
	staleLockLookup = lookup
	staleLockKill = kill
	t.Cleanup(func() { staleLockHostname, staleLockLookup, staleLockKill = oldHost, oldLookup, oldKill })
}

func makeLock(t *testing.T, target string) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"SingletonLock", "SingletonSocket", "SingletonCookie"} {
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestInspectStaleProfileLockForeignHostGone(t *testing.T) {
	dir := makeLock(t, "deadbeefcafe-455")
	withStaleLockHooks(t, "currenthost", func(string) ([]string, error) { return nil, errors.New("no such host") }, func(int) error { return syscall.ESRCH })
	report, err := InspectStaleProfileLock(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !report.Stale || report.Reason != "lock_host_and_process_gone" || report.LockPID != 455 || report.LockHost != "deadbeefcafe" {
		t.Fatalf("foreign dead host must be stale: %+v", report)
	}
}

func TestInspectStaleProfileLockForeignHostStillResolves(t *testing.T) {
	dir := makeLock(t, "otherhost-455")
	withStaleLockHooks(t, "currenthost", func(string) ([]string, error) { return []string{"10.0.0.9"}, nil }, func(int) error { return syscall.ESRCH })
	report, err := InspectStaleProfileLock(dir)
	if err != nil || report.Stale || report.Reason != "lock_host_still_resolves" {
		t.Fatalf("resolvable lock host must be retained: %+v err=%v", report, err)
	}
}

func TestInspectStaleProfileLockLocalProcessAlive(t *testing.T) {
	dir := makeLock(t, "currenthost-455")
	withStaleLockHooks(t, "currenthost", func(string) ([]string, error) { return nil, nil }, func(int) error { return nil })
	report, err := InspectStaleProfileLock(dir)
	if err != nil || report.Stale || report.Reason != "lock_process_alive" || !report.ProcessAlive {
		t.Fatalf("live local lock must be retained: %+v err=%v", report, err)
	}
}

func TestInspectStaleProfileLockUnparsableKeepsLock(t *testing.T) {
	dir := makeLock(t, "garbage")
	withStaleLockHooks(t, "currenthost", func(string) ([]string, error) { return nil, nil }, func(int) error { return nil })
	report, err := InspectStaleProfileLock(dir)
	if err != nil || report.Stale || report.Reason != "unparsable_lock_target" {
		t.Fatalf("unparsable lock must be retained: %+v err=%v", report, err)
	}
}

func TestCleanupStaleProfileLockRemovesOnlyWhenStale(t *testing.T) {
	dir := makeLock(t, "deadbeefcafe-455")
	withStaleLockHooks(t, "currenthost", func(string) ([]string, error) { return nil, errors.New("no such host") }, func(int) error { return syscall.ESRCH })
	report, cleaned, err := CleanupStaleProfileLock(dir)
	if err != nil || !cleaned || !report.Stale {
		t.Fatalf("stale lock must be cleaned: %+v cleaned=%v err=%v", report, cleaned, err)
	}
	for _, name := range []string{"SingletonLock", "SingletonSocket", "SingletonCookie"} {
		if _, statErr := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(statErr) {
			t.Fatalf("%s should be removed, got %v", name, statErr)
		}
	}

	live := makeLock(t, "currenthost-455")
	withStaleLockHooks(t, "currenthost", func(string) ([]string, error) { return nil, nil }, func(int) error { return nil })
	if _, cleaned, err := CleanupStaleProfileLock(live); err != nil || cleaned {
		t.Fatalf("live lock must not be cleaned: cleaned=%v err=%v", cleaned, err)
	}
	if _, statErr := os.Lstat(filepath.Join(live, "SingletonLock")); statErr != nil {
		t.Fatalf("live lock must remain: %v", statErr)
	}
}

func TestProfileInUseByProcessDetectsCmdline(t *testing.T) {
	dir := t.TempDir()
	profile := filepath.Join(dir, "profile")
	if err := os.MkdirAll(profile, 0o700); err != nil {
		t.Fatal(err)
	}
	// 当前测试进程的命令行不包含该路径，必须判定为未被占用。
	if profileInUseByProcess(profile) {
		t.Fatal("unused profile must not be reported in use")
	}
}

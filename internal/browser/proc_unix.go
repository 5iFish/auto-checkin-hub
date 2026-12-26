//go:build unix

package browser

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type processOps struct {
	procRoot   string
	selfPID    int
	checkPGID  func(pgid int) bool
	killPGID   func(pgid int, sig syscall.Signal) error
	killPID    func(pid int, sig syscall.Signal) error
	pollPeriod time.Duration
	now        func() time.Time
}

var defaultProcessOps = processOps{
	procRoot: "/proc",
	selfPID:  os.Getpid(),
	checkPGID: func(pgid int) bool {
		if pgid <= 0 {
			return false
		}
		err := syscall.Kill(-pgid, 0)
		return err == nil || errors.Is(err, syscall.EPERM)
	},
	killPGID: func(pgid int, sig syscall.Signal) error {
		if pgid <= 0 {
			return nil
		}
		err := syscall.Kill(-pgid, sig)
		if errors.Is(err, syscall.ESRCH) {
			return nil
		}
		return err
	},
	killPID: func(pid int, sig syscall.Signal) error {
		if pid <= 0 {
			return nil
		}
		err := syscall.Kill(pid, sig)
		if errors.Is(err, syscall.ESRCH) {
			return nil
		}
		return err
	},
	pollPeriod: 25 * time.Millisecond,
	now:        time.Now,
}

func terminateBrowserProcess(pgid int, userDataDir string, gracefulWait, forceWait time.Duration) error {
	return terminateBrowserProcessWithOps(defaultProcessOps, pgid, userDataDir, gracefulWait, forceWait)
}

func terminateBrowserProcessWithOps(ops processOps, pgid int, userDataDir string, gracefulWait, forceWait time.Duration) error {
	cleanDir := canonicalProfileDir(userDataDir)
	pollPeriod := ops.pollPeriod
	if pollPeriod <= 0 {
		pollPeriod = 25 * time.Millisecond
	}
	nowFn := ops.now
	if nowFn == nil {
		nowFn = time.Now
	}

	hasRemaining := func() (bool, []int) {
		pgAlive := pgid > 0 && ops.checkPGID != nil && ops.checkPGID(pgid)
		residuals := findResidualProfilePIDs(ops.procRoot, ops.selfPID, cleanDir)
		return pgAlive, residuals
	}

	if gracefulWait > 0 {
		deadline := nowFn().Add(gracefulWait)
		for {
			pgAlive, residuals := hasRemaining()
			if !pgAlive && len(residuals) == 0 {
				return nil
			}
			if !nowFn().Before(deadline) {
				break
			}
			time.Sleep(pollPeriod)
		}
	}

	pgAlive, residuals := hasRemaining()
	if !pgAlive && len(residuals) == 0 {
		return nil
	}

	killAll := func() {
		if pgid > 0 && ops.killPGID != nil {
			_ = ops.killPGID(pgid, syscall.SIGKILL)
		}
		if ops.killPID != nil {
			for _, pid := range residuals {
				_ = ops.killPID(pid, syscall.SIGKILL)
			}
		}
	}
	killAll()

	if forceWait <= 0 {
		pgAlive, residuals = hasRemaining()
		if !pgAlive && len(residuals) == 0 {
			return nil
		}
		return formatProcessStillAliveError(pgid, pgAlive, residuals)
	}

	deadline := nowFn().Add(forceWait)
	for {
		pgAlive, residuals = hasRemaining()
		if !pgAlive && len(residuals) == 0 {
			return nil
		}
		if !nowFn().Before(deadline) {
			return formatProcessStillAliveError(pgid, pgAlive, residuals)
		}
		killAll()
		time.Sleep(pollPeriod)
	}
}

func formatProcessStillAliveError(pgid int, pgAlive bool, residuals []int) error {
	parts := make([]string, 0, 2)
	if pgAlive {
		parts = append(parts, fmt.Sprintf("pgid=%d", pgid))
	}
	if len(residuals) > 0 {
		parts = append(parts, fmt.Sprintf("residual_pids=%v", residuals))
	}
	return fmt.Errorf("browser process did not exit after forced shutdown (%s)", strings.Join(parts, ", "))
}

func canonicalProfileDir(userDataDir string) string {
	trimmed := strings.TrimSpace(userDataDir)
	if trimmed == "" {
		return ""
	}
	if abs, err := filepath.Abs(trimmed); err == nil {
		trimmed = abs
	}
	return filepath.Clean(trimmed)
}

func findResidualProfilePIDs(procRoot string, selfPID int, cleanProfileDir string) []int {
	if cleanProfileDir == "" || procRoot == "" {
		return nil
	}
	if procRoot == "/proc" && runtime.GOOS != "linux" {
		return nil
	}
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil
	}
	var matched []int
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 || pid == selfPID {
			continue
		}
		data, err := os.ReadFile(filepath.Join(procRoot, entry.Name(), "cmdline"))
		if err != nil || len(data) == 0 {
			continue
		}
		if cmdlineUsesProfileDir(data, cleanProfileDir) {
			matched = append(matched, pid)
		}
	}
	return matched
}

func cmdlineUsesProfileDir(cmdline []byte, cleanProfileDir string) bool {
	if cleanProfileDir == "" || len(cmdline) == 0 {
		return false
	}
	parts := bytes.Split(cmdline, []byte{0})
	const prefix = "--user-data-dir="
	for i := 0; i < len(parts); i++ {
		arg := string(parts[i])
		if arg == "" {
			continue
		}
		if strings.HasPrefix(arg, prefix) {
			val := strings.TrimSpace(arg[len(prefix):])
			if val != "" && filepath.Clean(val) == cleanProfileDir {
				return true
			}
			continue
		}
		if arg == "--user-data-dir" && i+1 < len(parts) {
			val := strings.TrimSpace(string(parts[i+1]))
			if val != "" && filepath.Clean(val) == cleanProfileDir {
				return true
			}
		}
	}
	return false
}

func envWithTempDir(base []string, tmpDir string) []string {
	if strings.TrimSpace(tmpDir) == "" {
		return base
	}
	out := make([]string, 0, len(base)+1)
	replaced := false
	for _, kv := range base {
		if strings.HasPrefix(kv, "TMPDIR=") {
			out = append(out, "TMPDIR="+tmpDir)
			replaced = true
			continue
		}
		out = append(out, kv)
	}
	if !replaced {
		out = append(out, "TMPDIR="+tmpDir)
	}
	return out
}

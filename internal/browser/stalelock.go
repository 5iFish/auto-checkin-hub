package browser

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// StaleLockReport 记录一次陈旧锁判定的依据，便于审计与排障。
type StaleLockReport struct {
	ProfilePath   string
	LockTarget    string
	LockHost      string
	LockPID       int
	HostResolves  bool
	ProcessAlive  bool
	ProfileInUse  bool
	SocketPresent bool
	Stale         bool
	Reason        string
}

var (
	staleLockHostname = os.Hostname
	staleLockLookup   = net.LookupHost
	staleLockProcRoot = "/proc"
	staleLockKill     = func(pid int) error { return syscall.Kill(pid, 0) }
)

// parseSingletonLockTarget 解析 Chromium 的 "<host>-<pid>" 锁目标。
func parseSingletonLockTarget(target string) (string, int, error) {
	trimmed := strings.TrimSpace(target)
	index := strings.LastIndex(trimmed, "-")
	if index <= 0 || index == len(trimmed)-1 {
		return "", 0, errors.New("无法解析 Chromium 锁目标")
	}
	pid, err := strconv.Atoi(trimmed[index+1:])
	if err != nil || pid <= 0 {
		return "", 0, errors.New("无法解析 Chromium 锁进程号")
	}
	return trimmed[:index], pid, nil
}

// profileInUseByProcess 扫描本机进程，确认没有任何 Chromium 进程正在使用该 profile。
func profileInUseByProcess(profilePath string) bool {
	entries, err := os.ReadDir(staleLockProcRoot)
	if err != nil {
		return true
	}
	needle := filepath.Clean(profilePath)
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		if _, convErr := strconv.Atoi(entry.Name()); convErr != nil {
			continue
		}
		raw, readErr := os.ReadFile(filepath.Join(staleLockProcRoot, entry.Name(), "cmdline"))
		if readErr != nil {
			continue
		}
		cmdline := strings.ReplaceAll(string(raw), "\x00", " ")
		if strings.Contains(cmdline, needle) {
			return true
		}
	}
	return false
}

// InspectStaleProfileLock 判定 profile 目录下的 Chromium SingletonLock 是否确实陈旧。
// 只有同时满足以下条件才判定为陈旧：
//  1. 锁引用的主机已不存在（DNS/容器名无法解析），或锁指向本机但进程号已不存在；
//  2. 没有任何进程的命令行引用该 profile 目录。
//
// 任何无法确认的情况一律保留锁。
func InspectStaleProfileLock(profilePath string) (StaleLockReport, error) {
	report := StaleLockReport{ProfilePath: profilePath}
	lockPath := filepath.Join(profilePath, "SingletonLock")
	target, err := os.Readlink(lockPath)
	if err != nil {
		if os.IsNotExist(err) {
			report.Reason = "no_lock"
			return report, nil
		}
		return report, fmt.Errorf("读取 Chromium 锁失败: %w", err)
	}
	report.LockTarget = target
	host, pid, err := parseSingletonLockTarget(target)
	if err != nil {
		report.Reason = "unparsable_lock_target"
		return report, nil
	}
	report.LockHost, report.LockPID = host, pid

	current, err := staleLockHostname()
	if err != nil {
		report.Reason = "hostname_unavailable"
		return report, nil
	}
	if host == current {
		report.HostResolves = true
		report.ProcessAlive = staleLockKill(pid) == nil || errors.Is(staleLockKill(pid), syscall.EPERM)
	} else {
		if addresses, lookupErr := staleLockLookup(host); lookupErr == nil && len(addresses) > 0 {
			report.HostResolves = true
		}
	}

	report.ProfileInUse = profileInUseByProcess(profilePath)
	if socketTarget, socketErr := os.Readlink(filepath.Join(profilePath, "SingletonSocket")); socketErr == nil {
		if _, statErr := os.Stat(socketTarget); statErr == nil {
			report.SocketPresent = true
		}
	}

	switch {
	case report.HostResolves && report.LockHost == current && report.ProcessAlive:
		report.Reason = "lock_process_alive"
	case report.HostResolves && report.LockHost != current:
		report.Reason = "lock_host_still_resolves"
	case report.ProfileInUse:
		report.Reason = "profile_in_use_by_process"
	case report.SocketPresent:
		report.Reason = "singleton_socket_present"
	default:
		report.Stale = true
		report.Reason = "lock_host_and_process_gone"
	}
	return report, nil
}

// CleanupStaleProfileLock 仅在确认锁确实陈旧时移除 Singleton* 符号链接。
func CleanupStaleProfileLock(profilePath string) (StaleLockReport, bool, error) {
	report, err := InspectStaleProfileLock(profilePath)
	if err != nil || !report.Stale {
		return report, false, err
	}
	for _, name := range []string{"SingletonLock", "SingletonSocket", "SingletonCookie"} {
		link := filepath.Join(profilePath, name)
		info, statErr := os.Lstat(link)
		if statErr != nil {
			continue
		}
		if info.Mode()&os.ModeSymlink == 0 {
			continue
		}
		if removeErr := os.Remove(link); removeErr != nil && !os.IsNotExist(removeErr) {
			return report, false, fmt.Errorf("移除陈旧锁链接 %s 失败: %w", name, removeErr)
		}
	}
	return report, true, nil
}

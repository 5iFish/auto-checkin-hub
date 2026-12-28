package browser

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const chromiumLastVersionFile = "Last Version"

var chromiumMajorVersionPattern = regexp.MustCompile(`(?:^|[^0-9])(\d{2,4})\.\d+\.\d+(?:\.\d+)?`)

// parseChromiumMajorVersion extracts the leading Chromium major version number
// from strings such as "149.0.7827.53", "Chromium 146.0.7680.177", or
// "Google Chrome 146.0.7680.177". Returns 0 when no valid version is found.
func parseChromiumMajorVersion(raw string) int {
	match := chromiumMajorVersionPattern.FindStringSubmatch(strings.TrimSpace(raw))
	if len(match) != 2 {
		return 0
	}
	major, err := strconv.Atoi(match[1])
	if err != nil || major <= 0 {
		return 0
	}
	return major
}

// detectBinaryMajorVersion runs "<bin> --version" with a bounded timeout and
// returns its Chromium major version, or 0 if unavailable.
func detectBinaryMajorVersion(ctx context.Context, bin string) int {
	if strings.TrimSpace(bin) == "" {
		return 0
	}
	probeCtx, cancel := context.WithTimeout(ctx, defaultProbeWindow)
	defer cancel()
	out, err := exec.CommandContext(probeCtx, bin, "--version").Output()
	if err != nil {
		return 0
	}
	return parseChromiumMajorVersion(string(out))
}

// guardProfileVersionDowngrade protects Chromium User Data directories against
// major-version downgrades (e.g., Chromium 149 -> CloakBrowser 146), which can
// corrupt SQLite schemas inside Preferences/Cookies/Local Storage.
// When <profileDir>/Last Version records a strictly newer major version than
// currentMajor, the directory is atomically renamed to
// <profileDir>.bak-v<prevMajor>-<YYYYMMDD-HHMMSS> and replaced with a fresh
// 0700 directory so Vault ResidentState can cleanly backfill session state.
func guardProfileVersionDowngrade(profileDir string, currentMajor int, now func() time.Time) (string, error) {
	if strings.TrimSpace(profileDir) == "" || currentMajor <= 0 {
		return "", nil
	}
	lastVersionPath := filepath.Join(profileDir, chromiumLastVersionFile)
	data, err := os.ReadFile(lastVersionPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", fmt.Errorf("read profile Last Version: %w", err)
	}
	prevMajor := parseChromiumMajorVersion(string(data))
	if prevMajor <= 0 || prevMajor <= currentMajor {
		return "", nil
	}
	clock := time.Now
	if now != nil {
		clock = now
	}
	ts := clock().UTC().Format("20060102-150405")
	cleanProfile := filepath.Clean(profileDir)
	backupPath := fmt.Sprintf("%s.bak-v%d-%s", cleanProfile, prevMajor, ts)
	for suffix := 1; ; suffix++ {
		if _, statErr := os.Lstat(backupPath); errors.Is(statErr, os.ErrNotExist) {
			break
		}
		backupPath = fmt.Sprintf("%s.bak-v%d-%s-%d", cleanProfile, prevMajor, ts, suffix)
	}
	if err := os.Rename(cleanProfile, backupPath); err != nil {
		return "", fmt.Errorf("archive downgraded profile directory: %w", err)
	}
	if err := prepareProfileDirectory(cleanProfile); err != nil {
		return backupPath, fmt.Errorf("recreate profile directory after downgrade archive: %w", err)
	}
	log.Printf(
		"browser profile_version_downgrade_archived profile=%s prev_major=%d current_major=%d backup=%s",
		filepath.Base(cleanProfile),
		prevMajor,
		currentMajor,
		filepath.Base(backupPath),
	)
	return backupPath, nil
}

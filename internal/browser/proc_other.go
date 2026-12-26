//go:build !unix

package browser

import (
	"os"
	"strings"
	"time"
)

func terminateBrowserProcess(pgid int, _ string, _, _ time.Duration) error {
	if pgid <= 0 {
		return nil
	}
	proc, err := os.FindProcess(pgid)
	if err != nil {
		return nil
	}
	_ = proc.Kill()
	return nil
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

package agentbrowser

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	maxStdoutBytes = 4 << 20
	maxStderrBytes = 64 << 10
)

// ResolveBinary resolves the agent-browser executable path with priority:
// explicit config > ACH_AGENT_BROWSER_BIN > "agent-browser" on PATH.
func ResolveBinary(configured string) (string, error) {
	candidate := strings.TrimSpace(configured)
	if candidate == "" {
		candidate = strings.TrimSpace(os.Getenv(EnvBinary))
	}
	if candidate == "" {
		candidate = DefaultBinary
	}
	resolved, err := exec.LookPath(candidate)
	if err != nil {
		return "", wrapError(CategoryUnavailable, fmt.Sprintf("未找到 agent-browser 可执行文件 (%s)", filepath.Base(candidate)), err)
	}
	// On Windows npm global installs put an agent-browser.cmd shim next to the
	// native agent-browser-win32-x64.exe binary. Prefer the native executable
	// directly when present to avoid an extra cmd.exe process per step.
	if runtime.GOOS == "windows" && strings.EqualFold(filepath.Ext(resolved), ".cmd") {
		native := filepath.Join(filepath.Dir(resolved), "node_modules", "agent-browser", "bin", "agent-browser-win32-x64.exe")
		if info, statErr := os.Stat(native); statErr == nil && !info.IsDir() {
			return native, nil
		}
	}
	return resolved, nil
}

type execRunner struct {
	binary  string
	tempDir string
}

// Run executes the agent-browser binary with stdout/stderr redirected to regular
// temporary files rather than OS pipes so detached daemon subprocesses cannot
// keep parent stdout/stderr pipes open and block cmd.Wait().
func (r *execRunner) Run(ctx context.Context, extraEnv []string, args ...string) ([]byte, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	dir := r.tempDir
	if dir == "" {
		dir = os.TempDir()
	}
	outFile, err := os.CreateTemp(dir, "ab-out-*")
	if err != nil {
		return nil, wrapError(CategoryCommandFailed, "创建临时输出文件失败", err)
	}
	outPath := outFile.Name()
	defer func() {
		_ = outFile.Close()
		_ = os.Remove(outPath)
	}()

	errFile, err := os.CreateTemp(dir, "ab-err-*")
	if err != nil {
		return nil, wrapError(CategoryCommandFailed, "创建临时错误文件失败", err)
	}
	errPath := errFile.Name()
	defer func() {
		_ = errFile.Close()
		_ = os.Remove(errPath)
	}()

	cmd := exec.CommandContext(ctx, r.binary, args...)
	cmd.Env = buildIsolatedEnv(extraEnv)
	cmd.Stdin = nil
	cmd.Stdout = outFile
	cmd.Stderr = errFile

	runErr := cmd.Run()

	_, _ = outFile.Seek(0, io.SeekStart)
	stdout, readOutErr := io.ReadAll(io.LimitReader(outFile, maxStdoutBytes+1))
	_, _ = errFile.Seek(0, io.SeekStart)
	stderr, _ := io.ReadAll(io.LimitReader(errFile, maxStderrBytes))

	if readOutErr != nil {
		return nil, wrapError(CategoryCommandFailed, "读取 agent-browser 输出失败", readOutErr)
	}
	if len(stdout) > maxStdoutBytes {
		return nil, wrapError(CategoryCommandFailed, "agent-browser 输出超过大小上限", nil)
	}
	if runErr != nil {
		if ctx.Err() != nil {
			return stdout, ctx.Err()
		}
		// agent-browser --json often returns structured JSON error payloads on
		// stdout with a non-zero exit code; return stdout so callers can inspect
		// the structured JSON error cleanly.
		if len(strings.TrimSpace(string(stdout))) > 0 {
			return stdout, &exitWithOutputError{err: runErr, stderr: sanitizeErrorText(string(stderr))}
		}
		detail := sanitizeErrorText(string(stderr))
		if detail == "command failed" {
			detail = sanitizeErrorText(runErr.Error())
		}
		return nil, wrapError(CategoryCommandFailed, "agent-browser 执行失败: "+detail, runErr)
	}
	return stdout, nil
}

type exitWithOutputError struct {
	err    error
	stderr string
}

func (e *exitWithOutputError) Error() string {
	if e.stderr != "" {
		return e.stderr
	}
	return e.err.Error()
}

func (e *exitWithOutputError) Unwrap() error { return e.err }

// strippedEnvPrefixes/Keys prevent agent-browser from inheriting host proxies,
// profiles, persisted state files, auto-connect, or AI gateway secrets.
var strippedEnvKeys = map[string]bool{
	"AGENT_BROWSER_CONFIG":              true,
	"AGENT_BROWSER_SESSION":             true,
	"AGENT_BROWSER_SESSION_NAME":        true,
	"AGENT_BROWSER_PROFILE":             true,
	"AGENT_BROWSER_STATE":               true,
	"AGENT_BROWSER_AUTO_CONNECT":        true,
	"AGENT_BROWSER_EXECUTABLE_PATH":     true,
	"AGENT_BROWSER_EXTENSIONS":          true,
	"AGENT_BROWSER_INIT_SCRIPTS":        true,
	"AGENT_BROWSER_ENABLE":              true,
	"AGENT_BROWSER_ARGS":                true,
	"AGENT_BROWSER_USER_AGENT":          true,
	"AGENT_BROWSER_HEADED":              true,
	"AGENT_BROWSER_PROXY":               true,
	"AGENT_BROWSER_PROXY_BYPASS":        true,
	"AGENT_BROWSER_PROVIDER":            true,
	"AGENT_BROWSER_ENCRYPTION_KEY":      true,
	"AGENT_BROWSER_CONTENT_BOUNDARIES":  true,
	"AGENT_BROWSER_OBSERVE":             true,
	"AGENT_BROWSER_SOCKET_DIR":          true,
	"AGENT_BROWSER_NAMESPACE":           true,
	"AGENT_BROWSER_IDLE_TIMEOUT_MS":     true,
	"AGENT_BROWSER_DEFAULT_TIMEOUT":     true,
	"AGENT_BROWSER_SCREENSHOT_DIR":      true,
	"AI_GATEWAY_API_KEY":                true,
	"AI_GATEWAY_URL":                    true,
	"AI_GATEWAY_MODEL":                  true,
	"HTTP_PROXY":                        true,
	"HTTPS_PROXY":                       true,
	"ALL_PROXY":                         true,
	"NO_PROXY":                          true,
}

func buildIsolatedEnv(extra []string) []string {
	base := os.Environ()
	out := make([]string, 0, len(base)+len(extra)+4)
	for _, entry := range base {
		key, _, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		if strippedEnvKeys[strings.ToUpper(key)] {
			continue
		}
		out = append(out, entry)
	}
	out = append(out,
		"NO_PROXY=127.0.0.1,localhost,::1",
		"no_proxy=127.0.0.1,localhost,::1",
	)
	out = append(out, extra...)
	return out
}

func isExitWithOutput(err error) bool {
	var target *exitWithOutputError
	return errors.As(err, &target)
}

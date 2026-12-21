package agentbrowser

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"image/png"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var allowedPressKeys = map[string]bool{
	"Enter":      true,
	"Escape":     true,
	"Tab":        true,
	"Space":      true,
	"ArrowUp":    true,
	"ArrowDown":  true,
	"ArrowLeft":  true,
	"ArrowRight": true,
	"PageUp":     true,
	"PageDown":   true,
	"Backspace":  true,
}

var allowedScrollDirs = map[string]bool{
	"up":    true,
	"down":  true,
	"left":  true,
	"right": true,
}

// Client manages one isolated agent-browser session attached to a verified
// Chromium CDP target. All operations are strictly serialized.
type Client struct {
	mu               sync.Mutex
	runner           CommandRunner
	cdpEndpoint      string
	expectedTargetID string
	requireTargetID  bool
	sessionName      string
	sessionDir       string
	socketDir        string
	allowedOrigins   []string
	sensitiveValues  func() []string
	stepTimeout      time.Duration
	actionTimeout    time.Duration
	generation       uint64
	currentRefs      map[string]Ref
	closed           bool
	closeOnce        sync.Once
	killPID          func(int)
}

type cliResponse struct {
	Success bool            `json:"success"`
	Data    json.RawMessage `json:"data"`
	Error   *string         `json:"error"`
}

type tabInfo struct {
	Active   bool   `json:"active"`
	Label    string `json:"label"`
	TabID    string `json:"tabId"`
	TargetID string `json:"targetId"`
	Title    string `json:"title"`
	Type     string `json:"type"`
	URL      string `json:"url"`
}

// Attach connects an isolated agent-browser session to an already-prepared
// dedicated Chromium CDP endpoint and deterministically verifies target binding.
func Attach(ctx context.Context, cfg AttachConfig) (*Client, error) {
	if cfg.SharedCDP {
		return nil, ErrSharedCDPUnsupported
	}
	if strings.TrimSpace(cfg.CDPEndpoint) == "" {
		return nil, wrapError(CategoryCommandFailed, "缺少专用 Chromium CDP 地址", nil)
	}
	if len(cfg.AllowedOrigins) == 0 {
		return nil, ErrOriginViolation
	}
	if !AllowedURL(cfg.ExpectedURL, cfg.AllowedOrigins) {
		return nil, ErrOriginViolation
	}
	stepTimeout := cfg.StepTimeout
	if stepTimeout <= 0 {
		stepTimeout = defaultStepTimeout
	}
	actionTimeout := cfg.ActionTimeout
	if actionTimeout <= 0 {
		actionTimeout = defaultActionTimeout
	}
	if actionTimeout > stepTimeout {
		actionTimeout = stepTimeout
	}
	sessionDir, err := os.MkdirTemp("", "ach-ab-*")
	if err != nil {
		return nil, wrapError(CategoryCommandFailed, "无法创建 agent-browser 临时会话目录", err)
	}
	_ = os.Chmod(sessionDir, 0700)
	socketDir := filepath.Join(sessionDir, "sock")
	if err := os.MkdirAll(socketDir, 0700); err != nil {
		_ = os.RemoveAll(sessionDir)
		return nil, wrapError(CategoryCommandFailed, "无法创建 agent-browser socket 目录", err)
	}

	runner := cfg.Runner
	if runner == nil {
		bin, resolveErr := ResolveBinary(cfg.Binary)
		if resolveErr != nil {
			_ = os.RemoveAll(sessionDir)
			return nil, resolveErr
		}
		runner = &execRunner{binary: bin, tempDir: sessionDir}
	}

	c := &Client{
		runner:           runner,
		cdpEndpoint:      strings.TrimSpace(cfg.CDPEndpoint),
		expectedTargetID: strings.TrimSpace(cfg.ExpectedTargetID),
		requireTargetID:  cfg.RequireTargetID,
		sessionName:      "ach-" + NewNonce()[:16],
		sessionDir:       sessionDir,
		socketDir:        socketDir,
		allowedOrigins:   append([]string(nil), cfg.AllowedOrigins...),
		sensitiveValues:  cfg.SensitiveValues,
		stepTimeout:      stepTimeout,
		actionTimeout:    actionTimeout,
	}

	if err := c.bindAndVerifyTarget(ctx, cfg.ExpectedURL); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

func (c *Client) bindAndVerifyTarget(ctx context.Context, expectedURL string) error {
	expectedOrigin, err := Origin(expectedURL)
	if err != nil {
		return ErrOriginViolation
	}
	tabs, err := c.listTabsLocked(ctx)
	if err != nil {
		return err
	}
	if len(tabs) == 0 {
		return wrapError(CategoryTargetBindingFailed, "未在专用浏览器中发现可绑定的页面 target", nil)
	}

	var matched []tabInfo
	hasCDPTargetIDs := false
	for _, tab := range tabs {
		if strings.TrimSpace(tab.TargetID) != "" {
			hasCDPTargetIDs = true
			break
		}
	}
	if c.expectedTargetID != "" {
		for _, tab := range tabs {
			if strings.TrimSpace(tab.TargetID) == c.expectedTargetID {
				if tab.Type != "" && tab.Type != "page" || !urlsMatchBinding(tab.URL, expectedURL) || !AllowedURL(tab.URL, c.allowedOrigins) {
					return wrapError(CategoryTargetBindingFailed, "预期 CDP target 与 agent-browser tab 不匹配", nil)
				}
				matched = append(matched, tab)
			}
		}
		if (c.requireTargetID || hasCDPTargetIDs) && len(matched) != 1 {
			return wrapError(CategoryTargetBindingFailed, "无法通过 CDP target ID 唯一绑定页面，拒绝按 URL 猜测", nil)
		}
	} else if c.requireTargetID {
		return wrapError(CategoryTargetBindingFailed, "缺少用于隔离 BrowserContext 的 CDP target ID", nil)
	}
	if len(matched) == 0 && !c.requireTargetID {
		for _, tab := range tabs {
			if tab.Type != "" && tab.Type != "page" {
				continue
			}
			if urlsMatchBinding(tab.URL, expectedURL) {
				matched = append(matched, tab)
			}
		}
	}
	if len(matched) == 0 && len(tabs) == 1 {
		// Accept a single page tab on the same exact origin (e.g., SPA redirect
		// normalized trailing slash/query right after navigation).
		if origin, oErr := Origin(tabs[0].URL); oErr == nil && origin == expectedOrigin && AllowedURL(tabs[0].URL, c.allowedOrigins) {
			matched = append(matched, tabs[0])
		}
	}
	if len(matched) == 0 {
		return wrapError(CategoryTargetBindingFailed, "未找到与当前授权页面匹配的唯一 tab，拒绝按序号猜测", nil)
	}
	if len(matched) > 1 {
		return wrapError(CategoryTargetBindingFailed, "检测到多个同地址页面 target，无法确定性唯一绑定，已 fail-closed", nil)
	}

	target := matched[0]
	if !target.Active {
		if strings.TrimSpace(target.TabID) == "" {
			return wrapError(CategoryTargetBindingFailed, "目标页面缺少稳定 tabId，无法确定性切换", nil)
		}
		if _, err := c.runJSONLocked(ctx, "tab", target.TabID); err != nil {
			return wrapError(CategoryTargetBindingFailed, "切换至已校验的目标 tab 失败", err)
		}
	}

	current, err := c.currentURLLocked(ctx)
	if err != nil {
		return err
	}
	currentOrigin, err := Origin(current)
	if err != nil || currentOrigin != expectedOrigin || !AllowedURL(current, c.allowedOrigins) {
		return wrapError(CategoryTargetBindingFailed, "绑定后页面 origin 校验不匹配", nil)
	}
	return nil
}

func urlsMatchBinding(actual, expected string) bool {
	a, errA := url.Parse(strings.TrimSpace(actual))
	b, errB := url.Parse(strings.TrimSpace(expected))
	if errA != nil || errB != nil || a.Scheme == "" || b.Scheme == "" || a.Host == "" || b.Host == "" {
		return false
	}
	if !strings.EqualFold(a.Scheme, b.Scheme) || !strings.EqualFold(a.Host, b.Host) {
		return false
	}
	return normalizePath(a.Path) == normalizePath(b.Path)
}

func normalizePath(p string) string {
	if p == "" {
		return "/"
	}
	trimmed := strings.TrimRight(p, "/")
	if trimmed == "" {
		return "/"
	}
	return trimmed
}

// Snapshot captures a fresh interactive accessibility snapshot (`snapshot -i`)
// via agent-browser, rotates the ref generation, and produces a strictly
// redacted untrusted-data prompt block.
func (c *Client) Snapshot(ctx context.Context) (SnapshotResult, error) {
	return c.SnapshotWithVerifiedURL(ctx, "")
}

// SnapshotWithVerifiedURL captures a fresh interactive accessibility snapshot
// (`snapshot -i`). When verifiedURL is non-empty, it is validated against
// AllowedOrigins locally to avoid an extra `agent-browser get url` subprocess
// when the caller already verified the active page URL.
func (c *Client) SnapshotWithVerifiedURL(ctx context.Context, verifiedURL string) (SnapshotResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return SnapshotResult{}, wrapError(CategoryCommandFailed, "agent-browser 会话已关闭", nil)
	}
	currentURL, err := c.resolveVerifiedURLLocked(ctx, verifiedURL)
	if err != nil {
		return SnapshotResult{}, err
	}
	rawData, err := c.runJSONLocked(ctx, "snapshot", "-i")
	if err != nil {
		return SnapshotResult{}, err
	}
	var payload struct {
		Snapshot string `json:"snapshot"`
		Origin   string `json:"origin"`
		Refs     map[string]struct {
			Role     string `json:"role"`
			Name     string `json:"name"`
			Disabled bool   `json:"disabled"`
			Checked  bool   `json:"checked"`
		} `json:"refs"`
	}
	if err := json.Unmarshal(rawData, &payload); err != nil {
		return SnapshotResult{}, wrapError(CategoryCommandFailed, "无法解析 agent-browser snapshot 响应", err)
	}
	if origin := strings.TrimSpace(payload.Origin); origin != "" && !AllowedURL(origin, c.allowedOrigins) {
		return SnapshotResult{}, ErrOriginViolation
	}
	secrets := c.collectSecrets()
	disabledFromTree, checkedFromTree := parseTreeRefFlags(payload.Snapshot)

	refs := make(map[string]Ref, len(payload.Refs))
	ordered := make([]Ref, 0, len(payload.Refs))
	for rawID, info := range payload.Refs {
		id, ok := NormalizeRef(rawID)
		if !ok {
			continue
		}
		ref := Ref{
			ID:       id,
			Role:     strings.ToLower(strings.TrimSpace(info.Role)),
			Name:     SanitizeRefName(info.Name, secrets),
			Disabled: info.Disabled || disabledFromTree[id],
			Checked:  info.Checked || checkedFromTree[id],
		}
		if IsSensitiveRef(ref) {
			ref.Sensitive = true
			ref.Name = "[SENSITIVE_FIELD]"
		}
		refs[id] = ref
		ordered = append(ordered, ref)
	}
	sort.Slice(ordered, func(i, j int) bool {
		return refNumericOrder(ordered[i].ID) < refNumericOrder(ordered[j].ID)
	})

	c.generation++
	c.currentRefs = refs

	sanitizedTree := SanitizeSnapshotText(payload.Snapshot, secrets, defaultMaxSnapshotChars)
	nonce := NewNonce()
	return SnapshotResult{
		Generation:     c.generation,
		URL:            currentURL,
		InteractiveRaw: payload.Snapshot,
		SanitizedTree:  sanitizedTree,
		UntrustedBlock: WrapUntrustedSnapshot(sanitizedTree, nonce),
		BoundaryNonce:  nonce,
		Refs:           cloneRefs(refs),
		OrderedRefs:    ordered,
	}, nil
}

// Screenshot captures a PNG screenshot through agent-browser into an isolated
// temp file, reads the bytes into memory, and deletes the file immediately.
// Callers must ensure sensitive DOM regions are visually masked beforehand.
func (c *Client) Screenshot(ctx context.Context) ([]byte, int, int, error) {
	return c.ScreenshotWithVerifiedURL(ctx, "")
}

// ScreenshotWithVerifiedURL captures a PNG screenshot via agent-browser. When
// verifiedURL is non-empty and allowed, it avoids spawning a redundant
// `agent-browser get url` child process before taking the screenshot.
func (c *Client) ScreenshotWithVerifiedURL(ctx context.Context, verifiedURL string) ([]byte, int, int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, 0, 0, wrapError(CategoryCommandFailed, "agent-browser 会话已关闭", nil)
	}
	if _, err := c.resolveVerifiedURLLocked(ctx, verifiedURL); err != nil {
		return nil, 0, 0, err
	}
	shotPath := filepath.Join(c.sessionDir, fmt.Sprintf("shot-%s.png", NewNonce()[:12]))
	defer func() { _ = os.Remove(shotPath) }()

	if _, err := c.runJSONLocked(ctx, "screenshot", shotPath); err != nil {
		return nil, 0, 0, err
	}
	data, err := os.ReadFile(shotPath)
	if err != nil {
		return nil, 0, 0, wrapError(CategoryCommandFailed, "读取 agent-browser 截图失败", err)
	}
	cfg, err := png.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return nil, 0, 0, wrapError(CategoryCommandFailed, "agent-browser 截图格式无效", err)
	}
	return data, cfg.Width, cfg.Height, nil
}

// Execute validates and executes one whitelisted action via agent-browser.
// Current URL is verified against AllowedOrigins before and after execution,
// and all prior @eN refs are invalidated after any mutating action.
func (c *Client) Execute(ctx context.Context, action Action) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return wrapError(CategoryCommandFailed, "agent-browser 会话已关闭", nil)
	}
	if _, err := c.verifyOriginLocked(ctx); err != nil {
		return err
	}

	switch action.Kind {
	case ActionClickRef:
		id, ok := NormalizeRef(action.Ref)
		if !ok {
			return wrapError(CategoryActionForbidden, "click_ref 需要合法的 @eN 元素引用", nil)
		}
		if c.currentRefs == nil {
			return ErrStaleRef
		}
		if _, exists := c.currentRefs[id]; !exists {
			return ErrStaleRef
		}
		err := c.execMutatingLocked(ctx, func() error {
			_, runErr := c.runActionJSONLocked(ctx, "click", "@"+id)
			return runErr
		})
		return err

	case ActionClick:
		if err := validateCoords(action.X, action.Y, action.ViewportWidth, action.ViewportHeight); err != nil {
			return err
		}
		return c.execMutatingLocked(ctx, func() error {
			if _, err := c.runActionJSONLocked(ctx, "mouse", "move", strconv.Itoa(action.X), strconv.Itoa(action.Y)); err != nil {
				return err
			}
			if _, err := c.runActionJSONLocked(ctx, "mouse", "down", "left"); err != nil {
				return err
			}
			_, err := c.runActionJSONLocked(ctx, "mouse", "up", "left")
			return err
		})

	case ActionDrag:
		if err := validateCoords(action.X, action.Y, action.ViewportWidth, action.ViewportHeight); err != nil {
			return err
		}
		if err := validateCoords(action.X2, action.Y2, action.ViewportWidth, action.ViewportHeight); err != nil {
			return err
		}
		return c.execMutatingLocked(ctx, func() error {
			if _, err := c.runActionJSONLocked(ctx, "mouse", "move", strconv.Itoa(action.X), strconv.Itoa(action.Y)); err != nil {
				return err
			}
			if _, err := c.runActionJSONLocked(ctx, "mouse", "down", "left"); err != nil {
				return err
			}
			defer func() {
				cleanupCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				_, _ = c.runJSONRawWithTimeout(cleanupCtx, 2*time.Second, "mouse", "up", "left")
			}()
			points := action.Waypoints
			if len(points) == 0 {
				points = [][2]int{{(action.X + action.X2) / 2, (action.Y + action.Y2) / 2}, {action.X2, action.Y2}}
			}
			for _, pt := range points {
				if _, err := c.runActionJSONLocked(ctx, "mouse", "move", strconv.Itoa(pt[0]), strconv.Itoa(pt[1])); err != nil {
					return err
				}
			}
			return nil
		})

	case ActionScroll:
		dir := strings.ToLower(strings.TrimSpace(action.Direction))
		if !allowedScrollDirs[dir] {
			return wrapError(CategoryActionForbidden, "scroll 仅允许 up/down/left/right", nil)
		}
		px := action.Pixels
		if px <= 0 {
			px = 400
		}
		if px > 2000 {
			return wrapError(CategoryActionForbidden, "scroll 距离超出允许上限", nil)
		}
		return c.execMutatingLocked(ctx, func() error {
			_, err := c.runActionJSONLocked(ctx, "scroll", dir, strconv.Itoa(px))
			return err
		})

	case ActionPress:
		key := strings.TrimSpace(action.Key)
		if !allowedPressKeys[key] {
			return wrapError(CategoryActionForbidden, "press 按键不在安全白名单内", nil)
		}
		return c.execMutatingLocked(ctx, func() error {
			_, err := c.runActionJSONLocked(ctx, "press", key)
			return err
		})

	case ActionWait:
		if action.WaitMS < 0 || action.WaitMS > 10000 {
			return wrapError(CategoryActionForbidden, "wait_ms 必须在 0 到 10000 之间", nil)
		}
		if action.WaitMS == 0 {
			return nil
		}
		waitTimeout := time.Duration(action.WaitMS)*time.Millisecond + 5*time.Second
		if c.stepTimeout > 0 && waitTimeout > c.stepTimeout {
			waitTimeout = c.stepTimeout
		}
		if _, err := c.runJSONRawWithTimeout(ctx, waitTimeout, "wait", strconv.Itoa(action.WaitMS)); err != nil {
			return err
		}
		_, err := c.verifyOriginLocked(ctx)
		return err

	case ActionFill:
		if !action.Approved {
			return wrapError(CategoryActionForbidden, "未经本地策略批准禁止模型填写表单字段", nil)
		}
		id, ok := NormalizeRef(action.Ref)
		if !ok {
			return wrapError(CategoryActionForbidden, "fill 需要合法的 @eN 元素引用", nil)
		}
		if c.currentRefs == nil {
			return ErrStaleRef
		}
		ref, exists := c.currentRefs[id]
		if !exists {
			return ErrStaleRef
		}
		if !IsSafeEditableRef(ref) {
			return wrapError(CategoryActionForbidden, "禁止模型向敏感字段或非输入控件填写内容", nil)
		}
		if strings.TrimSpace(action.Text) == "" || len(action.Text) > 512 {
			return wrapError(CategoryActionForbidden, "fill 文本长度超出限制", nil)
		}
		if digitsOnly(action.Text) && (len(strings.TrimSpace(action.Text)) == 6 || len(strings.TrimSpace(action.Text)) == 8) {
			return wrapError(CategoryActionForbidden, "禁止模型填写疑似 OTP 验证码", nil)
		}
		return c.execMutatingLocked(ctx, func() error {
			_, err := c.runActionJSONLocked(ctx, "fill", "@"+id, action.Text)
			return err
		})

	default:
		return ErrActionForbidden
	}
}

func (c *Client) execMutatingLocked(ctx context.Context, fn func() error) error {
	// Invalidate current @eN refs as soon as a mutating action starts so even a
	// partial action forces a fresh snapshot before any subsequent ref click.
	c.currentRefs = nil
	if err := fn(); err != nil {
		return err
	}
	_, err := c.verifyOriginLocked(ctx)
	return err
}

// InvalidateRefs discards the current snapshot's @eN refs (for example after
// an external Rod navigation or reload), forcing a fresh Snapshot before any
// subsequent ref-based action.
func (c *Client) InvalidateRefs() {
	c.mu.Lock()
	c.currentRefs = nil
	c.mu.Unlock()
}

// CurrentURL queries the active tab URL via agent-browser.
func (c *Client) CurrentURL(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return "", wrapError(CategoryCommandFailed, "agent-browser 会话已关闭", nil)
	}
	return c.currentURLLocked(ctx)
}

// PageText returns the visible body text via agent-browser for local
// deterministic evidence evaluation ONLY. Callers must NEVER forward raw
// PageText to a VLM or write it to logs.
func (c *Client) PageText(ctx context.Context) (string, error) {
	return c.PageTextWithVerifiedURL(ctx, "")
}

// PageTextWithVerifiedURL returns visible body text for local verification,
// reusing an already-verified page URL when provided to avoid redundant
// `agent-browser get url` invocations within the same serialized snapshot step.
func (c *Client) PageTextWithVerifiedURL(ctx context.Context, verifiedURL string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return "", wrapError(CategoryCommandFailed, "agent-browser 会话已关闭", nil)
	}
	if _, err := c.resolveVerifiedURLLocked(ctx, verifiedURL); err != nil {
		return "", err
	}
	rawData, err := c.runJSONLocked(ctx, "get", "text", "body")
	if err != nil {
		return "", err
	}
	var payload struct {
		Text string `json:"text"`
	}
	if err := json.Unmarshal(rawData, &payload); err != nil {
		return "", wrapError(CategoryCommandFailed, "无法解析页面文本响应", err)
	}
	return payload.Text, nil
}

// SelectorVisible checks locally via agent-browser whether a configured CSS
// selector matches a visible element. Missing elements return (false, nil).
func (c *Client) SelectorVisible(ctx context.Context, selector string) (bool, error) {
	return c.SelectorVisibleWithVerifiedURL(ctx, selector, "")
}

// SelectorVisibleWithVerifiedURL checks a CSS selector while optionally reusing
// an already-verified page URL in the same serialized snapshot step.
func (c *Client) SelectorVisibleWithVerifiedURL(ctx context.Context, selector, verifiedURL string) (bool, error) {
	sel := strings.TrimSpace(selector)
	if sel == "" {
		return false, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return false, wrapError(CategoryCommandFailed, "agent-browser 会话已关闭", nil)
	}
	if _, err := c.resolveVerifiedURLLocked(ctx, verifiedURL); err != nil {
		return false, err
	}
	rawData, err := c.runActionJSONLocked(ctx, "is", "visible", sel)
	if err != nil {
		// Element not found is an expected negative result for optional selectors.
		var abErr *Error
		if errors.As(err, &abErr) && abErr.Category == CategoryCommandFailed {
			lower := strings.ToLower(abErr.Message)
			if strings.Contains(lower, "element not found") || strings.Contains(lower, "no element found") {
				return false, nil
			}
		}
		return false, err
	}
	var payload struct {
		Visible bool `json:"visible"`
	}
	if err := json.Unmarshal(rawData, &payload); err != nil {
		return false, nil
	}
	return payload.Visible, nil
}

// Close deterministically shuts down the task-scoped agent-browser daemon
// without closing the attached Chromium browser, kills any lingering daemon PID
// in the isolated socket directory, and removes the temporary session directory.
func (c *Client) Close() error {
	var closeErr error
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		c.currentRefs = nil
		c.mu.Unlock()

		cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := c.runJSONRaw(cleanupCtx, "close"); err != nil {
			closeErr = err
			c.reapDaemonPID()
		} else if c.daemonPIDStillPresent(250 * time.Millisecond) {
			c.reapDaemonPID()
		}
		if c.sessionDir != "" {
			_ = os.RemoveAll(c.sessionDir)
		}
	})
	return closeErr
}

func (c *Client) daemonPIDStillPresent(wait time.Duration) bool {
	if c.socketDir == "" || c.sessionName == "" {
		return false
	}
	pidPath := filepath.Join(c.socketDir, c.sessionName+".pid")
	if _, err := os.Stat(pidPath); os.IsNotExist(err) {
		return false
	}
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
		if _, err := os.Stat(pidPath); os.IsNotExist(err) {
			return false
		}
	}
	_, err := os.Stat(pidPath)
	return err == nil
}

func (c *Client) reapDaemonPID() {
	if c.socketDir == "" || c.sessionName == "" {
		return
	}
	pidPath := filepath.Join(c.socketDir, c.sessionName+".pid")
	data, err := os.ReadFile(pidPath)
	if err != nil {
		return
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 {
		return
	}
	if c.killPID != nil {
		c.killPID(pid)
		return
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return
	}
	_ = proc.Kill()
}

func (c *Client) listTabsLocked(ctx context.Context) ([]tabInfo, error) {
	rawData, err := c.runJSONLocked(ctx, "tab")
	if err != nil {
		return nil, err
	}
	var payload struct {
		Tabs []tabInfo `json:"tabs"`
	}
	if err := json.Unmarshal(rawData, &payload); err != nil {
		return nil, wrapError(CategoryCommandFailed, "无法解析 agent-browser tab 列表", err)
	}
	return payload.Tabs, nil
}

func (c *Client) currentURLLocked(ctx context.Context) (string, error) {
	rawData, err := c.runJSONLocked(ctx, "get", "url")
	if err != nil {
		return "", err
	}
	var payload struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(rawData, &payload); err != nil {
		return "", wrapError(CategoryCommandFailed, "无法解析当前页面 URL", err)
	}
	return strings.TrimSpace(payload.URL), nil
}

func (c *Client) verifyOriginLocked(ctx context.Context) (string, error) {
	current, err := c.currentURLLocked(ctx)
	if err != nil {
		return "", err
	}
	if !AllowedURL(current, c.allowedOrigins) {
		return "", ErrOriginViolation
	}
	return current, nil
}

func (c *Client) resolveVerifiedURLLocked(ctx context.Context, verifiedURL string) (string, error) {
	trimmed := strings.TrimSpace(verifiedURL)
	if trimmed == "" {
		return c.verifyOriginLocked(ctx)
	}
	if !AllowedURL(trimmed, c.allowedOrigins) {
		return "", ErrOriginViolation
	}
	return trimmed, nil
}

func (c *Client) runJSONLocked(ctx context.Context, subargs ...string) (json.RawMessage, error) {
	return c.runJSONRawWithTimeout(ctx, c.stepTimeout, subargs...)
}

func (c *Client) runActionJSONLocked(ctx context.Context, subargs ...string) (json.RawMessage, error) {
	timeout := c.actionTimeout
	if timeout <= 0 {
		timeout = defaultActionTimeout
	}
	if c.stepTimeout > 0 && timeout > c.stepTimeout {
		timeout = c.stepTimeout
	}
	return c.runJSONRawWithTimeout(ctx, timeout, subargs...)
}

func (c *Client) runJSONRaw(ctx context.Context, subargs ...string) (json.RawMessage, error) {
	return c.runJSONRawWithTimeout(ctx, c.stepTimeout, subargs...)
}

func (c *Client) runJSONRawWithTimeout(ctx context.Context, timeout time.Duration, subargs ...string) (json.RawMessage, error) {
	callCtx := ctx
	var cancel context.CancelFunc
	if timeout > 0 {
		if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > timeout {
			callCtx, cancel = context.WithTimeout(ctx, timeout)
			defer cancel()
		}
	}
	args := make([]string, 0, len(subargs)+5)
	args = append(args, "--session", c.sessionName, "--cdp", c.cdpEndpoint, "--json")
	args = append(args, subargs...)
	effectiveTimeout := timeout
	if effectiveTimeout <= 0 {
		effectiveTimeout = c.stepTimeout
	}
	if effectiveTimeout <= 0 {
		effectiveTimeout = defaultStepTimeout
	}
	env := []string{
		"AGENT_BROWSER_SOCKET_DIR=" + c.socketDir,
		"AGENT_BROWSER_IDLE_TIMEOUT_MS=30000",
		"AGENT_BROWSER_DEFAULT_TIMEOUT=" + strconv.FormatInt(effectiveTimeout.Milliseconds(), 10),
	}
	out, runErr := c.runner.Run(callCtx, env, args...)
	if runErr != nil && !isExitWithOutput(runErr) {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, runErr
	}
	trimmed := bytes.TrimSpace(out)
	if len(trimmed) == 0 {
		if runErr != nil {
			return nil, wrapError(CategoryCommandFailed, "agent-browser 返回空输出", runErr)
		}
		return nil, wrapError(CategoryCommandFailed, "agent-browser 未返回 JSON 响应", nil)
	}
	// If multiple lines were emitted (e.g. a notice before JSON), decode the last JSON object line.
	jsonLine := lastJSONLine(trimmed)
	var resp cliResponse
	if err := json.Unmarshal(jsonLine, &resp); err != nil {
		return nil, wrapError(CategoryCommandFailed, "agent-browser 响应 JSON 格式无效", err)
	}
	if !resp.Success {
		errText := "agent-browser command failed"
		if resp.Error != nil && strings.TrimSpace(*resp.Error) != "" {
			errText = sanitizeErrorText(*resp.Error)
		}
		return nil, wrapError(CategoryCommandFailed, errText, nil)
	}
	return resp.Data, nil
}

func lastJSONLine(raw []byte) []byte {
	lines := bytes.Split(raw, []byte("\n"))
	for i := len(lines) - 1; i >= 0; i-- {
		line := bytes.TrimSpace(lines[i])
		if len(line) > 0 && line[0] == '{' {
			return line
		}
	}
	return raw
}

func (c *Client) collectSecrets() []string {
	if c.sensitiveValues == nil {
		return nil
	}
	return c.sensitiveValues()
}

func validateCoords(x, y, width, height int) error {
	if x < 0 || y < 0 || x > 10000 || y > 10000 {
		return wrapError(CategoryActionForbidden, "坐标超出有效范围", nil)
	}
	if width > 0 && height > 0 && (x >= width || y >= height) {
		return wrapError(CategoryActionForbidden, "坐标超出当前视口范围", nil)
	}
	return nil
}

var reTreeRefBracket = regexp.MustCompile(`\[([^\]]*ref=(e[1-9][0-9]*)[^\]]*)\]`)

func parseTreeRefFlags(tree string) (disabled map[string]bool, checked map[string]bool) {
	disabled = map[string]bool{}
	checked = map[string]bool{}
	for _, match := range reTreeRefBracket.FindAllStringSubmatch(tree, -1) {
		if len(match) < 3 {
			continue
		}
		id := match[2]
		for _, part := range strings.Split(match[1], ",") {
			for _, tok := range strings.Fields(strings.ToLower(part)) {
				switch tok {
				case "disabled", "disabled=true":
					disabled[id] = true
				case "checked", "checked=true":
					checked[id] = true
				}
			}
		}
	}
	return disabled, checked
}

func refNumericOrder(id string) int {
	n, err := strconv.Atoi(strings.TrimPrefix(id, "e"))
	if err != nil {
		return 1 << 30
	}
	return n
}

func cloneRefs(in map[string]Ref) map[string]Ref {
	out := make(map[string]Ref, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

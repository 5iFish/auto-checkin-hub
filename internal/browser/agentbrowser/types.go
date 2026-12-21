// Package agentbrowser provides the unified, security-hardened Go adapter over
// the agent-browser CLI for all LLM/VLM browser observation and action execution.
package agentbrowser

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	DefaultBinary        = "agent-browser"
	EnvBinary            = "ACH_AGENT_BROWSER_BIN"
	EngineName           = "agent-browser"
	defaultStepTimeout   = 20 * time.Second
	defaultActionTimeout = 7 * time.Second
	defaultProbeWindow   = 4 * time.Second
)

// ErrorCategory classifies agent-browser failures into sanitized, fixed labels
// safe for audit traces, logs, and user alerts.
type ErrorCategory string

const (
	CategoryUnavailable          ErrorCategory = "agent_browser_unavailable"
	CategorySharedCDPUnsupported ErrorCategory = "agent_browser_shared_cdp_unsupported"
	CategoryTargetBindingFailed  ErrorCategory = "agent_browser_target_binding_failed"
	CategoryOriginViolation      ErrorCategory = "agent_browser_origin_violation"
	CategoryStaleRef             ErrorCategory = "agent_browser_stale_ref"
	CategoryActionForbidden      ErrorCategory = "agent_browser_action_forbidden"
	CategoryCommandFailed        ErrorCategory = "agent_browser_command_failed"
)

// Error is a structured, sanitized agent-browser error that never embeds raw
// page text, credentials, cookies, or query strings.
type Error struct {
	Category ErrorCategory
	Message  string
	Cause    error
}

func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	if e.Category == "" {
		return e.Message
	}
	if e.Message == "" {
		return string(e.Category)
	}
	return string(e.Category) + ": " + e.Message
}

func (e *Error) ErrorCategory() string {
	if e == nil {
		return ""
	}
	return string(e.Category)
}

func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

func (e *Error) Is(target error) bool {
	other, ok := target.(*Error)
	if !ok || other == nil {
		return false
	}
	return other.Category != "" && e.Category == other.Category
}

var (
	ErrUnavailable = &Error{
		Category: CategoryUnavailable,
		Message:  "agent-browser CLI 不可用或未安装；请检查 ACH_AGENT_BROWSER_BIN 配置",
	}
	ErrSharedCDPUnsupported = &Error{
		Category: CategorySharedCDPUnsupported,
		Message:  "共享远程 CDP（ACH_BROWSER_CDP_URL）模式下 agent-browser 无法确定性绑定并校验独立 BrowserContext/page target，为防止跨账号串号已拒绝执行；请清空 ACH_BROWSER_CDP_URL 并使用每任务专用本地 Chromium",
	}
	ErrTargetBindingFailed = &Error{
		Category: CategoryTargetBindingFailed,
		Message:  "agent-browser 无法确定性绑定并校验当前任务目标页面",
	}
	ErrOriginViolation = &Error{
		Category: CategoryOriginViolation,
		Message:  "当前页面超出账号授权来源白名单",
	}
	ErrStaleRef = &Error{
		Category: CategoryStaleRef,
		Message:  "元素引用 @eN 不存在或已在页面变化后失效，必须重新获取 snapshot",
	}
	ErrActionForbidden = &Error{
		Category: CategoryActionForbidden,
		Message:  "请求执行未授权或被禁止的浏览器动作",
	}
)

// Diagnostic describes the local runtime readiness of the agent-browser engine.
type Diagnostic struct {
	Available bool   `json:"available"`
	Engine    string `json:"engine"`
	Binary    string `json:"binary,omitempty"`
	Version   string `json:"version,omitempty"`
	Status    string `json:"status"`
	Error     string `json:"error,omitempty"`
}

// Ref represents one interactive accessibility element from the current
// `agent-browser snapshot -i` generation.
type Ref struct {
	ID        string `json:"id"`
	Role      string `json:"role"`
	Name      string `json:"name,omitempty"`
	Disabled  bool   `json:"disabled,omitempty"`
	Checked   bool   `json:"checked,omitempty"`
	Sensitive bool   `json:"-"`
}

// SnapshotResult holds both the strictly redacted VLM-safe interactive snapshot
// and local-only state used by deterministic evidence verifiers.
type SnapshotResult struct {
	Generation     uint64
	URL            string
	InteractiveRaw string
	SanitizedTree  string
	UntrustedBlock string
	BoundaryNonce  string
	Refs           map[string]Ref
	OrderedRefs    []Ref
}

// ActionKind enumerates the strict action allowlist exposed to the adapter.
// Arbitrary eval, navigation, cookie/storage reads, and network route changes
// are intentionally excluded.
type ActionKind string

const (
	ActionClickRef ActionKind = "click_ref"
	ActionClick    ActionKind = "click"
	ActionDrag     ActionKind = "drag"
	ActionScroll   ActionKind = "scroll"
	ActionPress    ActionKind = "press"
	ActionWait     ActionKind = "wait"
	ActionFill     ActionKind = "fill"
)

// Action describes a single bounded, whitelisted browser action executed via
// agent-browser.
type Action struct {
	Kind           ActionKind
	Ref            string
	X, Y           int
	X2, Y2         int
	Waypoints      [][2]int
	ViewportWidth  int
	ViewportHeight int
	Direction      string
	Pixels         int
	Key            string
	WaitMS         int
	Text           string
	// Approved must be explicitly set by local policy before ActionFill may run.
	Approved bool
}

// CommandRunner executes one agent-browser CLI invocation and returns its raw
// stdout bytes. Tests may inject a fake runner to avoid spawning processes.
type CommandRunner interface {
	Run(ctx context.Context, extraEnv []string, args ...string) ([]byte, error)
}

// AttachConfig configures a single isolated agent-browser CDP attachment bound
// to one task's dedicated Chromium session.
type AttachConfig struct {
	Binary           string
	CDPEndpoint      string
	SharedCDP        bool
	ExpectedTargetID string
	RequireTargetID  bool
	ExpectedURL      string
	AllowedOrigins   []string
	SensitiveValues  func() []string
	StepTimeout      time.Duration
	ActionTimeout    time.Duration
	Runner           CommandRunner
}

// Probe checks whether the configured agent-browser binary exists and responds
// to `--version`.
func Probe(ctx context.Context, configuredBinary string) Diagnostic {
	diag := Diagnostic{
		Engine: EngineName,
	}
	resolved, err := ResolveBinary(configuredBinary)
	if err != nil {
		diag.Status = "agent-browser 不可用（未找到可执行文件）"
		diag.Error = err.Error()
		return diag
	}
	diag.Binary = resolved
	probeCtx, cancel := context.WithTimeout(ctx, defaultProbeWindow)
	defer cancel()
	runner := &execRunner{binary: resolved}
	out, err := runner.Run(probeCtx, nil, "--version")
	if err != nil {
		diag.Status = "agent-browser 不可用（版本检测失败）"
		diag.Error = sanitizeErrorText(err.Error())
		return diag
	}
	version := parseVersionOutput(string(out))
	if version == "" {
		diag.Status = "agent-browser 不可用（未返回有效版本）"
		diag.Error = "invalid version output"
		return diag
	}
	diag.Available = true
	diag.Version = version
	diag.Status = fmt.Sprintf("agent-browser %s 已就绪", version)
	return diag
}

func parseVersionOutput(raw string) string {
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) == 0 {
			continue
		}
		// Supports "agent-browser 0.45.0" or "v0.45.0" or "0.45.0".
		candidate := fields[len(fields)-1]
		if len(candidate) > 64 {
			candidate = candidate[:64]
		}
		return candidate
	}
	return ""
}

func sanitizeErrorText(raw string) string {
	msg := strings.TrimSpace(raw)
	msg = strings.ReplaceAll(msg, "\r", " ")
	msg = strings.ReplaceAll(msg, "\n", " ")
	if idx := strings.IndexByte(msg, '?'); idx >= 0 {
		msg = msg[:idx]
	}
	if len(msg) > 160 {
		msg = msg[:160]
	}
	if msg == "" {
		return "command failed"
	}
	return msg
}

func wrapError(category ErrorCategory, message string, cause error) error {
	var existing *Error
	if errors.As(cause, &existing) && existing.Category == category {
		return existing
	}
	return &Error{Category: category, Message: message, Cause: cause}
}

package solver

import (
	"bytes"
	"context"
	"errors"
	"image"
	"image/png"
	"log"
	"net/url"
	"strings"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/browser"
	"github.com/5iFish/auto-checkin-hub/internal/llm"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

// ClassifiedError represents a sanitized, categorized solver failure safe for logs and alerts.
type ClassifiedError struct {
	Category  string
	Message   string
	permanent bool
	audited   bool
}

// NonRetryable applies to both proxy rotation and the outer check-in job.
func (e *ClassifiedError) NonRetryable() bool  { return e != nil && e.permanent }
func (e *ClassifiedError) AuditRecorded() bool { return e != nil && e.audited }

func (e *ClassifiedError) Error() string {
	if e == nil {
		return ""
	}
	if e.Category == "" {
		return e.Message
	}
	if e.Message == "" {
		return e.Category
	}
	return e.Category + ": " + e.Message
}

func (e *ClassifiedError) ErrorCategory() string {
	if e == nil {
		return ""
	}
	return e.Category
}

func (e *ClassifiedError) Unwrap() error {
	if e != nil && e.Category == "manual_verification_required" {
		return provider.ErrManualVerificationRequired
	}
	return nil
}

// connectionError 表示浏览器会话层面的失败，并保留根因以便区分真正的代理连通性故障。
type connectionError struct {
	message  string
	category string
	cause    error
}

func (e *connectionError) Error() string { return e.message }

func (e *connectionError) ErrorCategory() string {
	if e == nil {
		return ""
	}
	return e.category
}

func (e *connectionError) Unwrap() error { return e.cause }

type auditError struct{ err error }

func (e *auditError) Error() string      { return "无法写入交互审计记录" }
func (e *auditError) Unwrap() error      { return e.err }
func (e *auditError) NonRetryable() bool { return true }

// ErrorSummary returns a concise, sanitized description of a solver failure.
func ErrorSummary(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "solver_timeout: 浏览器交互超时"
	}
	if errors.Is(err, context.Canceled) {
		return "solver_canceled: 浏览器交互已取消"
	}
	var classified *ClassifiedError
	if errors.As(err, &classified) {
		return classified.Error()
	}
	var audit *auditError
	if errors.As(err, &audit) {
		return "audit_error: 无法写入交互审计记录"
	}
	var conn *connectionError
	if errors.As(err, &conn) {
		switch conn.category {
		case "proxy_unreachable":
			return "proxy_unreachable: " + conn.message
		case "browser_open_failed":
			return "browser_open_failed: " + conn.message
		case "browser_navigate_failed":
			return "browser_navigate_failed: " + conn.message
		default:
			return "browser_connection_error: " + conn.message
		}
	}
	msg := strings.TrimSpace(err.Error())
	msg = strings.ReplaceAll(msg, "\r", " ")
	msg = strings.ReplaceAll(msg, "\n", " ")
	if idx := strings.IndexByte(msg, '?'); idx >= 0 {
		msg = msg[:idx]
	}
	if len(msg) > 160 {
		msg = msg[:160]
	}
	if msg == "" {
		return "unknown_solver_error"
	}
	return msg
}

func (s *Solver) manualVerificationRequired(ctx context.Context, request provider.ChallengeRequest, a Access, round, step int, phase string) error {
	failure := &ClassifiedError{
		Category:  "manual_verification_required",
		Message:   "网站交互验证待人工处理，签到结果尚未确认",
		permanent: true,
	}
	extra := map[string]any{
		"phase":                 phase,
		"challenge_type":        string(request.Type),
		"error_category":        failure.Category,
		"business_confirmation": "pending_manual_verification",
		"outcome":               string(provider.CheckInOutcomeUnknown),
		"evidence_level":        string(provider.EvidenceNone),
	}
	log.Printf("solver manual_verification_required account=%d goal=%s round=%d step=%d phase=%s challenge_type=%s business_confirmation=pending", a.AccountID, visualCategory(a.Goal.Kind), round, step, phase, request.Type)
	if s.options.Store == nil {
		return failure
	}
	if err := s.trace(ctx, request, a, round, step, "challenge", "manual_verification_required", "", s.options.Now(), nil, nil, extra); err != nil {
		return errors.Join(failure, err)
	}
	failure.audited = true
	return failure
}

func (s *Solver) trace(ctx context.Context, request provider.ChallengeRequest, a Access, round, step int, action, status, model string, start time.Time, decision *llm.Decision, image []byte, extra map[string]any) error {
	if s.options.Store == nil {
		return nil
	}
	metadata := map[string]any{"round": round, "step": step, "action": action, "model": model, "duration_ms": s.options.Now().Sub(start).Milliseconds()}
	for k, v := range extra {
		metadata[k] = v
	}
	if decision != nil {
		switch decision.Action {
		case llm.ActionClickRef:
			if ref, ok := browser.NormalizeRef(decision.Ref); ok {
				metadata["ref"] = ref
			}
		case llm.ActionFill, llm.ActionType:
			if ref, ok := browser.NormalizeRef(decision.Ref); ok {
				metadata["ref"] = ref
			}
			if decision.MarkID > 0 {
				metadata["mark_id"] = decision.MarkID
			}
		case llm.ActionClickMark:
			if decision.MarkID > 0 {
				metadata["mark_id"] = decision.MarkID
			}
		case llm.ActionClick:
			metadata["x"], metadata["y"] = decision.X, decision.Y
		case llm.ActionDrag:
			metadata["x"], metadata["y"], metadata["x2"], metadata["y2"] = decision.X, decision.Y, decision.X2, decision.Y2
		case llm.ActionScroll:
			if decision.Direction == "up" || decision.Direction == "down" {
				metadata["direction"] = decision.Direction
			}
		case llm.ActionPress:
			if decision.Key == "Enter" || decision.Key == "Space" || decision.Key == "Tab" || decision.Key == "Escape" {
				metadata["key"] = decision.Key
			}
		}
		if decision.Confidence >= 0 && decision.Confidence <= 1 {
			metadata["confidence"] = decision.Confidence
		}
	}
	// 不存 reason/text、页面 URL、响应正文、密码或 OTP；只保存结构化动作坐标与脱敏错误分类。
	evidence := []byte(nil)
	// Persist only the screenshot returned by the existing redaction pipeline.
	// Runtime toggles update the in-memory atomic flag without querying SQLite per step.
	if s.SaveScreenshots() && len(image) > 0 {
		// Keep evidence within the storage/API limit. The browser has already
		// applied its privacy overlay before producing this PNG. Decode and
		// re-encode only pixels, then downsample if needed.
		evidence = compactRedactedPNG(image, 2<<20)
	}
	_, err := s.options.Store.SaveChallengeTrace(ctx, storage.ChallengeTrace{AccountID: a.AccountID, ChallengeType: visualCategory(a.Goal.Kind), Status: status, Metadata: metadata, Evidence: evidence, CreatedAt: s.options.Now()})
	if err != nil {
		return &auditError{err}
	}
	return nil
}

func compactRedactedPNG(raw []byte, maxBytes int) []byte {
	if len(raw) == 0 || len(raw) <= maxBytes {
		return raw
	}
	decoded, err := png.Decode(bytes.NewReader(raw))
	if err != nil {
		return nil
	}
	current := decoded
	for i := 0; i < 8; i++ {
		bounds := current.Bounds()
		w, h := max(1, bounds.Dx()/2), max(1, bounds.Dy()/2)
		scaled := image.NewRGBA(image.Rect(0, 0, w, h))
		for y := 0; y < h; y++ {
			for x := 0; x < w; x++ {
				sx := bounds.Min.X + x*bounds.Dx()/w
				sy := bounds.Min.Y + y*bounds.Dy()/h
				scaled.Set(x, y, current.At(sx, sy))
			}
		}
		var out bytes.Buffer
		encoder := png.Encoder{CompressionLevel: png.BestCompression}
		if encoder.Encode(&out, scaled) != nil {
			return nil
		}
		if out.Len() <= maxBytes {
			return out.Bytes()
		}
		current = scaled
	}
	return nil
}

func classifyFatalBrowserEngineError(err error) *ClassifiedError {
	var engErr *browser.EngineError
	if !errors.As(err, &engErr) || engErr == nil {
		return nil
	}
	switch engErr.Category {
	case browser.CategoryUnavailable,
		browser.CategoryTargetBindingFailed,
		browser.CategoryOriginViolation:
		return &ClassifiedError{Category: string(engErr.Category), Message: engErr.Message}
	default:
		return nil
	}
}

func classifyPageVerificationError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, provider.ErrManualVerificationRequired) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	var audit *auditError
	var classified *ClassifiedError
	if errors.As(err, &audit) || (errors.As(err, &classified) && classified != nil) {
		return err // Keep any joined audit error visible to the proxy loop.
	}
	if fatal := classifyFatalBrowserEngineError(err); fatal != nil {
		return fatal
	}
	return nil
}

func evidenceTraceExtra(state browser.State, engine string) map[string]any {
	extra := map[string]any{}
	if engine != "" {
		extra["engine"] = engine
	}
	if state.Outcome != "" {
		extra["outcome"] = string(state.Outcome)
	}
	if state.EvidenceLevel != "" {
		extra["evidence_level"] = string(state.EvidenceLevel)
	}
	if state.EvidenceSummary != "" {
		extra["evidence_summary"] = state.EvidenceSummary
	}
	if len(extra) == 0 {
		return nil
	}
	return extra
}

// documentRoute emits fixed diagnostic labels only. Do not log arbitrary paths,
// query strings, fragments or hostnames supplied by a site.
func documentRoute(current, target string) string {
	if u, err := url.Parse(current); err == nil {
		path := strings.TrimRight(u.Path, "/")
		switch {
		case strings.HasSuffix(path, "/api/v1/auth/login"), strings.HasSuffix(path, "/api/v1/auth/login/2fa"):
			return "login_api"
		case strings.HasSuffix(path, "/login"):
			return "login"
		}
	}
	if current != "" && sameURLPath(current, target) {
		return "target"
	}
	return "other"
}

func visualCategory(kind string) string {
	switch kind {
	case "waf", "turnstile", "oauth", "browser_action", "slider":
		return kind
	default:
		return "page_interaction"
	}
}

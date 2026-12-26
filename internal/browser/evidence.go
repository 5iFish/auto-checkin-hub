package browser

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

const maxNetworkEvidenceBytes = 65536

// EvaluateNetworkResponse evaluates a passive same-origin XHR/Fetch 2xx response
// captured AFTER a check-in action was armed (Tier 1 evidence).
//
// When goal.ResponseURL is configured, matching follows the explicit user config
// first (with backward compatibility). When unconfigured, it conservatively
// evaluates POST/PUT same-origin check-in/reward XHR/Fetch responses while
// ignoring analytics/telemetry/polling/auth endpoints.
func EvaluateNetworkResponse(goal Goal, allowedOrigins []string, method, rawURL string, statusCode int, body []byte) NetworkEvidence {
	if statusCode < 200 || statusCode >= 300 || len(body) == 0 || len(body) > maxNetworkEvidenceBytes {
		return NetworkEvidence{}
	}
	if !AllowedURL(rawURL, allowedOrigins) {
		return NetworkEvidence{}
	}
	parsedURL, err := url.Parse(rawURL)
	if err != nil {
		return NetworkEvidence{}
	}
	cleanPath := parsedURL.Path
	if cleanPath == "" {
		cleanPath = "/"
	}
	upperMethod := strings.ToUpper(strings.TrimSpace(method))

	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil || len(payload) == 0 {
		return NetworkEvidence{}
	}

	// Mode 1A: Explicit user-configured ResponseURL / ResponseSuccessKey.
	if strings.TrimSpace(goal.ResponseURL) != "" {
		if !responseURLMatches(rawURL, goal.ResponseURL) {
			return NetworkEvidence{}
		}
		isWriteMethod := upperMethod == http.MethodPost || upperMethod == http.MethodPut || upperMethod == http.MethodPatch
		if upperMethod == http.MethodGet {
			if !goal.AllowGETResponse {
				return NetworkEvidence{}
			}
		} else if !isWriteMethod {
			return NetworkEvidence{}
		}
		// Always run failure detection BEFORE already/success evaluation.
		if hasExplicitFailurePayload(payload) {
			return NetworkEvidence{}
		}
		if hasExplicitCheckedInFalse(payload) {
			return NetworkEvidence{}
		}
		if upperMethod == http.MethodGet {
			// Explicit GET mode strictly requires confirmed checked_in_today == true.
			if hasExplicitCheckedInTodayTrue(payload) {
				return NetworkEvidence{
					Matched:    true,
					Outcome:    provider.CheckInOutcomeAlreadyCheckedIn,
					Method:     upperMethod,
					Path:       cleanPath,
					StatusCode: statusCode,
					Summary:    fmt.Sprintf("network %s %s (%d) confirmed checked_in_today=true", upperMethod, cleanPath, statusCode),
				}
			}
			return NetworkEvidence{}
		}
		key := strings.TrimSpace(goal.ResponseSuccessKey)
		if key == "" {
			key = "success"
		}
		if hasAlreadyCheckedInPayload(payload) {
			return NetworkEvidence{
				Matched:    true,
				Outcome:    provider.CheckInOutcomeAlreadyCheckedIn,
				Method:     upperMethod,
				Path:       cleanPath,
				StatusCode: statusCode,
				Summary:    fmt.Sprintf("network %s %s (%d) confirmed already checked in", fallbackMethod(upperMethod), cleanPath, statusCode),
			}
		}
		if matchedConfiguredSuccess(payload, key) {
			return NetworkEvidence{
				Matched:    true,
				Outcome:    provider.CheckInOutcomeSucceeded,
				Method:     upperMethod,
				Path:       cleanPath,
				StatusCode: statusCode,
				Summary:    fmt.Sprintf("network %s %s (%d) matched configured success key", fallbackMethod(upperMethod), cleanPath, statusCode),
			}
		}
		return NetworkEvidence{}
	}

	// Mode 1B: Auto-detected check-in XHR/Fetch (only POST/PUT/PATCH, strictly conservative).
	if upperMethod != http.MethodPost && upperMethod != http.MethodPut && upperMethod != http.MethodPatch {
		return NetworkEvidence{}
	}
	if isIgnoredNetworkPath(cleanPath) {
		return NetworkEvidence{}
	}
	pathRelevant := isCheckInRelatedPath(cleanPath)
	payloadRelevant := hasCheckInPayloadSemantics(payload)
	if !pathRelevant && !payloadRelevant {
		return NetworkEvidence{}
	}
	// Always run explicit failure checks BEFORE already/success checks.
	if hasExplicitFailurePayload(payload) {
		return NetworkEvidence{}
	}
	if hasExplicitCheckedInFalse(payload) {
		return NetworkEvidence{}
	}
	if hasAlreadyCheckedInPayload(payload) {
		return NetworkEvidence{
			Matched:    true,
			Outcome:    provider.CheckInOutcomeAlreadyCheckedIn,
			Method:     upperMethod,
			Path:       cleanPath,
			StatusCode: statusCode,
			Summary:    fmt.Sprintf("network %s %s (%d) reported already checked in", upperMethod, cleanPath, statusCode),
		}
	}
	if hasExplicitSuccessPayload(payload, pathRelevant) {
		return NetworkEvidence{
			Matched:    true,
			Outcome:    provider.CheckInOutcomeSucceeded,
			Method:     upperMethod,
			Path:       cleanPath,
			StatusCode: statusCode,
			Summary:    fmt.Sprintf("network %s %s (%d) confirmed check-in success", upperMethod, cleanPath, statusCode),
		}
	}
	return NetworkEvidence{}
}

func fallbackMethod(m string) string {
	if m == "" {
		return "XHR"
	}
	return m
}

func responseURLMatches(actual, configured string) bool {
	if actual == configured {
		return true
	}
	a, errA := url.Parse(actual)
	c, errC := url.Parse(configured)
	if errA != nil || errC != nil {
		return false
	}
	if !strings.EqualFold(a.Scheme, c.Scheme) || !strings.EqualFold(a.Host, c.Host) {
		return false
	}
	return strings.TrimRight(a.Path, "/") == strings.TrimRight(c.Path, "/")
}

func payloadValues(payload map[string]any, key string) []any {
	values := make([]any, 0, 2)
	if value, ok := payload[key]; ok {
		values = append(values, value)
	}
	if data, ok := payload["data"].(map[string]any); ok {
		if value, ok := data[key]; ok {
			values = append(values, value)
		}
	}
	return values
}

func matchedConfiguredSuccess(payload map[string]any, key string) bool {
	if val, ok := lookupNested(payload, key); ok {
		if b, ok := val.(bool); ok {
			return b
		}
	}
	return false
}

func lookupNested(obj map[string]any, key string) (any, bool) {
	if v, ok := obj[key]; ok {
		return v, true
	}
	if data, ok := obj["data"].(map[string]any); ok {
		if v, ok := data[key]; ok {
			return v, true
		}
	}
	return nil, false
}

func isIgnoredNetworkPath(path string) bool {
	lower := strings.ToLower(path)
	ignored := []string{
		"/analytics", "/track", "/telemetry", "/metrics", "/heartbeat",
		"/ping", "/health", "/poll", "/sentry", "/beacon", "/collect",
		"/events", "/event/", "/logs", "/log/", "/notifications", "/unread",
		"/status", "/self", "/profile", "/models", "/refresh", "/login", "/logout",
		"/auth/", "/oauth", "/captcha", "/turnstile", "/config", "/settings",
		"/cdn-cgi/",
	}
	for _, seg := range ignored {
		if strings.Contains(lower, seg) {
			return true
		}
	}
	return false
}

func isCheckInRelatedPath(path string) bool {
	lower := strings.ToLower(path)
	keywords := []string{
		"checkin", "check-in", "check_in", "qiandao", "attendance",
		"welfare", "reward", "bonus", "claim", "daily", "sign_in", "sign-in", "signin",
	}
	for _, kw := range keywords {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func hasCheckInPayloadSemantics(payload map[string]any) bool {
	checkKeys := []string{
		"checkin", "checkin_date", "checked_in", "checked_in_today", "already_checked_in",
		"is_checked_in", "signed_today", "quota_awarded",
		"checkin_days", "consecutive_days", "streak",
	}
	for _, k := range checkKeys {
		if _, ok := lookupNested(payload, k); ok {
			return true
		}
	}
	msg := extractPayloadMessage(payload)
	if msg == "" {
		return false
	}
	lower := strings.ToLower(msg)
	if hasNetworkFailureOrBlockedMessage(lower) {
		return false
	}
	for _, kw := range []string{"签到", "打卡", "领取成功", "check-in", "check in", "checked in", "daily bonus", "reward claimed"} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func hasExplicitCheckedInFalse(payload map[string]any) bool {
	keys := []string{"checked_in_today", "checked_in", "is_checked_in", "signed_today"}
	for _, k := range keys {
		for _, v := range append(payloadValues(payload, k), statsValues(payload, k)...) {
			if isExplicitFalseValue(v) {
				return true
			}
		}
	}
	return false
}

func hasExplicitCheckedInTodayTrue(payload map[string]any) bool {
	keys := []string{"checked_in_today", "already_checked_in", "signed_today"}
	for _, k := range keys {
		if v, ok := lookupNestedWithStats(payload, k); ok {
			if b, ok := v.(bool); ok && b {
				return true
			}
		}
	}
	return false
}

func statsValues(payload map[string]any, key string) []any {
	var values []any
	for _, raw := range payloadValues(payload, "stats") {
		if stats, ok := raw.(map[string]any); ok {
			if value, ok := stats[key]; ok {
				values = append(values, value)
			}
		}
	}
	return values
}

func lookupNestedWithStats(obj map[string]any, key string) (any, bool) {
	if v, ok := lookupNested(obj, key); ok {
		return v, true
	}
	if values := statsValues(obj, key); len(values) > 0 {
		return values[0], true
	}
	return nil, false
}

var alreadyNetworkPhrases = []string{
	"already checked in", "already signed in", "already claimed",
	"今日已签到", "今天已签到", "今天已经签到", "今日已完成签到", "请勿重复签到", "今日已领取", "已领取过",
	"本轮已签到", "本轮已完成签到", "本轮已领取", "本周期已签到", "本期已签到",
}

func hasAlreadyNetworkPhrase(lower string) bool {
	if lower == "" || isNegatedNetworkMessage(lower) {
		return false
	}
	if isInstructionalOrConditionalCheckInMessage(lower) && !hasExplicitCurrentAlreadyMessage(lower) {
		return false
	}
	for _, phrase := range alreadyNetworkPhrases {
		if strings.Contains(lower, phrase) {
			return true
		}
	}
	return false
}

func hasAlreadyCheckedInPayload(payload map[string]any) bool {
	msg := strings.ToLower(extractPayloadMessage(payload))
	// Explicit duplicate/claim outcomes outrank generic current-state echoes
	// and positive-reward fields, independent of object key order.
	for _, key := range []string{"already_checked_in", "already_claimed"} {
		if v, ok := lookupNestedWithStats(payload, key); ok {
			if b, ok := v.(bool); ok && b {
				return true
			}
		}
	}
	if hasAlreadyNetworkPhrase(msg) {
		return true
	}
	// A fresh positive reward without an explicit duplicate outcome denotes a
	// newly completed check-in rather than a prior-state echo.
	if hasPositiveReward(payload) {
		return false
	}
	for _, key := range []string{"checked_in_today", "signed_today"} {
		if v, ok := lookupNestedWithStats(payload, key); ok {
			if b, ok := v.(bool); ok && b {
				if hasExplicitSuccessMessage(msg) && !hasAlreadyNetworkPhrase(msg) {
					return false
				}
				return true
			}
		}
	}
	return hasAlreadyNetworkPhrase(msg)
}

func hasExplicitCurrentAlreadyMessage(lower string) bool {
	for _, conditional := range []string{"\u5982\u679c", "\u82e5\u672c\u8f6e", "\u82e5\u60a8", "\u5982\u9700", "if you", "if the", "when you", "after a successful", "after you claim"} {
		if strings.Contains(lower, conditional) {
			return false
		}
	}
	for _, phrase := range []string{"already checked in", "already claimed", "checked in today", "today already claimed", "\u4eca\u65e5\u5df2\u7b7e\u5230", "\u4eca\u5929\u5df2\u7b7e\u5230", "\u4eca\u5929\u5df2\u7ecf\u7b7e\u5230", "\u672c\u8f6e\u5df2\u7b7e\u5230", "\u672c\u8f6e\u5df2\u9886\u53d6", "\u4eca\u65e5\u5df2\u9886\u53d6", "\u672c\u5468\u671f\u5df2\u7b7e\u5230", "\u672c\u671f\u5df2\u7b7e\u5230"} {
		if strings.Contains(lower, phrase) {
			return true
		}
	}
	return false
}

func isInstructionalOrConditionalCheckInMessage(lower string) bool {
	for _, phrase := range []string{
		"\u9886\u53d6\u6210\u529f\u540e", "\u7b7e\u5230\u6210\u529f\u540e", "\u6253\u5361\u6210\u529f\u540e", "\u6210\u529f\u540e\u53ef", "\u6ee1\u8db3\u6761\u4ef6", "\u6761\u4ef6\u6ee1\u8db3", "\u5373\u53ef\u7b7e\u5230", "\u7b7e\u5230\u89c4\u5219", "\u9886\u53d6\u89c4\u5219", "\u9886\u53d6\u8bf4\u660e", "\u6d3b\u52a8\u8bf4\u660e", "\u4e0d\u53ef\u91cd\u590d\u7b7e\u5230", "\u7981\u6b62\u91cd\u590d\u7b7e\u5230", "\u8bf7\u52ff\u91cd\u590d\u7b7e\u5230", "\u5982\u679c", "\u82e5\u672c\u8f6e", "\u82e5\u60a8", "\u5982\u9700",
		"if you", "if the", "when you", "after a successful", "after you claim", "check-in rules", "claim rules",
	} {
		if strings.Contains(lower, phrase) {
			return true
		}
	}
	return false
}

func isNegatedNetworkMessage(lower string) bool {
	for _, neg := range []string{
		"not checked in", "haven't checked in", "have not checked in", "not yet checked in",
		"not claimed", "not yet claimed", "\u672a\u9886\u53d6", "\u5c1a\u672a\u9886\u53d6", "\u8fd8\u672a\u9886\u53d6", "\u672a\u80fd\u9886\u53d6",
		"not signed in", "尚未签到", "还未签到", "未签到", "未完成签到", "未能签到", "签到失败",
		"失败", "fail", "error", "expired", "revoked", "unauthorized", "forbidden", "invalid", "turnstile", "captcha",
	} {
		if strings.Contains(lower, neg) {
			return true
		}
	}
	return false
}

func hasNetworkFailureOrBlockedMessage(lower string) bool {
	if lower == "" {
		return false
	}
	if isInstructionalOrConditionalCheckInMessage(lower) && !hasExplicitCurrentAlreadyMessage(lower) {
		return true
	}
	for _, bad := range []string{
		"not checked in", "haven't checked in", "have not checked in", "not yet checked in", "not claimed", "not yet claimed",
		"failed", "fail", "denied", "rejected", "disabled", "expired", "revoked",
		"unauthorized", "forbidden", "invalid", "not enabled", "captcha", "turnstile",
		"please login", "login required", "bind phone", "rate limit", "too many",
		"\u672a\u9886\u53d6", "\u5c1a\u672a\u9886\u53d6", "\u8fd8\u672a\u9886\u53d6", "\u672a\u80fd\u9886\u53d6",
		"失败", "错误", "拒绝", "未开启", "已关闭", "未满足", "无法", "无效", "过期", "失效",
		"请先", "需要绑定", "未绑定", "权限不足", "未登录", "请登录", "验证码", "人机", "限流", "频繁",
		"未签到", "尚未签到", "还未签到", "名额已满", "已抢光", "维护中",
	} {
		if strings.Contains(lower, bad) {
			return true
		}
	}
	if strings.Contains(lower, "error") && !strings.Contains(lower, "no error") {
		return true
	}
	return false
}

func isExplicitFalseValue(v any) bool {
	switch val := v.(type) {
	case bool:
		return !val
	case string:
		switch strings.ToLower(strings.TrimSpace(val)) {
		case "false", "0", "no", "fail", "failed", "error":
			return true
		}
	}
	return false
}

func hasNonEmptyErrorValue(v any) bool {
	if v == nil {
		return false
	}
	switch val := v.(type) {
	case string:
		return strings.TrimSpace(val) != ""
	case bool:
		return val
	case map[string]any:
		return len(val) > 0
	case []any:
		return len(val) > 0
	default:
		if f, ok := asFloat(v); ok {
			return f != 0
		}
		return true
	}
}

func hasExplicitFailurePayload(payload map[string]any) bool {
	for _, key := range []string{"success", "succeeded", "ok"} {
		for _, value := range payloadValues(payload, key) {
			if isExplicitFalseValue(value) {
				return true
			}
		}
	}
	for _, key := range []string{"code", "errcode"} {
		for _, value := range payloadValues(payload, key) {
			if n, ok := asInt(value); ok && n != 0 && n != 200 {
				return true
			}
			if text, ok := value.(string); ok {
				text = strings.TrimSpace(text)
				if text != "" && text != "0" && text != "200" {
					return true
				}
			}
		}
	}
	for _, key := range []string{"error", "err"} {
		for _, value := range payloadValues(payload, key) {
			if hasNonEmptyErrorValue(value) {
				return true
			}
		}
	}
	for _, value := range payloadValues(payload, "status") {
		if text, ok := value.(string); ok {
			switch strings.ToLower(strings.TrimSpace(text)) {
			case "error", "fail", "failed", "rejected", "denied":
				return true
			}
		}
	}
	return hasNetworkFailureOrBlockedMessage(strings.ToLower(extractPayloadMessage(payload)))
}

func hasExplicitSuccessPayload(payload map[string]any, pathRelevant bool) bool {
	msg := strings.ToLower(extractPayloadMessage(payload))
	if hasNetworkFailureOrBlockedMessage(msg) {
		return false
	}
	if hasExplicitCheckedInFalse(payload) {
		return false
	}
	for _, k := range []string{"success", "succeeded", "ok", "checked_in"} {
		if v, ok := lookupNested(payload, k); ok {
			if b, ok := v.(bool); ok && b {
				if pathRelevant || hasCheckInPayloadSemantics(payload) {
					return true
				}
			}
		}
	}
	hasFrameworkOK := false
	if v, ok := payload["code"]; ok {
		if n, ok := asInt(v); ok && (n == 0 || n == 200) {
			hasFrameworkOK = true
		} else if s, ok := v.(string); ok && (strings.TrimSpace(s) == "0" || strings.TrimSpace(s) == "200") {
			hasFrameworkOK = true
		}
	}
	if !hasFrameworkOK {
		if v, ok := payload["status"]; ok {
			if s, ok := v.(string); ok {
				lower := strings.ToLower(strings.TrimSpace(s))
				if lower == "ok" || lower == "success" || lower == "succeeded" {
					hasFrameworkOK = true
				}
			}
		}
	}
	hasConcreteCheckInProof := hasPositiveReward(payload) || hasValidCheckInDate(payload) || hasExplicitSuccessMessage(msg)
	if hasFrameworkOK && hasConcreteCheckInProof && (pathRelevant || hasCheckInPayloadSemantics(payload)) {
		return true
	}
	return hasPositiveReward(payload) && (pathRelevant || hasCheckInPayloadSemantics(payload))
}

func hasValidCheckInDate(payload map[string]any) bool {
	for _, k := range []string{"checkin_date", "check_in_date"} {
		if v, ok := lookupNested(payload, k); ok {
			if s, ok := v.(string); ok {
				if _, err := time.Parse("2006-01-02", strings.TrimSpace(s)); err == nil {
					return true
				}
			}
		}
	}
	return false
}

func hasExplicitSuccessMessage(lower string) bool {
	if lower == "" || hasNetworkFailureOrBlockedMessage(lower) {
		return false
	}
	for _, phrase := range successTextPhrases {
		if strings.Contains(lower, phrase) {
			return true
		}
	}
	return false
}

func hasPositiveReward(payload map[string]any) bool {
	for _, k := range []string{"quota_awarded", "reward", "reward_amount", "amount", "bonus", "points", "credits"} {
		if v, ok := lookupNested(payload, k); ok {
			if f, ok := asFloat(v); ok && f > 0 {
				return true
			}
		}
	}
	return false
}

func extractPayloadMessage(payload map[string]any) string {
	var parts []string
	for _, k := range []string{"message", "msg", "detail"} {
		for _, v := range payloadValues(payload, k) {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				parts = append(parts, strings.TrimSpace(s))
			}
		}
	}
	return strings.Join(parts, " ")
}

func asInt(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		if n == float64(int64(n)) {
			return int64(n), true
		}
	case int:
		return int64(n), true
	case int64:
		return n, true
	}
	return 0, false
}

func asFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	}
	return 0, false
}

// EvaluateDOMTransition is the Tier 2 deterministic local DOM/state verifier.
// It inspects before/after DOM snapshots collected via agent-browser (never
// trusting model prose/done flags) and returns a verified CheckInOutcome only
// when strict local evidence conditions hold.
func EvaluateDOMTransition(before, after *DOMSnapshot, actionExecuted bool, allowedOrigins []string) (provider.CheckInOutcome, string, bool) {
	if after == nil || !AllowedURL(after.URL, allowedOrigins) {
		return "", "", false
	}
	if before != nil && before.URL != "" {
		beforeOrigin, errB := Origin(before.URL)
		afterOrigin, errA := Origin(after.URL)
		if errB != nil || errA != nil || beforeOrigin != afterOrigin {
			return "", "", false
		}
	}

	// Failure text in this capture always outranks selectors and disabled buttons.
	if domHasFailureState(after) {
		return "", "", false
	}
	// Mode 2A: selector evidence needs the expected transition. An already
	// visible selector cannot prove a post-action check-in.
	if !actionExecuted && after.AlreadySelectorMatched {
		return provider.CheckInOutcomeAlreadyCheckedIn, "matched configured already_selector on initial page", true
	}
	if actionExecuted {
		if !isLaterDOMSnapshot(before, after) {
			return "", "", false
		}
		if after.AlreadySelectorMatched && !before.AlreadySelectorMatched {
			return provider.CheckInOutcomeAlreadyCheckedIn, "configured already_selector appeared after check-in action", true
		}
		if !before.SuccessSelectorMatched && after.SuccessSelectorMatched {
			return provider.CheckInOutcomeSucceeded, "matched configured success_selector after check-in action", true
		}
	}

	// Mode 2B: Strict before/after DOM state transition analysis.
	afterState := analyzeDOMCheckInState(after)
	if !actionExecuted {
		// Pre-action already-checked-in requires:
		//   1) ZERO active check-in CTA buttons, AND
		//   2) at least one explicit disabled/done check-in button OR explicit
		//      already-checked-in page status text.
		if len(afterState.actionableButtons) == 0 && (len(afterState.doneButtons) > 0 || len(afterState.alreadySignals) > 0) {
			return provider.CheckInOutcomeAlreadyCheckedIn, "initial page state confirms already checked in with no actionable check-in button", true
		}
		return "", "", false
	}

	beforeState := analyzeDOMCheckInState(before)

	newSuccess := diffStringSet(afterState.successSignals, beforeState.successSignals)
	if len(newSuccess) > 0 {
		return provider.CheckInOutcomeSucceeded, "post-action page displayed explicit check-in success confirmation", true
	}

	// Button state transition: active check-in button existed before click (with
	// no prior already-checked-in state), stayed on the same page path, and a new
	// checked-in/disabled button or already-checked-in status appeared after click.
	newDoneButtons := diffStringSet(afterState.doneButtonKeys, beforeState.doneButtonKeys)
	newAlready := diffStringSet(afterState.alreadySignals, beforeState.alreadySignals)
	samePage := sameDOMPath(before.URL, after.URL)
	if samePage && len(beforeState.actionableButtons) > 0 && len(beforeState.doneButtons) == 0 && len(beforeState.alreadySignals) == 0 &&
		len(afterState.actionableButtons) == 0 && (len(newDoneButtons) > 0 || len(newAlready) > 0) {
		return provider.CheckInOutcomeSucceeded, "check-in button transitioned from actionable to checked-in/disabled state", true
	}

	if len(newAlready) > 0 {
		return provider.CheckInOutcomeAlreadyCheckedIn, "post-action page notice confirmed already checked in today", true
	}

	return "", "", false
}

type domCheckInAnalysis struct {
	actionableButtons []string
	doneButtons       []string
	doneButtonKeys    map[string]bool
	successSignals    map[string]bool
	alreadySignals    map[string]bool
}

var domDatePattern = regexp.MustCompile(`\b(20\d{2})[-/.](0?[1-9]|1[0-2])[-/.](0?[1-9]|[12]\d|3[01])\b`)

var historicalCheckInStatsPattern = regexp.MustCompile(`(?:已签到\s*\d+\s*天|累计(?:已)?签到\s*\d+|连续(?:已)?签到\s*\d+|本月(?:已)?签到\s*\d+|共(?:已)?签到\s*\d+|checked\s+in\s+(?:for\s+)?\d+\s+days?|\d+\s+days?\s+checked\s+in|total\s+check-?ins?\s*[:：]?\s*\d+)`)

func hasDOMCheckInFailureLine(lower string) bool {
	if lower == "" {
		return false
	}
	for _, bad := range []string{
		"签到失败", "打卡失败", "领取失败", "无法签到", "无法领取",
		"签到未成功", "领取未成功", "未能签到", "未能领取", "签到异常", "领取异常",
		"名额已满", "已抢光", "已领完", "已发完", "系统维护", "维护中", "暂不可用",
		"请求过于频繁", "操作过于频繁", "请先登录", "未登录", "登录已过期", "登录已失效", "请重新登录",
		"验证失败", "人机验证失败",
		"check-in failed", "checkin failed", "failed to check in",
		"claim failed", "failed to claim", "unable to claim", "cannot claim", "could not check in",
		"check-in error", "checkin error", "claim error",
		"not successful", "unsuccessful",
		"sold out", "quota full", "limit reached", "under maintenance", "temporarily unavailable",
		"please login", "please sign in", "login required", "session expired",
		"rate limit", "too many requests", "verification failed", "challenge failed", "captcha failed",
	} {
		if strings.Contains(lower, bad) {
			return true
		}
	}
	return false
}

func domHasFailureState(dom *DOMSnapshot) bool {
	if dom == nil {
		return false
	}
	for _, rawLine := range strings.Split(dom.BodyText, "\n") {
		line := normalizeMatchText(rawLine)
		if line != "" && !containsHistoricalDate(line, dom.CapturedAt, dom.Timezone) && hasDOMCheckInFailureLine(line) {
			return true
		}
	}
	return false
}

var pausedCheckInPhrases = []string{
	"check-in is paused", "checkin is paused", "check in is paused",
	"daily check-in is paused", "daily check-in paused",
	"check-in paused", "checkin paused", "check in paused",
	"check-in is suspended", "check-in suspended",
	"check-in temporarily paused", "check-in has been paused",
	"check-in is temporarily disabled", "check-in is closed", "check-in closed",
	"签到已暂停", "暂停签到", "每日签到已暂停", "今日签到已暂停", "今日暂停签到",
	"签到功能已暂停", "签到暂停", "已暂停签到", "暂停每日签到",
	"签到暂未开放", "签到功能已关闭", "签到已关闭",
}

func isConditionalPausedLine(lower string) bool {
	for _, cond := range []string{"如果", "若", "如需", "说明", "规则", "if ", "when ", "rules", "guide"} {
		if strings.Contains(lower, cond) {
			return true
		}
	}
	return false
}

func matchesPausedCheckInLine(lower string) bool {
	if lower == "" || len([]rune(lower)) > 200 || isConditionalPausedLine(lower) {
		return false
	}
	for _, phrase := range pausedCheckInPhrases {
		if strings.Contains(lower, phrase) {
			return true
		}
	}
	return false
}

// EvaluateDOMPaused deterministically identifies pages where daily check-in is
// explicitly paused/suspended/closed and no actionable, completed, or failure
// check-in state is present.
func EvaluateDOMPaused(dom *DOMSnapshot, allowedOrigins []string) (string, bool) {
	if dom == nil || !AllowedURL(dom.URL, allowedOrigins) {
		return "", false
	}
	if domHasFailureState(dom) || dom.SuccessSelectorMatched || dom.AlreadySelectorMatched {
		return "", false
	}
	state := analyzeDOMCheckInState(dom)
	if len(state.actionableButtons) > 0 || len(state.doneButtons) > 0 || len(state.alreadySignals) > 0 || len(state.successSignals) > 0 {
		return "", false
	}
	now := dom.CapturedAt
	if now.IsZero() {
		now = time.Now()
	}
	for _, ref := range dom.Refs {
		role := strings.ToLower(strings.TrimSpace(ref.Role))
		if role != "button" && role != "" {
			continue
		}
		name := normalizeMatchText(ref.Name)
		if ref.Disabled && matchesPausedCheckInLine(name) && !containsHistoricalDate(name, now, dom.Timezone) {
			return "page indicates check-in is paused", true
		}
	}
	for _, rawLine := range strings.Split(dom.BodyText, "\n") {
		line := normalizeMatchText(rawLine)
		if line == "" || containsHistoricalDate(line, now, dom.Timezone) {
			continue
		}
		if matchesPausedCheckInLine(line) {
			return "page indicates check-in is paused", true
		}
	}
	return "", false
}

func analyzeDOMCheckInState(dom *DOMSnapshot) domCheckInAnalysis {
	out := domCheckInAnalysis{
		doneButtonKeys: map[string]bool{},
		successSignals: map[string]bool{},
		alreadySignals: map[string]bool{},
	}
	if dom == nil {
		return out
	}
	now := dom.CapturedAt
	if now.IsZero() {
		now = time.Now()
	}
	for _, ref := range dom.Refs {
		role := strings.ToLower(strings.TrimSpace(ref.Role))
		name := normalizeMatchText(ref.Name)
		if name == "" {
			continue
		}
		// Never classify nav/menu/tab links as check-in action completion buttons.
		isButtonRole := role == "button" || role == ""
		isExplicitActionLink := role == "link" && isStrongActionCTA(name)
		if !isButtonRole && !isExplicitActionLink {
			continue
		}
		isBareDone := name == "已签到" || name == "checked in"
		if ((isDoneButtonLabel(name) && (!isBareDone || ref.Disabled)) || (ref.Disabled && isDisabledCycleClaimedButtonLabel(name))) && !containsHistoricalDate(name, now, dom.Timezone) {
			out.doneButtons = append(out.doneButtons, ref.ID)
			out.doneButtonKeys[name+"|done"] = true
			continue
		}
		if isCheckInButtonLabel(name) && !ref.Disabled && !isNegatedOrInstructionalCheckInLine(name) && !informationalControlPattern.MatchString(name) {
			out.actionableButtons = append(out.actionableButtons, ref.ID)
		}
	}

	for _, rawLine := range strings.Split(dom.BodyText, "\n") {
		line := normalizeMatchText(rawLine)
		if line == "" || len([]rune(line)) > 200 {
			continue
		}
		if isNegatedOrInstructionalCheckInLine(line) {
			continue
		}
		if containsHistoricalDate(line, now, dom.Timezone) {
			continue
		}
		for _, phrase := range successTextPhrases {
			if strings.Contains(line, phrase) {
				out.successSignals[phrase] = true
			}
		}
		for _, phrase := range alreadyTextPhrases {
			if strings.Contains(line, phrase) {
				out.alreadySignals[phrase] = true
			}
		}
		// Standalone "已签到" / "checked in" / "checked in today" status badge
		// (never inside stats labels like "已签到天数" or negated sentences).
		if line == "已签到" || line == "checked in" || line == "checked in today" || line == "今日已领取" {
			out.alreadySignals[line] = true
		}
	}
	return out
}

func containsHistoricalDate(line string, now time.Time, tz string) bool {
	matches := domDatePattern.FindAllStringSubmatch(line, -1)
	if len(matches) == 0 {
		return false
	}
	allowedDays := map[string]bool{}
	if tz != "" {
		if loc, err := time.LoadLocation(tz); err == nil {
			allowedDays[now.In(loc).Format("2006-01-02")] = true
		}
	}
	if len(allowedDays) == 0 {
		allowedDays[now.Format("2006-01-02")] = true
		allowedDays[now.UTC().Format("2006-01-02")] = true
	}
	for _, m := range matches {
		y, _ := strconv.Atoi(m[1])
		mo, _ := strconv.Atoi(m[2])
		d, _ := strconv.Atoi(m[3])
		formatted := fmt.Sprintf("%04d-%02d-%02d", y, mo, d)
		if !allowedDays[formatted] {
			return true
		}
	}
	return false
}

func isLaterDOMSnapshot(before, after *DOMSnapshot) bool {
	return before != nil && after != nil && !before.CapturedAt.IsZero() && !after.CapturedAt.IsZero() && after.CapturedAt.After(before.CapturedAt)
}

func sameDOMPath(a, b string) bool {
	ua, errA := url.Parse(strings.TrimSpace(a))
	ub, errB := url.Parse(strings.TrimSpace(b))
	if errA != nil || errB != nil {
		return false
	}
	return strings.EqualFold(ua.Scheme, ub.Scheme) &&
		strings.EqualFold(ua.Host, ub.Host) &&
		strings.TrimRight(ua.Path, "/") == strings.TrimRight(ub.Path, "/")
}

var successTextPhrases = []string{
	"签到成功", "今日签到成功", "打卡成功", "领取成功", "今日奖励已领取",
	"奖励已发放", "已成功签到", "签到奖励已到账",
	"check-in successful", "check in successful", "checked in successfully",
	"successfully checked in", "check-in succeeded", "reward claimed", "claimed successfully",
	"daily bonus claimed",
}

var alreadyTextPhrases = []string{
	"今日已签到", "今天已签到", "今日已完成签到", "您今日已签到", "今天已经签到",
	"本轮已签到", "本轮已完成签到", "本轮已领取", "本周期已签到", "本期已签到",
	"今日已领取", "今天已领取", "请勿重复签到", "重复签到",
	"already checked in", "already signed in today", "already claimed today",
}

func isNegatedOrInstructionalCheckInLine(line string) bool {
	if historicalCheckInStatsPattern.MatchString(line) {
		return true
	}
	if isInstructionalOrConditionalCheckInMessage(line) && !hasExplicitCurrentAlreadyMessage(line) {
		return true
	}
	for _, neg := range []string{
		"\u9886\u53d6\u89c4\u5219", "\u9886\u53d6\u8bf4\u660e", "\u6d3b\u52a8\u8bf4\u660e", "\u4e0d\u53ef\u91cd\u590d\u7b7e\u5230", "\u7981\u6b62\u91cd\u590d\u7b7e\u5230", "\u8fd8\u672a\u9886\u53d6",
		"not claimed", "not yet claimed", "unclaimed", "haven't claimed", "have not claimed", "didn't claim", "did not claim", "cannot be claimed",
		"尚未签到", "还未签到", "未签到", "未完成签到", "未领取", "尚未领取",
		"未能签到成功", "未能签到", "签到失败", "打卡失败", "领取失败", "无法领取", "无法签到",
		"签到未成功", "领取未成功", "未能领取", "签到异常", "领取异常",
		"名额已满", "已满", "已抢光", "抢光", "已领完", "已发完", "维护中", "系统维护", "暂不可用",
		"每日签到可", "签到可获得", "签到即可", "签到说明", "签到规则", "已签到天数", "已签到记录", "累计签到",
		"not checked in", "haven't checked in", "have not checked in", "not yet checked in",
		"didn't check in", "did not check in", "check-in failed", "checkin failed", "failed to check in",
		"claim failed", "unable to claim", "cannot claim", "could not check in",
		"not successful", "unsuccessful", "sold out", "quota full", "limit reached", "maintenance",
		"check in daily to", "daily check-in rules", "check-in rules", "claim rules",
	} {
		if strings.Contains(line, neg) {
			return true
		}
	}
	return false
}

var (
	wordClaimedPattern      = regexp.MustCompile(`\bclaimed\b`)
	wordClaimedTodayPattern = regexp.MustCompile(`\bclaimed today\b`)
	wordWaitCuePattern      = regexp.MustCompile(`\b(?:next|tomorrow|reset)\b`)
)

var nonCheckInPromoKeywords = []string{
	"优惠券", "折扣券", "代金券", "礼券", "满减", "红包",
	"邀请", "返利", "会员", "试用", "商品", "订单",
	"coupon", "voucher", "discount", "promo", "invite", "referral",
}

func hasNonCheckInPromoContext(name string) bool {
	for _, kw := range nonCheckInPromoKeywords {
		if strings.Contains(name, kw) {
			return true
		}
	}
	return false
}

func hasCheckInClaimContext(name string) bool {
	for _, kw := range []string{"签到", "奖励", "额度"} {
		if strings.Contains(name, kw) {
			return true
		}
	}
	return false
}

func isDoneButtonLabel(name string) bool {
	if isNegatedOrInstructionalCheckInLine(name) || informationalControlPattern.MatchString(name) {
		return false
	}
	for _, negative := range []string{
		"\u9886\u53d6\u89c4\u5219", "\u9886\u53d6\u8bf4\u660e", "\u6d3b\u52a8\u8bf4\u660e", "\u4e0d\u53ef\u91cd\u590d\u7b7e\u5230", "\u7981\u6b62\u91cd\u590d\u7b7e\u5230", "\u8fd8\u672a\u9886\u53d6",
		"not claimed", "not yet claimed", "unclaimed", "haven't claimed", "have not claimed", "didn't claim", "did not claim", "cannot be claimed",
		"未签到", "尚未", "失败", "名额已满",
		"not checked in", "not yet checked in", "haven't checked in", "have not checked in",
	} {
		if strings.Contains(name, negative) {
			return false
		}
	}
	for _, phrase := range []string{
		"今日已签到", "今天已签到", "已签到", "已完成签到", "本轮已签到", "本轮已完成签到",
		"checked in", "already checked in",
	} {
		if strings.Contains(name, phrase) {
			return true
		}
	}
	if !hasNonCheckInPromoContext(name) {
		for _, phrase := range []string{
			"今日已领取", "本轮已领取", "已领取今日", "已领取奖励",
			"already claimed", "reward claimed",
		} {
			if strings.Contains(name, phrase) {
				return true
			}
		}
		if wordClaimedTodayPattern.MatchString(name) {
			return true
		}
	}
	return false
}

// isDisabledCycleClaimedButtonLabel matches disabled check-in/claim CTA buttons
// that report the current cycle has already been claimed and explicitly name a
// next reset/wait window (e.g. "已领取，等待下次 12:00"), without matching generic
// enabled "已领取" badges, commercial/promo labels, or negated/instructional text.
func isDisabledCycleClaimedButtonLabel(name string) bool {
	if isNegatedOrInstructionalCheckInLine(name) || informationalControlPattern.MatchString(name) || hasNonCheckInPromoContext(name) {
		return false
	}
	for _, negative := range []string{
		"未签到", "尚未", "失败", "名额已满", "未领取", "还未领取",
		"not checked in", "not yet checked in", "not claimed", "not yet claimed",
		"unclaimed", "haven't claimed", "have not claimed", "didn't claim", "did not claim", "cannot be claimed",
	} {
		if strings.Contains(name, negative) {
			return false
		}
	}
	hasClaimed := strings.Contains(name, "已领取") || wordClaimedPattern.MatchString(name)
	if !hasClaimed {
		return false
	}
	for _, waitCue := range []string{"等待", "下次", "明天", "明日", "重置", "次日"} {
		if strings.Contains(name, waitCue) {
			return true
		}
	}
	return wordWaitCuePattern.MatchString(name)
}

var informationalControlPattern = regexp.MustCompile(`\b(rules?|history|guides?|instructions?|how[ -]+to)\b`)

// IsCheckInControl identifies an affirmative action label for quota-only
// verification. Generic navigation and already-complete controls do not qualify.
func IsCheckInControl(role, label string) bool {
	name := normalizeMatchText(label)
	switch normalizeMatchText(role) {
	case "button", "":
	case "link":
		if !isStrongActionCTA(name) {
			return false
		}
	default:
		return false
	}
	if isDoneButtonLabel(name) || isNegatedOrInstructionalCheckInLine(name) || informationalControlPattern.MatchString(name) {
		return false
	}
	return isCheckInButtonLabel(name) || name == "claim" || name == "checkin" || name == "claim bonus"
}

func isCheckInButtonLabel(name string) bool {
	for _, phrase := range []string{
		"立即签到", "点击签到", "每日签到", "今日签到", "去签到", "我要签到", "签到领",
		"每日打卡", "立即打卡",
		"check in", "check-in", "daily check-in",
	} {
		if strings.Contains(name, phrase) {
			return true
		}
	}
	if !hasNonCheckInPromoContext(name) {
		for _, phrase := range []string{
			"领取奖励", "领取今日奖励", "立即领取", "点击领取", "领取额度", "领取本轮",
			"claim reward", "claim daily",
		} {
			if strings.Contains(name, phrase) {
				return true
			}
		}
		if name == "领取" {
			return true
		}
	}
	return name == "签到" || name == "打卡"
}

func isStrongActionCTA(name string) bool {
	if isNegatedOrInstructionalCheckInLine(name) || informationalControlPattern.MatchString(name) {
		return false
	}
	for _, phrase := range []string{
		"立即签到", "点击签到", "立即打卡", "check in now",
	} {
		if strings.Contains(name, phrase) {
			return true
		}
	}
	if hasNonCheckInPromoContext(name) {
		return false
	}
	for _, phrase := range []string{
		"领取奖励", "领取今日奖励", "claim reward", "claim daily",
	} {
		if strings.Contains(name, phrase) {
			return true
		}
	}
	if name == "立即领取" || name == "点击领取" {
		return true
	}
	if (strings.Contains(name, "立即领取") || strings.Contains(name, "点击领取")) && hasCheckInClaimContext(name) {
		return true
	}
	return false
}

func normalizeMatchText(s string) string {
	fields := strings.Fields(strings.ToLower(strings.TrimSpace(s)))
	return strings.Join(fields, " ")
}

func diffStringSet(after, before map[string]bool) []string {
	var out []string
	for k := range after {
		if !before[k] {
			out = append(out, k)
		}
	}
	return out
}

// CloneRefs returns a shallow copy of a Ref slice for deterministic Tier 2 snapshots.
func CloneRefs(refs []Ref) []Ref {
	out := make([]Ref, len(refs))
	copy(out, refs)
	return out
}

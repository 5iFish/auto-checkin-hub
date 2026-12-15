package browser

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/5iFish/auto-checkin-hub/internal/browser/agentbrowser"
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

	// Mode 1B: Auto-detected check-in XHR/Fetch (only POST/PUT, strictly conservative).
	if upperMethod != http.MethodPost && upperMethod != http.MethodPut {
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
	if hasExplicitFailurePayload(payload) {
		return NetworkEvidence{}
	}
	if hasExplicitSuccessPayload(payload) {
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
		"welfare", "reward", "bonus", "claim", "daily", "sign_in", "sign-in", "signin", "sign",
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
		"is_checked_in", "signed_today", "quota_awarded", "reward", "reward_amount",
		"bonus", "checkin_days", "consecutive_days", "streak",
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
	for _, kw := range []string{"签到", "打卡", "领取成功", "奖励", "check-in", "check in", "checked in", "daily bonus", "reward claimed"} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func hasAlreadyCheckedInPayload(payload map[string]any) bool {
	for _, k := range []string{"already_checked_in", "checked_in_today", "signed_today", "already_claimed"} {
		if v, ok := lookupNested(payload, k); ok {
			if b, ok := v.(bool); ok && b {
				// If a fresh positive reward was also awarded in this exact response,
				// treat it as a newly succeeded check-in rather than already checked in.
				if hasPositiveReward(payload) {
					return false
				}
				return true
			}
		}
	}
	msg := strings.ToLower(extractPayloadMessage(payload))
	if msg == "" {
		return false
	}
	for _, phrase := range []string{
		"already checked in", "checked in today", "already signed in", "already claimed",
		"今日已签到", "今天已签到", "今日已完成签到", "重复签到", "请勿重复签到", "已经签到", "今日已领取", "已领取过",
	} {
		if strings.Contains(msg, phrase) {
			return true
		}
	}
	return false
}

func hasExplicitFailurePayload(payload map[string]any) bool {
	for _, k := range []string{"success", "succeeded", "ok"} {
		if v, ok := lookupNested(payload, k); ok {
			if b, ok := v.(bool); ok && !b {
				return true
			}
		}
	}
	if v, ok := payload["code"]; ok {
		if n, ok := asInt(v); ok && n != 0 && n != 200 {
			return true
		}
	}
	if v, ok := payload["error"]; ok && v != nil {
		if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
			return true
		}
		if b, ok := v.(bool); ok && b {
			return true
		}
	}
	if v, ok := payload["status"]; ok {
		if s, ok := v.(string); ok {
			lower := strings.ToLower(strings.TrimSpace(s))
			if lower == "error" || lower == "fail" || lower == "failed" {
				return true
			}
		}
	}
	return false
}

func hasExplicitSuccessPayload(payload map[string]any) bool {
	for _, k := range []string{"success", "succeeded", "ok", "checked_in"} {
		if v, ok := lookupNested(payload, k); ok {
			if b, ok := v.(bool); ok && b {
				return true
			}
		}
	}
	if v, ok := payload["code"]; ok {
		if n, ok := asInt(v); ok && (n == 0 || n == 200) {
			return true
		}
	}
	if v, ok := payload["status"]; ok {
		if s, ok := v.(string); ok {
			lower := strings.ToLower(strings.TrimSpace(s))
			if lower == "ok" || lower == "success" || lower == "succeeded" {
				return true
			}
		}
	}
	return hasPositiveReward(payload)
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
		if v, ok := lookupNested(payload, k); ok {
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

	// Mode 2A: Explicitly configured optional CSS selectors take priority.
	if after.AlreadySelectorMatched {
		return provider.CheckInOutcomeAlreadyCheckedIn, "matched configured already_selector on authorized page", true
	}
	if actionExecuted && after.SuccessSelectorMatched {
		return provider.CheckInOutcomeSucceeded, "matched configured success_selector after check-in action", true
	}
	if !actionExecuted && before != nil && before.AlreadySelectorMatched {
		return provider.CheckInOutcomeAlreadyCheckedIn, "matched configured already_selector on initial page", true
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

	var beforeState domCheckInAnalysis
	if before != nil {
		beforeState = analyzeDOMCheckInState(before)
	}

	newSuccess := diffStringSet(afterState.successSignals, beforeState.successSignals)
	if len(newSuccess) > 0 {
		return provider.CheckInOutcomeSucceeded, "post-action page displayed explicit check-in success confirmation", true
	}

	// Button state transition: active check-in button existed before click (with
	// no prior already-checked-in state), and disappeared / became disabled or
	// marked checked-in after click.
	if len(beforeState.actionableButtons) > 0 && len(beforeState.doneButtons) == 0 && len(beforeState.alreadySignals) == 0 &&
		len(afterState.actionableButtons) == 0 && (len(afterState.doneButtons) > 0 || len(afterState.alreadySignals) > 0) {
		return provider.CheckInOutcomeSucceeded, "check-in button transitioned from actionable to checked-in/disabled state", true
	}

	newAlready := diffStringSet(afterState.alreadySignals, beforeState.alreadySignals)
	if len(newAlready) > 0 {
		return provider.CheckInOutcomeAlreadyCheckedIn, "post-action page notice confirmed already checked in today", true
	}

	return "", "", false
}

type domCheckInAnalysis struct {
	actionableButtons []string
	doneButtons       []string
	successSignals    map[string]bool
	alreadySignals    map[string]bool
}

func analyzeDOMCheckInState(dom *DOMSnapshot) domCheckInAnalysis {
	out := domCheckInAnalysis{
		successSignals: map[string]bool{},
		alreadySignals: map[string]bool{},
	}
	if dom == nil {
		return out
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
		if isDoneButtonLabel(name) {
			out.doneButtons = append(out.doneButtons, ref.ID)
			continue
		}
		if isCheckInButtonLabel(name) {
			if ref.Disabled {
				out.doneButtons = append(out.doneButtons, ref.ID)
			} else {
				out.actionableButtons = append(out.actionableButtons, ref.ID)
			}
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
		// Standalone "已签到" / "checked in" status badge (never inside stats labels like "已签到天数").
		if line == "已签到" || line == "checked in" || line == "已领取" {
			out.alreadySignals[line] = true
		}
	}
	return out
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
	"今日已领取", "今天已领取", "请勿重复签到", "重复签到", "明天再来", "明日再来",
	"already checked in", "already signed in today", "checked in today",
	"already claimed today", "come back tomorrow",
}

func isNegatedOrInstructionalCheckInLine(line string) bool {
	for _, neg := range []string{
		"尚未签到", "还未签到", "未签到", "未完成签到", "未领取", "尚未领取",
		"每日签到可", "签到可获得", "签到即可", "签到说明", "签到规则", "已签到天数", "已签到记录", "累计签到",
		"not checked in", "haven't checked in", "have not checked in", "check in daily to", "daily check-in rules",
	} {
		if strings.Contains(line, neg) {
			return true
		}
	}
	return false
}

func isDoneButtonLabel(name string) bool {
	for _, phrase := range []string{
		"今日已签到", "今天已签到", "已签到", "已完成签到", "今日已领取", "已领取",
		"明天再来", "明日再来", "checked in", "already checked in", "claimed today", "already claimed",
	} {
		if strings.Contains(name, phrase) && !strings.Contains(name, "未签到") && !strings.Contains(name, "尚未") {
			return true
		}
	}
	return false
}

func isCheckInButtonLabel(name string) bool {
	for _, phrase := range []string{
		"立即签到", "点击签到", "每日签到", "今日签到", "去签到", "我要签到", "签到领",
		"领取奖励", "领取今日奖励", "每日打卡", "立即打卡",
		"check in", "check-in", "daily check-in", "claim reward", "claim daily",
	} {
		if strings.Contains(name, phrase) {
			return true
		}
	}
	return name == "签到" || name == "打卡" || name == "领取"
}

func isStrongActionCTA(name string) bool {
	for _, phrase := range []string{
		"立即签到", "点击签到", "领取奖励", "领取今日奖励", "立即打卡",
		"check in now", "claim reward", "claim daily",
	} {
		if strings.Contains(name, phrase) {
			return true
		}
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

// ConvertAgentRefs converts agentbrowser.Ref slices into llm.SnapshotRef slices.
func ConvertAgentRefs(refs []agentbrowser.Ref) []agentbrowser.Ref {
	out := make([]agentbrowser.Ref, len(refs))
	copy(out, refs)
	return out
}

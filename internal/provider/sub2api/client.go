package sub2api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

const responseLimit = 2 << 20

var errUnsupportedResponse = errors.New("unsupported Sub2API response")

type Client struct{ http *http.Client }

func NewClient(httpClient *http.Client) *Client {
	if httpClient == nil {
		httpClient = &http.Client{}
	}
	cloned := *httpClient
	cloned.Timeout = 20 * time.Second
	cloned.Jar = nil
	cloned.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{http: &cloned}
}

func normalizeBaseURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("invalid site URL")
	}
	u.Scheme = strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	ip := net.ParseIP(host)
	if u.Scheme != "https" && !(u.Scheme == "http" && (host == "localhost" || ip != nil && ip.IsLoopback())) {
		return "", errors.New("site URL must use HTTPS (HTTP is allowed only for loopback testing)")
	}
	if port := u.Port(); port != "" {
		if n, e := strconv.Atoi(port); e != nil || n < 1 || n > 65535 {
			return "", errors.New("invalid site port")
		}
	}
	u.Host = strings.ToLower(u.Host)
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = strings.TrimRight(u.RawPath, "/")
	return u.String(), nil
}

type HTTPError struct {
	StatusCode int
	Message    string
	RetryAfter time.Duration
}

func (e *HTTPError) Error() string                     { return e.Message }
func (e *HTTPError) RetryAfterDuration() time.Duration { return e.RetryAfter }

func (c *Client) request(ctx context.Context, base, method, path, token, cookie string, body any) (json.RawMessage, *http.Response, error) {
	normalized, err := normalizeBaseURL(base)
	if err != nil {
		return nil, nil, err
	}
	if !validCheckinPath(path) {
		return nil, nil, errors.New("invalid site API path")
	}
	var payload []byte
	if body != nil {
		payload, err = json.Marshal(body)
		if err != nil {
			return nil, nil, errors.New("invalid request data")
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, normalized+path, bytes.NewReader(payload))
	if err != nil {
		return nil, nil, errors.New("invalid request URL")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "AutoCheckinHub/3.0")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	provider.ApplyChallengeHeaders(ctx, req.Header)
	client := provider.ApplyProxyTransport(ctx, c.http)
	res, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		return nil, nil, errors.New("site request failed")
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, responseLimit+1))
	if err != nil {
		return nil, res, errors.New("failed to read site response")
	}
	if len(raw) > responseLimit {
		return nil, res, errors.New("site response exceeds size limit")
	}
	if isChallengeResponse(res, raw) {
		kind := challengeKind(string(raw))
		// Only an explicit OAuth flow supplies a trusted callback and state.
		if kind == provider.ChallengeUnknown || kind == provider.ChallengeOAuth {
			kind = provider.ChallengeWAF
		}
		target := normalized
		switch path {
		case "/api/v1/auth/login", "/api/v1/auth/login/2fa", "/api/v1/auth/refresh",
			"/api/v1/auth/me", "/api/v1/user/profile",
			"/api/v1/subscriptions/active", "/api/v1/subscriptions/summary":
			target = siteLoginURL(normalized)
		}
		return nil, res, newChallenge(target, kind, res, "Site verification required")
	}
	var env map[string]json.RawMessage
	envErr := json.Unmarshal(raw, &env)
	trimmed := bytes.TrimSpace(raw)
	isJSONContainer := len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') && json.Valid(trimmed)
	failed := envErr == nil && hasSub2APIFailureEnvelope(env)
	if res.StatusCode < 200 || res.StatusCode >= 300 || failed {
		obj := decodeMap(raw)
		text := strings.ToLower(extractSub2APIErrorText(obj))
		status := res.StatusCode
		if failed && status >= 200 && status < 400 {
			status = http.StatusBadRequest
		}
		message := "Sub2API request rejected (HTTP " + strconv.Itoa(status) + ")"
		switch {
		case res.StatusCode == http.StatusUnauthorized || containsAny(text, "token_expired", "invalid_token", "unauthorized", "expired", "revoked", "已失效", "已过期", "未授权"):
			status, message = http.StatusUnauthorized, "authentication rejected"
		case res.StatusCode == http.StatusForbidden || containsAny(text, "forbidden", "禁止访问"):
			status, message = http.StatusForbidden, "access forbidden"
		case res.StatusCode == http.StatusTooManyRequests:
			status, message = http.StatusTooManyRequests, "rate limited"
		case res.StatusCode >= 500:
			status, message = res.StatusCode, "Sub2API upstream error (HTTP "+strconv.Itoa(res.StatusCode)+")"
		case containsAny(text, "invalid", "turnstile", "captcha"):
			// Keep rejection status/message; never reclassify challenge/validation errors as already checked in.
		case isAlreadyCheckedInMessage(text):
			status, message = http.StatusConflict, "already checked in today"
		}
		return nil, res, &HTTPError{StatusCode: status, Message: message, RetryAfter: retryAfter(res)}
	}
	if !isJSONContainer {
		return raw, res, errUnsupportedResponse
	}
	return unwrap(raw), res, nil
}

func hasSub2APIFailureEnvelope(env map[string]json.RawMessage) bool {
	if hasSub2APIFailureFields(env) {
		return true
	}
	var data map[string]json.RawMessage
	return json.Unmarshal(env["data"], &data) == nil && hasSub2APIFailureFields(data)
}

func hasSub2APIFailureFields(env map[string]json.RawMessage) bool {
	if len(env) == 0 {
		return false
	}
	for _, key := range []string{"success", "ok", "succeeded"} {
		if raw, exists := env[key]; exists && isExplicitFalseJSON(raw) {
			return true
		}
	}
	if raw, exists := env["status"]; exists {
		var s string
		if json.Unmarshal(raw, &s) == nil {
			switch strings.ToLower(strings.TrimSpace(s)) {
			case "error", "fail", "failed", "rejected", "denied":
				return true
			}
		}
	}
	for _, key := range []string{"error", "err"} {
		if raw, exists := env[key]; exists && hasNonEmptyErrorJSON(raw) {
			return true
		}
	}
	for _, key := range []string{"code", "errcode"} {
		if raw, exists := env[key]; exists && isFailureCodeJSON(raw) {
			return true
		}
	}
	return false
}

func isExplicitFalseJSON(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return false
	}
	var b bool
	if json.Unmarshal(trimmed, &b) == nil {
		return !b
	}
	var s string
	if json.Unmarshal(trimmed, &s) == nil {
		switch strings.ToLower(strings.TrimSpace(s)) {
		case "false", "0", "no", "fail", "failed", "error":
			return true
		}
	}
	return false
}

func hasNonEmptyErrorJSON(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return false
	}
	var b bool
	if json.Unmarshal(trimmed, &b) == nil {
		return b
	}
	var s string
	if json.Unmarshal(trimmed, &s) == nil {
		return strings.TrimSpace(s) != ""
	}
	var obj map[string]any
	if json.Unmarshal(trimmed, &obj) == nil {
		return len(obj) > 0
	}
	var arr []any
	if json.Unmarshal(trimmed, &arr) == nil {
		return len(arr) > 0
	}
	var num float64
	if json.Unmarshal(trimmed, &num) == nil {
		return num != 0
	}
	return true
}

func isFailureCodeJSON(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return false
	}
	var n int64
	if json.Unmarshal(trimmed, &n) == nil {
		return n != 0 && n != 200
	}
	var f float64
	if json.Unmarshal(trimmed, &f) == nil {
		return f != 0 && f != 200
	}
	var s string
	if json.Unmarshal(trimmed, &s) == nil {
		s = strings.TrimSpace(s)
		return s != "" && s != "0" && s != "200"
	}
	return true
}

func extractSub2APIErrorText(obj map[string]any) string {
	var parts []string
	for _, key := range []string{"message", "msg", "detail", "code", "errcode"} {
		if s := valueString(obj[key]); s != "" {
			parts = append(parts, s)
		}
	}
	for _, key := range []string{"error", "err"} {
		switch v := obj[key].(type) {
		case string:
			if strings.TrimSpace(v) != "" {
				parts = append(parts, strings.TrimSpace(v))
			}
		case map[string]any:
			for _, sub := range []string{"message", "msg", "detail", "code"} {
				if s := valueString(v[sub]); s != "" {
					parts = append(parts, s)
				}
			}
		}
	}
	if data, ok := obj["data"].(map[string]any); ok {
		for _, key := range []string{"message", "msg", "detail"} {
			if s := valueString(data[key]); s != "" {
				parts = append(parts, s)
			}
		}
	}
	return strings.Join(parts, " ")
}

func containsAny(text string, needles ...string) bool {
	for _, needle := range needles {
		if strings.Contains(text, needle) {
			return true
		}
	}
	return false
}

func isAlreadyCheckedInMessage(text string) bool {
	lower := strings.ToLower(strings.TrimSpace(text))
	if lower == "" || hasCheckInFailureMessage(lower) || (isInstructionalSub2APICheckInMessage(lower) && !hasExplicitSub2APICurrentState(lower)) {
		return false
	}
	if containsAny(lower,
		"not checked in", "haven't checked in", "have not checked in", "not yet checked in",
		"not signed in", "尚未签到", "还未签到", "未签到", "未完成签到", "未能签到", "签到失败",
		"expired", "revoked", "unauthorized", "forbidden", "invalid", "turnstile", "captcha",
		"已失效", "已过期",
	) {
		return false
	}
	return containsAny(lower,
		"already claimed", "already claimed today", "\u4eca\u65e5\u5df2\u9886\u53d6", "\u672c\u8f6e\u5df2\u9886\u53d6",
		"already checked in",
		"checked in today",
		"今日已签到",
		"今天已签到",
		"今天已经签到",
		"本轮已签到",
		"本轮已完成签到",
		"本周期已签到",
		"请勿重复签到",
	)
}

func hasExplicitSub2APICurrentState(lower string) bool {
	if containsAny(lower, "\u5982\u679c", "\u82e5\u672c\u8f6e", "\u82e5\u60a8", "\u5982\u9700", "if you", "if the", "when you", "after a successful", "after you claim") {
		return false
	}
	return containsAny(lower, "already checked in", "checked in today", "already claimed", "already claimed today", "\u4eca\u65e5\u5df2\u9886\u53d6", "\u672c\u8f6e\u5df2\u9886\u53d6", "\u4eca\u65e5\u5df2\u7b7e\u5230", "\u4eca\u5929\u5df2\u7b7e\u5230", "\u672c\u8f6e\u5df2\u7b7e\u5230")
}

func isInstructionalSub2APICheckInMessage(lower string) bool {
	return containsAny(lower,
		"\u9886\u53d6\u6210\u529f\u540e", "\u7b7e\u5230\u6210\u529f\u540e", "\u6253\u5361\u6210\u529f\u540e", "\u6210\u529f\u540e\u53ef", "\u6ee1\u8db3\u6761\u4ef6", "\u6761\u4ef6\u6ee1\u8db3", "\u5373\u53ef\u7b7e\u5230", "\u7b7e\u5230\u89c4\u5219", "\u9886\u53d6\u89c4\u5219", "\u9886\u53d6\u8bf4\u660e", "\u6d3b\u52a8\u8bf4\u660e", "\u4e0d\u53ef\u91cd\u590d\u7b7e\u5230", "\u7981\u6b62\u91cd\u590d\u7b7e\u5230", "\u8bf7\u52ff\u91cd\u590d\u7b7e\u5230", "\u5982\u679c", "\u82e5\u672c\u8f6e", "\u82e5\u60a8", "\u5982\u9700", "if you", "if the", "when you", "after a successful", "after you claim", "check-in rules", "claim rules")
}

func hasCheckInFailureMessage(text string) bool {
	lower := strings.ToLower(strings.TrimSpace(text))
	if lower == "" {
		return false
	}
	if isInstructionalSub2APICheckInMessage(lower) && !hasExplicitSub2APICurrentState(lower) {
		return true
	}
	return containsAny(lower,
		"if ", "when ", "after a successful", "after you claim", "check-in rules", "claim rules", "not claimed", "not yet claimed", "\u672a\u9886\u53d6", "\u5c1a\u672a\u9886\u53d6", "\u8fd8\u672a\u9886\u53d6", "\u672a\u80fd\u9886\u53d6",
		"not checked in", "not yet checked in", "not signed in", "\u672a\u7b7e\u5230", "\u5c1a\u672a\u7b7e\u5230", "\u8fd8\u672a\u7b7e\u5230", "\u672a\u5b8c\u6210\u7b7e\u5230",
		"failed", "fail", "error", "denied", "rejected", "disabled", "expired", "revoked",
		"unauthorized", "forbidden", "invalid", "not enabled", "not checked in",
		"失败", "错误", "拒绝", "未开启", "关闭", "无效", "无法", "异常", "未满足", "不足", "请先",
	)
}

func hasCheckInSuccessMessage(text string) bool {
	lower := strings.ToLower(strings.TrimSpace(text))
	if lower == "" || hasCheckInFailureMessage(lower) || isInstructionalSub2APICheckInMessage(lower) {
		return false
	}
	return containsAny(lower,
		"签到成功", "打卡成功", "领取成功", "奖励已发放", "签到奖励已到账",
		"check-in succeeded", "check-in successful", "checked in successfully",
		"checkin succeeded", "checkin successful", "successfully checked in",
		"reward claimed", "claimed successfully",
	)
}

func unwrap(raw []byte) json.RawMessage {
	var envelope map[string]json.RawMessage
	if json.Unmarshal(raw, &envelope) == nil {
		if data, ok := envelope["data"]; ok && string(data) != "null" {
			return data
		}
	}
	return raw
}

func isChallengeResponse(res *http.Response, raw []byte) bool {
	if res == nil {
		return false
	}
	if strings.EqualFold(res.Header.Get("Cf-Mitigated"), "challenge") {
		return true
	}
	if looksLikeHTML(raw) {
		text := strings.ToLower(string(raw[:min(len(raw), 16<<10)]))
		for _, marker := range []string{"cf-chl", "challenge-platform", "turnstile", "aliyun_waf", "aliyuncaptcha", "acw_sc__v2", "captcha"} {
			if strings.Contains(text, marker) {
				return true
			}
		}
		return res.StatusCode == http.StatusForbidden
	}
	object := decodeMap(raw)
	text := strings.ToLower(extractSub2APIErrorText(object))
	var env map[string]json.RawMessage
	failed := res.StatusCode >= 400 || (json.Unmarshal(raw, &env) == nil && hasSub2APIFailureEnvelope(env))
	return failed && (strings.Contains(text, "turnstile") || strings.Contains(text, "captcha") || strings.Contains(text, "waf") || strings.Contains(text, "challenge"))
}

func looksLikeHTML(raw []byte) bool {
	text := strings.ToLower(strings.TrimSpace(string(raw)))
	return strings.HasPrefix(text, "<!doctype html") || strings.HasPrefix(text, "<html") || strings.Contains(text[:min(len(text), 256)], "<head")
}

func statusCode(err error, res *http.Response) int {
	var httpErr *HTTPError
	if errors.As(err, &httpErr) {
		return httpErr.StatusCode
	}
	if res != nil {
		return res.StatusCode
	}
	return 0
}
func unsupportedStatus(status int) bool { return status == 404 || status == 405 || status == 501 }
func credentialsValue(session provider.Session, key string) string {
	return string(session.Credentials[key])
}

package newapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

const responseLimit = 2 << 20

var challengeMarkers = []string{"aliyun_waf", "aliyuncaptcha", "acw_sc__v2", "cf-chl", "challenge-platform", "turnstile"}

var errAlreadyCheckedIn = errors.New("already checked in")

type credentialContextKey struct{}
type credentialContext map[string][]byte

func withCredentials(ctx context.Context, values provider.Credentials) context.Context {
	copy := make(credentialContext, len(values))
	for key, value := range values {
		copy[key] = append([]byte(nil), value...)
	}
	return context.WithValue(ctx, credentialContextKey{}, copy)
}

func credentialFromContext(ctx context.Context, key string) string {
	values, _ := ctx.Value(credentialContextKey{}).(credentialContext)
	return string(values[key])
}

type envelope struct {
	Success    *bool           `json:"success"`
	Code       string          `json:"code"`
	MessageKey string          `json:"message_key"`
	Message    string          `json:"message"`
	Data       json.RawMessage `json:"data"`
}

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

func NormalizeBaseURL(raw string) (string, error) {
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
	if p := u.Port(); p != "" {
		if n, e := strconv.Atoi(p); e != nil || n < 1 || n > 65535 {
			return "", errors.New("invalid site port")
		}
	}
	u.Host = strings.ToLower(u.Host)
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = strings.TrimRight(u.RawPath, "/")
	return u.String(), nil
}

func (c *Client) request(ctx context.Context, base, method, path, token string, userID string, body any, cookie string, client *http.Client) (json.RawMessage, *http.Response, error) {
	normalized, err := NormalizeBaseURL(base)
	if err != nil {
		return nil, nil, err
	}
	var payload []byte
	if body != nil {
		if solution, ok := provider.ChallengeFromContext(ctx); ok && solution.Token != "" {
			var object map[string]any
			encoded, _ := json.Marshal(body)
			if json.Unmarshal(encoded, &object) == nil && object != nil {
				object["turnstile"] = solution.Token
				body = object
			}
		}
		payload, err = json.Marshal(body)
		if err != nil {
			return nil, nil, errors.New("invalid request data")
		}
	}
	u, err := url.Parse(normalized + path)
	if err != nil {
		return nil, nil, errors.New("invalid request URL")
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(payload))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "AutoCheckinHub/2.0 (+https)")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	} else if strings.Contains(path, "/api/user/") {
		if pat := credentialFromContext(ctx, "pat"); pat != "" {
			req.Header.Set("Authorization", "Bearer "+pat)
		}
	}
	if userID != "" {
		req.Header.Set("New-Api-User", userID)
	}
	if method == http.MethodPost && path == "/api/user/auth/refresh" {
		if siteURL, parseErr := url.Parse(normalized); parseErr == nil {
			req.Header.Set("Origin", siteURL.Scheme+"://"+siteURL.Host)
		}
	}
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	} else if storedCookie := credentialFromContext(ctx, "cookie"); storedCookie != "" {
		req.Header.Set("Cookie", storedCookie)
	}
	provider.ApplyChallengeHeaders(ctx, req.Header)
	if method == http.MethodGet && (path == "/api/user/self" || strings.HasPrefix(path, "/api/log/self?")) {
		req.Header.Set("Cache-Control", "no-cache, no-store")
	}
	if client == nil {
		client = c.http
	}
	client = provider.ApplyProxyTransport(ctx, client)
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
	var env envelope
	decErr := json.Unmarshal(raw, &env)
	if decErr != nil {
		if isChallengePage(raw) {
			// 只记录 method/path/status 与命中的标记名，绝不记录请求头、Cookie、Token 或响应正文。
			log.Printf("newapi challenge_detected method=%s path=%s status=%d content_type=%s marker=%s", method, path, res.StatusCode, res.Header.Get("Content-Type"), firstChallengeMarker(raw))
			return nil, res, challengeError(base, "waf", res, path)
		}
		return nil, res, errors.New("unsupported NewAPI response")
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 || (env.Success != nil && !*env.Success) {
		text := strings.ToLower(env.Code + " " + env.MessageKey + " " + env.Message)
		if strings.Contains(text, "turnstile") || strings.Contains(text, "waf") || strings.Contains(text, "challenge") {
			kind := "waf"
			if strings.Contains(text, "turnstile") {
				kind = "turnstile"
			}
			log.Printf("newapi challenge_detected method=%s path=%s status=%d content_type=%s kind=%s envelope=true", method, path, res.StatusCode, res.Header.Get("Content-Type"), kind)
			return nil, res, challengeError(base, kind, res, path)
		}
		return nil, res, apiError(res, &env)
	}
	if env.Success == nil || env.Data == nil || string(env.Data) == "null" {
		return nil, res, errors.New("unsupported NewAPI response envelope")
	}
	if path == "/api/user/checkin" && (method == http.MethodGet || method == http.MethodPost) {
		// Check both layers before discarding the envelope. A refusal takes
		// precedence even if another field describes a duplicate or a reward.
		var data map[string]any
		if json.Unmarshal(env.Data, &data) != nil || hasCheckInResponseFailure(method, env.Message, data) {
			return nil, res, errors.New("NewAPI check-in rejected")
		}
		if method == http.MethodPost && isAlreadyCheckedInMessage(env.Message) {
			return nil, res, errAlreadyCheckedIn
		}
	}
	return env.Data, res, nil
}

func hasCheckInResponseFailure(method, outerMessage string, data map[string]any) bool {
	status, _ := data["status"].(string)
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "fail", "failed", "failure", "error", "rejected", "denied":
		return true
	}
	for _, key := range []string{"success", "succeeded", "ok"} {
		switch strings.ToLower(strings.TrimSpace(fmt.Sprint(data[key]))) {
		case "false", "0", "no", "fail", "failed", "error":
			return true
		}
	}
	for _, key := range []string{"code", "errcode"} {
		if v := data[key]; v != nil {
			code := strings.TrimSpace(fmt.Sprint(v))
			if code != "" && code != "0" && code != "200" {
				return true
			}
		}
	}
	for _, key := range []string{"error", "err"} {
		switch v := data[key].(type) {
		case nil:
		case bool:
			if v {
				return true
			}
		case string:
			if strings.TrimSpace(v) != "" {
				return true
			}
		case map[string]any:
			if len(v) > 0 {
				return true
			}
		case []any:
			if len(v) > 0 {
				return true
			}
		default:
			if v != float64(0) {
				return true
			}
		}
	}
	message, _ := data["message"].(string)
	// "Not checked in" describes a normal negative GET, but contradicts a
	// positive status or an awarded reward. Other refusal messages still win.
	stats, _ := data["stats"].(map[string]any)
	if method == http.MethodGet && stats["checked_in_today"] == false {
		return hasCheckInRejection(outerMessage) || hasCheckInRejection(message)
	}
	return hasCheckInFailureMessage(outerMessage) || hasCheckInFailureMessage(message)
}

// firstChallengeMarker 只返回命中的挑战标记名，用于脱敏日志；不返回响应正文。
func firstChallengeMarker(raw []byte) string {
	if len(raw) > 16<<10 {
		raw = raw[:16<<10]
	}
	text := strings.ToLower(string(raw))
	for _, marker := range challengeMarkers {
		if strings.Contains(text, marker) {
			return marker
		}
	}
	return "unknown"
}

func isChallengePage(raw []byte) bool {
	if len(raw) > 16<<10 {
		raw = raw[:16<<10]
	}
	text := strings.ToLower(string(raw))
	for _, marker := range challengeMarkers {
		if strings.Contains(text, marker) {
			return true
		}
	}
	return false
}

// challengeURL 返回被挑战的那个请求地址：浏览器必须访问真正触发 WAF 的路径，
// 否则页面上的挑战脚本不会运行，也拿不到放行 Cookie。路径非法时回落到站点根地址。
func challengeURL(base, path string) string {
	normalized, err := NormalizeBaseURL(base)
	if err != nil {
		return base
	}
	trimmed := strings.TrimSpace(path)
	if trimmed == "" || !strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "//") {
		return normalized
	}
	candidate, parseErr := url.Parse(normalized + trimmed)
	if parseErr != nil || candidate.User != nil {
		return normalized
	}
	baseURL, baseErr := url.Parse(normalized)
	if baseErr != nil || candidate.Scheme != baseURL.Scheme || candidate.Host != baseURL.Host {
		return normalized
	}
	return candidate.String()
}

func challengeError(base, kind string, res *http.Response, path string) error {
	challengeType := provider.ChallengeWAF
	if kind == "turnstile" {
		challengeType = provider.ChallengeTurnstile
	}
	retry := retryAfter(res)
	return &ChallengeError{Challenge: provider.ChallengeRequest{Site: provider.SiteNewAPI, Type: challengeType, URL: challengeURL(base, path), ExpiresAt: time.Now().Add(10 * time.Minute)}, RetryAfter: retry}
}

func apiError(res *http.Response, env *envelope) error {
	kind := strings.ToLower(env.Code + " " + env.MessageKey + " " + env.Message)
	switch {
	case res.StatusCode == http.StatusUnauthorized || containsAny(kind, "unauthorized", "expired", "revoked", "token_expired", "invalid_token", "已失效", "已过期", "未授权"):
		return errors.New("authentication rejected")
	case res.StatusCode == http.StatusForbidden || containsAny(kind, "forbidden", "禁止访问"):
		return errors.New("access forbidden")
	case res.StatusCode == http.StatusTooManyRequests:
		return &RetryableError{Message: "rate limited", RetryAfter: retryAfter(res)}
	case res.StatusCode >= 500:
		return errors.New("upstream service error")
	case containsAny(kind, "turnstile", "captcha", "invalid"):
		return fmt.Errorf("NewAPI request rejected (HTTP %d)", res.StatusCode)
	case strings.Contains(kind, "not enabled") || strings.Contains(kind, "not_enabled") || strings.Contains(kind, "未开启"):
		return errors.New("check-in is not enabled")
	case strings.Contains(kind, "user") && strings.Contains(kind, "new-api-user"):
		return errors.New("New-Api-User identity does not match")
	case isAlreadyCheckedInMessage(kind):
		return errAlreadyCheckedIn
	default:
		return fmt.Errorf("NewAPI request rejected (HTTP %d)", res.StatusCode)
	}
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
	if lower == "" || hasCheckInFailureMessage(lower) {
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
		"already checked in",
		"checked in today",
		"今日已签到",
		"今天已签到",
		"今天已经签到",
		"请勿重复签到",
	)
}

func hasCheckInFailureMessage(text string) bool {
	return strings.Contains(strings.ToLower(text), "not checked in") || hasCheckInRejection(text)
}

func hasCheckInRejection(text string) bool {
	lower := strings.ToLower(strings.TrimSpace(text))
	if lower == "" {
		return false
	}
	return containsAny(lower,
		"failed", "fail", "error", "denied", "rejected", "disabled", "expired", "revoked",
		"unauthorized", "forbidden", "invalid", "not enabled",
		"失败", "错误", "拒绝", "未开启", "关闭", "无效", "无法", "异常", "未满足", "不足", "请先",
	)
}

func retryAfter(res *http.Response) time.Duration {
	if res == nil {
		return 0
	}
	raw := res.Header.Get("Retry-After")
	if n, err := strconv.Atoi(raw); err == nil && n > 0 {
		return time.Duration(n) * time.Second
	}
	if at, err := http.ParseTime(raw); err == nil && at.After(time.Now()) {
		return time.Until(at)
	}
	return 0
}

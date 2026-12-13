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
		if kind == provider.ChallengeUnknown {
			kind = provider.ChallengeWAF
		}
		return nil, res, newChallenge(base, kind, res, "Site verification required")
	}
	var env map[string]json.RawMessage
	_ = json.Unmarshal(raw, &env)
	failed := string(env["success"]) == "false"
	if code := string(env["code"]); code != "" && code != "0" && code != "200" && code != `"0"` && code != `"200"` {
		failed = true
	}
	if res.StatusCode >= 300 || failed {
		text := strings.ToLower(valueString(decodeMap(raw)["message"]) + " " + valueString(decodeMap(raw)["code"]) + " " + valueString(decodeMap(raw)["error"]))
		status := res.StatusCode
		if failed && status < 400 {
			status = http.StatusBadRequest
		}
		message := "Sub2API request rejected (HTTP " + strconv.Itoa(status) + ")"
		switch {
		case strings.Contains(text, "already") || strings.Contains(text, "已签到") || strings.Contains(text, "已签"):
			status, message = http.StatusConflict, "already checked in today"
		case strings.Contains(text, "token_expired") || strings.Contains(text, "invalid_token") || strings.Contains(text, "unauthorized"):
			status, message = http.StatusUnauthorized, "authentication rejected"
		}
		return nil, res, &HTTPError{StatusCode: status, Message: message, RetryAfter: retryAfter(res)}
	}
	if !json.Valid(raw) {
		return raw, res, errUnsupportedResponse
	}
	return unwrap(raw), res, nil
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
	text := strings.ToLower(valueString(object["message"]) + " " + valueString(object["code"]) + " " + valueString(object["error"]))
	code := valueString(object["code"])
	failed := res.StatusCode >= 400 || object["success"] == false || code != "" && code != "0" && code != "200"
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

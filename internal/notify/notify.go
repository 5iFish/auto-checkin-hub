// Package notify delivers redacted operational notifications to configured channels.
package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

const responseLimit = 64 << 10

type Engine struct {
	store *storage.Store
	http  *http.Client
	now   func() time.Time
}

func New(store *storage.Store, client *http.Client) *Engine {
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	isolated := *client
	if isolated.Timeout <= 0 {
		isolated.Timeout = 15 * time.Second
	}
	isolated.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Engine{store: store, http: &isolated, now: time.Now}
}

func (e *Engine) Send(ctx context.Context, message string) error {
	if e == nil || e.store == nil {
		return errors.New("notification storage is unavailable")
	}
	channels, err := e.store.ListNotifyChannels(ctx, true)
	if err != nil {
		return err
	}
	var failures []error
	for _, channel := range channels {
		if !channel.Enabled {
			continue
		}
		if err := e.sendChannel(ctx, channel, message); err != nil {
			failures = append(failures, fmt.Errorf("channel %q: %w", channel.Name, err))
		}
	}
	return errors.Join(failures...)
}

func (e *Engine) TestChannel(ctx context.Context, id int64) error {
	if e == nil || e.store == nil {
		return errors.New("notification storage is unavailable")
	}
	channel, err := e.store.GetNotifyChannel(ctx, id, true)
	if err != nil {
		return err
	}
	return e.sendChannel(ctx, channel, "Auto Checkin Hub 测试通知：渠道配置与网络连通正常。")
}

func (e *Engine) sendChannel(ctx context.Context, channel storage.NotifyChannel, message string) error {
	if !channel.Enabled && channel.ID == 0 {
		return errors.New("notification channel is disabled")
	}
	switch channel.Type {
	case "telegram":
		return e.telegram(ctx, channel, message)
	case "feishu":
		return e.feishu(ctx, channel, message)
	case "wecom":
		return e.wecom(ctx, channel, message)
	case "webhook":
		return e.webhook(ctx, channel, message)
	default:
		return errors.New("unsupported notification channel type")
	}
}

func (e *Engine) telegram(ctx context.Context, channel storage.NotifyChannel, message string) error {
	token := strings.TrimSpace(channel.Secrets["bot_token"])
	chatID := strings.TrimSpace(configString(channel.Config, "chat_id"))
	if token == "" || chatID == "" {
		return errors.New("Telegram requires bot_token and chat_id")
	}
	base := strings.TrimRight(configString(channel.Config, "api_base_url"), "/")
	if base == "" {
		base = "https://api.telegram.org"
	}
	endpoint, err := validateEndpoint(base + "/bot" + url.PathEscape(token) + "/sendMessage")
	if err != nil {
		return err
	}
	return e.postJSON(ctx, endpoint, map[string]any{"chat_id": chatID, "text": message}, nil)
}

func (e *Engine) feishu(ctx context.Context, channel storage.NotifyChannel, message string) error {
	endpoint, err := validateEndpoint(channel.Secrets["webhook_url"])
	if err != nil {
		return fmt.Errorf("Feishu webhook_url: %w", err)
	}
	payload := map[string]any{"msg_type": "text", "content": map[string]string{"text": message}}
	if secret := channel.Secrets["signing_secret"]; secret != "" {
		timestamp := fmt.Sprintf("%d", e.now().Unix())
		mac := hmac.New(sha256.New, []byte(timestamp+"\n"+secret))
		signature := base64Encode(mac.Sum(nil))
		payload["timestamp"] = timestamp
		payload["sign"] = signature
	}
	return e.postJSON(ctx, endpoint, payload, nil)
}

func (e *Engine) wecom(ctx context.Context, channel storage.NotifyChannel, message string) error {
	endpoint, err := validateEndpoint(channel.Secrets["webhook_url"])
	if err != nil {
		return fmt.Errorf("WeCom webhook_url: %w", err)
	}
	return e.postJSON(ctx, endpoint, map[string]any{"msgtype": "text", "text": map[string]string{"content": message}}, nil)
}

func (e *Engine) webhook(ctx context.Context, channel storage.NotifyChannel, message string) error {
	endpoint, err := validateEndpoint(channel.Secrets["webhook_url"])
	if err != nil {
		return fmt.Errorf("webhook_url: %w", err)
	}
	body, err := json.Marshal(map[string]any{"text": message, "source": "auto-checkin-hub", "sent_at": e.now().UTC().Format(time.RFC3339)})
	if err != nil {
		return err
	}
	headers := map[string]string{"Content-Type": "application/json"}
	if raw := channel.Secrets["headers_json"]; raw != "" {
		custom := map[string]string{}
		if err := json.Unmarshal([]byte(raw), &custom); err != nil {
			return errors.New("headers_json must be a JSON object of string values")
		}
		if len(custom) > 32 {
			return errors.New("too many custom webhook headers")
		}
		for key, value := range custom {
			if !validHeaderName(key) || strings.ContainsAny(value, "\r\n") || len(value) > 4096 || strings.EqualFold(key, "Host") || strings.EqualFold(key, "Content-Length") {
				return errors.New("invalid custom webhook header")
			}
			headers[http.CanonicalHeaderKey(key)] = value
		}
	}
	if secret := channel.Secrets["hmac_secret"]; secret != "" {
		mac := hmac.New(sha256.New, []byte(secret))
		_, _ = mac.Write(body)
		name := configString(channel.Config, "hmac_header")
		if name == "" {
			name = "X-Ach-Signature"
		}
		if !validHeaderName(name) {
			return errors.New("invalid HMAC header name")
		}
		headers[http.CanonicalHeaderKey(name)] = "sha256=" + hex.EncodeToString(mac.Sum(nil))
	}
	return e.postBytes(ctx, endpoint, body, headers, true)
}

func (e *Engine) postJSON(ctx context.Context, endpoint string, payload any, headers map[string]string) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	if headers == nil {
		headers = map[string]string{}
	}
	headers["Content-Type"] = "application/json"
	return e.postBytes(ctx, endpoint, body, headers, false)
}

func (e *Engine) postBytes(ctx context.Context, endpoint string, body []byte, headers map[string]string, allowPlainAck bool) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return errors.New("invalid notification request")
	}
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	response, err := e.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("notification endpoint request failed")
	}
	defer response.Body.Close()
	data, readErr := io.ReadAll(io.LimitReader(response.Body, responseLimit+1))
	if readErr != nil || len(data) > responseLimit {
		return errors.New("invalid notification response")
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("notification endpoint returned HTTP %d", response.StatusCode)
	}
	trimmed := bytes.TrimSpace(data)
	contentType := strings.ToLower(response.Header.Get("Content-Type"))
	if strings.Contains(contentType, "text/html") || bytes.HasPrefix(trimmed, []byte("<")) {
		return errors.New("notification endpoint returned unexpected HTML page")
	}
	// Only the generic webhook supports empty or plain-text acknowledgements.
	if allowPlainAck && !strings.Contains(contentType, "json") {
		switch strings.ToLower(string(trimmed)) {
		case "", "ok", "success":
			return nil
		}
	}
	var result map[string]any
	if err := json.Unmarshal(trimmed, &result); err != nil || result == nil {
		return errors.New("invalid notification response")
	}
	for _, key := range []string{"ok", "success", "succeeded"} {
		if value, exists := result[key]; exists && isExplicitFalse(value) {
			return errors.New("notification service rejected delivery")
		}
	}
	if status, exists := result["status"].(string); exists {
		switch strings.ToLower(strings.TrimSpace(status)) {
		case "error", "fail", "failed", "rejected", "denied":
			return errors.New("notification service rejected delivery")
		}
	}
	for _, key := range []string{"error", "err"} {
		if value, exists := result[key]; exists && isNonEmptyErrorValue(value) {
			return errors.New("notification service rejected delivery")
		}
	}
	for _, key := range []string{"errcode", "code", "StatusCode"} {
		if value, exists := result[key]; exists && isNonZeroCode(key, value) {
			return errors.New("notification service rejected delivery")
		}
	}
	return nil
}

func isExplicitFalse(value any) bool {
	switch v := value.(type) {
	case bool:
		return !v
	case string:
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "false", "0", "no", "fail", "failed", "error":
			return true
		}
	}
	return false
}

func isNonEmptyErrorValue(value any) bool {
	if value == nil {
		return false
	}
	switch v := value.(type) {
	case bool:
		return v
	case string:
		trimmed := strings.ToLower(strings.TrimSpace(v))
		return trimmed != "" && trimmed != "0" && trimmed != "false" && trimmed != "ok" && trimmed != "none" && trimmed != "null"
	case float64:
		return v != 0
	case []any:
		return len(v) > 0
	case map[string]any:
		return len(v) > 0
	default:
		return true
	}
}

func isNonZeroCode(key string, value any) bool {
	switch v := value.(type) {
	case float64:
		if v == 0 {
			return false
		}
		if key == "code" && v == 200 {
			return false
		}
		return true
	case string:
		trimmed := strings.TrimSpace(v)
		if trimmed == "" || trimmed == "0" {
			return false
		}
		if key == "code" && trimmed == "200" {
			return false
		}
		return true
	default:
		return false
	}
}

func validateEndpoint(raw string) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" {
		return "", errors.New("endpoint must be an HTTP(S) URL without embedded credentials or fragment")
	}
	return parsed.String(), nil
}

func configString(config map[string]any, key string) string {
	if config == nil {
		return ""
	}
	value, _ := config[key].(string)
	return value
}

func validHeaderName(name string) bool {
	if name == "" || len(name) > 128 {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", r)) {
			return false
		}
	}
	return true
}

func base64Encode(value []byte) string {
	return base64.StdEncoding.EncodeToString(value)
}

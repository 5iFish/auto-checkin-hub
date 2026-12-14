// Package browser 提供可替换的浏览器会话及 Rod 实现；仅用于明确授权的站点。
package browser

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/llm"
)

var ErrUnavailable = errors.New("未找到 Chrome/Chromium/Edge；请设置 ACH_BROWSER_BIN 或 ACH_BROWSER_CDP_URL")

// Cookie 保留域和路径，防止 OAuth 身份站与目标站的同名 Cookie 混淆。
type Cookie struct {
	Name     string    `json:"name"`
	Value    string    `json:"value"`
	Domain   string    `json:"domain"`
	Path     string    `json:"path"`
	Secure   bool      `json:"secure"`
	HTTPOnly bool      `json:"http_only"`
	Expires  time.Time `json:"expires,omitempty"`
}

type Proxy struct{ URL, Username, Password string }

type OpenOptions struct {
	ProfileKey string
	Proxy      *Proxy
	Goal       Goal // OAuth 回调必须在导航前配置，避免浏览器提前消费 code。
	// AllowedOrigins 是精确的 scheme://host[:port] 白名单。凭据不跨来源填写。
	AllowedOrigins []string
	// SensitiveValues 仅供本地截图遮罩，不得进入 VLM 请求。
	SensitiveValues []string
}

type Factory interface {
	Open(context.Context, OpenOptions) (Session, error)
}

type Goal struct {
	Kind              string
	SuccessSelector   string
	ChallengeSelector string
	TokenSelector     string
	CallbackURL       string
	OAuthState        string
	SessionOrigin     string
	SessionTokenKey   string
	// browser_action 的网络确认必须同时设置响应地址和 JSON 布尔字段。
	ResponseURL        string
	ResponseSuccessKey string
}

type State struct {
	URL            string
	Ready          bool
	Challenge      bool
	LoginRequired  bool
	TOTPRequired   bool
	Completed      bool
	Token          string
	Code           string
	SiteToken      string
	DocumentStatus int
}

type Snapshot struct {
	Image         []byte
	MIMEType      string
	Marks         []llm.ElementMark
	Width, Height int
}

// LoginInput 的值只允许由本地浏览器填写，决不能发送给视觉模型。
type LoginInput struct {
	Origin                                                          string
	Username, Password, OTP                                         string
	UsernameSelector, PasswordSelector, OTPSelector, SubmitSelector string
}

// Session 是 solver 的唯一浏览器依赖，CI 可完全替换为 Mock。
type Session interface {
	Navigate(context.Context, string) error
	SetCookies(context.Context, []Cookie) error
	Observe(context.Context, Goal) (State, error)
	Snapshot(context.Context) (Snapshot, error)
	Execute(context.Context, llm.Decision) error
	FillLogin(context.Context, LoginInput) (bool, error)
	Cookies(context.Context, []string) ([]Cookie, error)
	Close() error
}

func Origin(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return "", errors.New("必须提供不含身份凭据的 HTTP(S) URL")
	}
	return strings.ToLower(u.Scheme + "://" + u.Host), nil
}

func AllowedURL(raw string, origins []string) bool {
	origin, err := Origin(raw)
	if err != nil {
		return false
	}
	for _, allowed := range origins {
		o, err := Origin(allowed)
		if err == nil && o == origin {
			return true
		}
	}
	return false
}

func Sleep(ctx context.Context, duration time.Duration) error {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

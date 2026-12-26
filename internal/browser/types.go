// Package browser 提供可替换的浏览器会话及 Rod 实现；仅用于明确授权的站点。
package browser

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/llm"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

var ErrUnavailable = errors.New("未找到 Chrome/Chromium/Edge；请安装本地 Chromium 或设置 ACH_BROWSER_BIN")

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
	AccountID  int64
	ProfileKey string
	Proxy      *Proxy
	Goal       Goal // OAuth 回调必须在导航前配置，避免浏览器提前消费 code。
	// AllowedOrigins 是精确的 scheme://host[:port] 白名单。凭据不跨来源填写。
	AllowedOrigins []string
	// SensitiveValues 仅供本地截图遮罩，不得进入 VLM 请求。
	SensitiveValues []string
	// LocalStorageOrigin 是允许进行浏览器存储预注入的唯一目标来源。
	LocalStorageOrigin string
	// LocalStorage 在首次进入授权来源、页面脚本执行前写入，覆盖已有同名键。
	LocalStorage []StorageValue
	// SessionStorage 与 LocalStorage 共用目标来源，同样仅在首次进入时写入。
	SessionStorage []StorageValue
}

type StorageValue struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

type Factory interface {
	Open(context.Context, OpenOptions) (Session, error)
}

type Goal struct {
	Kind              string
	AuthSubmittedURL  string `json:"-"`
	SuccessSelector   string
	AlreadySelector   string
	ChallengeSelector string
	TokenSelector     string
	CallbackURL       string
	OAuthState        string
	SessionOrigin     string
	// Timezone binds live DOM date interpretation to the account's local day.
	Timezone               string
	SessionTokenKey        string
	SessionStorageTokenKey string
	// ResponseURL 与 ResponseSuccessKey 均为 browser_action 的可选高级配置；
	// 配置时优先匹配，未配置时回落至同源非 GET 签到响应自动识别 + Tier 2/3 分层证据。
	// AllowGETResponse 默认为 false，显式开启时仍强制要求 checked_in_today == true 且先过失败检测。
	ResponseURL        string
	ResponseSuccessKey string
	AllowGETResponse   bool
}

// NetworkEvidence records a verified Tier 1 passive network observation.
type NetworkEvidence struct {
	Matched    bool                    `json:"matched"`
	Outcome    provider.CheckInOutcome `json:"outcome,omitempty"`
	Method     string                  `json:"method,omitempty"`
	Path       string                  `json:"path,omitempty"`
	StatusCode int                     `json:"status_code,omitempty"`
	Summary    string                  `json:"summary,omitempty"`
}

// DOMSnapshot holds local-only page state captured through native go-rod CDP for
// deterministic Tier 2 verification. Raw BodyText must never be sent to a VLM.
type DOMSnapshot struct {
	URL                    string
	Refs                   []Ref
	BodyText               string
	SuccessSelectorMatched bool
	AlreadySelectorMatched bool
	Timezone               string
	CapturedAt             time.Time
}

type State struct {
	URL            string
	Ready          bool
	PageObserved   bool
	Challenge      bool
	ChallengePhase string
	LoginRequired  bool
	TOTPRequired   bool
	// SubmitLocked 表示页面上的提交控件全部被站点锁定（disabled），此时本地登录提交必然无效。
	SubmitLocked    bool
	Completed       bool
	Token           string
	Code            string
	SiteToken       string
	DocumentStatus  int
	Outcome         provider.CheckInOutcome
	EvidenceLevel   provider.EvidenceLevel
	EvidenceSummary string
	NetworkEvidence *NetworkEvidence
}

type Snapshot struct {
	Image          []byte
	MIMEType       string
	Engine         string
	Generation     uint64
	Refs           []llm.SnapshotRef
	SanitizedTree  string
	UntrustedBlock string
	DOMState       *DOMSnapshot
	Marks          []llm.ElementMark
	Width, Height  int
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

// DOMStateCapturer is an optional Session capability implemented by native
// go-rod CDP sessions so the solver can verify Tier 2 DOM transitions locally
// without spending another VLM call or screenshot.
type DOMStateCapturer interface {
	CaptureDOMState(context.Context, Goal) (*DOMSnapshot, error)
}

// ScrollOutcome reports the actual scroll displacement observed after ActionScroll.
type ScrollOutcome struct {
	Direction string
	Moved     bool
	DeltaX    int
	DeltaY    int
}

// ScrollStateReporter is an optional Session capability implemented by native
// go-rod CDP sessions so the solver can detect no-progress scrolls reliably.
type ScrollStateReporter interface {
	LastScrollOutcome() ScrollOutcome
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

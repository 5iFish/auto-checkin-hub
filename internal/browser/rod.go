package browser

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/llm"
	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/proto"
	"github.com/go-rod/stealth"
)

type Config struct {
	DataDir string
	Binary  string
	CDPURL  string
	Headful bool
	// Stealth 控制是否注入反自动化伪装（关闭 enable-automation/AutomationControlled、
	// 移除 HeadlessChrome UA 并加载 stealth 脚本）。服务端默认开启，测试可按需开关。
	Stealth bool
}

type Manager struct {
	config Config
	mu     sync.Mutex
	active map[string]bool
}

func NewManager(config Config) *Manager {
	if config.Binary == "" {
		config.Binary = os.Getenv("ACH_BROWSER_BIN")
	}
	if config.CDPURL == "" {
		config.CDPURL = os.Getenv("ACH_BROWSER_CDP_URL")
	}
	return &Manager{config: config, active: map[string]bool{}}
}

// ProfilePath 只使用哈希目录名，拒绝空身份，避免路径穿越及明文身份泄露。
func ProfilePath(dataDir, key string) (string, error) {
	if dataDir == "" || strings.TrimSpace(key) == "" {
		return "", errors.New("浏览器数据目录与 Profile 身份不能为空")
	}
	digest := sha256.Sum256([]byte(key))
	return filepath.Join(dataDir, "profiles", hex.EncodeToString(digest[:16])), nil
}

func (m *Manager) Open(ctx context.Context, options OpenOptions) (Session, error) {
	if len(options.AllowedOrigins) == 0 {
		return nil, errors.New("浏览器需要明确的授权来源白名单")
	}
	for _, origin := range options.AllowedOrigins {
		if _, err := Origin(origin); err != nil {
			return nil, err
		}
	}
	path, err := ProfilePath(m.config.DataDir, options.ProfileKey)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	if m.active[path] {
		m.mu.Unlock()
		return nil, errors.New("该 Profile 已有活动会话")
	}
	m.active[path] = true
	m.mu.Unlock()
	release := func() { m.mu.Lock(); delete(m.active, path); m.mu.Unlock() }
	if err := os.MkdirAll(path, 0700); err != nil {
		release()
		return nil, err
	}
	life, cancel := context.WithCancel(ctx)
	var launch *launcher.Launcher
	var bridge *proxyBridge
	remote := m.config.CDPURL != ""
	endpoint := m.config.CDPURL
	fail := func() {
		cancel()
		if launch != nil {
			launch.Kill()
		}
		if bridge != nil {
			_ = bridge.Close()
		}
		release()
	}
	proxyURL := ""
	if options.Proxy != nil {
		parsed, e := url.Parse(strings.TrimSpace(options.Proxy.URL))
		scheme := ""
		if e == nil {
			scheme = strings.ToLower(parsed.Scheme)
		}
		if e != nil || parsed.Host == "" || parsed.User != nil || (scheme != "http" && scheme != "https" && scheme != "socks5" && scheme != "socks5h") {
			fail()
			return nil, errors.New("无效或包含明文凭据的代理 URL")
		}
		parsed.Scheme = scheme
		proxyURL = parsed.String()
		if (scheme == "socks5" || scheme == "socks5h") && (options.Proxy.Username != "" || options.Proxy.Password != "") {
			if remote {
				fail()
				return nil, errors.New("远程 CDP 的认证 SOCKS5 代理需要在浏览器主机上配置桥接，禁止指向本机回环地址")
			}
			bridge, err = newSOCKSBridge(life, *options.Proxy)
			if err != nil {
				fail()
				return nil, err
			}
			proxyURL = bridge.URL()
		} else if scheme == "socks5h" {
			// Chromium --proxy-server recognizes socks5:// (and resolves hostnames remotely by default).
			parsed.Scheme = "socks5"
			proxyURL = parsed.String()
		}
	}
	if !remote {
		bin := m.config.Binary
		if bin == "" {
			var found bool
			bin, found = launcher.LookPath()
			if !found {
				fail()
				return nil, ErrUnavailable
			}
		} else if bin, err = exec.LookPath(bin); err != nil {
			fail()
			return nil, ErrUnavailable
		}
		launch = launcher.New().Context(life).Bin(bin).UserDataDir(path).Headless(!m.config.Headful).Leakless(false)
		if m.config.Stealth {
			launch.Delete("enable-automation")
			launch.Set("disable-blink-features", "AutomationControlled")
		}
		if proxyURL != "" {
			launch.Proxy(proxyURL)
		}
		endpoint, err = launch.Launch()
		if err != nil {
			fail()
			return nil, fmt.Errorf("启动浏览器失败: %w", err)
		}
	}
	if remote {
		endpoint, err = resolveCDP(life, endpoint)
		if err != nil {
			fail()
			return nil, err
		}
	}
	root := rod.New().Context(life).ControlURL(endpoint)
	if err := root.Connect(); err != nil {
		fail()
		return nil, fmt.Errorf("连接浏览器失败: %w", err)
	}
	b := root
	if remote {
		// 不接管远程默认 Profile，创建隔离 context；持久化由远端管理者负责。
		params := proto.TargetCreateBrowserContext{ProxyServer: proxyURL}
		res, e := params.Call(root)
		if e != nil {
			fail()
			return nil, e
		}
		copy := *root
		copy.BrowserContextID = res.BrowserContextID
		b = &copy
	}
	page, err := b.Page(proto.TargetCreateTarget{URL: "about:blank"})
	if err != nil {
		_ = b.Close()
		fail()
		return nil, err
	}
	if m.config.Stealth {
		rawUA := ""
		if ver, verErr := (proto.BrowserGetVersion{}).Call(b); verErr == nil && ver != nil {
			rawUA = ver.UserAgent
		}
		if err = page.SetUserAgent(stealthUserAgentOverride(rawUA)); err != nil {
			_ = b.Close()
			fail()
			return nil, err
		}
		if _, err = page.EvalOnNewDocument(stealth.JS); err != nil {
			_ = b.Close()
			fail()
			return nil, err
		}
	}
	if err = page.SetViewport(&proto.EmulationSetDeviceMetricsOverride{Width: 1280, Height: 900, DeviceScaleFactor: 1}); err != nil {
		_ = b.Close()
		fail()
		return nil, err
	}
	s := &rodSession{browser: b, page: page, launcher: launch, bridge: bridge, cancel: cancel, release: release, options: options, random: rand.New(rand.NewSource(time.Now().UnixNano())), responses: map[proto.NetworkRequestID]responseRecord{}}
	if err := s.startRequestGuard(life, options.Proxy); err != nil {
		_ = s.Close()
		return nil, err
	}
	if err := (proto.NetworkEnable{}).Call(page); err != nil {
		_ = s.Close()
		return nil, err
	}
	if err := s.cleanStaleCookies(life); err != nil {
		_ = s.Close()
		return nil, err
	}
	wait := page.EachEvent(func(e *proto.NetworkResponseReceived) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if e.Type == proto.NetworkResourceTypeDocument && e.FrameID == page.FrameID {
			s.documentStatus = e.Response.Status
		}
		if s.actionArmed && s.goal.ResponseURL != "" && e.Response.URL == s.goal.ResponseURL && (e.Type == proto.NetworkResourceTypeFetch || e.Type == proto.NetworkResourceTypeXHR) && e.Response.Status >= 200 && e.Response.Status < 300 {
			s.responses[e.RequestID] = responseRecord{URL: e.Response.URL}
		}
	}, func(e *proto.NetworkLoadingFinished) {
		s.mu.Lock()
		_, ok := s.responses[e.RequestID]
		key := s.goal.ResponseSuccessKey
		s.mu.Unlock()
		if !ok {
			return
		}
		defer func() { s.mu.Lock(); delete(s.responses, e.RequestID); s.mu.Unlock() }()
		if e.EncodedDataLength > 65536 {
			return
		}
		res, err := (proto.NetworkGetResponseBody{RequestID: e.RequestID}).Call(page)
		if err != nil || res.Base64Encoded || len(res.Body) > 65536 {
			return
		}
		var data map[string]any
		if json.Unmarshal([]byte(res.Body), &data) != nil {
			return
		}
		if value, ok := data[key].(bool); ok && value {
			s.mu.Lock()
			s.responseSuccess = true
			s.mu.Unlock()
		}
	})
	go wait()
	return s, nil
}

type responseRecord struct{ URL string }
type rodSession struct {
	browser         *rod.Browser
	page            *rod.Page
	launcher        *launcher.Launcher
	bridge          *proxyBridge
	cancel          context.CancelFunc
	release         func()
	once            sync.Once
	options         OpenOptions
	random          *rand.Rand
	mouse           Point
	marks           []llm.ElementMark
	mu              sync.Mutex
	goal            Goal
	responses       map[proto.NetworkRequestID]responseRecord
	responseSuccess bool
	documentStatus  int
	actionArmed     bool
}

func (s *rodSession) startRequestGuard(ctx context.Context, proxy *Proxy) error {
	p := s.page.Context(ctx)
	withAuth := proxy != nil && !isSOCKSProxyURL(proxy.URL) && (proxy.Username != "" || proxy.Password != "")
	patterns := []*proto.FetchRequestPattern{{ResourceType: proto.NetworkResourceTypeDocument}}
	if withAuth {
		patterns = nil
	}
	if err := (proto.FetchEnable{HandleAuthRequests: withAuth, Patterns: patterns}).Call(p); err != nil {
		return err
	}
	authAttempts := map[proto.FetchRequestID]int{}
	wait := p.EachEvent(func(e *proto.FetchRequestPaused) {
		// 在请求发出前拦截主标签页越界跳转，防止 307/308 携带登录表单跨源重放。
		if e.ResourceType == proto.NetworkResourceTypeDocument && e.FrameID == s.page.FrameID && !AllowedURL(e.Request.URL, s.options.AllowedOrigins) {
			_ = (proto.FetchFailRequest{RequestID: e.RequestID, ErrorReason: proto.NetworkErrorReasonBlockedByClient}).Call(p)
			return
		}
		// OAuth code 由 HTTP Provider 使用原 state/PKCE 兑换，浏览器只捕获回调，不能先请求一次。
		goal := s.options.Goal
		if goal.Kind == "oauth" && e.ResourceType == proto.NetworkResourceTypeDocument && e.FrameID == s.page.FrameID {
			current, err := url.Parse(e.Request.URL)
			expected, expectedErr := url.Parse(goal.CallbackURL)
			if err == nil && expectedErr == nil && current.Scheme == expected.Scheme && current.Host == expected.Host && current.Path == expected.Path && current.Query().Get("state") == goal.OAuthState && current.Query().Get("code") != "" && current.Query().Get("error") == "" {
				_ = (proto.FetchFulfillRequest{
					RequestID:       e.RequestID,
					ResponseCode:    200,
					ResponseHeaders: []*proto.FetchHeaderEntry{{Name: "Content-Type", Value: "text/html; charset=utf-8"}},
					Body:            []byte("<!doctype html><html><body>ok</body></html>"),
				}).Call(p)
				return
			}
		}
		_ = (proto.FetchContinueRequest{RequestID: e.RequestID}).Call(p)
	}, func(e *proto.FetchAuthRequired) {
		auth := &proto.FetchAuthChallengeResponse{Response: proto.FetchAuthChallengeResponseResponseCancelAuth}
		if withAuth && e.AuthChallenge.Source == proto.FetchAuthChallengeSourceProxy && authAttempts[e.RequestID] == 0 {
			authAttempts[e.RequestID]++
			auth.Response = proto.FetchAuthChallengeResponseResponseProvideCredentials
			auth.Username = proxy.Username
			auth.Password = proxy.Password
		}
		_ = (proto.FetchContinueWithAuth{RequestID: e.RequestID, AuthChallengeResponse: auth}).Call(p)
	})
	go wait()
	return nil
}

func (s *rodSession) Navigate(ctx context.Context, raw string) error {
	if !AllowedURL(raw, s.options.AllowedOrigins) {
		return errors.New("浏览器导航超出授权来源")
	}
	s.mu.Lock()
	s.documentStatus = 0
	s.mu.Unlock()
	p := s.page.Context(ctx)
	if err := p.Navigate(raw); err != nil {
		return err
	}
	if err := p.WaitLoad(); err != nil {
		return err
	}
	return s.authorized(ctx)
}

func (s *rodSession) authorized(ctx context.Context) error {
	info, err := s.page.Context(ctx).Info()
	if err != nil {
		return err
	}
	if !AllowedURL(info.URL, s.options.AllowedOrigins) {
		return errors.New("当前页面超出授权来源")
	}
	return nil
}

func (s *rodSession) cleanStaleCookies(ctx context.Context) error {
	p := s.page.Context(ctx)
	existing, err := p.Cookies(s.options.AllowedOrigins)
	if err != nil {
		return err
	}
	for _, c := range existing {
		candidate := Cookie{Name: c.Name, Value: c.Value, Domain: c.Domain, Path: c.Path, Secure: c.Secure, HTTPOnly: c.HTTPOnly}
		if !ShouldCleanProfileCookie(candidate) {
			continue
		}
		if err := (proto.NetworkDeleteCookies{Name: c.Name, Domain: c.Domain, Path: c.Path}).Call(p); err != nil {
			return err
		}
	}
	return nil
}

func (s *rodSession) SetCookies(ctx context.Context, cookies []Cookie) error {
	if err := s.cleanStaleCookies(ctx); err != nil {
		return err
	}
	if len(cookies) == 0 {
		return nil
	}
	p := s.page.Context(ctx)
	params := make([]*proto.NetworkCookieParam, 0, len(cookies))
	for _, c := range cookies {
		host := strings.ToLower(strings.TrimPrefix(c.Domain, "."))
		allowed := false
		for _, origin := range s.options.AllowedOrigins {
			u, _ := url.Parse(origin)
			if u != nil {
				originHost := strings.ToLower(u.Hostname())
				if originHost == host || strings.HasSuffix(originHost, "."+host) {
					allowed = true
					break
				}
			}
		}
		if !allowed {
			return errors.New("Cookie 域超出授权来源")
		}
		// Prevent duplicate host-only vs .domain cf_clearance shadowing when replaying domain cookies.
		if strings.EqualFold(c.Name, "cf_clearance") && strings.HasPrefix(c.Domain, ".") && c.HTTPOnly {
			for _, origin := range s.options.AllowedOrigins {
				u, _ := url.Parse(origin)
				if u != nil {
					originHost := strings.ToLower(u.Hostname())
					if originHost == host || strings.HasSuffix(originHost, "."+host) {
						_ = (proto.NetworkDeleteCookies{Name: c.Name, Domain: originHost, Path: "/"}).Call(p)
					}
				}
			}
		}
		param := &proto.NetworkCookieParam{Name: c.Name, Value: c.Value, Domain: c.Domain, Path: c.Path, Secure: c.Secure, HTTPOnly: c.HTTPOnly}
		if param.Path == "" {
			param.Path = "/"
		}
		if !c.Expires.IsZero() {
			param.Expires = proto.TimeSinceEpoch(float64(c.Expires.Unix()))
		}
		params = append(params, param)
	}
	return p.SetCookies(params)
}

func (s *rodSession) Observe(ctx context.Context, goal Goal) (State, error) {
	if err := s.authorized(ctx); err != nil {
		return State{}, err
	}
	s.mu.Lock()
	s.goal = goal
	responseSuccess := s.responseSuccess
	documentStatus := s.documentStatus
	s.mu.Unlock()
	result, err := s.page.Context(ctx).Eval(inspectScript, goal)
	if err != nil {
		return State{}, err
	}
	var state State
	if err = json.Unmarshal([]byte(result.Value.JSON("", "")), &state); err != nil {
		return State{}, err
	}
	state.DocumentStatus = documentStatus
	if goal.Kind == "oauth" {
		state.Completed = false
	}
	if goal.CallbackURL != "" {
		current, _ := url.Parse(state.URL)
		target, e := url.Parse(goal.CallbackURL)
		if e == nil && current != nil && current.Scheme == target.Scheme && current.Host == target.Host && current.Path == target.Path {
			values := current.Query()
			if goal.OAuthState != "" && values.Get("state") == goal.OAuthState && values.Get("error") == "" {
				state.Code = values.Get("code")
				state.Completed = state.Code != ""
			}
		}
	}
	if goal.Kind == "browser_action" {
		state.Completed = responseSuccess
	}
	if goal.Kind == "waf" && goal.SuccessSelector == "" {
		state.Completed = documentStatus >= 200 && documentStatus < 300 && state.Ready && !state.Challenge && !state.LoginRequired && !state.TOTPRequired
	}
	if goal.Kind == "turnstile" && state.Token != "" {
		state.Completed = true
	}
	if state.Completed && goal.SessionTokenKey != "" && AllowedURL(state.URL, []string{goal.SessionOrigin}) {
		// 只读取本地明确配置的单个存储键，绝不把 localStorage 或 Token 发送给模型。
		value, err := s.page.Context(ctx).Eval(`(key) => localStorage.getItem(key) || ''`, goal.SessionTokenKey)
		if err == nil {
			state.SiteToken = value.Value.Str()
		}
	}
	return state, nil
}

func ParseMarks(data []byte) ([]llm.ElementMark, error) {
	var marks []llm.ElementMark
	if err := json.Unmarshal(data, &marks); err != nil {
		return nil, err
	}
	seen := map[int]bool{}
	for _, m := range marks {
		if m.ID < 1 || seen[m.ID] || m.Width <= 0 || m.Height <= 0 || m.X < 0 || m.Y < 0 {
			return nil, errors.New("无效的 SoM 元素范围")
		}
		seen[m.ID] = true
	}
	return marks, nil
}

func (s *rodSession) Snapshot(ctx context.Context) (Snapshot, error) {
	if err := s.authorized(ctx); err != nil {
		return Snapshot{}, err
	}
	p := s.page.Context(ctx)
	// 将浏览器 Profile 中已有的 Cookie 值也纳入本地遮罩词表。
	cookies, err := s.Cookies(ctx, s.options.AllowedOrigins)
	if err != nil {
		return Snapshot{}, err
	}
	secrets := append([]string(nil), s.options.SensitiveValues...)
	for _, cookie := range cookies {
		if ShouldRedactCookieValue(cookie.Value) {
			secrets = append(secrets, cookie.Value)
		}
	}
	s.mu.Lock()
	tokenSelector := s.goal.TokenSelector
	s.mu.Unlock()
	res, err := p.Eval(snapshotScript, secrets, tokenSelector)
	if err != nil {
		return Snapshot{}, err
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_, _ = s.page.Context(cleanup).Eval(clearOverlayScript)
	}()
	var data struct {
		Marks  json.RawMessage `json:"marks"`
		Width  int             `json:"width"`
		Height int             `json:"height"`
	}
	if err = json.Unmarshal([]byte(res.Value.JSON("", "")), &data); err != nil {
		return Snapshot{}, err
	}
	marks, err := ParseMarks(data.Marks)
	if err != nil {
		return Snapshot{}, err
	}
	image, err := p.Screenshot(false, &proto.PageCaptureScreenshot{Format: proto.PageCaptureScreenshotFormatPng})
	if err != nil {
		return Snapshot{}, err
	}
	s.marks = marks
	return Snapshot{Image: image, MIMEType: "image/png", Marks: marks, Width: data.Width, Height: data.Height}, nil
}

func (s *rodSession) Execute(ctx context.Context, d llm.Decision) error {
	if err := d.Validate(); err != nil {
		return err
	}
	if err := s.authorized(ctx); err != nil {
		return err
	}
	p := s.page.Context(ctx)
	if d.Action == llm.ActionClick || d.Action == llm.ActionClickMark || d.Action == llm.ActionDrag {
		s.mu.Lock()
		s.actionArmed = true
		s.mu.Unlock()
	}
	switch d.Action {
	case llm.ActionWait:
		return Sleep(ctx, time.Duration(d.WaitMS)*time.Millisecond)
	case llm.ActionClickMark:
		for _, mark := range s.marks {
			if mark.ID == d.MarkID {
				res, err := p.Eval(markPointScript, d.MarkID)
				if err != nil {
					return errors.New("SoM 元素已失效，请重新截图")
				}
				var point Point
				if err := json.Unmarshal([]byte(res.Value.JSON("", "")), &point); err != nil {
					return err
				}
				return s.click(ctx, point)
			}
		}
		return errors.New("SoM 标号不存在")
	case llm.ActionClick:
		return s.click(ctx, Point{float64(d.X), float64(d.Y)})
	case llm.ActionDrag:
		if err := s.move(ctx, Point{float64(d.X), float64(d.Y)}); err != nil {
			return err
		}
		if err := p.Mouse.Down(proto.InputMouseButtonLeft, 1); err != nil {
			return err
		}
		defer func() {
			cleanup, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			_ = s.page.Context(cleanup).Mouse.Up(proto.InputMouseButtonLeft, 1)
		}()
		return s.move(ctx, Point{float64(d.X2), float64(d.Y2)})
	case llm.ActionType:
		res, err := p.Eval(typeScript, d.Text, d.MarkID)
		if err != nil {
			return err
		}
		if !res.Value.Bool() {
			return errors.New("禁止对敏感字段或非输入元素进行模型输入")
		}
		return p.InsertText(d.Text)
	default:
		return errors.New("该视觉动作不属于浏览器可执行动作")
	}
}

func (s *rodSession) move(ctx context.Context, end Point) error {
	for _, point := range BezierPath(s.mouse, end, 18, s.random) {
		if err := s.page.Context(ctx).Mouse.MoveTo(proto.Point{X: point.X, Y: point.Y}); err != nil {
			return err
		}
		if err := Sleep(ctx, time.Duration(3+s.random.Intn(7))*time.Millisecond); err != nil {
			return err
		}
	}
	s.mouse = end
	return nil
}
func (s *rodSession) click(ctx context.Context, point Point) error {
	if err := s.move(ctx, point); err != nil {
		return err
	}
	return s.page.Context(ctx).Mouse.Click(proto.InputMouseButtonLeft, 1)
}
func (s *rodSession) FillLogin(ctx context.Context, input LoginInput) (bool, error) {
	if !AllowedURL(input.Origin, s.options.AllowedOrigins) {
		return false, errors.New("登录来源未授权")
	}
	if err := s.authorized(ctx); err != nil {
		return false, err
	}
	for _, secret := range []string{input.Username, input.Password, input.OTP} {
		if secret != "" {
			s.options.SensitiveValues = append(s.options.SensitiveValues, secret)
		}
	}
	res, err := s.page.Context(ctx).Eval(fillScript, input)
	if err != nil {
		return false, err
	}
	return res.Value.Bool(), nil
}
func (s *rodSession) Cookies(ctx context.Context, urls []string) ([]Cookie, error) {
	if len(urls) == 0 {
		return nil, errors.New("导出 Cookie 必须指定授权 URL")
	}
	for _, u := range urls {
		if !AllowedURL(u, s.options.AllowedOrigins) {
			return nil, errors.New("Cookie 导出来源未授权")
		}
	}
	cookies, err := s.page.Context(ctx).Cookies(urls)
	if err != nil {
		return nil, err
	}
	out := make([]Cookie, 0, len(cookies))
	for _, c := range cookies {
		cookie := Cookie{Name: c.Name, Value: c.Value, Domain: c.Domain, Path: c.Path, Secure: c.Secure, HTTPOnly: c.HTTPOnly}
		if !c.Session {
			cookie.Expires = time.Unix(int64(c.Expires), 0)
		}
		out = append(out, cookie)
	}
	return out, nil
}
func (s *rodSession) Close() error {
	var err error
	s.once.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		err = s.browser.Context(ctx).Close()
		s.cancel()
		if s.launcher != nil {
			s.launcher.Kill()
		}
		if s.bridge != nil {
			_ = s.bridge.Close()
		}
		s.release()
	})
	return err
}

const defaultChromeUserAgent = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36"

var chromeVersionPattern = regexp.MustCompile(`Chrome/(\d+)(\.\d+\.\d+\.\d+)?`)

func isSOCKSProxyURL(raw string) bool {
	lower := strings.ToLower(strings.TrimSpace(raw))
	return strings.HasPrefix(lower, "socks5:") || strings.HasPrefix(lower, "socks5h:")
}

// SanitizeUserAgent removes HeadlessChrome/HeadlessEdg markers while preserving the
// real browser engine version and OS platform so TLS and UA fingerprints stay consistent.
func SanitizeUserAgent(raw string) string {
	ua := strings.TrimSpace(raw)
	if ua == "" {
		return defaultChromeUserAgent
	}
	ua = strings.ReplaceAll(ua, "HeadlessChrome/", "Chrome/")
	ua = strings.ReplaceAll(ua, "HeadlessEdg/", "Edg/")
	return ua
}

func stealthUserAgentOverride(raw string) *proto.NetworkSetUserAgentOverride {
	ua := SanitizeUserAgent(raw)
	major := "134"
	full := "134.0.0.0"
	if m := chromeVersionPattern.FindStringSubmatch(ua); len(m) >= 2 && m[1] != "" {
		major = m[1]
		if len(m) >= 3 && m[2] != "" {
			full = m[1] + m[2]
		} else {
			full = major + ".0.0.0"
		}
	}
	platform := "Linux"
	platformVersion := "6.6.0"
	navPlatform := "Linux x86_64"
	switch {
	case strings.Contains(ua, "Windows"):
		platform = "Windows"
		platformVersion = "10.0.0"
		navPlatform = "Win32"
	case strings.Contains(ua, "Macintosh"):
		platform = "macOS"
		platformVersion = "14.0.0"
		navPlatform = "MacIntel"
	}
	return &proto.NetworkSetUserAgentOverride{
		UserAgent:      ua,
		AcceptLanguage: "zh-CN,zh;q=0.9,en;q=0.8",
		Platform:       navPlatform,
		UserAgentMetadata: &proto.EmulationUserAgentMetadata{
			Brands: []*proto.EmulationUserAgentBrandVersion{
				{Brand: "Chromium", Version: major},
				{Brand: "Google Chrome", Version: major},
				{Brand: "Not_A Brand", Version: "24"},
			},
			FullVersionList: []*proto.EmulationUserAgentBrandVersion{
				{Brand: "Chromium", Version: full},
				{Brand: "Google Chrome", Version: full},
				{Brand: "Not_A Brand", Version: "24.0.0.0"},
			},
			Platform:        platform,
			PlatformVersion: platformVersion,
			Architecture:    "x86",
			Model:           "",
			Mobile:          false,
			Bitness:         "64",
		},
	}
}

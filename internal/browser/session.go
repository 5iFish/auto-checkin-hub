package browser

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/rand"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/llm"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/proto"
)

const (
	gracefulBrowserExitWait = 1500 * time.Millisecond
	forceBrowserExitWait    = 5 * time.Second
)

var (
	gracefulBrowserCloseTimeout = 3 * time.Second
	terminateBrowserProcessFn   = terminateBrowserProcess
)

type orphanProcessCloser struct {
	pgid        int
	userDataDir string
	xvfbTmpDir  string
	release     func()
	mu          sync.Mutex
	closed      bool
}

func (o *orphanProcessCloser) Close() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed {
		return nil
	}
	if err := terminateBrowserProcessFn(o.pgid, o.userDataDir, 0, forceBrowserExitWait); err != nil {
		return err
	}
	if o.xvfbTmpDir != "" {
		_ = os.RemoveAll(o.xvfbTmpDir)
		o.xvfbTmpDir = ""
	}
	o.closed = true
	if o.release != nil {
		o.release()
	}
	return nil
}

func (m *Manager) openFresh(launchCtx context.Context, options OpenOptions) (Session, error) {
	if err := launchCtx.Err(); err != nil {
		return nil, err
	}
	if len(options.AllowedOrigins) == 0 {
		return nil, errors.New("浏览器需要明确的授权来源白名单")
	}
	for _, origin := range options.AllowedOrigins {
		if _, err := Origin(origin); err != nil {
			return nil, err
		}
	}
	storagePlan, err := normalizeStorageInjection(options)
	if err != nil {
		return nil, err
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
	var releaseOnce sync.Once
	release := func() {
		releaseOnce.Do(func() {
			m.mu.Lock()
			delete(m.active, path)
			m.mu.Unlock()
		})
	}
	if err := prepareProfileDirectory(path); err != nil {
		release()
		return nil, err
	}
	// Run-time lifetime context is independent of launchCtx once startup succeeds,
	// while launchCtx cancellation immediately cancels startup via AfterFunc.
	life, cancel := context.WithCancel(context.Background())
	stopLaunchWatch := context.AfterFunc(launchCtx, cancel)
	if err := launchCtx.Err(); err != nil {
		stopLaunchWatch()
		cancel()
		release()
		return nil, err
	}
	var xvfbTmpDir string
	if m.config.Headful && runtime.GOOS == "linux" {
		if tmpDir, tmpErr := os.MkdirTemp("", "ach-xvfb-*"); tmpErr == nil {
			xvfbTmpDir = tmpDir
		} else {
			log.Printf("browser xvfb_tmpdir_create_failed profile=%s reason=%v", filepath.Base(path), tmpErr)
		}
	}
	var launch *launcher.Launcher
	var bridge *proxyBridge
	fail := func() {
		stopLaunchWatch()
		cancel()
		var pgid int
		if launch != nil {
			pgid = launch.PID()
		}
		var termErr error
		if pgid > 0 {
			termErr = terminateBrowserProcessFn(pgid, path, 0, forceBrowserExitWait)
		}
		if bridge != nil {
			_ = bridge.Close()
		}
		if termErr != nil {
			log.Printf("browser launch_rollback_kill_failed profile=%s pgid=%d reason=%v", filepath.Base(path), pgid, termErr)
			m.trackUnclosed(path, &orphanProcessCloser{
				pgid:        pgid,
				userDataDir: path,
				xvfbTmpDir:  xvfbTmpDir,
				release:     release,
			})
			return
		}
		if xvfbTmpDir != "" {
			_ = os.RemoveAll(xvfbTmpDir)
		}
		release()
	}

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

	if _, downgradeErr := guardProfileVersionDowngrade(path, m.resolveBinaryMajorVersion(launchCtx, bin), m.currentTime); downgradeErr != nil {
		log.Printf("browser profile_version_downgrade_failed profile=%s reason=%v", filepath.Base(path), downgradeErr)
	}

	// 上一个容器被重建后，Profile 里会残留指向旧容器主机名的 Chromium 锁，
	// 直接启动会被 Chromium 拒绝。仅在确认锁指向的主机与进程都不存在、且没有进程
	// 使用该 Profile 时清理，无法确认时保留锁。
	if report, cleaned, lockErr := CleanupStaleProfileLock(path); lockErr != nil {
		log.Printf("browser stale_lock_check_failed profile=%s reason=%v", filepath.Base(path), lockErr)
	} else if cleaned {
		log.Printf("browser stale_lock_removed profile=%s lock_target=%s reason=%s", filepath.Base(path), report.LockTarget, report.Reason)
	} else if report.LockTarget != "" {
		log.Printf("browser lock_retained profile=%s lock_target=%s reason=%s", filepath.Base(path), report.LockTarget, report.Reason)
	}

	fingerprintPlatform := resolveFingerprintPlatform(m.config.FingerprintPlatform, runtime.GOOS)
	fingerprintSeed := 0
	if fingerprintPlatform != "" {
		seed, seedErr := ensureProfileFingerprintSeed(path)
		if seedErr != nil {
			fail()
			return nil, fmt.Errorf("准备浏览器指纹种子失败: %w", seedErr)
		}
		fingerprintSeed = seed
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

	launch = buildLauncher(launchCtx, launcherOptions{
		Bin:                 bin,
		UserDataDir:         path,
		Headful:             m.config.Headful,
		StealthMode:         m.config.Stealth,
		DisableGPU:          m.config.DisableGPU,
		FingerprintSeed:     fingerprintSeed,
		FingerprintPlatform: fingerprintPlatform,
		ProxyURL:            proxyURL,
	})
	if xvfbTmpDir != "" {
		launch.Env(envWithTempDir(os.Environ(), xvfbTmpDir)...)
	}
	endpoint, err := launch.Launch()
	if err != nil {
		if launchErr := launchCtx.Err(); launchErr != nil {
			fail()
			return nil, fmt.Errorf("启动浏览器超时或已取消: %w", launchErr)
		}
		if options.Proxy != nil {
			// 启动失败可能只是 Profile 锁或浏览器自身问题；只有探测确认代理本身不可达时
			// 才把它归为代理故障，避免误判后把代理标记为不健康。
			if probeErr := ProbeProxy(context.Background(), *options.Proxy, "", 10*time.Second); probeErr != nil {
				fail()
				return nil, fmt.Errorf("启动浏览器失败且代理不可达: %w", probeErr)
			}
		}
		fail()
		return nil, fmt.Errorf("启动浏览器失败: %w", err)
	}

	root := rod.New().NoDefaultDevice().Context(life).ControlURL(endpoint)
	if err := root.Connect(); err != nil {
		fail()
		if launchErr := launchCtx.Err(); launchErr != nil {
			return nil, fmt.Errorf("启动浏览器超时或已取消: %w", launchErr)
		}
		return nil, fmt.Errorf("连接浏览器失败: %w", err)
	}
	page, err := root.Page(proto.TargetCreateTarget{URL: "about:blank"})
	if err != nil {
		_ = root.Close()
		fail()
		return nil, err
	}
	// 关闭启动时默认生成的空闲 about:blank 标签页，确保该浏览器进程内仅存在当前任务唯一页面 target。
	closeOtherBlankTargets(root, page.TargetID)
	if err = page.SetViewport(&proto.EmulationSetDeviceMetricsOverride{Width: 1280, Height: 900, DeviceScaleFactor: 1}); err != nil {
		_ = root.Close()
		fail()
		return nil, err
	}
	s := &rodSession{
		browser:         root,
		page:            page,
		launcher:        launch,
		pgid:            launch.PID(),
		userDataDir:     path,
		xvfbTmpDir:      xvfbTmpDir,
		bridge:          bridge,
		cancel:          cancel,
		release:         release,
		options:         options,
		goal:            options.Goal,
		random:          rand.New(rand.NewSource(time.Now().UnixNano())),
		cdpEndpoint:     endpoint,
		navigateTimeout: m.config.NavigateTimeout,
		viewportWidth:   1280,
		viewportHeight:  900,
		requestMethods:  map[proto.NetworkRequestID]string{},
		responses:       map[proto.NetworkRequestID]responseRecord{},
	}
	if err := s.startRequestGuard(life, options.Proxy); err != nil {
		stopLaunchWatch()
		m.closeUnregisteredSession(path, s)
		return nil, err
	}
	if err := (proto.NetworkEnable{}).Call(page); err != nil {
		stopLaunchWatch()
		m.closeUnregisteredSession(path, s)
		return nil, err
	}
	if err := s.cleanStaleCookies(life); err != nil {
		stopLaunchWatch()
		m.closeUnregisteredSession(path, s)
		return nil, err
	}
	if err := s.installStorageInjection(storagePlan); err != nil {
		stopLaunchWatch()
		m.closeUnregisteredSession(path, s)
		return nil, err
	}
	if !stopLaunchWatch() || launchCtx.Err() != nil {
		m.closeUnregisteredSession(path, s)
		if launchErr := launchCtx.Err(); launchErr != nil {
			return nil, fmt.Errorf("启动浏览器超时或已取消: %w", launchErr)
		}
		return nil, context.Canceled
	}
	go page.EachEvent(func(e *proto.PageFrameNavigated) {
		if e.Frame == nil || e.Frame.ID != page.FrameID {
			return
		}
		s.finishStorageInjectionForURL(e.Frame.URL)
		s.finishResidentStorageRestoreForURL(e.Frame.URL)
	})()
	wait := page.EachEvent(func(e *proto.NetworkRequestWillBeSent) {
		if e.Type != proto.NetworkResourceTypeFetch && e.Type != proto.NetworkResourceTypeXHR {
			return
		}
		s.mu.Lock()
		if len(s.requestMethods) > 256 {
			s.requestMethods = map[proto.NetworkRequestID]string{}
		}
		s.requestMethods[e.RequestID] = strings.ToUpper(strings.TrimSpace(e.Request.Method))
		s.mu.Unlock()
	}, func(e *proto.NetworkResponseReceived) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if e.Type == proto.NetworkResourceTypeDocument && e.FrameID == page.FrameID {
			s.documentStatus = e.Response.Status
		}
		if !shouldCaptureActionNetworkEvidence(s.actionArmed, e.Type) {
			return
		}
		if e.Response.Status < 200 || e.Response.Status >= 300 || !AllowedURL(e.Response.URL, s.options.AllowedOrigins) {
			return
		}
		method := s.requestMethods[e.RequestID]
		isWriteMethod := method == "POST" || method == "PUT" || method == "PATCH"
		// 若配置了 ResponseURL，默认也只捕获非 GET（POST/PUT/PATCH），除非显式声明 AllowGETResponse；
		// 未配置时被动记录同源非 GET（POST/PUT/PATCH）响应供 Tier 1 保守判定。
		if s.goal.ResponseURL != "" {
			if !responseURLMatches(e.Response.URL, s.goal.ResponseURL) {
				return
			}
			if !isWriteMethod && !(s.goal.AllowGETResponse && method == "GET") {
				return
			}
		} else if !isWriteMethod {
			return
		}
		if len(s.responses) < 64 {
			s.responses[e.RequestID] = responseRecord{
				URL:        e.Response.URL,
				Method:     method,
				StatusCode: e.Response.Status,
			}
		}
	}, func(e *proto.NetworkLoadingFailed) {
		s.mu.Lock()
		delete(s.requestMethods, e.RequestID)
		delete(s.responses, e.RequestID)
		s.mu.Unlock()
	}, func(e *proto.NetworkLoadingFinished) {
		s.mu.Lock()
		rec, ok := s.responses[e.RequestID]
		goal := s.goal
		allowedOrigins := append([]string(nil), s.options.AllowedOrigins...)
		delete(s.requestMethods, e.RequestID)
		s.mu.Unlock()
		if !ok {
			return
		}
		defer func() { s.mu.Lock(); delete(s.responses, e.RequestID); s.mu.Unlock() }()
		if e.EncodedDataLength > maxNetworkEvidenceBytes {
			return
		}
		res, err := (proto.NetworkGetResponseBody{RequestID: e.RequestID}).Call(page)
		if err != nil || res.Base64Encoded || len(res.Body) > maxNetworkEvidenceBytes {
			return
		}
		ev := EvaluateNetworkResponse(goal, allowedOrigins, rec.Method, rec.URL, rec.StatusCode, []byte(res.Body))
		if ev.Matched {
			s.mu.Lock()
			if s.networkEvidence == nil || ev.Outcome == provider.CheckInOutcomeSucceeded {
				evCopy := ev
				s.networkEvidence = &evCopy
			}
			s.mu.Unlock()
		}
	})
	go wait()
	return s, nil
}

func shouldCaptureActionNetworkEvidence(actionArmed bool, resourceType proto.NetworkResourceType) bool {
	return actionArmed && (resourceType == proto.NetworkResourceTypeFetch || resourceType == proto.NetworkResourceTypeXHR)
}

func closeOtherBlankTargets(b *rod.Browser, keep proto.TargetTargetID) {
	targets, err := (proto.TargetGetTargets{}).Call(b)
	if err != nil || targets == nil {
		return
	}
	for _, info := range targets.TargetInfos {
		if b.BrowserContextID != "" && info.BrowserContextID != b.BrowserContextID {
			continue
		}
		if info.Type != "page" || info.TargetID == keep {
			continue
		}
		if info.URL == "" || info.URL == "about:blank" || strings.HasPrefix(info.URL, "chrome://newtab") {
			_, _ = (proto.TargetCloseTarget{TargetID: info.TargetID}).Call(b)
		}
	}
}

type responseRecord struct {
	URL        string
	Method     string
	StatusCode int
}

type rodSession struct {
	// opMu 严格串行化页面导航、观测、AX 快照、遮罩截图与动作执行，禁止并发操作同一页面。
	opMu             sync.Mutex
	browser          *rod.Browser
	page             *rod.Page
	launcher         *launcher.Launcher
	pgid             int
	userDataDir      string
	xvfbTmpDir       string
	bridge           *proxyBridge
	cancel           context.CancelFunc
	release          func()
	closeMu          sync.Mutex
	closed           bool
	gracefulClosed   bool
	forcedOnce       bool
	bridgeClosed     bool
	options          OpenOptions
	random           *rand.Rand
	cdpEndpoint      string
	navigateTimeout  time.Duration
	axGeneration     uint64
	axRefs           map[string]Ref
	viewportWidth    int
	viewportHeight   int
	mu               sync.Mutex
	goal             Goal
	requestMethods   map[proto.NetworkRequestID]string
	responses        map[proto.NetworkRequestID]responseRecord
	networkEvidence  *NetworkEvidence
	documentStatus   int
	actionArmed      bool
	lastScroll       ScrollOutcome
	storageMu        sync.Mutex
	storageInjection *storageInjectionState
	injectionPlan    storageInjectionPlan
	residentRestores map[string]func() error
}

var _ DOMStateCapturer = (*rodSession)(nil)
var _ ScrollStateReporter = (*rodSession)(nil)

func (s *rodSession) LastScrollOutcome() ScrollOutcome {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastScroll
}

func (s *rodSession) windowScrollPosLocked(ctx context.Context) struct{ X, Y int } {
	if s.page == nil {
		return struct{ X, Y int }{}
	}
	evalCtx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	res, err := s.page.Context(evalCtx).Eval(`() => ({x: Math.round(window.scrollX || document.documentElement.scrollLeft || 0), y: Math.round(window.scrollY || document.documentElement.scrollTop || 0)})`)
	if err != nil || res == nil {
		return struct{ X, Y int }{}
	}
	return struct{ X, Y int }{
		X: res.Value.Get("x").Int(),
		Y: res.Value.Get("y").Int(),
	}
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
		allowedOrigins := s.currentOptions().AllowedOrigins
		allowedOrigins = append([]string(nil), allowedOrigins...)
		if e.ResourceType == proto.NetworkResourceTypeDocument && e.FrameID == s.page.FrameID && !AllowedURL(e.Request.URL, allowedOrigins) {
			_ = (proto.FetchFailRequest{RequestID: e.RequestID, ErrorReason: proto.NetworkErrorReasonBlockedByClient}).Call(p)
			return
		}
		// OAuth code 由 HTTP Provider 使用原 state/PKCE 兑换，浏览器只捕获回调，不能先请求一次。
		goal := s.currentGoal()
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

func (s *rodSession) resetObservedPageEvidence() {
	s.mu.Lock()
	s.documentStatus = 0
	s.actionArmed = false
	s.networkEvidence = nil
	s.responses = make(map[proto.NetworkRequestID]responseRecord)
	s.requestMethods = make(map[proto.NetworkRequestID]string)
	s.mu.Unlock()
}

func (s *rodSession) currentGoal() Goal {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.goal
}

func (s *rodSession) mergeMissingGoal(g Goal) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.goal.SessionOrigin == "" && g.SessionOrigin != "" {
		s.goal.SessionOrigin = g.SessionOrigin
		s.options.Goal.SessionOrigin = g.SessionOrigin
	}
	if s.goal.Kind == "" && g.Kind != "" {
		s.goal.Kind = g.Kind
		s.options.Goal.Kind = g.Kind
	}
	if s.goal.CallbackURL == "" && g.CallbackURL != "" {
		s.goal.CallbackURL = g.CallbackURL
		s.options.Goal.CallbackURL = g.CallbackURL
	}
	if s.goal.OAuthState == "" && g.OAuthState != "" {
		s.goal.OAuthState = g.OAuthState
		s.options.Goal.OAuthState = g.OAuthState
	}
}

func (s *rodSession) currentAllowedOrigins() []string {
	options := s.currentOptions()
	return append([]string(nil), options.AllowedOrigins...)
}

func (s *rodSession) currentOptions() OpenOptions {
	s.mu.Lock()
	defer s.mu.Unlock()
	options := s.options
	options.AllowedOrigins = append([]string(nil), options.AllowedOrigins...)
	options.SensitiveValues = append([]string(nil), options.SensitiveValues...)
	options.LocalStorage = append([]StorageValue(nil), options.LocalStorage...)
	options.SessionStorage = append([]StorageValue(nil), options.SessionStorage...)
	return options
}

func (s *rodSession) Navigate(ctx context.Context, raw string) error {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if !AllowedURL(raw, s.options.AllowedOrigins) {
		return errors.New("浏览器导航超出授权来源")
	}
	s.resetObservedPageEvidence()
	s.invalidateAXRefsLocked()
	navTimeout := s.navigateTimeout
	if navTimeout <= 0 {
		navTimeout = defaultNavigateTimeout
	}
	navCtx, navCancel := context.WithTimeout(ctx, navTimeout)
	defer navCancel()
	p := s.page.Context(navCtx)
	if err := p.Navigate(raw); err != nil {
		return err
	}
	if err := p.WaitLoad(); err != nil && !errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if err := s.authorized(ctx); err != nil {
		return err
	}
	s.finishStorageInjectionForURL(raw)
	s.finishResidentStorageRestoreForURL(raw)
	return nil
}

func (s *rodSession) authorizedURL(ctx context.Context) (string, error) {
	info, err := s.page.Context(ctx).Info()
	if err != nil {
		return "", err
	}
	if !AllowedURL(info.URL, s.options.AllowedOrigins) {
		return "", errors.New("当前页面超出授权来源")
	}
	return info.URL, nil
}

func (s *rodSession) authorized(ctx context.Context) error {
	_, err := s.authorizedURL(ctx)
	return err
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
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if err := s.cleanStaleCookies(ctx); err != nil {
		return err
	}
	if len(cookies) == 0 {
		return nil
	}
	p := s.page.Context(ctx)
	params := make([]*proto.NetworkCookieParam, 0, len(cookies))
	for _, c := range cookies {
		if c.Name == "" {
			continue
		}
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
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if err := s.authorized(ctx); err != nil {
		return State{}, err
	}
	s.mu.Lock()
	s.goal = goal
	var netEv *NetworkEvidence
	if s.networkEvidence != nil {
		copied := *s.networkEvidence
		netEv = &copied
	}
	documentStatus := s.documentStatus
	s.mu.Unlock()
	result, err := s.page.Context(ctx).Eval(inspectScript, goal)
	if err != nil {
		return State{}, err
	}
	var inspected struct {
		State
		Title       string `json:"Title"`
		BodySnippet string `json:"BodySnippet"`
	}
	if err = json.Unmarshal([]byte(result.Value.JSON("", "")), &inspected); err != nil {
		return State{}, err
	}
	state := inspected.State
	state.DocumentStatus = documentStatus
	if looksLikeWAFInterstitial(inspected.Title, inspected.BodySnippet) {
		state.Challenge = true
	}
	state.PageObserved = isPageObserved(state, inspected.Title, inspected.BodySnippet)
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
		state.Completed = false
		if netEv != nil && netEv.Matched {
			state.Completed = true
			state.Outcome = netEv.Outcome
			state.EvidenceLevel = provider.EvidenceNetwork
			state.EvidenceSummary = netEv.Summary
			state.NetworkEvidence = netEv
		}
	}
	if goal.Kind == "waf" || goal.Kind == "turnstile" {
		// A page observation or a challenge token does not confirm business success.
		state.Completed = false
	}
	state = MarkAuthenticationComplete(state, goal)
	if state.Completed && AllowedURL(state.URL, []string{goal.SessionOrigin}) {
		// 只读取本地明确配置的单个存储键，绝不枚举存储或把 Token 发送给模型。
		state.SiteToken = s.readSessionTokenLocked(ctx, goal)
	}
	return state, nil
}

func (s *rodSession) readSessionTokenLocked(ctx context.Context, goal Goal) string {
	keys := []struct {
		storage string
		key     string
	}{
		{"sessionStorage", strings.TrimSpace(goal.SessionStorageTokenKey)},
		{"localStorage", strings.TrimSpace(goal.SessionTokenKey)},
	}
	for _, item := range keys {
		if item.key == "" {
			continue
		}
		value, err := s.page.Context(ctx).Eval(`(storage, key) => {
  const target = window[storage];
  return target ? target.getItem(key) || '' : '';
}`, item.storage, item.key)
		if err != nil || value.Value.Nil() {
			continue
		}
		if token := strings.TrimSpace(value.Value.Str()); token != "" {
			return token
		}
	}
	return ""
}

func (s *rodSession) inspectTakeoverPage(ctx context.Context, goal Goal) (State, string, string, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if _, err := s.authorizedURL(ctx); err != nil {
		return State{}, "", "", err
	}
	result, err := s.page.Context(ctx).Eval(inspectScript, goal)
	if err != nil {
		return State{}, "", "", err
	}
	var inspected struct {
		State
		Title       string `json:"Title"`
		BodySnippet string `json:"BodySnippet"`
	}
	if err := json.Unmarshal([]byte(result.Value.JSON("", "")), &inspected); err != nil {
		return State{}, "", "", err
	}
	s.mu.Lock()
	inspected.DocumentStatus = s.documentStatus
	s.mu.Unlock()
	if looksLikeWAFInterstitial(inspected.Title, inspected.BodySnippet) {
		inspected.Challenge = true
	}
	inspected.PageObserved = isPageObserved(inspected.State, inspected.Title, inspected.BodySnippet)
	return inspected.State, inspected.Title, inspected.BodySnippet, nil
}

// MarkAuthenticationComplete checks the current document against a submitted login.
// A form can disappear temporarily while a same-route request is still in flight.
func MarkAuthenticationComplete(state State, goal Goal) State {
	if goal.Kind != "login" && goal.Kind != "totp" {
		return state
	}
	if !state.Ready || state.DocumentStatus < 200 || state.DocumentStatus >= 300 || state.Challenge || state.LoginRequired || state.TOTPRequired {
		state.Completed = false
		return state
	}
	if goal.SuccessSelector != "" {
		return state
	}
	state.Completed = false
	if goal.AuthSubmittedURL == "" || !state.PageObserved || !AllowedURL(state.URL, []string{goal.SessionOrigin}) {
		return state
	}
	from, err := url.Parse(goal.AuthSubmittedURL)
	to, toErr := url.Parse(state.URL)
	if err == nil && toErr == nil && strings.EqualFold(from.Scheme, to.Scheme) && strings.EqualFold(from.Host, to.Host) &&
		strings.TrimRight(from.Path, "/") != strings.TrimRight(to.Path, "/") {
		state.Completed = true
	}
	return state
}

func looksLikeWAFInterstitial(title, bodySnippet string) bool {
	lowerTitle := strings.ToLower(strings.TrimSpace(title))
	for _, marker := range []string{
		"just a moment", "attention required", "checking your browser", "verify you are human",
		"verifying you are human", "security check", "access denied", "ddos protection", "bot check",
		"human verification", "人机验证", "安全验证", "正在验证", "防火墙拦截", "访问受限",
	} {
		if strings.Contains(lowerTitle, marker) {
			return true
		}
	}
	trimmedBody := strings.TrimSpace(bodySnippet)
	if trimmedBody == "" {
		return false
	}
	lowerBody := strings.ToLower(trimmedBody)
	for _, marker := range []string{
		"just a moment", "checking your browser", "verify you are human", "verifying you are human",
		"please verify you are a human", "complete the security check", "enable javascript and cookies to continue",
		"请完成人机验证", "请完成安全验证", "正在验证您的浏览器", "请拖动滑块完成验证", "点击下方验证",
		"行为验证", "人机身份验证", "防火墙已拦截", "aliyun_waf", "acw_sc__v2",
		"cf_app_waf",
	} {
		if strings.Contains(lowerBody, marker) {
			return true
		}
	}
	return false
}

func isPageObserved(state State, title, bodySnippet string) bool {
	return state.Ready && state.DocumentStatus >= 200 && state.DocumentStatus < 300 &&
		(strings.TrimSpace(title) != "" || strings.TrimSpace(bodySnippet) != "") &&
		!state.Challenge && !state.LoginRequired && !state.TOTPRequired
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

func (s *rodSession) collectRedactionSecretsLocked(ctx context.Context) []string {
	s.mu.Lock()
	options := s.options
	s.mu.Unlock()
	secrets := append([]string(nil), options.SensitiveValues...)
	secrets = append(secrets, s.storageRedactionSecretsLocked()...)
	cookies, err := s.cookiesLocked(ctx, options.AllowedOrigins)
	if err == nil {
		for _, cookie := range cookies {
			if ShouldRedactCookieValue(cookie.Value) {
				secrets = append(secrets, cookie.Value)
			}
		}
	}
	return secrets
}

// Snapshot 通过原生 go-rod CDP 获取交互式 accessibility tree（@eN refs）与
// 脱敏截图，绝不向 VLM 暴露敏感输入/Cookie/iframe 内容。
func (s *rodSession) Snapshot(ctx context.Context) (Snapshot, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	verifiedURL, err := s.authorizedURL(ctx)
	if err != nil {
		return Snapshot{}, ErrOriginViolation
	}
	s.waitSameOriginIframesReadyLocked(ctx)

	snap, err := s.captureAXSnapshotLocked(ctx, verifiedURL)
	if err != nil {
		return Snapshot{}, err
	}

	s.mu.Lock()
	goal := s.goal
	s.mu.Unlock()

	var domState *DOMSnapshot
	if goal.Kind == "browser_action" {
		domState = s.buildDOMSnapshotLocked(ctx, snap, goal)
	}

	// 截图前先注入本地隐私遮罩层（遮罩 input/textarea/contenteditable/TokenSelector/跨源iframe/敏感文本；
	// 严格同源且位于 AllowedOrigins 内的非认证 iframe 递归内部遮罩），
	// 再通过原生 CDP screenshot 获取内存 PNG 截图，结束后立即移除遮罩层。
	secrets := s.collectRedactionSecretsLocked(ctx)
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_, _ = s.page.Context(cleanup).Eval(clearOverlayScript)
	}()
	p := s.page.Context(ctx)
	if _, err := p.Eval(maskOverlayScript, secrets, goal.TokenSelector, s.options.AllowedOrigins); err != nil {
		return Snapshot{}, err
	}

	img, width, height, err := s.captureScreenshotLocked(ctx)
	if err != nil {
		return Snapshot{}, err
	}
	if width > 0 && height > 0 {
		s.viewportWidth = width
		s.viewportHeight = height
	}
	refs := make([]llm.SnapshotRef, 0, len(snap.OrderedRefs))
	for _, r := range snap.OrderedRefs {
		refs = append(refs, llm.SnapshotRef{
			ID:       r.ID,
			Role:     r.Role,
			Name:     r.Name,
			Disabled: r.Disabled,
			Checked:  r.Checked,
		})
	}
	return Snapshot{
		Image:          img,
		MIMEType:       "image/png",
		Engine:         EngineName,
		Generation:     snap.Generation,
		Refs:           refs,
		SanitizedTree:  snap.SanitizedTree,
		UntrustedBlock: snap.UntrustedBlock,
		DOMState:       domState,
		Width:          s.viewportWidth,
		Height:         s.viewportHeight,
	}, nil
}

// CaptureDOMState 通过原生 go-rod CDP 采集本地脱敏页面状态用于 Tier 2 证据复核，不触发截图或 VLM 调用。
func (s *rodSession) CaptureDOMState(ctx context.Context, goal Goal) (*DOMSnapshot, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	verifiedURL, err := s.authorizedURL(ctx)
	if err != nil {
		return nil, ErrOriginViolation
	}
	s.waitSameOriginIframesReadyLocked(ctx)
	snap, err := s.captureAXSnapshotLocked(ctx, verifiedURL)
	if err != nil {
		return nil, err
	}
	return s.buildDOMSnapshotLocked(ctx, snap, goal), nil
}

func (s *rodSession) waitSameOriginIframesReadyLocked(ctx context.Context) {
	if s.page == nil {
		return
	}
	deadline := time.Now().Add(1500 * time.Millisecond)
	for {
		evalCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		res, err := s.page.Context(evalCtx).Eval(sameOriginIframesLoadingScript, s.options.AllowedOrigins)
		cancel()
		if err != nil || res == nil || !res.Value.Bool() {
			return
		}
		if time.Now().After(deadline) {
			return
		}
		if err := Sleep(ctx, 100*time.Millisecond); err != nil {
			return
		}
	}
}

func (s *rodSession) collectSameOriginFrameButtonsLocked(ctx context.Context) []Ref {
	if s.page == nil {
		return nil
	}
	evalCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	res, err := s.page.Context(evalCtx).Eval(sameOriginFrameButtonsScript, s.options.AllowedOrigins)
	if err != nil || res == nil {
		return nil
	}
	var raw []struct {
		Role     string `json:"role"`
		Name     string `json:"name"`
		Disabled bool   `json:"disabled"`
	}
	if err := json.Unmarshal([]byte(res.Value.JSON("", "")), &raw); err != nil || len(raw) == 0 {
		return nil
	}
	out := make([]Ref, 0, len(raw))
	for _, b := range raw {
		name := strings.TrimSpace(b.Name)
		if name == "" {
			continue
		}
		role := strings.TrimSpace(b.Role)
		if role == "" {
			role = "button"
		}
		out = append(out, Ref{
			Role:     role,
			Name:     name,
			Disabled: b.Disabled,
		})
	}
	return out
}

func mergeDOMRefs(primary, extra []Ref) []Ref {
	refs := CloneRefs(primary)
	if len(extra) == 0 {
		return refs
	}
	seen := make(map[string]bool, len(refs))
	for _, r := range refs {
		key := strings.ToLower(strings.TrimSpace(r.Role)) + "|" + normalizeMatchText(r.Name) + "|" + fmt.Sprintf("%t", r.Disabled)
		seen[key] = true
	}
	for _, r := range extra {
		key := strings.ToLower(strings.TrimSpace(r.Role)) + "|" + normalizeMatchText(r.Name) + "|" + fmt.Sprintf("%t", r.Disabled)
		if seen[key] {
			continue
		}
		seen[key] = true
		refs = append(refs, r)
	}
	return refs
}

func (s *rodSession) buildDOMSnapshotLocked(ctx context.Context, snap AXSnapshotResult, goal Goal) *DOMSnapshot {
	bodyText, pageTextErr := s.pageTextLocked(ctx)
	if pageTextErr != nil {
		category := "page_text_failed"
		var engErr *EngineError
		if errors.As(pageTextErr, &engErr) && engErr.Category != "" {
			category = string(engErr.Category)
		} else if errors.Is(pageTextErr, context.DeadlineExceeded) {
			category = "page_text_timeout"
		} else if errors.Is(pageTextErr, context.Canceled) {
			category = "page_text_canceled"
		}
		origin, _ := Origin(snap.URL)
		log.Printf("browser dom_snapshot page_text unavailable origin=%s category=%s", origin, category)
	}
	if frameText := s.collectSameOriginFrameTextLocked(ctx); frameText != "" {
		if strings.TrimSpace(bodyText) == "" {
			bodyText = frameText
		} else {
			bodyText = bodyText + "\n" + frameText
		}
	}
	successMatched := false
	alreadyMatched := false
	if strings.TrimSpace(goal.SuccessSelector) != "" {
		if visible, err := s.selectorVisibleLocked(ctx, goal.SuccessSelector); err == nil {
			successMatched = visible
		}
		if !successMatched {
			successMatched = s.sameOriginFrameSelectorVisibleLocked(ctx, goal.SuccessSelector)
		}
	}
	if strings.TrimSpace(goal.AlreadySelector) != "" {
		if visible, err := s.selectorVisibleLocked(ctx, goal.AlreadySelector); err == nil {
			alreadyMatched = visible
		}
		if !alreadyMatched {
			alreadyMatched = s.sameOriginFrameSelectorVisibleLocked(ctx, goal.AlreadySelector)
		}
	}
	refs := mergeDOMRefs(snap.OrderedRefs, s.collectSameOriginFrameButtonsLocked(ctx))
	return &DOMSnapshot{
		URL:                    snap.URL,
		Refs:                   refs,
		BodyText:               bodyText,
		Timezone:               goal.Timezone,
		CapturedAt:             time.Now().UTC(),
		SuccessSelectorMatched: successMatched,
		AlreadySelectorMatched: alreadyMatched,
	}
}

func (s *rodSession) collectSameOriginFrameTextLocked(ctx context.Context) string {
	if s.page == nil {
		return ""
	}
	evalCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	res, err := s.page.Context(evalCtx).Eval(sameOriginFrameTextScript, s.options.AllowedOrigins)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(res.Value.Str())
}

func (s *rodSession) sameOriginFrameSelectorVisibleLocked(ctx context.Context, selector string) bool {
	if s.page == nil || strings.TrimSpace(selector) == "" {
		return false
	}
	evalCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	res, err := s.page.Context(evalCtx).Eval(sameOriginFrameSelectorVisibleScript, strings.TrimSpace(selector), s.options.AllowedOrigins)
	if err != nil {
		return false
	}
	return res.Value.Bool()
}

func shouldArmNetworkCapture(d llm.Decision) bool {
	switch d.Action {
	case llm.ActionClickRef, llm.ActionClick, llm.ActionDrag:
		return true
	case llm.ActionPress:
		return d.Key == "Enter" || d.Key == "Space"
	default:
		return false
	}
}

// Execute 通过原生 go-rod CDP 协议执行白名单内的大模型浏览器动作。
func (s *rodSession) Execute(ctx context.Context, d llm.Decision) error {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if err := d.Validate(); err != nil {
		return err
	}
	if shouldArmNetworkCapture(d) {
		s.mu.Lock()
		s.actionArmed = true
		s.mu.Unlock()
	}
	return s.executeNativeActionLocked(ctx, d)
}

func (s *rodSession) FillLogin(ctx context.Context, input LoginInput) (bool, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if !AllowedURL(input.Origin, s.options.AllowedOrigins) {
		return false, errors.New("登录来源未授权")
	}
	if err := s.authorized(ctx); err != nil {
		return false, err
	}
	for _, secret := range []string{input.Username, input.Password, input.OTP} {
		if secret != "" {
			s.mu.Lock()
			s.options.SensitiveValues = append(s.options.SensitiveValues, secret)
			s.mu.Unlock()
		}
	}
	s.invalidateAXRefsLocked()
	res, err := s.page.Context(ctx).Eval(fillScript, input)
	if err != nil {
		return false, err
	}
	return res.Value.Bool(), nil
}

func (s *rodSession) Cookies(ctx context.Context, urls []string) ([]Cookie, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	return s.cookiesLocked(ctx, urls)
}

func (s *rodSession) cookiesLocked(ctx context.Context, urls []string) ([]Cookie, error) {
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
	s.closeMu.Lock()
	defer s.closeMu.Unlock()
	if s.closed {
		return nil
	}
	s.opMu.Lock()
	s.invalidateAXRefsLocked()
	s.discardStorageInjection()
	s.discardResidentStorageRestore()
	s.opMu.Unlock()

	gracefulCloseFailed := false
	if !s.gracefulClosed {
		s.gracefulClosed = true
		if s.browser != nil {
			ctx, cancel := context.WithTimeout(context.Background(), gracefulBrowserCloseTimeout)
			if closeErr := s.browser.Context(ctx).Close(); closeErr != nil {
				gracefulCloseFailed = true
				log.Printf("browser graceful_close_warning profile=%s reason=%v", filepath.Base(s.userDataDir), closeErr)
			}
			cancel()
		}
		if s.cancel != nil {
			s.cancel()
		}
	}

	pgid := s.pgid
	if pgid <= 0 && s.launcher != nil {
		pgid = s.launcher.PID()
	}
	gracefulWait := gracefulBrowserExitWait
	if s.forcedOnce || gracefulCloseFailed {
		// CDP 优雅关闭已超时或失效时不再额外空等，立即强杀整个进程组与残留 Profile 进程。
		gracefulWait = 0
	}
	s.forcedOnce = true
	if termErr := terminateBrowserProcessFn(pgid, s.userDataDir, gracefulWait, forceBrowserExitWait); termErr != nil {
		return termErr
	}
	if gracefulCloseFailed && pgid > 0 {
		log.Printf("browser forced_close_completed profile=%s pgid=%d", filepath.Base(s.userDataDir), pgid)
	}

	if s.bridge != nil && !s.bridgeClosed {
		s.bridgeClosed = true
		_ = s.bridge.Close()
	}
	if s.xvfbTmpDir != "" {
		_ = os.RemoveAll(s.xvfbTmpDir)
		s.xvfbTmpDir = ""
	}
	s.closed = true
	if s.release != nil {
		s.release()
	}
	return nil
}

type launcherOptions struct {
	Bin                 string
	UserDataDir         string
	Headful             bool
	StealthMode         bool
	DisableGPU          bool
	FingerprintSeed     int
	FingerprintPlatform string
	ProxyURL            string
}

func buildLauncher(ctx context.Context, opts launcherOptions) *launcher.Launcher {
	l := launcher.New().Context(ctx).Bin(opts.Bin).UserDataDir(opts.UserDataDir).Headless(!opts.Headful).Leakless(false)
	if opts.Headful && runtime.GOOS == "linux" {
		// 显式指定 Xvfb 1280x960x24 虚拟屏（完整覆盖 1280x900 视口并预留窗口外框高度），
		// 避免默认超大分辨率或高位深占用额外帧缓冲内存。
		l.XVFB("-a", "-s", "-screen 0 1280x960x24")
	}
	// 实测在无 WM 的 Xvfb 1280x960x24 下，--window-size=1280,960 会被 Ozone/X11 收缩 1px 为
	// outerWidth=1279 < innerWidth=1280；设为 1296,960（对应标准桌面窗口外框 +16px/+60px）可稳定保证
	// screen (1920x1080) >= outer (1296x960) >= inner (1280x900) 一致。
	l.Set("window-size", "1296,960")
	// 禁止低内存主机上 Chromium 后台下载 100MB+ 组件与无关网络请求，避免磁盘与 Swap 抖动，同时不影响 Stealth 指纹。
	l.Set("disable-component-update")
	l.Set("disable-background-networking")
	l.Set("no-first-run")
	l.Set("disable-default-apps")
	l.Set("disable-sync")
	l.Set("metrics-recording-only")
	// 低内存 1.6 GiB 宿主机收敛：限制 V8 堆、渲染进程数与磁盘/媒体缓存；
	// 默认不注入 --disable-gpu / --disable-software-rasterizer，并防御性移除
	// --enable-unsafe-swiftshader，以确保非低配机保持 CloakBrowser C++ WebGL 补丁可用且不暴露 SwiftShader；
	// 仅在显式开启 ACH_BROWSER_DISABLE_GPU=true 时附加这两项以进一步压低低配机内存峰值；
	// 保留 go-rod 默认的后台计时器不节流参数，避免 Cloudflare Turnstile 计时挑战在 Xvfb 窗口中被节流失败。
	l.Set("js-flags", "--max-old-space-size=256")
	l.Set("renderer-process-limit", "1")
	l.Set("disable-extensions")
	l.Set("disk-cache-size", "33554432")
	l.Set("media-cache-size", "16777216")
	l.Delete("enable-unsafe-swiftshader")
	if opts.DisableGPU {
		l.Set("disable-gpu")
		l.Set("disable-software-rasterizer")
	}
	if opts.StealthMode {
		l.Delete("enable-automation")
		l.Set("disable-blink-features", "AutomationControlled")
	}
	if opts.FingerprintPlatform != "" && opts.FingerprintSeed > 0 {
		l.Set("fingerprint", strconv.Itoa(opts.FingerprintSeed))
		l.Set("fingerprint-platform", opts.FingerprintPlatform)
	}
	if opts.ProxyURL != "" {
		l.Proxy(opts.ProxyURL)
	}
	return l
}

func isSOCKSProxyURL(raw string) bool {
	lower := strings.ToLower(strings.TrimSpace(raw))
	return strings.HasPrefix(lower, "socks5:") || strings.HasPrefix(lower, "socks5h:")
}
